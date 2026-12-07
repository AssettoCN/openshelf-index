import argparse
import html
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote
from zipfile import BadZipFile

# Support the documented "python scripts/pipeline.py" entry point.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.archive import safe_parts, write_package
from scripts.common import (
    CSP_BUILD, CSP_VERSION, MAX_SIZE, REPOSITORY, ROOT, SCHEMA_VERSION, PipelineError,
    read_json, sha256, timestamp, utc_now, validate_documents, write_json,
)
from scripts.fetch import fetch
from scripts.security_scan import SCAN_VERSION, audit_plugin, load_allowlist

ALLOWLIST = ROOT / "security/allowlist.json"
MIN_CLIENT = "0.1.0"
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}"


def _file_hash(path):
    return sha256(path.read_bytes())


def _snapshot(work):
    path = work / "inputs/fetch.json"
    if not path.is_file():
        raise PipelineError("run fetch successfully first")
    return read_json(path), _file_hash(path)


def _collect(work, app_id):
    staging = work / "staging"
    root = staging / "apps" / "lua" / app_id
    for path in (root, *root.parents):
        if path.is_symlink() or path.is_junction():
            raise PipelineError(f"link in staging path: {path}")
        if path == staging:
            break
    if not root.is_dir():
        raise PipelineError(f"missing staging directory for {app_id}")
    files = {}
    total = 0
    seen = set()
    for path in root.rglob("*"):
        name = path.relative_to(root).as_posix()
        safe_parts(f"apps/lua/{app_id}/{name}")
        if path.is_symlink() or path.is_junction() or name.casefold() in seen:
            raise PipelineError(f"link or case collision in staging: {name}")
        seen.add(name.casefold())
        if path.is_dir():
            continue
        if not path.is_file() or path.stat().st_nlink > 1:
            raise PipelineError(f"non-regular file in staging: {name}")
        size = path.stat().st_size
        total += size
        if total > MAX_SIZE or len(files) >= 2000:
            raise PipelineError("staging files exceed the archive limits")
        with path.open("rb") as stream:
            data = stream.read(size + 1)
        if len(data) != size:
            raise PipelineError(f"staging file changed while reading: {name}")
        files[name] = data
    if not {"manifest.ini", f"{app_id}.lua"} <= files.keys():
        raise PipelineError(f"{app_id}: staging is missing the manifest or entrypoint")
    return files


def _file_hashes(files):
    return {name: sha256(data) for name, data in sorted(files.items())}


def _write_scan_summary(path, report):
    lines = [
        "# OpenShelf static scan",
        "",
        f"Status **{report['status']}** at {report['scanned_at']}.",
        "",
    ]
    if "error" in report:
        lines.extend((html.escape(report["error"]), ""))
    for app in report["plugins"]:
        lines.extend((f"## {app['plugin_id']}", ""))
        if not app["findings"]:
            lines.extend(("No findings.", ""))
        for hit in app["findings"]:
            position = f":{hit['line']}" if hit["line"] is not None else ""
            grant = " (allowlisted)" if hit["allowlisted"] else ""
            filename = html.escape(hit["file"])
            lines.append(f"- **{hit['severity']} {hit['rule_id']}** <code>{filename}</code>{position}{grant}"
                         f" · {hit['message']}")
            if hit["context"]:
                context = re.sub("[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]",
                                 lambda match: f"\\u{ord(match[0]):04x}", hit["context"])
                lines.append(f"  <pre>{html.escape(context)}</pre>")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def scan(work):
    work.mkdir(parents=True, exist_ok=True)
    path = work / "scan-report.json"
    path.unlink(missing_ok=True)
    now = utc_now()
    report = {"scan_version": SCAN_VERSION, "scanned_at": timestamp(now), "plugins": []}
    try:
        snapshot, report["snapshot_sha256"] = _snapshot(work)
        report["allowlist_sha256"] = _file_hash(ALLOWLIST)
        grants = load_allowlist(ALLOWLIST)
        for plugin in snapshot["plugins"]:
            config = plugin["config"]
            files = _collect(work, config["app_id"])
            pid = config["plugin_id"]
            try:
                findings = audit_plugin(pid, files, grants, now)
            except UnicodeError as error:
                raise PipelineError(f"{pid}: invalid UTF-8 in Lua source ({error})") from error
            warnings = sum(hit["severity"] == "WARN" and not hit["allowlisted"] for hit in findings)
            denies = sum(hit["severity"] == "DENY" and not hit["allowlisted"] for hit in findings)
            report["plugins"].append({
                "plugin_id": pid, "files": _file_hashes(files), "findings": findings,
                "denies_count": denies, "warnings_count": warnings,
                "allowlisted_rules": sorted({hit["rule_id"] for hit in findings if hit["allowlisted"]}),
            })
            for hit in findings:
                print(f"{hit['severity']} {hit['rule_id']} {pid}/{hit['file']}:{hit['line']} "
                      f"{hit['message']}" + (" (allowlisted)" if hit["allowlisted"] else ""))
        denies = sum(app["denies_count"] for app in report["plugins"])
        warnings = sum(app["warnings_count"] for app in report["plugins"])
        report["status"] = "denied" if denies else "passed_with_warnings" if warnings else "passed"
        print(f"Scan {report['status']}: {denies} denies, {warnings} warnings")
        code = 2 if denies else 0
    except (PipelineError, OSError, ValueError, KeyError, TypeError) as error:
        report["status"] = "error"
        report["error"] = str(error)
        print(f"Scan error: {error}", file=sys.stderr)
        code = 3
    write_json(path, report)
    _write_scan_summary(work / "scan-summary.md", report)
    return code


def _approved(work, snapshot, digest):
    path = work / "scan-report.json"
    if not path.is_file():
        raise PipelineError("run security-scan successfully before packaging or building the index")
    report = read_json(path)
    if (report["status"] not in ("passed", "passed_with_warnings")
            or report["snapshot_sha256"] != digest or report["scan_version"] != SCAN_VERSION
            or report["allowlist_sha256"] != _file_hash(ALLOWLIST)):
        raise PipelineError("scan failed or does not match current inputs")
    by_id = {result["plugin_id"]: result for result in report["plugins"]}
    if set(by_id) != {plugin["config"]["plugin_id"] for plugin in snapshot["plugins"]}:
        raise PipelineError("scan results do not cover the fetched plugins")
    if any(result["allowlisted_rules"] for result in by_id.values()):
        grants = load_allowlist(ALLOWLIST)
        now = utc_now()
        for pid, result in by_id.items():
            for hit in result["findings"]:
                if hit["allowlisted"]:
                    grant = grants.get((pid, hit["rule_id"], hit["file"], hit["file_sha256"]))
                    if not grant or not grant[0] <= now < grant[1]:
                        raise PipelineError(f"{pid}: scan allowlist grant expired; rerun security-scan")
    return path, report, by_id


def package(work):
    metadata = work / "inputs/packages.json"
    metadata.unlink(missing_ok=True)
    snapshot, digest = _snapshot(work)
    scan_path, _, audited = _approved(work, snapshot, digest)
    packages = {}
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temp = Path(temporary)
        for plugin in snapshot["plugins"]:
            config, version = plugin["config"], plugin["version"]
            pid = config["plugin_id"]
            files = _collect(work, config["app_id"])
            if _file_hashes(files) != audited[pid]["files"]:
                raise PipelineError(f"{pid}: staging changed after scan")
            filename = f"{pid}-{version}.zip"
            path = temp / filename
            write_package(path, config["app_id"], files)
            digest = _file_hash(path)
            path.with_suffix(".zip.sha256").write_text(f"{digest}  {filename}\n",
                                                      encoding="ascii", newline="\n")
            packages[pid] = {"filename": filename, "size": path.stat().st_size, "sha256": digest}
            print(f"Packaged {filename} ({packages[pid]['size']} bytes): {digest}")
        dist = work / "dist"
        dist.mkdir(exist_ok=True)
        for path in temp.iterdir():
            path.replace(dist / path.name)
        write_json(metadata, {"scan_sha256": _file_hash(scan_path), "plugins": packages})


def _mirrors(base, now, revision):
    config = read_json(ROOT / "config/mirrors.json")
    index_sources = []
    sources = []
    if base == f"{RAW_BASE}/main":
        index_sources.extend(config.get("index_sources", []))
        sources.extend([
            ("jsdelivr_index", "jsDelivr CDN (Index)", f"https://cdn.jsdelivr.net/gh/{REPOSITORY}@main", 10),
            ("fastly_jsdelivr_index", "Fastly jsDelivr CDN (Index)",
             f"https://fastly.jsdelivr.net/gh/{REPOSITORY}@main", 20),
        ])
    sources.append(("github_raw_direct_index", "GitHub Raw Direct (Index)", base, 900))
    index_sources.extend({
        "id": source_id, "name": name, "url": url + "/index.json",
        "priority": priority, "enabled": True, "region": "global",
    } for source_id, name, url, priority in sources)
    return {
        "$meta": {
            "schemaVersion": SCHEMA_VERSION, "version": f"{now:%Y.%m.%d}.{revision}",
            "generatedAt": timestamp(now), "ttlSeconds": config["ttlSeconds"],
            "selfUrls": [url + "/mirrors.json" for _, _, url, _ in sources],
        },
        "index_sources": index_sources,
        "mirrors": config["mirrors"],
        "fallback_policy": config["fallback_policy"],
    }


def _self_update_placeholder():
    return {
        "plugin_id": "openshelf", "app_id": "openshelf", "version": "0.0.0",
        "min_csp_version": CSP_VERSION, "min_csp_build": CSP_BUILD,
        "released_at": "2026-01-01T00:00:00Z", "critical": False,
        "download": {
            "filename": "openshelf-0.0.0.zip",
            "url": "https://updates.example.invalid/openshelf-0.0.0.zip",
            "sha256": "0" * 64, "size": 1,
        },
    }


def build_index(work, ref):
    snapshot, digest = _snapshot(work)
    scan_path, report, audited = _approved(work, snapshot, digest)
    package_path = work / "inputs/packages.json"
    if not package_path.is_file():
        raise PipelineError("run package successfully before building the index")
    packages = read_json(package_path)
    if packages["scan_sha256"] != _file_hash(scan_path) or set(packages["plugins"]) != set(audited):
        raise PipelineError("package results do not match the latest security scan")
    dist = work / "dist"
    fixture = snapshot["fixture"]
    repo_url = f"https://github.com/{REPOSITORY}"
    index_base = ("https://index.example.invalid" if fixture else
                  f"{RAW_BASE}/{quote(ref, safe='')}")
    download_base = "https://packages.example.invalid" if fixture else repo_url
    now = utc_now()
    revision = int(now.timestamp() * 1000)
    mirrors = _mirrors(index_base, now, revision)
    index = {
        "$meta": {
            "schemaVersion": SCHEMA_VERSION, "generatedAt": timestamp(now), "indexRevision": revision,
            "minClientVersion": MIN_CLIENT, "minCspVersion": CSP_VERSION, "minCspBuild": CSP_BUILD,
            "name": "OpenShelf Fixture Index" if fixture else "OpenShelf Official Index",
            "repository": repo_url,
            "mirrorsUrl": index_base + "/mirrors.json", "mirrorsVersion": mirrors["$meta"]["version"],
        },
        "plugins": [],
    }
    if fixture:
        index["$meta"]["selfUpdate"] = _self_update_placeholder()
    for plugin in snapshot["plugins"]:
        config, release, version = (plugin[key] for key in ("config", "release", "version"))
        pid = config["plugin_id"]
        result = audited[pid]
        download = packages["plugins"][pid]
        path = dist / download["filename"]
        if (path.stat().st_size != download["size"] or _file_hash(path) != download["sha256"]
                or path.with_suffix(".zip.sha256").read_text(encoding="ascii") !=
                f"{download['sha256']}  {path.name}\n"):
            raise PipelineError(f"{pid}: ZIP or checksum changed after packaging")
        owner, repo = config["repo"].split("/")
        upstream_url = f"https://github.com/{owner}/{repo}"
        upstream = {"provider": "github", "owner": owner, "repo": repo,
                    "release_tag": release["tag"], "commit_sha": release["commit_sha"]}
        if "source_url" in release:
            upstream["release_url"] = release["source_url"]
            package_url = f"{RAW_BASE}/main/packages/{download['sha256']}/{path.name}"
        else:
            upstream["release_url"] = f"{upstream_url}/releases/tag/{quote(release['tag'], safe='')}"
            upstream["asset_name"] = release["asset_name"]
            package_url = f"{download_base}/releases/download/{pid}-v{version}/{path.name}"
        entry = {key: config[key] for key in (
            "plugin_id", "app_id", "name", "name_zh", "description_zh", "author", "license",
            "category", "description", "tags", "preview",
        ) if key in config}
        entry.update({
            "type": "lua_app", "repo_url": upstream_url, "version": version,
            "upstream": upstream,
            "download": dict(download, url=package_url),
            "min_csp_version": CSP_VERSION, "min_csp_build": CSP_BUILD,
            "install_path": f"apps/lua/{config['app_id']}", "updated_at": release["published_at"],
            "security": {
                "scan_version": SCAN_VERSION, "scanned_at": report["scanned_at"],
                "status": "passed_with_warnings" if result["warnings_count"] else "passed",
                "warnings_count": result["warnings_count"], "allowlisted_rules": result["allowlisted_rules"],
            },
        })
        if "license_url" in release:
            entry["license_url"] = release["license_url"]
        index["plugins"].append(entry)
    validate_documents(index, mirrors)
    write_json(dist / "index.json", index)
    write_json(dist / "mirrors.json", mirrors)
    print(f"Validated index.json ({len(index['plugins'])} plugins) and mirrors.json")


def main():
    parser = argparse.ArgumentParser(description="OpenShelf index build and validation")
    parser.add_argument("--work", type=Path, default=ROOT / ".build/local")
    commands = parser.add_subparsers(dest="stage", required=True)
    fetch_cmd = commands.add_parser("fetch")
    fetch_mode = fetch_cmd.add_mutually_exclusive_group()
    fetch_mode.add_argument("--fixture", action="store_true", help="use only the checked-in offline fixture")
    fetch_mode.add_argument("--source-only", action="store_true", help="fetch only commit-pinned source apps")
    commands.add_parser("security-scan")
    commands.add_parser("package")
    build = commands.add_parser("build-index")
    build.add_argument("--ref", default="main", help="GitHub ref that will host candidate metadata")
    validate = commands.add_parser("validate")
    validate.add_argument("--directory", type=Path, help="directory containing index.json and mirrors.json")
    args = parser.parse_args()
    work = args.work.resolve()
    try:
        if args.stage == "fetch":
            fetch(work, args.fixture, source_only=args.source_only)
        elif args.stage == "security-scan":
            return scan(work)
        elif args.stage == "package":
            package(work)
        elif args.stage == "build-index":
            build_index(work, args.ref)
        else:
            base = args.directory if args.directory else work / "dist"
            validate_documents(read_json(base / "index.json"), read_json(base / "mirrors.json"))
            print("Validated index.json and mirrors.json")
    except (PipelineError, OSError, ValueError, BadZipFile, KeyError, TypeError, RuntimeError) as error:
        print(f"{args.stage}: {error}", file=sys.stderr)
        return 3 if args.stage == "security-scan" else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
