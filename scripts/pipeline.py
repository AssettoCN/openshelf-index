import argparse
import html
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote
from zipfile import BadZipFile

# Support the documented "python scripts/pipeline.py" entry point.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.common import (
    CSP_BUILD, CSP_VERSION, INDEX_SCHEMA_VERSION, REPOSITORY, ROOT, SCHEMA_VERSION, PipelineError,
    read_json, sha256, timestamp, utc_now, validate_documents, write_json,
)
from scripts.fetch import fetch_apps
from scripts.security_scan import SCAN_VERSION, audit_plugin, load_allowlist

ALLOWLIST = ROOT / "security/allowlist.json"
MIN_CLIENT = "0.2.0"
RAW_BASE = f"https://raw.githubusercontent.com/{REPOSITORY}"
BUILD_ERRORS = (PipelineError, OSError, ValueError, BadZipFile, KeyError, TypeError, RuntimeError)


def content_sha256(files):
    rows = [
        name.encode("utf-8") + b"\t" + sha256(files[name]).encode("ascii") + b"\n"
        for name in sorted(files, key=lambda path: path.encode("utf-8"))
    ]
    return sha256(b"".join(rows))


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
    if report["allowlist_candidates"]:
        lines.extend(("", "The scan report contains file-hash-bound WARN entries for allowlist review."))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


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


def _plugin_entry(config, version, metadata, result, now):
    owner, repo = config["repo"].split("/")
    upstream = {"provider": "github", "owner": owner, "repo": repo,
                "release_tag": metadata["tag"], "commit_sha": metadata["commit_sha"],
                "release_url": metadata["release_url"]}
    if "asset_name" in metadata:
        upstream["asset_name"] = metadata["asset_name"]
    entry = {key: config[key] for key in (
        "plugin_id", "app_id", "name", "name_zh", "description_zh", "author", "license",
        "category", "description", "tags", "preview",
    ) if key in config}
    entry.update({
        "type": "lua_app", "repo_url": f"https://github.com/{config['repo']}", "version": version,
        "upstream": upstream, "download": metadata["download"],
        "min_csp_version": CSP_VERSION, "min_csp_build": CSP_BUILD,
        "install_path": f"apps/lua/{config['app_id']}", "updated_at": metadata["published_at"],
        "security": {
            "scan_version": SCAN_VERSION, "scanned_at": timestamp(now),
            "status": "passed_with_warnings" if result["warnings_count"] else "passed",
            "warnings_count": result["warnings_count"], "allowlisted_rules": result["allowlisted_rules"],
        },
    })
    if "license_url" in metadata:
        entry["license_url"] = metadata["license_url"]
    return entry


def _index_and_mirrors(plugins, fixture, ref, now):
    index_base = ("https://index.example.invalid" if fixture else
                  f"{RAW_BASE}/{quote(ref, safe='')}")
    revision = int(now.timestamp() * 1000)
    mirrors = _mirrors(index_base, now, revision)
    index = {
        "$meta": {
            "schemaVersion": INDEX_SCHEMA_VERSION, "generatedAt": timestamp(now), "indexRevision": revision,
            "minClientVersion": MIN_CLIENT, "minCspVersion": CSP_VERSION, "minCspBuild": CSP_BUILD,
            "name": "OpenShelf Fixture Index" if fixture else "OpenShelf Official Index",
            "repository": f"https://github.com/{REPOSITORY}",
            "mirrorsUrl": index_base + "/mirrors.json", "mirrorsVersion": mirrors["$meta"]["version"],
        },
        "plugins": plugins,
    }
    if fixture:
        index["$meta"]["selfUpdate"] = _self_update_placeholder()
    validate_documents(index, mirrors)
    return index, mirrors


def _scan_app(pid, files, grants, now):
    findings = audit_plugin(pid, files, grants, now)
    for hit in findings:
        hit.pop("context", None)
        print(f"{hit['severity']} {hit['rule_id']} {pid}/{hit['file']}:{hit['line']} "
              f"{hit['message']}" + (" (allowlisted)" if hit["allowlisted"] else ""))
    return {
        "plugin_id": pid, "findings": findings,
        "denies_count": sum(hit["severity"] == "DENY" for hit in findings),
        "warnings_count": sum(hit["severity"] == "WARN" and not hit["allowlisted"] for hit in findings),
        "allowlisted_rules": sorted({hit["rule_id"] for hit in findings if hit["allowlisted"]}),
    }


def _review_entries(results):
    warnings = {
        (result["plugin_id"], hit["rule_id"], hit["file"], hit["file_sha256"])
        for result in results for hit in result["findings"]
        if hit["severity"] == "WARN" and not hit["allowlisted"]
    }
    fields = ("plugin_id", "rule_id", "file", "file_sha256")
    return [dict(zip(fields, warning)) for warning in sorted(warnings)]


def build(work, fixture=False, *, ref="main", source_only=False):
    work.mkdir(parents=True, exist_ok=True)
    if (work / "dist").exists():
        raise PipelineError("work directory already contains a candidate; choose a new --work directory")
    now = utc_now()
    report = {
        "scan_version": SCAN_VERSION, "scanned_at": timestamp(now), "plugins": [],
        "allowlist_candidates": [],
    }
    plugins = []
    code = 0
    try:
        grants = load_allowlist(ALLOWLIST)
        with tempfile.TemporaryDirectory(dir=work) as downloads:
            for config, version, metadata, files in fetch_apps(Path(downloads), fixture, source_only=source_only):
                result = _scan_app(config["plugin_id"], files, grants, now)
                report["plugins"].append(result)
                if result["denies_count"]:
                    continue
                if metadata["download"]["mode"] == "archive_zip":
                    metadata["download"]["hash"] = content_sha256(files)
                plugins.append(_plugin_entry(config, version, metadata, result, now))
        denies = sum(app["denies_count"] for app in report["plugins"])
        warnings = sum(app["warnings_count"] for app in report["plugins"])
        report["status"] = "denied" if denies else "passed_with_warnings" if warnings else "passed"
        if denies:
            code = 2
        else:
            index, mirrors = _index_and_mirrors(plugins, fixture, ref, now)
            with tempfile.TemporaryDirectory(dir=work) as temporary:
                candidate = Path(temporary) / "dist"
                candidate.mkdir()
                write_json(candidate / "index.json", index)
                write_json(candidate / "mirrors.json", mirrors)
                candidate.rename(work / "dist")
            print(f"Validated index.json ({len(plugins)} plugins) and mirrors.json")
        print(f"Scan {report['status']}: {denies} denies, {warnings} warnings")
    except BUILD_ERRORS as error:
        report["status"] = "error"
        report["error"] = str(error)
        print(f"Build error: {error}", file=sys.stderr)
        code = 3
    report["allowlist_candidates"] = _review_entries(report["plugins"])
    write_json(work / "scan-report.json", report)
    _write_scan_summary(work / "scan-summary.md", report)
    return code


def main():
    parser = argparse.ArgumentParser(description="OpenShelf index build and validation")
    parser.add_argument("--work", type=Path, default=ROOT / ".build/local")
    commands = parser.add_subparsers(dest="stage", required=True)
    build_cmd = commands.add_parser("build", help="fetch, scan and generate metadata")
    build_mode = build_cmd.add_mutually_exclusive_group()
    build_mode.add_argument("--fixture", action="store_true", help="use only the synthetic offline fixture")
    build_mode.add_argument("--source-only", action="store_true", help="build only commit-pinned source apps")
    build_cmd.add_argument("--ref", default="main", help="GitHub ref that will host candidate metadata")
    validate = commands.add_parser("validate")
    validate.add_argument("--directory", type=Path, help="directory containing index.json and mirrors.json")
    args = parser.parse_args()
    work = args.work.resolve()
    try:
        if args.stage == "build":
            return build(work, args.fixture, ref=args.ref, source_only=args.source_only)
        base = args.directory if args.directory else work / "dist"
        validate_documents(read_json(base / "index.json"), read_json(base / "mirrors.json"))
        print("Validated index.json and mirrors.json")
    except BUILD_ERRORS as error:
        print(f"{args.stage}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
