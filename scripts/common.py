import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs/contracts"
REPOSITORY = "AssettoCN/openshelf-index"
CSP_VERSION = "0.3.1"
CSP_BUILD = 4302
SCHEMA_VERSION = "1.0.0"
INDEX_SCHEMA_VERSION = "1.1.0"
MAX_SIZE = 100 * 1024 * 1024
ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{1,63}")
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9_.-]+")
VERSION = re.compile(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[A-Za-z0-9.-]+)?")
GIT_SHA = re.compile(r"[0-9a-f]{40}")
HEX256 = re.compile(r"[0-9a-f]{64}")


class PipelineError(Exception):
    pass


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def write_json(path, body):
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n",
                    encoding="utf-8", newline="\n")
    temp.replace(path)


def utc_now():
    return datetime.now(timezone.utc)


def timestamp(value):
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def archive_url(repo, commit):
    return f"https://github.com/{repo}/archive/{commit}.zip"


def release_asset_url(repo, tag, name):
    if "/" in name or "\\" in name or not name.lower().endswith(".zip"):
        raise PipelineError("invalid release ZIP asset name")
    return f"https://github.com/{repo}/releases/download/{quote(tag, safe='')}/{quote(name, safe='')}"


def validate_document(name, value):
    schema = read_json(SCHEMAS / f"{name}.schema.json")
    checker = FormatChecker()
    if not {"date-time", "uri"} <= checker.checkers.keys():
        raise PipelineError("JSON Schema format dependencies are missing")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=checker)
    error = next(validator.iter_errors(value), None)
    if error:
        raise PipelineError(f"{name}.json {error.json_path}: {error.message}")


def validate_url(url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.hostname.lower().rstrip(".") == "api.github.com"):
        raise PipelineError(f"invalid client-facing HTTPS URL: {url}")


def validate_documents(index, mirrors):
    validate_document("index", index)
    validate_document("mirrors", mirrors)
    meta = index["$meta"]
    mirror_meta = mirrors["$meta"]
    if (meta.get("minCspVersion"), meta.get("minCspBuild")) != (CSP_VERSION, CSP_BUILD):
        raise PipelineError("index CSP baseline must be 0.3.1 / 4302")
    if (meta.get("mirrorsVersion") != mirror_meta["version"]
            or meta.get("mirrorsUrl") not in mirror_meta["selfUrls"]):
        raise PipelineError("index mirror metadata and mirrors.json disagree")
    for key in ("plugin_id", "app_id"):
        ids = [plugin[key].lower() for plugin in index["plugins"]]
        if len(ids) != len(set(ids)) or "openshelf" in ids:
            raise PipelineError(f"duplicate or reserved {key}")
    entries = index["plugins"] + ([meta["selfUpdate"]] if "selfUpdate" in meta else [])
    for entry in entries:
        if (entry.get("min_csp_version"), entry.get("min_csp_build")) != (CSP_VERSION, CSP_BUILD):
            raise PipelineError(f"{entry['plugin_id']}: invalid CSP baseline")
        download = entry["download"]
        for url in [download["url"], *download.get("mirrors", [])]:
            validate_url(url)
        if download.get("direct_url"):
            validate_url(download["direct_url"])
        if "upstream" in entry:
            if entry["install_path"] != f"apps/lua/{entry['app_id']}":
                raise PipelineError(f"{entry['plugin_id']}: inconsistent install_path")
            upstream = entry["upstream"]
            repo = f"{upstream['owner']}/{upstream['repo']}"
            if (not REPO.fullmatch(repo) or upstream["repo"] in (".", "..")
                    or repo.casefold() == REPOSITORY.casefold()
                    or entry["repo_url"] != f"https://github.com/{repo}"):
                raise PipelineError(f"{entry['plugin_id']}: inconsistent upstream provenance")
            tag = upstream["release_tag"]
            commit = upstream["commit_sha"]
            if download["mode"] == "archive_zip":
                subpath = quote(download["extract_subpath"], safe="/")
                expected_tree = f"{entry['repo_url']}/tree/{commit}/{subpath}"
                if (tag != commit or upstream["release_url"] != expected_tree
                        or download["url"] != archive_url(repo, commit)):
                    raise PipelineError(f"{entry['plugin_id']}: inconsistent source tree provenance")
            elif (tag.removeprefix("v") != entry["version"]
                  or upstream["release_url"] != f"{entry['repo_url']}/releases/tag/{quote(tag, safe='')}"
                  or download["url"] != release_asset_url(repo, tag, upstream["asset_name"])):
                raise PipelineError(f"{entry['plugin_id']}: inconsistent release provenance")
            preview = entry.get("preview", {})
            for url in [entry["repo_url"], upstream["release_url"], *preview.get("screenshots", [])]:
                validate_url(url)
            for optional in (entry.get("license_url"), preview.get("icon")):
                if optional:
                    validate_url(optional)
        elif download["filename"] != f"{entry['plugin_id']}-{entry['version']}.zip":
            raise PipelineError(f"{entry['plugin_id']}: download filename mismatch")
    for url in [meta["repository"], *mirror_meta["selfUrls"],
                *(entry["url"] for entry in mirrors["index_sources"])]:
        validate_url(url)
    for group in ("index_sources", "mirrors"):
        items = mirrors[group]
        if len({item["id"] for item in items}) != len(items):
            raise PipelineError(f"duplicate {group} id")
    enabled = [item for item in mirrors["mirrors"] if item["enabled"]]
    if not enabled or max(enabled, key=lambda item: item["priority"])["type"] != "direct":
        raise PipelineError("an enabled direct mirror must be the final fallback")
    if not mirrors["fallback_policy"]["require_https"]:
        raise PipelineError("the mirror policy must require HTTPS")
