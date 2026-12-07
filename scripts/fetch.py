import base64
import json
import os
import re
import tempfile
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import ZIP_DEFLATED, ZipFile

from scripts.archive import FORMATS, NOTICE, normalize, safe_parts, suffix
from scripts.common import (
    GIT_SHA, ID, MAX_SIZE, REPO, ROOT, SCHEMAS, VERSION, PipelineError, read_json, sha256, write_json,
)

FIXTURES = ROOT / "tests/fixtures"
API = "https://api.github.com"
ASSET_HOSTS = {"api.github.com", "codeload.github.com", "github.com", "release-assets.githubusercontent.com",
               "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
MAX_API_RESPONSE = 4 * 1024 * 1024
WHITELIST_FIELDS = {
    "plugin_id", "app_id", "repo", "name", "name_zh", "description_zh", "author", "license", "category",
}
OPTIONAL = {"asset_pattern", "description", "preview", "repo_url", "source_app_id", "source_subpath",
            "sync_manifest_version", "tags", "upstream", "version"}


class GitHubRedirects(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        old, new = urlsplit(request.full_url), urlsplit(newurl)
        if (new.scheme != "https" or new.hostname not in ASSET_HOSTS or new.username is not None
                or new.port not in (None, 443)):
            raise PipelineError("unexpected GitHub API redirect target")
        redirected = super().redirect_request(request, fp, code, msg, headers, newurl)
        # Authentication from the initial request never travels to an asset host.
        if old.hostname == new.hostname == "api.github.com" and request.has_header("Authorization"):
            redirected.add_unredirected_header("Authorization", request.get_header("Authorization"))
        return redirected


class GitHub:
    def __init__(self, token):
        self.token = token
        self.opener = build_opener(GitHubRedirects)

    def _request(self, path, binary, authenticate):
        # The source ZIP endpoint negotiates a JSON API redirect, even though its final body is binary.
        accept = "application/octet-stream" if binary and "/releases/assets/" in path else "application/vnd.github+json"
        request = Request(API + path, headers={
            "Accept": accept,
            "User-Agent": "OpenShelf-index",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        if authenticate and self.token:
            request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        with self.opener.open(request, timeout=60) as response:
            limit = MAX_SIZE if binary else MAX_API_RESPONSE
            data = response.read(limit + 1)
            if len(data) > limit:
                raise PipelineError(f"GitHub response exceeds {limit} bytes: {path}")
            return data if binary else json.loads(data)

    def request(self, path, binary=False):
        try:
            try:
                return self._request(path, binary, authenticate=True)
            except HTTPError as error:
                if (not self.token or error.code not in (403, 404)
                        or error.headers.get("X-RateLimit-Remaining") == "0"
                        or error.headers.get("Retry-After")):
                    raise
                # A repository-scoped token can be rejected on public resources elsewhere.
                return self._request(path, binary, authenticate=False)
        except HTTPError as error:
            raise PipelineError(f"GitHub API {error.code}: {path}") from error


def load_whitelist(path, fixture):
    configs = read_json(path)
    if not isinstance(configs, list):
        raise PipelineError("whitelist must be a JSON array")
    deny = [] if fixture else read_json(ROOT / "security/opt-out.json")
    if not isinstance(deny, list) or not all(isinstance(repo, str) and REPO.fullmatch(repo) for repo in deny):
        raise PipelineError("opt-out list must contain GitHub owner/repo strings")
    opted_out = {name.lower() for name in deny}
    defs = read_json(SCHEMAS / "index.schema.json")["$defs"]
    licenses = defs["SpdxOpenSourceLicense"]["enum"]
    categories = defs["PluginEntry"]["properties"]["category"]["enum"]
    seen_plugins = {"openshelf"}
    seen_apps = {"openshelf"}
    active = []
    for config in configs:
        if (not isinstance(config, dict) or not WHITELIST_FIELDS <= config.keys()
                or not config.keys() <= WHITELIST_FIELDS | OPTIONAL
                or not all(isinstance(config[key], str) and config[key].strip() for key in WHITELIST_FIELDS)):
            raise PipelineError("invalid whitelist fields")
        pid, app, repo = (config[key] for key in ("plugin_id", "app_id", "repo"))
        if repo.lower() in opted_out:
            continue
        if (not ID.fullmatch(pid) or pid.lower() != pid or not ID.fullmatch(app)
                or not REPO.fullmatch(repo) or repo.split("/")[1] in (".", "..")
                or config["license"] not in licenses or config["category"] not in categories):
            raise PipelineError(f"{pid}: invalid app id, repository, license or category")
        safe_parts(app)
        repo_url = f"https://github.com/{repo}"
        if config.get("repo_url", repo_url) != repo_url:
            raise PipelineError(f"{pid}: repo_url must match repo")
        if "upstream" in config:
            upstream = config["upstream"]
            version = config.get("version")
            if (not isinstance(upstream, dict) or set(upstream) != {"commit_sha"}
                    or not isinstance(upstream["commit_sha"], str)
                    or not GIT_SHA.fullmatch(upstream["commit_sha"])
                    or not isinstance(version, str) or not VERSION.fullmatch(version)
                    or {"asset_pattern", "source_subpath", "sync_manifest_version"} & config.keys()):
                raise PipelineError(f"{pid}: source apps require a full commit SHA and manifest version")
        elif "version" in config:
            raise PipelineError(f"{pid}: version can only be set for a source app")
        if "source_app_id" in config and (
            not isinstance(config["source_app_id"], str) or not ID.fullmatch(config["source_app_id"])
        ):
            raise PipelineError(f"{pid}: invalid source_app_id")
        if "source_subpath" in config and "/".join(safe_parts(config["source_subpath"])) != config["source_subpath"]:
            raise PipelineError(f"{pid}: source_subpath must use POSIX path separators")
        if "asset_pattern" in config and (
            not isinstance(config["asset_pattern"], str) or not config["asset_pattern"]
        ):
            raise PipelineError(f"{pid}: invalid asset_pattern")
        if "sync_manifest_version" in config and not isinstance(config["sync_manifest_version"], bool):
            raise PipelineError(f"{pid}: sync_manifest_version must be boolean")
        if pid in seen_plugins or app.lower() in seen_apps:
            raise PipelineError(f"{pid}: duplicate plugin_id or app_id")
        seen_plugins.add(pid)
        seen_apps.add(app.lower())
        active.append(config)
    return sorted(active, key=lambda config: config["plugin_id"])


def _select_asset(release, pattern):
    choices = [asset for asset in release["assets"] if asset["state"] == "uploaded"
               and suffix(asset["name"]) in FORMATS
               and (pattern is None or fnmatchcase(asset["name"], pattern))]
    if len(choices) != 1:
        raise PipelineError(f"expected one matching release archive, found {len(choices)}")
    return choices[0]


def _repo_file(response):
    if response["type"] != "file" or response["encoding"] != "base64":
        raise PipelineError("GitHub LICENSE or notice must be a regular repository file")
    return base64.b64decode("".join(response["content"].split()), validate=True)


def _repo_base(repo, github):
    base = f"/repos/{repo}"
    repository = github.request(base)
    if repository["private"] or repository["full_name"].casefold() != repo.casefold():
        raise PipelineError("whitelist must name the canonical public upstream repository")
    return base


def _fetch_license(config, github, base, sha):
    license_info = github.request(base + f"/license?ref={sha}")
    spdx = (license_info.get("license") or {}).get("spdx_id")
    if spdx not in (config["license"], config["license"].removesuffix("-only")):
        raise PipelineError(f"GitHub LICENSE SPDX {spdx!r} differs from whitelist {config['license']}")
    license_name = license_info["path"]
    if not re.fullmatch(r"LICENSE(?:[._-][A-Za-z0-9_.-]+)?", license_name, re.I):
        raise PipelineError("upstream needs a recognized LICENSE file at the repository root")
    license_url = f"https://github.com/{config['repo']}/blob/{sha}/{quote(license_name, safe='')}"
    notices = {}
    for item in github.request(base + f"/contents?ref={sha}"):
        name = item["name"]
        if NOTICE.fullmatch(name) and item["type"] == "file":
            notices[name] = _repo_file(github.request(base + f"/contents/{quote(name, safe='')}?ref={sha}"))
    return license_url, _repo_file(license_info), notices


def _fetch_release(config, github, temp):
    base = _repo_base(config["repo"], github)
    release = github.request(base + "/releases/latest")
    tag = release["tag_name"]
    if not VERSION.fullmatch(tag.removeprefix("v")):
        raise PipelineError(f"unsupported release version: {tag}")
    sha = github.request(base + "/commits/" + quote(tag, safe=""))["sha"]
    if not GIT_SHA.fullmatch(sha):
        raise PipelineError("invalid release commit SHA")
    license_url, license_data, notices = _fetch_license(config, github, base, sha)
    asset = _select_asset(release, config.get("asset_pattern"))
    if not 0 < asset["size"] <= MAX_SIZE:
        raise PipelineError("release asset exceeds 100 MiB or is empty")
    data = github.request(base + f"/releases/assets/{int(asset['id'])}", binary=True)
    if len(data) != asset["size"] or (asset.get("digest") and asset["digest"] != "sha256:" + sha256(data)):
        raise PipelineError("downloaded asset size or GitHub asset digest differs")
    path = temp / ("release" + suffix(asset["name"]))
    path.write_bytes(data)
    return path, {
        "tag": tag, "published_at": release["published_at"], "commit_sha": sha,
        "asset_name": asset["name"], "license_url": license_url,
    }, license_data, notices


def _fetch_source(config, github, temp, archives):
    repo = config["repo"]
    sha = config["upstream"]["commit_sha"]
    key = repo, sha, config["license"]
    if key not in archives:
        base = _repo_base(repo, github)
        commit = github.request(base + f"/commits/{sha}")
        if commit["sha"] != sha:
            raise PipelineError("resolved source commit does not match the whitelist")
        license_url, license_data, notices = _fetch_license(config, github, base, sha)
        path = temp / f"source-{len(archives)}.zip"
        path.write_bytes(github.request(base + f"/zipball/{sha}", binary=True))
        archives[key] = path, commit["commit"]["committer"]["date"], license_url, license_data, notices
    path, published_at, license_url, license_data, notices = archives[key]
    return path, {
        "tag": sha, "commit_sha": sha, "published_at": published_at, "license_url": license_url,
        "source_url": f"https://github.com/{repo}/tree/{sha}/{config['app_id']}",
    }, license_data, notices


def _fixture_release(config, temp):
    pid = config["plugin_id"]
    path = temp / "release.zip"
    root = FIXTURES / pid
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        for file in sorted(root.rglob("*")):
            if file.is_file():
                archive.writestr(file.relative_to(root).as_posix(), file.read_bytes())
    return path, read_json(FIXTURES / "releases.json")[pid], (FIXTURES / "licenses" / pid).read_bytes(), {}


def fetch(work, fixture, *, source_only=False):
    snapshot = work / "inputs"
    if snapshot.exists():
        raise PipelineError(f"{work} already contains a fetch snapshot; choose a new --work directory")
    work.mkdir(parents=True, exist_ok=True)
    configs = load_whitelist((FIXTURES if fixture else ROOT) / "whitelist.json", fixture)
    if source_only:
        configs = [config for config in configs if "upstream" in config]
        if not configs:
            raise PipelineError("the whitelist has no active source apps")
    github = None if fixture else GitHub(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    results = []
    staging = work / "staging"
    if staging.exists():
        raise PipelineError(f"{work} already contains staging files; choose a new --work directory")
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temp = Path(temporary)
        staged = temp / "staging"
        staged.mkdir()
        archives = {}
        for config in configs:
            try:
                source_app = None
                if fixture:
                    asset, release, license_data, notices = _fixture_release(config, temp)
                elif "upstream" in config:
                    asset, release, license_data, notices = _fetch_source(config, github, temp, archives)
                    source_app = config["app_id"]
                else:
                    asset, release, license_data, notices = _fetch_release(config, github, temp)
                version = config["version"] if source_app else release["tag"].removeprefix("v")
                if not VERSION.fullmatch(version):
                    raise PipelineError(f"invalid app version {version!r}")
                files = normalize(asset, config, version, license_data, notices, source_app=source_app)
            except PipelineError as error:
                raise PipelineError(f"{config['plugin_id']}: {error}") from error
            prefix = staged / "apps" / "lua" / config["app_id"]
            for name, data in files.items():
                path = prefix / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            results.append({"config": config, "release": release, "version": version})
            print(f"Fetched and normalized {config['plugin_id']} {version}: {len(files)} files")
        staged.rename(staging)
        snapshot.mkdir()
        write_json(snapshot / "fetch.json", {"fixture": fixture, "plugins": results})
