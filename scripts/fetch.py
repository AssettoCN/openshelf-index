import base64
import json
import os
import re
from fnmatch import fnmatchcase
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from scripts.archive import license_text, read_app, safe_parts, subpath_parts, suffix
from scripts.common import (
    GIT_SHA, ID, MAX_SIZE, REPO, REPOSITORY, ROOT, SCHEMAS, VERSION, PipelineError,
    archive_url, read_json, release_asset_url, sha256,
)

FIXTURES = ROOT / "tests/fixtures"
API = "https://api.github.com"
ASSET_HOSTS = {"api.github.com", "codeload.github.com", "github.com", "release-assets.githubusercontent.com",
               "objects.githubusercontent.com", "github-releases.githubusercontent.com"}
MAX_API_RESPONSE = 4 * 1024 * 1024
WHITELIST_FIELDS = {
    "plugin_id", "app_id", "repo", "name", "name_zh", "description_zh", "author", "license", "category",
}
OPTIONAL = {"asset_pattern", "description", "preview", "repo_url", "source_subpath",
            "tags", "upstream", "version"}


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

    def _request(self, path, authenticate):
        request = Request(API + path, headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "OpenShelf-index",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        if authenticate and self.token:
            request.add_unredirected_header("Authorization", f"Bearer {self.token}")
        with self.opener.open(request, timeout=60) as response:
            data = response.read(MAX_API_RESPONSE + 1)
            if len(data) > MAX_API_RESPONSE:
                raise PipelineError(f"GitHub API response exceeds {MAX_API_RESPONSE} bytes: {path}")
            return json.loads(data)

    def request(self, path):
        try:
            try:
                return self._request(path, authenticate=True)
            except HTTPError as error:
                if (not self.token or error.code not in (403, 404)
                        or error.headers.get("X-RateLimit-Remaining") == "0"
                        or error.headers.get("Retry-After")):
                    raise
                # A repository-scoped token can be rejected on public resources elsewhere.
                return self._request(path, authenticate=False)
        except HTTPError as error:
            raise PipelineError(f"GitHub API {error.code}: {path}") from error

    def download(self, url, path):
        request = Request(url, headers={"User-Agent": "OpenShelf-index"})
        try:
            with self.opener.open(request, timeout=60) as response, path.open("wb") as output:
                total = 0
                while block := response.read(65536):
                    total += len(block)
                    if total > MAX_SIZE:
                        raise PipelineError("download exceeds 100 MiB")
                    output.write(block)
        except HTTPError as error:
            raise PipelineError(f"upstream download HTTP {error.code}: {url}") from error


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
                or repo.casefold() == REPOSITORY.casefold()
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
                    or "asset_pattern" in config):
                raise PipelineError(f"{pid}: source apps require a full commit SHA and manifest version")
        elif "version" in config:
            raise PipelineError(f"{pid}: version can only be set for a source app")
        if "source_subpath" in config:
            subpath = config["source_subpath"]
            if subpath != "." or "upstream" in config:
                subpath_parts(subpath)
        if "asset_pattern" in config and (
            not isinstance(config["asset_pattern"], str) or not config["asset_pattern"]
        ):
            raise PipelineError(f"{pid}: invalid asset_pattern")
        if pid in seen_plugins or app.lower() in seen_apps:
            raise PipelineError(f"{pid}: duplicate plugin_id or app_id")
        seen_plugins.add(pid)
        seen_apps.add(app.lower())
        active.append(config)
    return sorted(active, key=lambda config: config["plugin_id"])


def _select_asset(release, pattern):
    choices = [asset for asset in release["assets"] if asset["state"] == "uploaded"
               and suffix(asset["name"]) == ".zip"
               and (pattern is None or fnmatchcase(asset["name"], pattern))]
    if len(choices) != 1:
        raise PipelineError(f"expected one matching release ZIP asset, found {len(choices)}")
    return choices[0]


def _repo_base(repo, github):
    base = f"/repos/{repo}"
    repository = github.request(base)
    if repository["private"] or repository["full_name"] != repo:
        raise PipelineError("whitelist must name the canonical public upstream repository")
    return base


def _fetch_license(config, github, base, sha):
    info = github.request(base + f"/license?ref={sha}")
    spdx = (info.get("license") or {}).get("spdx_id")
    if spdx not in (config["license"], config["license"].removesuffix("-only")):
        raise PipelineError(f"GitHub LICENSE SPDX {spdx!r} differs from whitelist {config['license']}")
    name = info["path"]
    if (not re.fullmatch(r"LICENSE(?:[._-][A-Za-z0-9_.-]+)?", name, re.I)
            or info["type"] != "file" or info["encoding"] != "base64"):
        raise PipelineError("upstream needs a regular recognized LICENSE at the repository root")
    data = base64.b64decode("".join(info["content"].split()), validate=True)
    url = f"https://github.com/{config['repo']}/blob/{sha}/{quote(name, safe='')}"
    return url, license_text(data)


def _fetch_release(config, github, asset_path):
    repo = config["repo"]
    base = _repo_base(repo, github)
    release = github.request(base + "/releases/latest")
    tag = release["tag_name"]
    if not VERSION.fullmatch(tag.removeprefix("v")) or release["draft"] or release["prerelease"]:
        raise PipelineError(f"unsupported release tag or status: {tag}")
    sha = github.request(base + "/commits/" + quote(tag, safe=""))["sha"]
    if not GIT_SHA.fullmatch(sha):
        raise PipelineError("invalid release commit SHA")
    asset = _select_asset(release, config.get("asset_pattern"))
    size = asset["size"]
    if not 0 < size <= MAX_SIZE:
        raise PipelineError("release asset exceeds 100 MiB or is empty")
    url = release_asset_url(repo, tag, asset["name"])
    if url != asset["browser_download_url"]:
        raise PipelineError("release asset URL differs from its upstream repository, tag or asset name")
    license_url, license_data = _fetch_license(config, github, base, sha)
    github.download(url, asset_path)
    digest = sha256(asset_path.read_bytes())
    if asset_path.stat().st_size != size or (asset.get("digest") and asset["digest"] != "sha256:" + digest):
        raise PipelineError("downloaded asset size or GitHub asset digest differs")
    metadata = {
        "tag": tag, "published_at": release["published_at"], "commit_sha": sha,
        "asset_name": asset["name"], "license_url": license_url,
        "release_url": f"https://github.com/{repo}/releases/tag/{quote(tag, safe='')}",
        "download": {"mode": "release_zip", "url": url, "hash_type": "whole_sha256",
                     "sha256": digest, "size": size},
    }
    return metadata, license_data


def _fetch_source(config, github, temp, archives):
    repo = config["repo"]
    sha = config["upstream"]["commit_sha"]
    key = repo, sha, config["license"]
    if key not in archives:
        base = _repo_base(repo, github)
        commit = github.request(base + f"/commits/{sha}")
        if commit["sha"] != sha:
            raise PipelineError("resolved source commit does not match the whitelist")
        license_url, license_data = _fetch_license(config, github, base, sha)
        path = temp / f"source-{len(archives)}.zip"
        github.download(archive_url(repo, sha), path)
        archives[key] = path, commit["commit"]["committer"]["date"], license_url, license_data
    path, published_at, license_url, license_data = archives[key]
    metadata = {
        "tag": sha, "commit_sha": sha, "published_at": published_at, "license_url": license_url,
        "download": {"mode": "archive_zip", "url": archive_url(repo, sha), "hash_type": "content_sha256"},
    }
    return path, metadata, license_data


def _fixture_release(config, path):
    pid = config["plugin_id"]
    root = FIXTURES / pid
    with ZipFile(path, "w", compression=ZIP_DEFLATED) as archive:
        for file in sorted(root.rglob("*")):
            if file.is_file():
                member = ZipInfo(file.relative_to(root).as_posix())
                member.compress_type = ZIP_DEFLATED
                archive.writestr(member, file.read_bytes())
    metadata = read_json(FIXTURES / "releases.json")[pid]
    repo, tag, name = config["repo"], metadata["tag"], metadata["asset_name"]
    metadata["release_url"] = f"https://github.com/{repo}/releases/tag/{quote(tag, safe='')}"
    metadata["license_url"] = f"https://github.com/{repo}/blob/{metadata['commit_sha']}/LICENSE"
    metadata["download"] = {
        "mode": "release_zip", "url": release_asset_url(repo, tag, name),
        "hash_type": "whole_sha256", "sha256": sha256(path.read_bytes()), "size": path.stat().st_size,
    }
    return metadata, license_text((FIXTURES / "licenses" / pid).read_bytes())


def fetch_apps(temp, fixture, *, source_only=False):
    configs = load_whitelist((FIXTURES if fixture else ROOT) / "whitelist.json", fixture)
    if source_only:
        configs = [config for config in configs if "upstream" in config]
        if not configs:
            raise PipelineError("the whitelist has no active source apps")
    github = None if fixture else GitHub(os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN"))
    archives = {}
    for config in configs:
        try:
            repo = config["repo"]
            wrapper = None
            asset = temp / "release.zip"
            if fixture:
                metadata, license_data = _fixture_release(config, asset)
            elif "upstream" in config:
                asset, metadata, license_data = _fetch_source(config, github, temp, archives)
                wrapper = f"{repo.split('/')[1]}-{metadata['commit_sha']}"
            else:
                metadata, license_data = _fetch_release(config, github, asset)
            version = config["version"] if wrapper else metadata["tag"].removeprefix("v")
            if not VERSION.fullmatch(version):
                raise PipelineError(f"invalid app version {version!r}")
            subpath, files = read_app(asset, config, version, license_data, wrapper=wrapper)
            metadata["download"]["extract_subpath"] = subpath
            if wrapper:
                metadata["release_url"] = (
                    f"https://github.com/{repo}/tree/{metadata['commit_sha']}/{quote(subpath, safe='/')}"
                )
        except (OSError, ValueError, PipelineError) as error:
            raise PipelineError(f"{config['plugin_id']}: {error}") from error
        yield config, version, metadata, files
