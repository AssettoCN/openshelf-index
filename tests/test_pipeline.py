import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime
from email.message import Message
from io import BytesIO
from pathlib import Path
from contextlib import contextmanager
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from scripts.archive import safe_parts
from scripts.common import PipelineError, read_json, sha256, validate_document, validate_documents
from scripts.fetch import GitHub
from scripts.pipeline import build
from scripts.security_scan import SCAN_VERSION, audit_plugin, load_allowlist, scan_file
from scripts.validate_contracts import check_schema, validate_manifest

ROOT = Path(__file__).resolve().parents[1]
REPO = "example/defaults"
COMMIT = "a" * 40
ARCHIVE_URL = f"https://github.com/{REPO}/archive/{COMMIT}.zip"


class PipelineTests(unittest.TestCase):
    def test_offline_release_build_outputs_only_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            result = subprocess.run(
                [sys.executable, "scripts/pipeline.py", "--work", str(work), "build", "--fixture"],
                cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            index, mirrors = read_candidate(work)
            validate_documents(index, mirrors)
            self.assertEqual([source["url"] for source in mirrors["index_sources"]],
                             ["https://index.example.invalid/index.json"])
            plugin, = index["plugins"]
            self.assertEqual(plugin["compatibility"]["min_csp_build"], 4302)
            self.assertEqual(plugin["security"]["warnings_count"], 1)
            self.assertEqual(plugin["security"]["status"], "passed_with_warnings")
            self.assertEqual(index["$meta"]["schemaVersion"], "2.0.0")
            self.assertEqual(mirrors["$meta"]["schemaVersion"], "2.0.0")
            self.assertEqual(plugin["security"]["scan_version"], SCAN_VERSION)
            self.assertEqual(plugin["security"]["allowlisted_rules"], [])
            self.assertEqual(index["$meta"]["selfUpdate"], read_json(ROOT / "index.json")["$meta"]["selfUpdate"])
            self.assertEqual(plugin["download"]["mode"], "release_zip")
            self.assertEqual(plugin["download"]["extract_subpath"], "wrapper/apps/lua/FixtureHUD")
            self.assertEqual(plugin["download"]["url"],
                             "https://github.com/fixture-author/fixture-hud/releases/download/"
                             "v1.2.3/fixture-hud-1.2.3.zip")
            self.assertEqual(plugin["download"]["hash_type"], "whole_sha256")
            self.assertGreater(plugin["download"]["size"], 0)
            self.assertEqual({path.name for path in (work / "dist").iterdir()},
                             {"index.json", "mirrors.json"})
            self.assertFalse(list(work.rglob("*.zip")))
            report = json.loads((work / "scan-report.json").read_text(encoding="utf-8"))
            candidate, = report["allowlist_candidates"]
            self.assertEqual(candidate["rule_id"], "SEC-W002")
            self.assertEqual(candidate["file"], "FixtureHUD.lua")
            self.assertNotIn("approved_by", candidate)

    def test_archive_content_hash_ignores_zip_metadata_and_other_apps(self):
        manifest = b"[ABOUT]\nNAME = Sample\nAUTHOR = Example\nVERSION = 1.0\n[SERVICE]\n"
        script = b"return true\r\n"
        paths = {
            f"defaults-{COMMIT}/Sample/manifest.ini": manifest,
            f"defaults-{COMMIT}/Sample/Nested/data.txt": b"",
            f"defaults-{COMMIT}/Sample/Sample.lua": script,
            f"defaults-{COMMIT}/Other/README.md": b"outside the selected app",
        }
        digest = hashlib.sha256(
            f"Nested/data.txt\t{hashlib.sha256(b'').hexdigest()}\n"
            f"Sample.lua\t{hashlib.sha256(script).hexdigest()}\n"
            f"manifest.ini\t{hashlib.sha256(manifest).hexdigest()}\n".encode()
        ).hexdigest()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_settings(root, source_config())
            for method, files in ((ZIP_STORED, paths), (ZIP_DEFLATED, dict(reversed(list(paths.items()))))):
                work = root / str(method)
                with source_responses(root, archive_bytes(files, method)):
                    self.assertEqual(build(work), 0)
                index, mirrors = read_candidate(work)
                validate_documents(index, mirrors)
                self.assertIn("selfUpdate", index["$meta"])
                plugin, = index["plugins"]
                self.assertEqual(plugin["upstream"]["commit_sha"], COMMIT)
                self.assertEqual(plugin["upstream"]["release_tag"], COMMIT)
                self.assertEqual(plugin["upstream"]["release_url"],
                                 f"https://github.com/{REPO}/tree/{COMMIT}/Sample")
                self.assertEqual(plugin["license_url"], f"https://github.com/{REPO}/blob/{COMMIT}/LICENSE")
                self.assertEqual(plugin["install_target"], "apps/lua/Sample")
                self.assertEqual(plugin["download"], {
                    "mode": "archive_zip", "url": ARCHIVE_URL, "extract_subpath": "Sample",
                    "hash_type": "content_sha256", "sha256": digest,
                })
                self.assertFalse(list(work.rglob("*.zip")))
                for invalid_download in (
                    {"url": ARCHIVE_URL.replace(COMMIT, "HEAD")},
                    {"url": ARCHIVE_URL.replace(COMMIT, "main")},
                    {"url": ARCHIVE_URL.replace(COMMIT, "b" * 40)},
                    {"hash_type": "whole_sha256"},
                    {"extract_subpath": "../Sample"},
                ):
                    original = plugin["download"].copy()
                    plugin["download"].update(invalid_download)
                    with self.subTest(invalid_download=invalid_download), self.assertRaises(PipelineError):
                        validate_documents(index, mirrors)
                    plugin["download"] = original

    def test_deny_cleans_temporary_source_and_blocks_candidate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_settings(root, source_config())
            data = archive_bytes({
                f"defaults-{COMMIT}/Sample/manifest.ini":
                    b"[ABOUT]\nNAME = Sample\nAUTHOR = Example\nVERSION = 1.0\n[SERVICE]\n",
                f"defaults-{COMMIT}/Sample/Sample.lua": "local text = '\u202e'\n".encode(),
            })
            work = root / "build"
            with source_responses(root, data):
                self.assertEqual(build(work), 2)
            self.assertFalse((work / "dist").exists())
            self.assertFalse(list(work.rglob("*.zip")))
            self.assertFalse(list(work.rglob("*.lua")))

    def test_archive_paths_reject_invalid_members(self):
        for name in ("../outside.txt", "/outside.txt", "test/CON.txt",
                     "test/dot. ", "test/shape:stream", "a\0b"):
            with self.subTest(name=name), self.assertRaises(PipelineError):
                safe_parts(name)

    def test_release_hash_covers_the_exact_upstream_zip(self):
        repo_url = f"https://github.com/{REPO}"
        url = f"{repo_url}/releases/download/v1.0/Sample.zip"
        raw = archive_bytes({
            "manifest.ini": b"[ABOUT]\nNAME = Sample\nAUTHOR = Example\nVERSION = 1.0\n[SERVICE]\n",
            "Sample.lua": b"return true\n",
        })
        digest = hashlib.sha256(raw).hexdigest()
        config = source_config()
        del config["upstream"], config["version"]
        base = f"/repos/{REPO}"
        responses = repository_responses()
        responses.update({
            f"{base}/releases/latest": {
                "tag_name": "v1.0", "draft": False, "prerelease": False,
                "published_at": "2026-09-09T16:17:26Z",
                "assets": [{"name": "Sample.zip", "state": "uploaded", "size": len(raw),
                            "browser_download_url": url, "digest": f"sha256:{digest}"}],
            },
            f"{base}/commits/v1.0": {"sha": COMMIT},
        })
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            write_settings(root, config)
            work = root / "build"
            with upstream_responses(root, responses, url, raw):
                self.assertEqual(build(work), 0)
            index, mirrors = read_candidate(work)
            plugin, = index["plugins"]
            self.assertEqual(plugin["download"], {
                "mode": "release_zip", "url": url, "extract_subpath": ".",
                "hash_type": "whole_sha256", "sha256": digest, "size": len(raw),
            })
            plugin["download"]["url"] = url.replace("/v1.0/", "/latest/")
            with self.assertRaises(PipelineError):
                validate_documents(index, mirrors)

    def test_comments_literals_and_ffi(self):
        source = (
            b"--[=[ os.execute('example') ]=]\n"
            b"local message = \"os.execute('example') -- literal\"\n"
            b"ffi.cdef [[typedef struct { int count; } Example;]]\n"
            b"ffi.cdef [[int example_function(int count);]]\n"
        )
        hits = scan_file("app.lua", source)
        self.assertEqual([(hit["rule_id"], hit["line"]) for hit in hits],
                         [("SEC-W007", 3), ("SEC-D002", 4), ("SEC-W007", 4)])

    def test_github_reads_public_resource_when_scoped_token_is_rejected(self):
        path = "/repos/example/public/releases/latest"
        github = GitHub("test-token")
        unavailable = HTTPError("https://api.github.com" + path, 403, "Forbidden", Message(), None)
        with patch.object(github, "_request", side_effect=[unavailable, {"tag_name": "v1.0"}]) as request:
            self.assertEqual(github.request(path), {"tag_name": "v1.0"})
        self.assertEqual([call.kwargs["authenticate"] for call in request.call_args_list], [True, False])
        unavailable.headers["X-RateLimit-Remaining"] = "0"
        with patch.object(github, "_request", side_effect=unavailable) as request:
            with self.assertRaisesRegex(PipelineError, "GitHub API 403"):
                github.request(path)
            request.assert_called_once()


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.index = read_json(ROOT / "index.json")
        self.mirrors = read_json(ROOT / "mirrors.json")

    def test_valid_examples_and_pack_allowlist(self):
        examples = ROOT / "docs/contracts/examples"
        index = read_json(examples / "index.example.json")
        self.assertEqual([p["type"] for p in index["plugins"]], ["lua_app", "ppfilter"])
        index["plugins"][0]["security"]["allowlisted_rules"] = ["PACK-W001", "SEC-W003"]
        validate_documents(index, read_json(examples / "mirrors.example.json"))
        validate_manifest(read_json(examples / "manifest.example.json"))

    def test_manifest_archive_uses_the_inventory_digest(self):
        manifest = read_json(ROOT / "docs/contracts/examples/manifest.example.json")
        manifest["download"] = {
            "mode": "archive_zip", "url": ARCHIVE_URL, "extract_subpath": "FixtureHUD",
            "hash_type": "content_sha256", "sha256": manifest["hash"]["files_digest_sha256"],
        }
        manifest["source"].update(canonical_url=ARCHIVE_URL, download_url=ARCHIVE_URL,
                                  repo_url=f"https://github.com/{REPO}")
        manifest["upstream"]["commit_sha"] = COMMIT
        validate_manifest(manifest)
        manifest["download"]["sha256"] = manifest["hash"]["archive_sha256"]
        with self.assertRaisesRegex(PipelineError, "download digest mismatch"):
            validate_manifest(manifest)

    def test_reject_bad_schema_identity_and_version(self):
        schema = read_json(ROOT / "docs/contracts/index.schema.json")
        for field in ("$id", "schemaVersion"):
            bad = deepcopy(schema)
            if field == "$id":
                bad[field] = "https://openshelf.ac/schemas/v1/index.schema.json"
            else:
                bad["properties"]["$meta"]["properties"][field]["const"] = "1.1.0"
            with self.subTest(field=field), self.assertRaises(PipelineError):
                check_schema("index", bad)

    def test_reject_bad_index_samples(self):
        # Each mutation starts with an otherwise valid document.
        for section, key, value in (
            ("$meta", "schemaVersion", "1.1.0"), ("$meta", "indexRevision", 0),
            ("$meta", "minClientVersion", "1.0"), ("$meta", "selfUpdate", None),
            ("selfUpdate", "release_url", "https://evil-github.com/AssettoCN/openshelf/releases/latest"),
            ("selfUpdate", "sha256", "z" * 64), ("download", "sha256", "abc"),
            ("download", "hash", "a" * 64), ("download", "hash_type", "whole_sha256"),
            ("download", "url", "https://github.com/owner/repo/archive/main.zip"),
            ("plugin", "tags", [str(i) for i in range(11)]),
            ("plugin", "install_target", "../App"), ("plugin", "type", "python"),
            ("plugin", "preview", {"icon": "http://example.org/icon.png"}),
            ("plugin", "preview", {"screenshots": [f"https://example.org/{i}" for i in range(7)]}),
            ("plugin", "license", "unknown"), ("plugin", "min_csp_build", 4302),
            ("security", "allowlisted_rules", ["PACK-X999"]),
        ):
            bad = deepcopy(self.index)
            plugin = next(p for p in bad["plugins"] if p["download"]["mode"] == "archive_zip")
            obj = {"$meta": bad["$meta"], "plugin": plugin, "selfUpdate": bad["$meta"]["selfUpdate"],
                   "security": plugin["security"], "download": plugin["download"]}[section]
            if value is None:
                del obj[key]
            else:
                obj[key] = value
            with self.subTest(section=section, key=key), self.assertRaises(PipelineError):
                validate_document("index", bad)

    def test_release_needs_exact_size_hash_mode_and_asset_name(self):
        release = read_json(ROOT / "dev/e2e-bundle/index.json")
        validate_document("index", release)
        for group, field in (("download", "size"), ("upstream", "asset_name"), ("download", "hash_type")):
            bad = deepcopy(release)
            obj = bad["plugins"][0][group]
            if field == "hash_type":
                obj[field] = "content_sha256"
            else:
                del obj[field]
            with self.subTest(field=field), self.assertRaises(PipelineError):
                validate_document("index", bad)

    def test_reject_mismatched_target_and_old_client(self):
        for old_client in (True, False):
            bad = deepcopy(self.index)
            if old_client:
                bad["$meta"]["minClientVersion"] = "0.2.0"
            else:
                bad["plugins"][0]["install_target"] = "apps/lua/WrongApp"
            with self.assertRaises(PipelineError):
                validate_documents(bad, self.mirrors)

    def test_mirror_priorities_and_exact_hosts(self):
        validate_documents(self.index, self.mirrors)
        self.assertEqual([m["id"] for m in self.mirrors["index_sources"] if m["enabled"]],
                         ["ghfast_index_cn", "gh_proxy_com_index_cn", "jsdelivr_index",
                          "fastly_jsdelivr_index", "github_raw_direct_index"])
        self.assertEqual([m["id"] for m in self.mirrors["mirrors"] if m["enabled"]],
                         ["ghfast_cn", "gh_proxy_com_cn", "jsdelivr_raw", "fastly_jsdelivr_raw", "direct"])
        for i, key, value in (
            (0, "priority", 0), (-1, "priority", 899), (-1, "enabled", False),
            (0, "match_hosts", ["evil-github.com"]), (0, "match_hosts", ["github.com:443"]),
            (0, "match_hosts", ["*.github.com"]), (0, "match_hosts", []),
            (0, "match_hosts", None),
        ):
            bad = deepcopy(self.mirrors)
            if value is None:
                del bad["mirrors"][i][key]
            else:
                bad["mirrors"][i][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(PipelineError):
                validate_document("mirrors", bad)

    def test_manifest_rejects_invalid_inventory_and_hash(self):
        manifest = read_json(ROOT / "docs/contracts/examples/manifest.example.json")
        for section, key, value in (
            ("root", "install_target", "apps/lua/WrongApp"),
            ("file", "path", "../outside"), ("file", "path", ".openshelf/manifest.json"),
            ("file", "sha256", "0" * 64), ("hash", "archive_sha256", "1" * 64),
            ("download", "hash_type", "content_sha256"),
        ):
            bad = deepcopy(manifest)
            obj = {"root": bad, "file": bad["files"][0], "hash": bad["hash"], "download": bad["download"]}[section]
            obj[key] = value
            with self.subTest(section=section, key=key), self.assertRaises(PipelineError):
                validate_manifest(bad)


class ScannerTests(unittest.TestCase):
    def test_obfuscation_9a_through_9e(self):
        for subrule, data in (
            ("9a", b"\x1bLJ"), ("9a", b"\x1bLua"),
            ("9b", b"return string.char(1,2,3,4,5,6,7,0x41)"),
            ("9b", b"return string.char(65) .. string.char(66)"),
            ("9c", b"return '" + b"\\x41" * 12 + b"'"),
            ("9c", b"return '" + b"\\065" * 12 + b"'"),
            ("9d", "-- comment \u202e".encode()), ("9d", "x='\u2066'".encode()),
            ("9e", b"x" * 4001),
        ):
            with self.subTest(subrule=subrule):
                hits = scan_file("sample.lua", data)
                self.assertTrue(any(h["rule_id"] == "SEC-D009" and h["severity"] == "DENY"
                                    and h["message"].startswith(subrule) for h in hits), hits)
        for source in (b"x" * 4000, b"\xef\xbb\xbfreturn string.char(1,2)",
                       b"-- string.char(1,2,3,4,5,6,7,8)",
                       b"img='data:image/png;base64,iVBORw0KGgo" + b"A" * 4100 + b"'"):
            self.assertEqual(scan_file("sample.lua", source), [])

    def test_local_config_access_is_warn_even_with_unrelated_privileged_reads(self):
        for folder in ("ac.dirname()", "ac.getFolder(ac.FolderID.ScriptConfig)",
                       "ac.getFolder(ac.FolderID.Logs)", "ac.getFolder(ac.FolderID.UserSetups)"):
            source = f"local dir = {folder}\nio.load(ac.getFolder(ac.FolderID.Root))\n" \
                     "io.load(dir .. '/local.ini')\nio.save(dir .. '/local.ini', data)"
            with self.subTest(folder=folder):
                hits = scan_file("sample.lua", source.encode())
                self.assertEqual([(h["rule_id"], h["severity"]) for h in hits], [("SEC-W003", "WARN")] * 3)
        self.assertEqual(scan_file("sample.lua", br"ui.text('\nhelp')"), [])

    def test_privileged_paths_traversal_and_commands_remain_denied(self):
        for source in (
            b"io.save(ac.getFolder(ac.FolderID.Root)..'/config', data)",
            b"local base = ac.getFolder(ac.FolderID.ACAppsLua)\nio.deleteFile(base .. '/app')",
            b"io.copyFile(src, ac.getFolder(ac.FolderID.Cfg))",
            b"io.open(ac.getFolder(ac.FolderID.Documents), 'w')",
            b"io.save('sub/../outside',data)", br"io.load('..\\outside')",
            br"io.save('C:\\outside',data)", br"io.save('\\\\host\\share',data)",
            b"io.save('/outside',data)", b"io.load('/outside')", b"os.setCurrentFolder('local')",
            b"io.copyFile([[myfile]], ac.getFolder(ac.FolderID.Root))",
        ):
            with self.subTest(source=source):
                hits = scan_file("sample.lua", source)
                self.assertIn(("SEC-D006", "DENY"), [(h["rule_id"], h["severity"]) for h in hits])
        hit, = scan_file("sample.lua", b"os.execute('example')")
        self.assertEqual((hit["rule_id"], hit["severity"]), ("SEC-D001", "DENY"))

    def test_hash_bound_exceptions_only_cover_pack_warning_and_9e(self):
        data = b"x" * 4001 + b"\nos.execute('example')\n--\xe2\x80\xae"
        files = {"lib.lua": data, "asset.xyz": b"asset"}
        entries = [{"plugin_id": "sample", "file": name, "file_sha256": sha256(contents),
                    "rule_id": rule, "reason": "compression-library: fixture" if rule == "SEC-D009" else "reviewed",
                    "approved_by": "@reviewer", "approved_at": "2026-01-01T00:00:00Z",
                    "expires_at": "2026-02-01T00:00:00Z"}
                   for (name, contents), rule in zip(files.items(), ("SEC-D009", "PACK-W001"))]
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "allowlist.json"
            path.write_text(json.dumps({"schemaVersion": "1.0.0", "entries": entries}), encoding="utf-8")
            grants = load_allowlist(path)
        now = datetime.fromisoformat("2026-01-02T00:00:00Z")
        hits = audit_plugin("sample", files, grants, now)
        self.assertEqual([(h["rule_id"], h["severity"], h["allowlisted"]) for h in hits], [
            ("PACK-W001", "WARN", True), ("SEC-D009", "WARN", True),
            ("SEC-D001", "DENY", False), ("SEC-D009", "DENY", False),
        ])
        changed = audit_plugin("sample", {"lib.lua": data + b" "}, grants, now)
        self.assertFalse(any(h["allowlisted"] for h in changed))
        expired = audit_plugin("sample", files, grants, datetime.fromisoformat("2026-02-01T00:00:00Z"))
        self.assertFalse(any(h["allowlisted"] for h in expired))
        self.assertEqual(scan_file("icon.png", b"image"), [])
        self.assertEqual(scan_file("lib.dll", b"binary")[0]["rule_id"], "SEC-D010")


def source_config():
    return {
        "plugin_id": "sample", "app_id": "Sample", "repo": REPO, "name": "Sample",
        "name_zh": "Sample", "description_zh": "Example app", "author": "Example",
        "license": "MIT", "category": "utility", "version": "1.0",
        "upstream": {"commit_sha": COMMIT},
    }


def write_settings(root, config):
    (root / "security").mkdir()
    (root / "security/opt-out.json").write_text("[]", encoding="utf-8")
    (root / "whitelist.json").write_text(json.dumps([config]), encoding="utf-8")


def repository_responses():
    base = f"/repos/{REPO}"
    return {
        base: {"private": False, "full_name": REPO},
        f"{base}/license?ref={COMMIT}": {
            "type": "file", "encoding": "base64", "path": "LICENSE",
            "license": {"spdx_id": "MIT"}, "content": "RXhhbXBsZSBNSVQgbGljZW5zZQo=",
        },
    }

def source_responses(root, data):
    responses = repository_responses()
    responses[f"/repos/{REPO}/commits/{COMMIT}"] = {
        "sha": COMMIT, "commit": {"committer": {"date": "2026-09-09T16:17:26Z"}},
    }
    return upstream_responses(root, responses, ARCHIVE_URL, data)


@contextmanager
def upstream_responses(root, responses, expected_url, data):
    def download(_self, url, path):
        if url != expected_url:
            raise AssertionError(url)
        path.write_bytes(data)

    with (
        patch("scripts.fetch.ROOT", root),
        patch.object(GitHub, "request", side_effect=responses.__getitem__),
        patch.object(GitHub, "download", new=download),
    ):
        yield


def archive_bytes(files, method=ZIP_STORED):
    buffer = BytesIO()
    with ZipFile(buffer, "w", compression=method) as archive:
        for path, contents in files.items():
            archive.writestr(path, contents)
    return buffer.getvalue()


def read_candidate(work):
    return tuple(json.loads((work / "dist" / name).read_text(encoding="utf-8"))
                 for name in ("index.json", "mirrors.json"))
