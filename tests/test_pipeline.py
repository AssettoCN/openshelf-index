import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from email.message import Message
from io import BytesIO
from pathlib import Path
from contextlib import contextmanager
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZIP_DEFLATED, ZIP_STORED, ZipFile

from scripts.archive import safe_parts
from scripts.common import PipelineError, validate_documents
from scripts.fetch import GitHub
from scripts.pipeline import build
from scripts.security_scan import scan_file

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
            self.assertEqual(plugin["min_csp_build"], 4302)
            self.assertEqual(plugin["security"]["warnings_count"], 1)
            self.assertEqual(plugin["security"]["status"], "passed_with_warnings")
            self.assertEqual(index["$meta"]["selfUpdate"]["version"], "0.0.0")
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
                self.assertNotIn("selfUpdate", index["$meta"])
                plugin, = index["plugins"]
                self.assertEqual(plugin["upstream"]["commit_sha"], COMMIT)
                self.assertEqual(plugin["upstream"]["release_tag"], COMMIT)
                self.assertEqual(plugin["upstream"]["release_url"],
                                 f"https://github.com/{REPO}/tree/{COMMIT}/Sample")
                self.assertEqual(plugin["license_url"], f"https://github.com/{REPO}/blob/{COMMIT}/LICENSE")
                self.assertEqual(plugin["install_path"], "apps/lua/Sample")
                self.assertEqual(plugin["download"], {
                    "mode": "archive_zip", "url": ARCHIVE_URL, "extract_subpath": "Sample",
                    "hash_type": "content_sha256", "hash": digest,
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
                "hash_type": "whole_sha256", "hash": digest, "size": len(raw),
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
