import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from email.message import Message
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from zipfile import ZIP_DEFLATED, ZipFile

from scripts.archive import normalize, safe_parts
from scripts.common import PipelineError, validate_documents
from scripts.fetch import GitHub, fetch
from scripts.pipeline import build_index, package, scan
from scripts.security_scan import scan_file

ROOT = Path(__file__).resolve().parents[1]


class PipelineTests(unittest.TestCase):
    def run_stage(self, work, stage, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "scripts/pipeline.py", "--work", str(work), stage, *args],
            cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def test_offline_pipeline_is_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.run_stage(work, "fetch", "--fixture")
            self.run_stage(work, "security-scan")
            self.run_stage(work, "package")
            self.run_stage(work, "build-index")
            dist = work / "dist"
            index = json.loads((dist / "index.json").read_text(encoding="utf-8"))
            mirrors = json.loads((dist / "mirrors.json").read_text(encoding="utf-8"))
            validate_documents(index, mirrors)
            self.assertEqual([source["url"] for source in mirrors["index_sources"]],
                             ["https://index.example.invalid/index.json"])
            plugin, = index["plugins"]
            self.assertEqual(plugin["min_csp_build"], 4302)
            self.assertEqual(plugin["security"]["warnings_count"], 1)
            self.assertEqual(plugin["security"]["status"], "passed_with_warnings")
            self.assertEqual(index["$meta"]["selfUpdate"]["version"], "0.0.0")
            zippath = dist / "fixture_hud-1.2.3.zip"
            package = zippath.read_bytes()
            digest = hashlib.sha256(package).hexdigest()
            self.assertEqual(digest, "4090bf48601e2ace931a7f00d3f327db3ab2435e12b08d44f68d8132e97eb1cc")
            self.assertEqual(plugin["download"]["sha256"], digest)
            self.assertEqual(plugin["download"]["size"], len(package))
            self.assertEqual(zippath.with_suffix(".zip.sha256").read_text(),
                             f"{digest}  {zippath.name}\n")
            with ZipFile(zippath) as archive:
                base = "apps/lua/FixtureHUD/"
                self.assertEqual(archive.namelist(), [
                    base + "FixtureHUD.lua", base + "LICENSE", base + "manifest.ini",
                ])
                for member in archive.infolist():
                    self.assertEqual(member.flag_bits & 0x800, 0x800)
                    self.assertEqual(member.compress_type, ZIP_DEFLATED)
                    self.assertEqual((member.external_attr >> 16) & 0o777, 0o644)
                self.assertIn(b"VERSION = 1.2.3", archive.read(base + "manifest.ini"))
            self.run_stage(work, "package")
            self.assertEqual(zippath.read_bytes(), package)
            index["plugins"][0]["download"]["url"] = "https://api.github.com/example"
            with self.assertRaises(PipelineError):
                validate_documents(index, mirrors)

    def test_deny_prevents_package_and_index(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.run_stage(work, "fetch", "--fixture")
            source = work / "staging/apps/lua/FixtureHUD/FixtureHUD.lua"
            source.write_text("local text = '\u202e'\n", encoding="utf-8")
            self.run_stage(work, "security-scan", expected=2)
            self.run_stage(work, "package", expected=1)
            self.run_stage(work, "build-index", expected=1)
            self.assertFalse((work / "dist").exists())

    def test_source_seed_preserves_manifest_license_and_commit_provenance(self):
        repo = "example/defaults"
        commit = "a" * 40
        manifest = b"[ABOUT]\nNAME = Sample\nAUTHOR = Example\nVERSION = 1.0\n[SERVICE]\n"
        license_text = b"Example MIT license\n"
        config = {
            "plugin_id": "sample", "app_id": "Sample", "repo": repo,
            "repo_url": "https://github.com/example/defaults", "name": "Sample",
            "name_zh": "Sample", "description_zh": "Example app", "author": "Example",
            "license": "MIT", "category": "utility", "version": "1.0",
            "upstream": {"commit_sha": commit},
        }
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "security").mkdir()
            (root / "security/opt-out.json").write_text("[]", encoding="utf-8")
            (root / "whitelist.json").write_text(json.dumps([config]), encoding="utf-8")
            asset = root / "source.zip"
            with ZipFile(asset, "w") as archive:
                archive.writestr("defaults-a/Sample/manifest.ini", manifest)
                archive.writestr("defaults-a/Sample/Sample.lua", b"return true\n")
                archive.writestr("defaults-a/Other/utility.js", b"outside the selected app")
            base = f"/repos/{repo}"
            responses = {
                base: {"private": False, "full_name": repo},
                f"{base}/commits/{commit}": {
                    "sha": commit, "commit": {"committer": {"date": "2026-09-09T16:17:26Z"}},
                },
                f"{base}/license?ref={commit}": {
                    "type": "file", "encoding": "base64", "path": "LICENSE",
                    "license": {"spdx_id": "MIT"}, "content": "RXhhbXBsZSBNSVQgbGljZW5zZQo=",
                },
                f"{base}/contents?ref={commit}": [],
                f"{base}/zipball/{commit}": asset.read_bytes(),
            }
            work = root / "build"
            with patch("scripts.fetch.ROOT", root), patch.object(
                GitHub, "request", side_effect=lambda path, binary=False: responses[path],
            ):
                fetch(work, False, source_only=True)
            self.assertEqual(scan(work), 0)
            package(work)
            build_index(work, "main")
            dist = work / "dist"
            index = json.loads((dist / "index.json").read_text(encoding="utf-8"))
            mirrors = json.loads((dist / "mirrors.json").read_text(encoding="utf-8"))
            validate_documents(index, mirrors)
            self.assertNotIn("selfUpdate", index["$meta"])
            raw_index = "https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/index.json"
            self.assertEqual([
                (source["url"], source["priority"], source["region"], source["enabled"])
                for source in mirrors["index_sources"]
            ], [
                (f"https://ghfast.top/{raw_index}", 5, "cn", True),
                (f"https://gh-proxy.com/{raw_index}", 6, "cn", True),
                ("https://cdn.jsdelivr.net/gh/AssettoCN/openshelf-index@main/index.json", 10, "global", True),
                ("https://fastly.jsdelivr.net/gh/AssettoCN/openshelf-index@main/index.json", 20, "global", True),
                (raw_index, 900, "global", True),
            ])
            plugin, = index["plugins"]
            self.assertEqual(plugin["upstream"]["commit_sha"], commit)
            self.assertEqual(plugin["upstream"]["release_tag"], commit)
            self.assertEqual(plugin["upstream"]["release_url"],
                             f"https://github.com/example/defaults/tree/{commit}/Sample")
            self.assertEqual(plugin["version"], "1.0")
            path = dist / "sample-1.0.zip"
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            self.assertEqual(plugin["download"]["sha256"], digest)
            self.assertEqual(plugin["download"]["url"],
                             "https://raw.githubusercontent.com/AssettoCN/openshelf-index/"
                             f"main/packages/{digest}/sample-1.0.zip")
            with ZipFile(path) as archive:
                prefix = "apps/lua/Sample/"
                self.assertEqual(set(archive.namelist()), {
                    prefix + "manifest.ini", prefix + "LICENSE", prefix + "Sample.lua",
                })
                self.assertEqual(archive.read(prefix + "manifest.ini"), manifest)
                self.assertEqual(archive.read(prefix + "LICENSE"), license_text)

    def test_changed_file_invalidates_passed_scan(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.run_stage(work, "fetch", "--fixture")
            self.run_stage(work, "security-scan")
            path = work / "staging/apps/lua/FixtureHUD/FixtureHUD.lua"
            path.write_text("return false\n", encoding="utf-8")
            self.run_stage(work, "package", expected=1)

    def test_archive_path_and_layout_checks(self):
        for name in ("../outside.txt", "/outside.txt", "test/CON.txt",
                     "test/dot. ", "test/shape:stream", "a\0b"):
            with self.subTest(name=name), self.assertRaises(PipelineError):
                safe_parts(name)
        with tempfile.TemporaryDirectory() as directory:
            asset = Path(directory) / "release.zip"
            with ZipFile(asset, "w") as archive:
                archive.writestr("sample/manifest.ini", "[ABOUT]\n")
                archive.writestr("sample/Sample.lua", "return true")
                archive.writestr("content/readme.txt", "out of scope")
            with self.assertRaisesRegex(PipelineError, "content"):
                normalize(asset, {"app_id": "Sample"}, "1.0", b"License")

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

    def test_7z_archive_normalizes_on_runner(self):
        try:
            from libarchive import file_writer
        except (ImportError, OSError, TypeError):
            if os.environ.get("GITHUB_ACTIONS") == "true":
                self.fail("GitHub runner must have libarchive available")
            self.skipTest("libarchive shared library is unavailable")
        with tempfile.TemporaryDirectory() as directory:
            asset = Path(directory) / "source.7z"
            manifest = b"[ABOUT]\nNAME = Sample\nAUTHOR = Example\nVERSION = 1.0\n[SERVICE]\n"
            with file_writer(str(asset), "7zip") as archive:
                archive.add_file_from_memory("wrap/manifest.ini", len(manifest), manifest)
                archive.add_file_from_memory("wrap/Sample.lua", 11, b"return true")
            files = normalize(asset, {"app_id": "Sample"}, "1.0", b"Example license")
            self.assertEqual(files["Sample.lua"], b"return true")
            self.assertEqual(files["manifest.ini"], manifest)
            self.assertEqual(files["LICENSE"], b"Example license")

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
