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
from scripts.fetch import GitHub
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
