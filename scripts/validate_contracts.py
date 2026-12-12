"""Offline checks for the OpenShelf v2 schemas, examples and distributed metadata."""

import sys
import unicodedata
from pathlib import Path

from jsonschema import Draft202012Validator, SchemaError

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.archive import subpath_parts
from scripts.common import (
    INDEX_SCHEMA_VERSION, ROOT, SCHEMAS, SCHEMA_VERSION, PipelineError,
    read_json, sha256, validate_document, validate_documents, validate_target,
)


def check_schema(name, schema):
    Draft202012Validator.check_schema(schema)
    if schema.get("$schema") != Draft202012Validator.META_SCHEMA["$id"]:
        raise PipelineError(f"{name}: expected Draft 2020-12")
    if schema.get("$id") != f"https://openshelf.ac/schemas/v2/{name}.schema.json":
        raise PipelineError(f"{name}: inconsistent schema $id")
    container = schema if name == "manifest" else schema["properties"]["$meta"]
    if ("schemaVersion" not in container["required"]
            or container["properties"]["schemaVersion"].get("const") != SCHEMA_VERSION):
        raise PipelineError(f"{name}: inconsistent schemaVersion")


def validate_manifest(manifest):
    validate_document("manifest", manifest)
    validate_target(manifest)
    download = manifest["download"]
    if download["url"] != manifest["source"]["canonical_url"]:
        raise PipelineError("manifest: inconsistent canonical URL")
    if download["mode"] == "archive_zip":
        if not download["url"].endswith(f"/archive/{manifest['upstream']['commit_sha']}.zip"):
            raise PipelineError("manifest: wrong archive commit")
        digest = "files_digest_sha256"
    else:
        digest = "archive_sha256"
    if manifest["hash"][digest] != download["sha256"]:
        raise PipelineError("manifest: download digest mismatch")
    paths = set()
    rows = []
    for item in manifest["files"]:
        path = item["path"]
        subpath_parts(path)
        normalized = unicodedata.normalize("NFC", path).casefold()
        if normalized in paths:
            raise PipelineError(f"manifest: duplicate file {path}")
        paths.add(normalized)
        rows.append(f"{path}\t{item['sha256']}\n".encode("utf-8"))
    if sha256(b"".join(sorted(rows))) != manifest["hash"]["files_digest_sha256"]:
        raise PipelineError("manifest: inventory digest mismatch")


def check_contracts():
    if INDEX_SCHEMA_VERSION != SCHEMA_VERSION or SCHEMA_VERSION != "2.0.0":
        raise PipelineError("expected contract version 2.0.0")
    schemas = {}
    for path in sorted(SCHEMAS.glob("*.schema.json")):
        name = path.name.removesuffix(".schema.json")
        schemas[name] = read_json(path)
        check_schema(name, schemas[name])
        print(f"Checked {path.name}")
    for key in ("DownloadInfo", "SpdxOpenSourceLicense"):
        if schemas["index"]["$defs"][key] != schemas["manifest"]["$defs"][key]:
            raise PipelineError(f"inconsistent index/manifest definition: {key}")
    if (schemas["index"]["$defs"]["PluginEntry"]["properties"]["type"]["enum"]
            != schemas["manifest"]["properties"]["type"]["enum"]):
        raise PipelineError("inconsistent plugin types")

    validate_document("mirrors", read_json(ROOT / "config/mirrors.json"))
    print("Validated config/mirrors.json")
    examples = SCHEMAS / "examples"
    bundle = ROOT / "dev/e2e-bundle"
    for directory in (ROOT, examples, bundle):
        if directory == ROOT:
            paths = [ROOT / "index.json", ROOT / "mirrors.json"]
        else:
            paths = sorted(directory.glob("*.json"))
        docs = {}
        for path in paths:
            name = path.stem.removesuffix(".example")
            if name not in schemas or name in docs:
                raise PipelineError(f"unexpected contract document {path}")
            docs[name] = read_json(path)
        if directory == examples or "manifest" in docs:
            validate_manifest(docs["manifest"])
        validate_documents(docs["index"], docs["mirrors"])
        if directory == bundle:
            for plugin in docs["index"]["plugins"]:
                filename = f"{plugin['plugin_id']}-{plugin['version']}.zip"
                data = (bundle / filename).read_bytes()
                download = plugin["download"]
                if len(data) != download["size"] or sha256(data) != download["sha256"]:
                    raise PipelineError(f"bundle: wrong size or SHA-256 for {filename}")
        print("Validated", ", ".join(path.relative_to(ROOT).as_posix() for path in paths))


if __name__ == "__main__":
    try:
        check_contracts()
    except (PipelineError, SchemaError, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"Contract validation failed: {error}")
