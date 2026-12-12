"""Serve the checked-in M2 fixture over the M3 local custom mirror."""

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

BUNDLE = Path(__file__).resolve().parent
M3_INDEX_URL = "https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/index.json"


def load_assets(prefix):
    index_bytes = (BUNDLE / "index.json").read_bytes()
    mirrors_bytes = (BUNDLE / "mirrors.json").read_bytes()
    index = json.loads(index_bytes)
    mirrors = json.loads(mirrors_bytes)
    assets = {}

    def add_asset(name, content, content_type, aliases=()):
        for route in (name, *aliases):
            assets[f"{prefix}/{route}"] = (content, content_type)

    add_asset("index.json", index_bytes, "application/json",
              [M3_INDEX_URL, *(source["url"] for source in mirrors["index_sources"])])
    add_asset("mirrors.json", mirrors_bytes, "application/json", mirrors["$meta"]["selfUrls"])
    for plugin in index["plugins"]:
        download = plugin["download"]
        filename = f"{plugin['plugin_id']}-{plugin['version']}.zip"
        if not re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_.-]+\.zip", filename):
            raise ValueError(f"Invalid fixture ZIP filename: {filename}")
        add_asset(filename, (BUNDLE / filename).read_bytes(), "application/zip", [download["url"]])
        checksum = filename + ".sha256"
        add_asset(checksum, (BUNDLE / checksum).read_bytes(), "text/plain")
    return assets


class BundleHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_asset(include_body=True)

    def do_HEAD(self):
        self.send_asset(include_body=False)

    def send_asset(self, include_body):
        # M3 appends the canonical HTTPS URL, optionally percent-encoded.
        path = unquote(self.path.partition("?")[0])
        asset = self.server.assets.get(path)
        if asset is None:
            self.send_error(404, "Bundle asset not found")
            return
        content, content_type = asset
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        if include_body:
            self.wfile.write(content)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--prefix", default="", help="URL path prefix, e.g. /e2e")
    args = parser.parse_args()
    prefix = "/" + args.prefix.strip("/") if args.prefix.strip("/") else ""
    if not re.fullmatch(r"(?:/[A-Za-z0-9_-]+)*", prefix):
        parser.error("--prefix must contain only letters, digits, _, - and /")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        assets = load_assets(prefix)
        with ThreadingHTTPServer(("127.0.0.1", args.port), BundleHandler) as server:
            server.assets = assets
            base = f"http://127.0.0.1:{args.port}{prefix}"
            print(f"Index: {base}/index.json", flush=True)
            print(f"M3 custom mirror prefix: {base}/{{encoded_url}}", flush=True)
            server.serve_forever()
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"serve: {error}\n")


if __name__ == "__main__":
    main()
