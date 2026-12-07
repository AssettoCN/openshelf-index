import re
import stat
import struct
import unicodedata
from dataclasses import dataclass
from pathlib import PurePosixPath
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

from zlib_ng import zlib_ng

from scripts.common import MAX_SIZE, PipelineError

FORMATS = {".zip", ".7z", ".rar"}
MAX_ENTRIES = 2000
RATIO_THRESHOLD = 10 * 1024 * 1024
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", re.I)
DISALLOWED = set(".exe .dll .sys .msi .msp .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse .wsf "
                 ".wsh .scr .com .cpl .hta .reg .lnk .pif .luac .so .dylib .py .pyd .pyc".split())
MEDIA = set(".png .jpg .jpeg .webp .dds .bmp .svg .wav .ogg .mp3".split())
KNOWN = MEDIA | set(".lua .ini .json .txt .md .csv .toml .yaml .yml .ttf .otf .fx .hlsl".split())
STRIP = set("__macosx .ds_store thumbs.db desktop.ini .git .github .vscode .idea "
            ".gitignore .openshelf".split())
OUT_OF_SCOPE = {"extension", "content", "system"}
NOTICE = re.compile(r"(?:notice|third[-_]party[-_]notices)(?:\.(?:txt|md))?", re.I)
LICENSE = re.compile(r"license(?:\.(?:txt|md))?", re.I)


def safe_parts(name):
    if not isinstance(name, str) or any(unicodedata.category(char) == "Cc" for char in name):
        raise PipelineError(f"invalid archive path: {name!r}")
    normalized = name.replace("\\", "/").removesuffix("/")
    parts = tuple(normalized.split("/"))
    if len(normalized) > 200 or any(
        part in ("", ".", "..") or part.endswith((" ", ".")) or WINDOWS_DEVICE.match(part)
        or re.search(r'[<>:"|?*]', part) for part in parts
    ):
        raise PipelineError(f"invalid archive path: {name!r}")
    return parts


def suffix(name):
    return PurePosixPath(name).suffix.lower()


def bytecode(data):
    return data.startswith((b"\x1bLJ", b"\x1bLua"))


def executable(name, data):
    return suffix(name) in DISALLOWED or data.startswith((b"\x7fELF", b"MZ"))


def strip(parts):
    return any(part.lower() in STRIP or part.lower().endswith((".bak", ".tmp", ".orig", "~"))
               for part in parts)


def _zip_has_link_metadata(info):
    offset = 0
    while offset < len(info.extra):
        if len(info.extra) - offset < 4:
            raise PipelineError(f"malformed ZIP metadata: {info.orig_filename}")
        field, size = struct.unpack_from("<HH", info.extra, offset)
        offset += 4
        if len(info.extra) - offset < size:
            raise PipelineError(f"malformed ZIP metadata: {info.orig_filename}")
        if field in (0x000D, 0x756E) and size > (12 if field == 0x000D else 14):
            return True
        offset += size
    return False


class ArchiveEntries:
    def __init__(self, compressed_size):
        self.compressed_size = compressed_size
        self.total = 0
        self.paths = {}
        self.entries = set()
        self.files = {}
        self.directories = set()

    def register(self, name, directory, declared_size):
        parts = safe_parts(name)
        if parts in self.entries:
            raise PipelineError(f"duplicate archive entry: {name}")
        self.entries.add(parts)
        # Also bound directory entries and implicit parents.
        if len(self.entries) > MAX_ENTRIES:
            raise PipelineError("archive exceeds 2000 entries")
        for length in range(1, len(parts) + 1):
            path = parts[:length]
            key = tuple(unicodedata.normalize("NFC", part).casefold() for part in path)
            value = (path, directory or length < len(parts))
            if self.paths.setdefault(key, value) != value:
                raise PipelineError(f"archive case or file/directory collision: {name}")
            if value[1] and not strip(path):
                self.directories.add(path)
        if declared_size is None or declared_size < 0 or (directory and declared_size):
            raise PipelineError(f"invalid archive entry size: {name}")
        self.total += declared_size
        if self.total > MAX_SIZE:
            raise PipelineError("archive expands beyond 100 MiB")
        if self.total > RATIO_THRESHOLD and self.total > self.compressed_size * 100:
            raise PipelineError("archive compression ratio exceeds 100:1")
        if not directory and suffix(name) in DISALLOWED:
            raise PipelineError(f"SEC-D010 prohibited archive extension: {name}")
        return parts

    def add_file(self, parts, blocks, size):
        data = bytearray()
        for block in blocks:
            if len(data) + len(block) > size:
                raise PipelineError(f"archive size mismatch: {'/'.join(parts)}")
            data.extend(block)
        name = "/".join(parts)
        if len(data) != size:
            raise PipelineError(f"archive size mismatch: {name}")
        if bytecode(data):
            raise PipelineError(f"SEC-D009 Lua bytecode in archive: {name}")
        if executable(name, data):
            raise PipelineError(f"SEC-D010 executable in archive: {name}")
        if not strip(parts):
            self.files[parts] = bytes(data)


def _read_zip(asset, entries, source_app=None):
    with ZipFile(asset) as archive:
        members = archive.infolist()
        if len(members) > MAX_ENTRIES:
            raise PipelineError("archive exceeds 2000 entries")
        named_members = [(info, info.orig_filename) for info in members]
        if source_app is not None:
            paths = [(info, safe_parts(name)) for info, name in named_members]
            if len({parts[0] for _, parts in paths}) != 1:
                raise PipelineError("GitHub source ZIP must have a single repository wrapper")
            named_members = [
                (info, "/".join(parts[2:]))
                for info, parts in paths if len(parts) > 2 and parts[1] == source_app
            ]
        entries.compressed_size = sum(info.compress_size for info, _ in named_members)
        for info, name in named_members:
            directory = info.orig_filename.endswith(("/", "\\"))
            kind = stat.S_IFMT(info.external_attr >> 16)
            if (kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                    or info.external_attr & 0x400 or _zip_has_link_metadata(info)):
                raise PipelineError(f"archive link or non-regular entry: {info.orig_filename}")
            if info.flag_bits & 1:
                raise PipelineError(f"encrypted archive entry: {info.orig_filename}")
            parts = entries.register(name, directory, info.file_size)
            if not directory:
                with archive.open(info) as stream:
                    entries.add_file(parts, iter(lambda: stream.read(65536), b""), info.file_size)


def _read_other(asset, entries):
    try:
        from libarchive import file_reader
        from libarchive.exception import ArchiveError
    except (ImportError, OSError, TypeError) as error:
        raise PipelineError("7z/RAR input requires the libarchive shared library") from error
    is_rar = asset.suffix.lower() == ".rar"
    if is_rar:
        with asset.open("rb") as stream:
            header = stream.read(8)
        if not header.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
            raise PipelineError("asset declared as RAR does not have a RAR header")
    format_name = "all" if is_rar else "7zip"
    try:
        with file_reader(str(asset), format_name=format_name, filter_name="none") as archive:
            for entry in archive:
                if is_rar and not archive.format_name.startswith(b"RAR"):
                    raise PipelineError("asset declared as RAR is not RAR")
                if entry.islnk or not (entry.isdir or entry.isreg):
                    raise PipelineError(f"archive link or non-regular entry: {entry.pathname!r}")
                parts = entries.register(entry.pathname, entry.isdir, entry.size)
                if entry.isreg:
                    entries.add_file(parts, entry.get_blocks(65536), entry.size)
    except ArchiveError as error:
        raise PipelineError(f"cannot read {asset.name}: {error}") from error


def read_archive(asset, source_app=None):
    size = asset.stat().st_size
    if not 0 < size <= MAX_SIZE:
        raise PipelineError("archive download must be within 100 MiB")
    entries = ArchiveEntries(size)
    if asset.suffix.lower() == ".zip":
        _read_zip(asset, entries, source_app)
    elif source_app is None and asset.suffix.lower() in FORMATS:
        _read_other(asset, entries)
    else:
        raise PipelineError(f"unsupported archive type: {asset.suffix}")
    return entries


def _app_root(entries, config):
    roots = [path[:-1] for path in entries.files if path[-1].lower() == "manifest.ini"]
    if not roots:
        raise PipelineError("archive has no manifest.ini")
    if config.get("source_subpath"):
        root = safe_parts(config["source_subpath"])
        if root not in roots:
            raise PipelineError("source_subpath does not contain manifest.ini")
        return root
    if len(roots) != 1:
        raise PipelineError("archive contains multiple manifests; configure source_subpath")
    root = roots[0]
    base = ()
    for depth in range(4):
        local = tuple(part.lower() for part in root[len(base):])
        if root[:len(base)] == base and (not local or len(local) == 1
                                        or (len(local) == 3 and local[:2] == ("apps", "lua"))):
            return root
        children = {path[:len(base) + 1] for path in entries.directories
                    if len(path) > len(base) and path[:len(base)] == base}
        if depth == 3 or len(children) != 1:
            break
        base, = children
    raise PipelineError("unrecognized release layout; configure source_subpath")


def _check_scope(entries, root):
    for path in entries.directories | set(entries.files):
        lower = tuple(part.lower() for part in path)
        # Scope applies at the AC root and every archive wrapper outside the app.
        for offset in range(max(1, len(root))):
            if path[:offset] != root[:offset] or offset >= len(lower):
                break
            if lower[offset] in OUT_OF_SCOPE or (
                lower[offset] == "apps" and len(lower) > offset + 1 and lower[offset + 1] != "lua"
            ):
                raise PipelineError(f"out of scope entry: {'/'.join(path)}")


def _manifest(raw, version, sync):
    text = raw.decode("utf-8-sig")
    lines = text.splitlines(keepends=True)
    if "\0" in text:
        raise PipelineError("manifest.ini contains NUL")
    section = None
    about = {}
    has_window = False
    for number, line in enumerate(lines):
        useful = line.strip()
        if not useful or useful.startswith((";", "#")):
            continue
        header = re.fullmatch(r"\[([^\[\]]+)\]\s*(?:[;#].*)?", useful)
        if header:
            section = header[1].upper()
            has_window |= section == "SERVICE" or section.startswith("WINDOW_")
            continue
        assignment = re.match(r"^([ \t]*[^\s=]+[ \t]*=[ \t]*)([^\r\n]*)(\r?\n|\r)?$", line)
        if not assignment or section is None:
            raise PipelineError(f"invalid INI syntax on manifest.ini line {number + 1}")
        if section == "ABOUT":
            key = assignment[1].split("=")[0].strip().upper()
            value = re.split(r"\s+[;#]", assignment[2], maxsplit=1)[0].strip()
            if key in about:
                raise PipelineError(f"duplicate manifest.ini ABOUT.{key}")
            about[key] = value
            if key == "VERSION" and value != version and sync:
                tail = assignment[2][assignment[2].find(value) + len(value):]
                lines[number] = f"{assignment[1]}{version}{tail}{assignment[3] or ''}"
    if not all(about.get(key) for key in ("NAME", "AUTHOR", "VERSION")) or not has_window:
        raise PipelineError("manifest.ini needs ABOUT NAME/AUTHOR/VERSION and WINDOW_*/SERVICE")
    if about["VERSION"] != version:
        if not sync:
            raise PipelineError(f"manifest VERSION {about['VERSION']!r} differs from release {version}")
        print(f"Synchronized manifest VERSION {about['VERSION']} -> {version}")
    return "".join(lines).encode("utf-8")


def _license_text(data):
    text = data.decode("utf-8-sig")
    if not text.strip() or "\0" in text:
        raise PipelineError("empty or invalid upstream LICENSE")
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def normalize(asset, config, version, license_data, notices=None, *, source_app=None):
    entries = read_archive(asset, source_app)
    root = _app_root(entries, config) if source_app is None else ()
    if source_app is not None and not any(path[0].lower() == "manifest.ini" for path in entries.files
                                          if len(path) == 1):
        raise PipelineError(f"{source_app}: source folder needs manifest.ini at its root")
    _check_scope(entries, root)
    files = {"/".join(path[len(root):]): data for path, data in entries.files.items()
             if path[:len(root)] == root}
    app_id = config["app_id"]
    source_ids = [config["source_app_id"]] if "source_app_id" in config else [
        app_id, root[-1] if root else app_id,
    ]
    by_case = {name.casefold(): name for name in files}
    entrypoint = next((by_case[key] for name in source_ids if (key := f"{name}.lua".casefold()) in by_case), None)
    if entrypoint is None:
        raise PipelineError(f"missing main Lua script for {app_id}; configure source_app_id if needed")
    data = files.pop(entrypoint)
    if not data.decode("utf-8-sig").strip() or b"\0" in data:
        raise PipelineError("main Lua script must be nonempty UTF-8 source")
    target = f"{app_id}.lua"
    if any(name.casefold() == target.casefold() for name in files):
        raise PipelineError(f"main script rename would overwrite {target}")
    files[target] = data
    manifest = next(name for name in files if name.lower() == "manifest.ini")
    files["manifest.ini"] = _manifest(files.pop(manifest), version,
                                      config.get("sync_manifest_version", False))
    expected_license = _license_text(license_data)
    licenses = [name for name in files if LICENSE.fullmatch(name)]
    if licenses:
        if not any(_license_text(files[name]) == expected_license for name in licenses):
            raise PipelineError("packaged LICENSE differs from the repository LICENSE at release tag")
        for name in licenses:
            if name.casefold() == "license" and name != "LICENSE":
                files["LICENSE"] = files.pop(name)
    else:
        files["LICENSE"] = license_data
    for path, notice in entries.files.items():
        if len(path) <= len(root) and path[:-1] == root[:len(path) - 1] and NOTICE.fullmatch(path[-1]):
            files.setdefault(path[-1], notice)
    for name, data in (notices or {}).items():
        if not any(path.casefold() == name.casefold() for path in files):
            files[name] = data
    for name in files:
        safe_parts(f"apps/lua/{app_id}/{name}")
    if len({name.casefold() for name in files}) != len(files):
        raise PipelineError("normalized files have a case collision")
    if len(files) > MAX_ENTRIES or sum(map(len, files.values())) > MAX_SIZE:
        raise PipelineError("normalized files exceed archive limits")
    return files


class UTF8ZipInfo(ZipInfo):
    def _encodeFilenameFlags(self):
        # zipfile otherwise omits the UTF-8 flag for ASCII-only entry names.
        return self.filename.encode("utf-8"), self.flag_bits | 0x800


def write_package(output, app_id, files):
    with ZipFile(output, "w", compression=ZIP_DEFLATED, compresslevel=6, allowZip64=False) as archive:
        for name in sorted(files, key=lambda path: path.encode("utf-8")):
            info = UTF8ZipInfo(f"apps/lua/{app_id}/{name}", date_time=(2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            info.compress_type = ZIP_DEFLATED
            with archive.open(info, "w") as stream:
                # Retain zipfile's headers and CRC, and pin the raw DEFLATE implementation
                # on this entry instead of inheriting the Python build's system zlib.
                stream._compressor = zlib_ng.compressobj(6, zlib_ng.DEFLATED, -zlib_ng.MAX_WBITS)
                stream.write(files[name])
        total = sum(info.file_size for info in archive.infolist())
        compressed = sum(info.compress_size for info in archive.infolist())
        if total > RATIO_THRESHOLD and total > compressed * 100:
            raise PipelineError(f"{output.name}: normalized ZIP compression ratio exceeds 100:1")
    if output.stat().st_size > MAX_SIZE:
        raise PipelineError(f"{output.name}: normalized ZIP exceeds 100 MiB")
