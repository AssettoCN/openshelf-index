import re
import stat
import struct
import unicodedata
from pathlib import PurePosixPath
from zipfile import ZipFile

from scripts.common import MAX_SIZE, PipelineError

MAX_ENTRIES = 2000
RATIO_THRESHOLD = 10 * 1024 * 1024
WINDOWS_DEVICE = re.compile(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", re.I)
DISALLOWED = set(".exe .dll .sys .msi .msp .bat .cmd .ps1 .psm1 .vbs .vbe .js .jse .wsf "
                 ".wsh .scr .com .cpl .hta .reg .lnk .pif .luac .so .dylib .py .pyd .pyc".split())
MEDIA = set(".png .jpg .jpeg .webp .dds .bmp .svg .wav .ogg .mp3".split())
KNOWN = MEDIA | set(".lua .ini .json .txt .md .csv .toml .yaml .yml .ttf .otf .fx .hlsl".split())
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


def subpath_parts(value):
    parts = safe_parts(value)
    if "/".join(parts) != value:
        raise PipelineError(f"expected a relative POSIX path: {value!r}")
    return parts


def _zip_members(archive):
    infos = archive.infolist()
    if len(infos) > MAX_ENTRIES:
        raise PipelineError("archive exceeds 2000 entries")
    files = {}
    seen = set()
    paths = {}
    total = 0
    compressed = 0
    for info in infos:
        name = info.orig_filename
        directory = name.endswith("/")
        parts = subpath_parts(name.removesuffix("/"))
        kind = stat.S_IFMT(info.external_attr >> 16)
        if (kind not in (0, stat.S_IFDIR if directory else stat.S_IFREG)
                or info.external_attr & 0x400 or _zip_has_link_metadata(info)):
            raise PipelineError(f"archive link or non-regular entry: {name}")
        if info.flag_bits & 1 or (directory and info.file_size):
            raise PipelineError(f"encrypted or invalid archive entry: {name}")
        if parts in seen:
            raise PipelineError(f"duplicate archive entry: {name}")
        seen.add(parts)
        for depth in range(1, len(parts) + 1):
            path = parts[:depth]
            key = tuple(unicodedata.normalize("NFC", part).casefold() for part in path)
            value = (path, directory or depth < len(parts))
            if paths.setdefault(key, value) != value:
                raise PipelineError(f"archive case or file/directory collision: {name}")
        if not directory:
            total += info.file_size
            compressed += info.compress_size
            files[parts] = info
    if total > MAX_SIZE or (total > RATIO_THRESHOLD and total > compressed * 100):
        raise PipelineError("archive exceeds expansion limits")
    return files, {parts[0] for parts in seen}


def _manifest(raw, version):
    text = raw.decode("utf-8-sig")
    if "\0" in text:
        raise PipelineError("manifest.ini contains NUL")
    section = None
    about = {}
    has_window = False
    for number, line in enumerate(text.splitlines(), 1):
        useful = line.strip()
        if not useful or useful.startswith((";", "#")):
            continue
        header = re.fullmatch(r"\[([^\[\]]+)\]\s*(?:[;#].*)?", useful)
        if header:
            section = header[1].upper()
            has_window |= section == "SERVICE" or section.startswith("WINDOW_")
            continue
        assignment = re.fullmatch(r"([ \t]*[^\s=]+[ \t]*=[ \t]*)(.*)", line)
        if not assignment or section is None:
            raise PipelineError(f"invalid INI syntax on manifest.ini line {number}")
        if section == "ABOUT":
            key = assignment[1].split("=")[0].strip().upper()
            value = re.split(r"\s+[;#]", assignment[2], maxsplit=1)[0].strip()
            if key in about:
                raise PipelineError(f"duplicate manifest.ini ABOUT.{key}")
            about[key] = value
    if not all(about.get(key) for key in ("NAME", "AUTHOR", "VERSION")) or not has_window:
        raise PipelineError("manifest.ini needs ABOUT NAME/AUTHOR/VERSION and WINDOW_*/SERVICE")
    if about["VERSION"] != version:
        raise PipelineError(f"manifest VERSION {about['VERSION']!r} differs from indexed version {version}")


def license_text(data):
    text = data.decode("utf-8-sig")
    if not text.strip() or "\0" in text:
        raise PipelineError("empty or invalid upstream LICENSE")
    return "\n".join(line.rstrip() for line in text.strip().splitlines())


def read_app(asset, config, version, license_data, *, wrapper=None):
    if not 0 < asset.stat().st_size <= MAX_SIZE:
        raise PipelineError("archive download must be within 100 MiB")
    with ZipFile(asset) as archive:
        members, roots = _zip_members(archive)
        configured = config.get("source_subpath")
        if wrapper is not None:
            if roots != {wrapper}:
                raise PipelineError(f"GitHub archive top-level directory must be {wrapper!r}")
            subpath = subpath_parts(configured or config["app_id"])
            root = (wrapper, *subpath)
        elif configured is not None:
            root = () if configured == "." else subpath_parts(configured)
        else:
            candidates = [path[:-1] for path in members if path[-1] == "manifest.ini"]
            if len(candidates) != 1:
                raise PipelineError("expected one manifest.ini; configure source_subpath to select an app")
            root, = candidates

        selected = {
            path[len(root):]: info for path, info in members.items()
            if path[:len(root)] == root and len(path) > len(root)
        }
        entrypoint = f"{config['app_id']}.lua"
        if ("manifest.ini",) not in selected or (entrypoint,) not in selected:
            raise PipelineError(f"selected app must contain manifest.ini and {entrypoint}")
        if any(path[0].casefold() == ".openshelf" for path in selected):
            raise PipelineError("selected app includes client-owned .openshelf metadata")
        files = {"/".join(path): archive.read(info) for path, info in selected.items()}

    _manifest(files["manifest.ini"], version)
    main_script = files[entrypoint]
    if not bytecode(main_script) and not executable(entrypoint, main_script):
        if not main_script.decode("utf-8-sig").strip() or b"\0" in main_script:
            raise PipelineError("main Lua script must be nonempty UTF-8 source")
    bundled_licenses = [data for name, data in files.items() if LICENSE.fullmatch(name)]
    if bundled_licenses and not any(license_text(data) == license_data for data in bundled_licenses):
        raise PipelineError("bundled LICENSE differs from the repository LICENSE at the indexed commit")
    return "/".join(subpath if wrapper is not None else root) or ".", files
