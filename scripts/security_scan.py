import math
import re
from collections import Counter
from datetime import datetime, timedelta
from pathlib import PurePosixPath

from scripts.archive import KNOWN, bytecode, executable, safe_parts, suffix
from scripts.common import HEX256, ID, PipelineError, read_json, sha256

SCAN_VERSION = "2.0.0"
ALLOWLIST_VERSION = "1.0.0"  # Approval records are versioned separately from detection rules.
FILE_CALL = re.compile(
    r"\bio\s*\.\s*(save|saveAsync|createDir|createFileDir|deleteFile|deleteDir|recycle|move|"
    r"copyFile|open|load|loadAsync|read|extractFromZipAsync)\s*\("
)
PRIVILEGED = re.compile(
    r"\bac\s*\.\s*FolderID\s*\.\s*(?:Root|AppData|AppDataLocal|Documents|Cfg|ContentCars|"
    r"ContentTracks|ExtRoot|ExtInternal|ExtCfgSys|ExtLua|ACApps|ACAppsPython|ACAppsLua|PPFilters)\b"
)
TRAVERSAL = re.compile(r"(?:^|[/\\])\.\.(?:[/\\]|$)")
ABSOLUTE = re.compile(r"^(?:[A-Za-z]:[/\\]|\\\\)")
CHAR = r"\bstring\s*\.\s*char\s*\("
NUMBER = r"(?:0[xX][0-9a-fA-F]+|[0-9]+)"
LONG_LINE = "9e: Lua source line exceeds 4000 characters"
WEB = r"\bweb\s*\.\s*(?:get|post|request)\s*\("
CALL_START = r"\s*(?:\(|\{|['\"]|\[=*\[)"
DANGEROUS_MODULES = set("ffi os io debug package winapi socket ltn12 luacom alien".split())
CODE_RULES = {
    "SEC-D001": (r"\b(?:os\s*\.\s*(?:execute|runConsoleProcess)|io\s*\.\s*popen)" + CALL_START,
                 "process or command execution"),
    "SEC-D002": (r"\b(?:os\s*\.\s*(?:loadDLL|addDLLDirectory)|package\s*\.\s*loadlib|"
                 r"ffi\s*\.\s*load)" + CALL_START + r"|\bffi\s*\.\s*C\b", "native library access"),
    "SEC-D003": (r"\b(?:loadstring|loadfile|dofile|setfenv|getfenv)\s*\(|"
                 r"(?<![.\w:])\bload\s*\(|\bdebug\s*\.\s*(?:sethook|setmetatable|setupvalue|setlocal|"
                 r"getregistry|setfenv|getfenv)\s*\(", "dynamic evaluation or debug escape"),
    "SEC-D004": (r"\b__util\s*\.\s*(?:native|lazy)\b", "private CSP native bridge"),
    "SEC-D005": (r"\bos\s*\.\s*(?:remove|rename)\s*\(", "destructive standard-library file operation"),
    "SEC-D006": (r"\bos\s*\.\s*setCurrentFolder" + CALL_START, "changes the process working directory"),
    "SEC-D008": (r"\bos\s*\.\s*(?:hostNamedPipe|openSerialPort|findAssociatedExecutable|"
                 r"tweakMainWindow|onURL)\s*\(", "system IPC, device or application hook"),
    "SEC-D009": (CHAR + rf"(?:\s*{NUMBER}\s*,){{7,}}\s*{NUMBER}|"
                 + CHAR + rf"\s*{NUMBER}(?:\s*,\s*{NUMBER})*\s*\)\s*\.\.\s*" + CHAR,
                 "9b: string.char byte construction"),
    "SEC-W001": (r"\bweb\s*\.\s*(?:get|post|request|socket|loadRemoteModel|loadRemoteAnimation|"
                 r"loadRemoteAssets|resolveDNS)\s*\(", "network access"),
    "SEC-W002": (r"\bos\s*\.\s*(?:openURL|showInExplorer|openInExplorer|openTextFile)\s*\(",
                 "opens an external URL or local path"),
    "SEC-W004": (r"\bac\s*\.\s*(?:startBackgroundWorker|noticeNewApp|uninstallApp|restartApp|"
                 r"unloadApp|pauseFilesWatching)\s*\(", "application lifecycle or background process"),
    "SEC-W005": (r"\b_G\s*\[[^\]]+\]|\b(?:rawget|rawset|setmetatable)\s*\(\s*_G\b",
                 "global table reflection"),
    "SEC-W007": (r"\bffi\s*\.\s*(?:cdef|new|typeof|cast|sizeof|copy)" + CALL_START, "FFI use"),
    "SEC-W008": (r"\bos\s*\.\s*getenv\s*\(", "reads an environment variable"),
}
RAW_RULES = (
    ("SEC-D009", r"(?:\\x[0-9a-fA-F]{2}|\\\d{2,3}){12,}", "9c: dense numeric escapes"),
    ("SEC-D009", "[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]", "9d: hidden Unicode controls"),
    ("SEC-D011", r"""(?i)https?://(?!127\.0\.0\.1(?=[:/'"\s]|$))(?:\d{1,3}\.){3}\d{1,3}"""
     r"""(?=[:/'"\s]|$)""", "bare IP URL"),
    ("SEC-D011", r"(?i)(?:discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|"
     r"ngrok(?:-free)?\.(?:io|app)|oastify\.com|requestbin|pastebin\.com/raw|paste\.ee|transfer\.sh)",
     "webhook, tunnel or unreviewable payload URL"),
    ("SEC-D011", r"(?i)https?://(?:bit\.ly|tinyurl\.com|t\.co|is\.gd|rb\.gy|cutt\.ly)/",
     "shortened URL"),
)
HTTP = r"""(?i)http://(?!(?:127\.0\.0\.1|localhost)(?=[:/'"\s]|$))"""
TOKEN = re.compile(r"--|\[(=*)\[|['\"]")
LONG_OPEN = re.compile(r"\[(=*)\[")
NEWLINE = re.compile(r"[\r\n]")
WHITESPACE = re.compile(r"\s*")
STRING_END = {quote: re.compile(r"\\[\s\S]|" + quote) for quote in ("'", '"')}
IMAGE_DATA = re.compile(
    r"data:image/(?:png;base64,iVBORw0KGgo|jpe?g;base64,/9j/|gif;base64,R0lGOD|webp;base64,UklGR)"
    r"[A-Za-z0-9+/]+={0,2}"
)


def _string(text, start):
    opener = LONG_OPEN.match(text, start)
    if opener:
        close = "]" + opener[1] + "]"
        end = text.find(close, opener.end())
        return (len(text), opener.end(), len(text)) if end < 0 else (
            end + len(close), opener.end(), end
        )
    for token in STRING_END[text[start]].finditer(text, start + 1):
        if not token[0].startswith("\\"):
            return token.end(), start + 1, token.start()
    return len(text), start + 1, len(text)


def _mask(text):
    return re.sub(r"[^\r\n]+", lambda match: " " * len(match[0]), text)


def lua_layers(text):
    clean = []
    code = []
    strings = {}
    offset = 0
    while match := TOKEN.search(text, offset):
        start = match.start()
        prefix = text[offset:start]
        clean.append(prefix)
        code.append(prefix)
        if match[0] == "--":
            if LONG_OPEN.match(text, match.end()):
                end, _, _ = _string(text, match.end())
            else:
                newline = NEWLINE.search(text, match.end())
                end = newline.start() if newline else len(text)
            masked = _mask(text[start:end])
            clean.append(masked)
            code.append(masked)
        else:
            end, body, tail = _string(text, start)
            strings[start] = (end, text[body:tail])
            clean.append(text[start:end])
            code.append(text[start:body] + _mask(text[body:end]))
        offset = end
    clean.append(text[offset:])
    code.append(text[offset:])
    return "".join(clean), "".join(code), strings


def _skip_space(text, pos):
    return WHITESPACE.match(text, pos).end()


def _arguments(code, strings, start):
    """Split a call on top-level commas, with comments and strings already masked."""
    depth = 0
    pos = start
    while pos < len(code):
        if pos in strings:
            pos = strings[pos][0]
            continue
        char = code[pos]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if not depth:
                yield start, pos
                return
            depth -= 1
        elif char == "," and not depth:
            yield start, pos
            start = pos + 1
        pos += 1
    yield start, len(code)


def _privileged(expr, aliases):
    return (PRIVILEGED.search(expr)
            or any(name in aliases for name in re.findall(r"\b\w+\b", expr)))


def _file_findings(clean, code, strings):
    # Track simple directory assignments up to each call. A read from Root elsewhere
    # in the same file does not make an unrelated ScriptConfig write privileged.
    assignments = iter(re.finditer(r"(?:^|;)\s*(?:local\s+)?(\w+)\s*=(?!=)\s*([^\n;]+)", code, re.M))
    assignment = next(assignments, None)
    aliases = set()
    absolute_paths = set()
    for call in FILE_CALL.finditer(code):
        while assignment and assignment.start() < call.start():
            name, expression = assignment.groups()
            value = strings.get(assignment.start(2))
            if value and value[1].startswith("/"):
                absolute_paths.add(name)
            else:
                absolute_paths.discard(name)
            if _privileged(expression, aliases):
                aliases.add(name)
            else:
                aliases.discard(name)
            assignment = next(assignments, None)
        args = list(_arguments(code, strings, call.end()))
        op = call[1]
        writes = {0}
        if op in ("load", "loadAsync", "read"):
            writes = set()
        elif op == "open":
            mode = strings.get(_skip_space(clean, args[1][0])) if len(args) > 1 else None
            if len(args) == 1 or (mode and mode[1] in ("r", "rb")):
                writes = set()
        elif op in ("copyFile", "extractFromZipAsync"):
            writes = {1}
        elif op == "move":
            writes = {0, 1}
        path_count = 2 if op in ("copyFile", "move", "extractFromZipAsync") else 1
        for i, (start, end) in enumerate(args[:path_count]):
            literal = strings.get(_skip_space(clean, start))
            expr = code[start:end]
            if ((literal and literal[1].startswith("/"))
                    or any(name in absolute_paths for name in re.findall(r"\b\w+\b", expr))):
                yield call.start(), "SEC-D006", "absolute filesystem path"
                break
            if i in writes and _privileged(expr, aliases):
                yield call.start(), "SEC-D006", "write to an out-of-scope FolderID"
                break
        else:
            yield call.start(), "SEC-W003", "local filesystem operation"
    for pos, (_, literal) in strings.items():
        # A slash after a concatenation operator is a separator, not a root.
        if TRAVERSAL.search(literal) or (ABSOLUTE.match(literal)
                                        and not clean[:pos].rstrip().endswith("..")):
            yield pos, "SEC-D006", "absolute or traversing path literal"


def _lua_findings(text):
    clean, code, strings = lua_layers(text)
    for rule, (pattern, message) in CODE_RULES.items():
        positions = re.finditer(pattern, code, re.MULTILINE)
        for match in positions:
            # Whitespace around dots should still distinguish io . load from plain load.
            if rule == "SEC-D003" and match[0].startswith("load") and code[:match.start()].rstrip().endswith((".", ":")):
                continue
            yield match.start(), rule, message
    for rule, pattern, message in RAW_RULES:
        for match in re.finditer(pattern, text, re.MULTILINE):
            yield match.start(), rule, message
    yield from _file_findings(clean, code, strings)
    if re.search(WEB, code) and (match := re.search(HTTP, text)):
        yield match.start(), "SEC-D011", "cleartext HTTP URL alongside a network request"
    for match in re.finditer(r"\b__util\s*\[", code):
        key = strings.get(_skip_space(clean, match.end()))
        if key and key[1] in ("native", "lazy"):
            yield match.start(), "SEC-D004", "private CSP native bridge"
    for match in re.finditer(r"\brequire\b", code):
        argument = _skip_space(clean, match.end())
        parentheses = clean[argument:argument + 1] == "("
        if parentheses:
            argument = _skip_space(clean, argument + 1)
        value = strings.get(argument)
        if value and (not parentheses or clean.startswith(")", _skip_space(clean, value[0]))):
            module = value[1]
            if module == "ffi":
                yield match.start(), "SEC-D002", "native FFI module import"
            if module in DANGEROUS_MODULES or re.match(r"(?:\.\.|[A-Za-z]:|[/\\])", module):
                yield match.start(), "SEC-D007", "dangerous module import"
            elif "\\" in module:
                yield match.start(), "SEC-D007", "escaped module name"
        elif parentheses:
            yield match.start(), "SEC-D007", "nonconstant require argument"
    for match in re.finditer(r"\bffi\s*\.\s*cdef\b", code):
        argument = _skip_space(clean, match.end())
        if clean[argument:argument + 1] == "(":
            argument = _skip_space(clean, argument + 1)
        value = strings.get(argument)
        if value and re.search(r"[\w*]+\s+\w+\s*\([^)]*\)\s*;", value[1]):
            yield match.start(), "SEC-D002", "external C function prototype in ffi.cdef"
    for pos, (_, literal) in strings.items():
        if len(literal) >= 120 and not IMAGE_DATA.fullmatch(literal):
            counts = Counter(literal)
            entropy = -sum((count / len(literal)) * math.log2(count / len(literal))
                           for count in counts.values())
            if entropy > 5.2:
                yield pos, "SEC-W006", "high-entropy string literal"
    position = 0
    for line in text.splitlines(keepends=True):
        if len(IMAGE_DATA.sub("", line.rstrip("\r\n"))) > 4000:
            yield position, "SEC-D009", LONG_LINE
        position += len(line)


def scan_file(name, data):
    hits = []
    digest = sha256(data)

    def record(rule, message, line=None, context=None):
        hits.append({"file": name, "file_sha256": digest, "line": line, "context": context,
                     "rule_id": rule, "severity": "DENY" if rule.startswith("SEC-D") else "WARN",
                     "message": message})

    if bytecode(data):
        record("SEC-D009", "9a: compiled Lua bytecode")
    if executable(name, data):
        record("SEC-D010", "prohibited extension or executable magic")
    if hits:
        return hits
    if suffix(name) == ".lua":
        text = data.decode("utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
        if "\0" in text:
            raise PipelineError(f"{name}: NUL in Lua text")
        lines = text.split("\n")
        # Count only newline characters to preserve the original line numbering.
        matches = sorted(set(_lua_findings(text)))
        prev_pos = 0
        line = 1
        for pos, rule, message in matches:
            line += text.count("\n", prev_pos, pos)
            prev_pos = pos
            record(rule, message, line, "\n".join(lines[max(0, line - 4):line + 3]))
    elif suffix(name) not in KNOWN and PurePosixPath(name).name.upper() not in {"LICENSE", "README", "CHANGELOG", "NOTICE", "THIRD_PARTY_NOTICES"}:
        record("PACK-W001", "asset extension is outside the packaging recommendations")
    return hits


def load_allowlist(path):
    document = read_json(path)
    if (not isinstance(document, dict) or set(document) != {"schemaVersion", "entries"}
            or document["schemaVersion"] != ALLOWLIST_VERSION or not isinstance(document["entries"], list)):
        raise PipelineError("invalid allowlist document")
    grants = {}
    fields = {"plugin_id", "rule_id", "file", "file_sha256", "reason",
              "approved_by", "approved_at", "expires_at"}
    for entry in document["entries"]:
        if not isinstance(entry, dict) or set(entry) != fields or not all(
                isinstance(value, str) and value.strip() for value in entry.values()):
            raise PipelineError("invalid allowlist fields")
        rule = entry["rule_id"]
        if (not ID.fullmatch(entry["plugin_id"]) or not HEX256.fullmatch(entry["file_sha256"])
                or not re.fullmatch(r"SEC-(?:D0(?:0[1-9]|1[01])|W00[1-8])|PACK-W001", rule)
                or not re.fullmatch(r"@[A-Za-z0-9][A-Za-z0-9-]*", entry["approved_by"])
                or "/".join(safe_parts(entry["file"])) != entry["file"]):
            raise PipelineError("invalid allowlist scope or audit metadata")
        try:
            approved = datetime.fromisoformat(entry["approved_at"])
            expires = datetime.fromisoformat(entry["expires_at"])
            days = 180 if rule.startswith("SEC-D") else 365
            if not approved.tzinfo or not expires.tzinfo or not timedelta(0) < expires - approved <= timedelta(days=days):
                raise ValueError
        except ValueError as error:
            raise PipelineError("invalid allowlist approval window") from error
        key = (entry["plugin_id"], rule, entry["file"], entry["file_sha256"])
        if key in grants:
            raise PipelineError("duplicate allowlist entry")
        if rule == "SEC-D009" and not entry["reason"].startswith("compression-library:"):
            raise PipelineError("only reviewed compression libraries may be excluded from 9e")
        grants[key] = approved, expires
    return grants


def audit_plugin(plugin_id, files, grants, now):
    findings = []
    for name, data in sorted(files.items()):
        for hit in scan_file(name, data):
            key = (plugin_id, hit["rule_id"], name, hit["file_sha256"])
            grant = grants.get(key)
            active = bool(grant and grant[0] <= now < grant[1])
            if active and hit["rule_id"] == "SEC-D009" and hit["message"] == LONG_LINE:
                # This exception covers line length only, never byte construction or execution.
                hit["severity"] = "WARN"
            hit["allowlisted"] = hit["severity"] == "WARN" and active
            findings.append(hit)
    return findings
