# OpenShelf 静态安全扫描规则契约（`security-scan.md`）

**契约版本 2.0.0**

扫描器 [scripts/security_scan.py](../../scripts/security_scan.py) 使用 `SCAN_VERSION = "2.0.0"`。索引中的历史 `scan_version` 保持扫描当时的版本。静态检测是审核线索，不能证明任意动态路径或脚本安全。

## 1. 扫描原则与级别

扫描上游选定子树的全部文件。命中 `DENY` 时整次构建退出 2，不产生候选索引。`WARN` 供人工审查，未豁免的命中计入 `security.warnings_count`，有告警时为 `passed_with_warnings`，否则为 `passed`。

### 1.1 预处理规范（减少误报与绕过）

扫描器在匹配 Lua 源码（`*.lua`）时，应同时执行以下检查：

1. **原始字节/文本层（Raw Layer）**：用于检测二进制/字节码魔数（`\x1bLJ`、`\x1bLua`）、Trojan Source 双向控制字符、超长单行混淆、隐藏 URL 域名、字符串转义链与高熵字面量（**不剥离注释与字符串**）。
2. **去注释代码层（Code Layer）**：先屏蔽字符串内容、Lua 长注释 `--[=[...]=]` 与行注释 `--...`（保留换行符以保持行号准确），再执行 API 调用正则匹配，避免注释里提到 `os.execute` 导致误报。
3. **归档文件层（Archive Layer）**：检查所有文件名、扩展名、文件头魔数（PE `MZ`、ELF、LuaJIT bytecode 等），详见 `SEC-D010` 及 [`packaging.md`](./packaging.md)。

---

## 2. DENY 规则清单（硬阻断，可落地正则）

下表列出匹配模式与判定范围。扫描器在代码层还接受点号两侧空白，并按参数位置检查文件操作。

| 规则 ID | 类别 | 目标风险 | 匹配模式（Regex / 检测逻辑） | 扫描层 | 说明 / 常见误报 |
|---|---|---|---|---|---|
| `SEC-D001` | 进程/命令执行 | 任意系统命令执行 | `\b(?:os\.execute\|io\.popen\|os\.runConsoleProcess)\s*(?:\(\|\{\|['"]\|\[\[)` | Code | 覆盖标准 Lua 及 CSP 特有 `os.runConsoleProcess`（`lib.lua:6861`）。**极少合法用途**，默认一律拦截。 |
| `SEC-D002` | 原生 DLL / FFI 加载 | 加载外部二进制或直接调 Win32 API | `\b(?:os\.loadDLL\|os\.addDLLDirectory\|package\.loadlib\|ffi\.load)\s*(?:\(\|['"]\|\[\[)\|\bffi\.C\b\|\brequire\s*\(?\s*['"]ffi['"]\s*\)?` | Code | CSP SDK 提供 `os.loadDLL`（`lib.lua:4516`）与 LuaJIT `ffi`。注意：部分合法插件仅用全局 `ffi.cdef` 定义 `ac.connect` 结构体而不 `require('ffi')` / `ffi.load` / `ffi.C`，此类纯结构体用法归入 `SEC-W007`。 |
| `SEC-D003` | 动态代码执行与调试逃逸 | 运行时下载/拼接并执行任意代码 | `\b(?:loadstring\|loadfile\|dofile\|setfenv\|getfenv)\s*\(\|\b(?<![.\w:])load\s*\(\|\bdebug\.(?:sethook\|setmetatable\|setupvalue\|setlocal\|getregistry\|setfenv\|getfenv)\s*\(` | Code | 拦截 `loadstring`、`load(...)`（排除 `io.load` / `ac.load` / `INIConfig.load` 等带前缀调用）、`loadfile`、`dofile`、`debug.*` 沙箱逃逸。 |
| `SEC-D004` | CSP 私有原生桥 | 调用未公开 CSP 内部 native 接口 | `\b__util\s*\.\s*(?:native\|lazy)\b\|\b__util\s*\[\s*['"](?:native\|lazy)['"]\s*\]` | Code | `__util.native` 仅用于 CSP 内置可信脚本（如 `AppShelf` 的 `_vasi`/`_plr`），第三方插件禁止调用。 |
| `SEC-D005` | 标准库破坏性文件操作 | 直接删除/重命名系统文件 | `\b(?:os\.remove\|os\.rename)\s*\(` | Code | 标准库 `os.remove`/`os.rename` 易被用于无保护删除；合法插件应使用 CSP `io.*` 并在本目录内操作（受 `SEC-D006` / `SEC-W003` 约束）。 |
| `SEC-D006` | 越权文件操作 | 越权写入、绝对路径、目录穿越、改变进程目录 | 按下文 6a–6c 判定 | Code / 字符串 | 本插件配置读写由 `SEC-W003` 审核。 |
| `SEC-D007` | 可疑/动态 `require` | 加载上级目录、绝对路径、危险模块或隐藏模块名 | **规则 7a（危险模块名）**：`\brequire\s*\(?\s*['"](?:ffi\|os\|io\|debug\|package\|winapi\|socket\|ltn12\|luacom\|alien)['"]\s*\)?`；<br>**规则 7b（路径穿越/绝对路径）**：`\brequire\s*\(?\s*['"](?:\.\.\|[A-Za-z]:\|[/\\])`；<br>**规则 7c（动态非常量参数）**：`\brequire\s*\(\s*(?!['"\[\]])[^)]+\)` | Code | 正常插件仅 `require('sub_module')` 或 `require('lib.helper')`（静态字符串字面量）。动态 `require(var)` 可轻易绕过静态审查，故列为 `DENY`。 |
| `SEC-D008` | 系统级 IPC / 硬件 / 劫持 | 命名管道、串口、关联程序探测、窗口/URL 劫持 | `\b(?:os\.hostNamedPipe\|os\.openSerialPort\|os\.findAssociatedExecutable\|os\.tweakMainWindow\|os\.onURL)\s*\(` | Code | 均出自 CSP `ac_apps/lib.lua:4475-4657`，普通应用禁止使用。 |
| `SEC-D009` | 混淆 | 字节码、隐藏载荷或不可审计代码 | 下文 9a–9e 任一命中 | Archive / Code / Raw | 9e 独有的行长例外不影响其他检测。 |
| `SEC-D010` | 危险可执行/二进制文件 | 夹带木马、DLL 劫持或脚本宿主 | 归档中任意文件扩展名命中（忽略大小写）：`\.(?:exe\|dll\|sys\|msi\|msp\|bat\|cmd\|ps1\|psm1\|vbs\|vbe\|js\|jse\|wsf\|wsh\|scr\|com\|cpl\|hta\|reg\|lnk\|pif\|luac\|so\|dylib\|py\|pyd\|pyc)$`；或文件头为 PE 魔数 `4D 5A`（`MZ`）、ELF 魔数 `7F 45 4C 46` | Archive | 与 [`packaging.md`](./packaging.md) 强一致；任何二进制可执行文件一律拒收。 |
| `SEC-D011` | 高危/可疑网络外联域名 | 数据外泄、无加密明文载荷或短链隐藏真实目标 | **规则 11a（直连裸 IP URL）**：`https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/\|['"\s])`（排除 `127.0.0.1`、`localhost`）；<br>**规则 11b（常见数据外泄/隧道域名）**：`(?i)(?:discord(?:app)?\.com/api/webhooks\|api\.telegram\.org/bot\|webhook\.site\|ngrok(?:-free)?\.(?:io\|app)\|oastify\.com\|requestbin\|pastebin\.com/raw\|paste\.ee\|transfer\.sh)`；<br>**规则 11c（短链服务）**：`(?i)https?://(?:bit\.ly\|tinyurl\.com\|t\.co\|is\.gd\|rb\.gy\|cutt\.ly)/`；<br>**规则 11d（明文 HTTP 远程脚本/包）**：`http://(?!127\.0\.0\.1\|localhost)` 配合 `web\.(?:get\|post\|request)` | Raw / Code | 禁止通过 Webhook/短链/裸 IP 隐蔽回传玩家数据或拉取未审计载荷。 |

---

### 2.1 SEC-D006 的边界

- **6a** 检查写入、创建、删除、回收、移动、复制和解压的实际目标，包括直接传递的 FolderID 和简单变量赋值。移动检查两端，复制和解压检查目的地。`io.open` 默认或显式 `r`、`rb` 视为读取。仅在同一文件读取特权目录，不能据此把无关的本地写入判为 DENY。
- 特权或超范围的 `ac.FolderID` 沿用 `Root`、`AppData`、`AppDataLocal`、`Documents`、`Cfg`、`ContentCars`、`ContentTracks`、`ExtRoot`、`ExtInternal`、`ExtCfgSys`、`ExtLua`、`ACApps`、`ACAppsPython`、`ACAppsLua`、`PPFilters`。其余文件操作由 `SEC-W003` 记录并人工复核，例如当前赛道编辑器对 `CurrentTrackLayout` 的备份操作。普通配置限于本插件 `ac.dirname()` 或 `ac.FolderID.ScriptConfig`、`Logs`、`UserSetups` 中的自用文件。
- **6b** 盘符绝对路径、UNC、以 `/` 开始的文件路径和任意一级 `../` 或 `..\` 路径段均拒绝。拼接在本插件目录后的分隔符不算路径根。**6c** `os.setCurrentFolder` 始终拒绝。

### 2.2 SEC-D009 的五项检测

| 子规则 | 检测内容 | 示例或边界 |
| --- | --- | --- |
| 9a | 任意文件开头的字节码魔数 | LuaJIT `\x1bLJ` 或 Lua `\x1bLua` |
| 9b | 代码层的 `string.char` 数字序列或连续拼接 | 单次至少 8 个十进制或十六进制数字，或 `string.char(65) .. string.char(66)`。屏蔽注释和普通字符串中的示例 |
| 9c | 原始文本的密集转义 | 连续至少 12 个 `\xHH` 或反斜杠加 2–3 位十进制数字，可混合 |
| 9d | Trojan Source 双向及隐藏字符，包括注释 | U+202A–202E、U+2066–2069、U+200B–200F、U+FEFF。只剥离文件开头的 UTF-8 BOM |
| 9e | `.lua` 单行超过 4000 个字符，不含换行 | 去掉识别出的 PNG、JPEG、GIF、WebP Base64 图片数据后计数。仅本项可排除按文件哈希审批的压缩库 |

`os.execute` 始终触发 `SEC-D001`。图片或第三方压缩库不豁免命令执行、字节码、字符拼接、密集转义或隐藏控制字符。

## 3. WARN 规则清单（人工审计告警，记录入 `index.json`）

| 规则 ID | 类别 | 匹配模式（Regex） | 审查要点 |
|---|---|---|---|
| `SEC-W001` | 网络请求 | `\bweb\.(?:get\|post\|request\|socket\|loadRemoteModel\|loadRemoteAnimation\|loadRemoteAssets\|resolveDNS)\s*\(` | 核实请求域名是否为已知可信服务（如赛道地图、天气、遥测、自身文档），**严禁插件内置绕过 OpenShelf 的静默自更新代码自动覆盖自身或其他插件**（如 `comfy_map` 等上游自带更新函数，应在审查时确认仅用户主动点击触发或评估是否允许）。 |
| `SEC-W002` | 打开外部链接/本地路径 | `\b(?:os\.openURL\|os\.showInExplorer\|os\.openInExplorer\|os\.openTextFile)\s*\(` | 核实目标仅限项目主页/文档链接或本插件输出目录，防止诱导跳转恶意站。 |
| `SEC-W003` | 本地文件操作 | `io.load`、`loadAsync`、`read`、`save`、`saveAsync`、`createDir`、`createFileDir`、`deleteFile`、`deleteDir`、`recycle`、`move`、`copyFile`、`open`、`extractFromZipAsync` | 核实自用读写范围和动态路径，越权按 `SEC-D006` 阻断。 |
| `SEC-W004` | 应用生命周期与后台线程 | `\b(?:ac\.startBackgroundWorker\|ac\.noticeNewApp\|ac\.uninstallApp\|ac\.restartApp\|ac\.unloadApp\|ac\.pauseFilesWatching)\s*\(` | 普通插件通常不需要操作其他 App 生命周期；若出现 `ac.uninstallApp` / `ac.noticeNewApp`，应重点审查是否为越权操作。 |
| `SEC-W005` | 全局表/元表反射访问 | `\b_G\s*\[[^\]]+\]\|\b(?:rawget\|rawset)\s*\(\s*_G\b\|\bsetmetatable\s*\(\s*_G\b` | 防止通过 `_G['os']['exec'..'ute']` 拼接字符串绕过静态关键字扫描。若出现动态键访问 `_G`，人工复核确认无字符串拼接调用危险 API。 |
| `SEC-W006` | 高香农熵字符串字面量 | 单条字符串字面量长度 `>= 120` 且香农熵 `> 5.2 bits/char`（排除 9e 识别的图片数据） | 排查加密/编码隐藏载荷。 |
| `SEC-W007` | 纯结构体 FFI 声明 | `\bffi\.(?:cdef\|new\|typeof\|cast\|sizeof\|copy)\s*\(` | CSP Lua 生态常用 `ffi.cdef` 配合 `ac.connect()` 做高性能共享内存结构体。审查确认 `cdef` 块内**仅包含 `struct`/`typedef`，无外部 C 函数声明（如 `ShellExecuteA`、`WinExec`、`LoadLibraryA`）**；若 `ffi.cdef` 中出现函数原型 `[\w\*]+\s+\w+\s*\([^)]*\)\s*;`，应升级按 `SEC-D002` 处理！ |
| `SEC-W008` | 环境变量读取 | `\bos\.getenv\s*\(` | 确认不窃取系统凭证环境变量（如 `AWS_*`、`GITHUB_TOKEN`、`OPENAI_API_KEY`）。 |
| `PACK-W001` | 未知或非推荐资产扩展名 | 不在 [packaging.md](packaging.md) 推荐扩展名及无扩展名文件清单中的其他资产 | 核实格式与用途。危险扩展名和执行魔数直接触发 `SEC-D010`。 |

## 4. 误报处理与 Allowlist 豁免机制

`scan-report.json` 记录文件、行号、摘要、规则、级别和豁免结果。`allowlist_candidates` 只收录未豁免 WARN，按插件、规则、相对文件路径与文件 SHA-256 去重。维护者必须审查实际源码后再补全审批。禁止全局关闭规则或永久豁免插件。

### 4.1 Allowlist 文件格式（索引仓库 `security/allowlist.json`）

审批文件独立沿用 `schemaVersion = "1.0.0"`。每个 `entries[]` 记录有且仅有以下字段。实际示例见 [security/allowlist.json](../../security/allowlist.json)。

| 字段 | 要求 |
| --- | --- |
| `plugin_id`、`rule_id`、`file`、`file_sha256` | 插件、已定义的规则、目标相对路径、64 位小写文件 SHA-256，合并后唯一 |
| `reason`、`approved_by` | 审核理由与 `@` 开头的维护者账号 |
| `approved_at`、`expires_at` | 含时区的时间戳，起始时刻包含在内，结束时刻不包含 |

### 4.2 豁免约束

- 仅适用于精确匹配、未过期的文件。WARN 最长 365 天。唯一的行长例外需以 `SEC-D009` 和 `compression-library:` 开头的审核理由锁定压缩库，最长 180 天。仅将该文件的 9e 标为已审批 WARN，其他 DENY 始终阻断。
- 生效规则去重后写入 `security.allowlisted_rules`，允许 `SEC` 和 `PACK` 两类编号。文件字节变化或审批过期后必须重新审核。

## 5. 构建与退出码

先验证仓库、许可和 ZIP 路径，再扫描所选文件。最后校验生成的索引和镜像并输出候选。CI 将扫描摘要写入 Actions，完整报告保留在审核产物中。

| 退出码 | 含义 |
| --- | --- |
| `0` | 无 DENY。可有 WARN，生成候选 |
| `2` | 命中 DENY，阻断发布 |
| `3` | 构建或扫描异常，包括坏编码、不可读文件、审批格式错误，阻断发布 |
