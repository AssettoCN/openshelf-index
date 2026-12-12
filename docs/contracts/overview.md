# OpenShelf 技术契约总览

**契约版本 2.0.0**。`AssettoCN/openshelf-index` 的 `docs/contracts/` 是统一契约的唯一来源。索引构建、客户端和发布页共同遵循本目录。修改 Schema 时同步更新示例与验证用例，在仓库根目录运行 `python scripts/validate_contracts.py`。

下文沿用客户端的阶段名称。M0 为 CSP 实机验证记录，M2 为索引构建，M3 为游戏内客户端。实测依据见 `AssettoCN/openshelf` 的 `poc/`。

---

## 1. 架构定位与一期范围

OpenShelf 是面向 *Assetto Corsa*（CSP）的**零服务器成本、开源合规、游戏内一键安装**应用商店：

- **一期范围（严格限定）**：仅支持 **CSP Lua 应用（`apps/lua/<app_id>/`）**。
- **零服务器分发**：GitHub 固定提交源码 ZIP 或具体 Release 资产 + 静态 `index.json` + 在线可热更 `mirrors.json` 多镜像回退；**客户端严禁直连 `api.github.com`**。
- **不纳入一期**：PPFilter（`system/cfg/ppfilters/`）、Python App、车辆/赛道 Mod、商业/闭源插件。契约中已为二期保留显式扩展位（见第 6 节）。

---

## 2. 交付物导航（共 8 份核心契约）

| # | 主题 | 规范文档 | JSON Schema | 可校验样例 | 主要消费方 |
|---|---|---|---|---|---|
| 1 | 插件索引格式 | [`index.md`](./index.md) | [`index.schema.json`](./index.schema.json) | [`examples/index.example.json`](./examples/index.example.json) | M2 产出 / M3 解析 |
| 2 | 本地安装清单 | [`manifest.md`](./manifest.md) | [`manifest.schema.json`](./manifest.schema.json) | [`examples/manifest.example.json`](./examples/manifest.example.json) | M3 读写与卸载 |
| 3 | 镜像源与回退策略 | [`mirrors.md`](./mirrors.md) | [`mirrors.schema.json`](./mirrors.schema.json) | [`examples/mirrors.example.json`](./examples/mirrors.example.json) | M2 维护 / M3 下载 |
| 4 | 静态安全扫描规则 | [`security-scan.md`](./security-scan.md) | *(allowlist 格式见文内)* | *(见文内示例)* | M2 CI 门禁 |
| 5 | 直链与单插件伴随包 | [`packaging.md`](./packaging.md) | — | — | 发布者 / M3 预检 |
| 6 | CM 一键安装协议 | [`acmanager-protocol.md`](./acmanager-protocol.md) | — | — | 官网/引导页 & 发布 |
| 7 | 商店本体自更新 | [`self-update.md`](./self-update.md) | *(复用 `index.schema.json` `$meta.selfUpdate`)* | *(见 `index.example.json`)* | M2 发布 / M3 升级 |
| 8 | 契约总览与未决项 | [`overview.md`](./overview.md)（本文） | — | — | 全局对齐 |

---

## 3. 与 M0 实测结论的硬约束

### 3.1 CSP 最低版本基线

- **一期强制基线**：`compatibility.min_csp_version = "0.3.1"`、`compatibility.min_csp_build = 4302`（LuaJIT `2.1.1791809196`）。
- 原因：M0 实测仅在 CSP `0.3.1`（build `4302`）上完成 7/7 核心链路验证；更老版本 CSP（如 `0.2.x`）的 `ac.noticeNewApp` / `ac.uninstallApp` / `io.recycle` 行为与写盘权限边界未经实测，一期不承诺兼容。若后续补测通过更老版本，可通过次版本契约下调基线。

### 3.2 API 依赖边界对照表

M3 客户端**只允许强依赖下表中「M0 已实测 PASS」或「SDK 已核查且有兜底」的 API**，禁止调用 `__util.native` 等 CSP 私有接口：

| 能力 | API | 状态 | 契约中的使用方式 |
|---|---|---|---|
| 版本与权限探测 | `ac.getPatchVersion()`、`ac.getPatchVersionCode()`、`io.available()`、`ac.getFolder(ac.FolderID.ACAppsLua)` | **M0 PASS** | 启动环境检查、`min_csp_build` 门槛校验 |
| 原子文件读写 | `io.save(path, data, true)`、`io.load`、`io.fileExists`、`io.dirExists`、`io.fileSize`、`io.createDir`、`io.createFileDir` | **M0 PASS** | 插件落盘、`manifest.json` 读写、缓存写入 |
| 目录扫描与清理 | `io.scanDir`、`io.deleteFile`、`io.deleteDir`、`io.recycle`、`ac.INIConfig.load` | **M0 PASS** | 已装应用扫描、增量更新删废弃文件、清单精确卸载 |
| ZIP 检查与读取 | `io.scanZip`（path/bytes 双模式）、`io.loadFromZip`（path/bytes 双模式）、`io.extractFromZipAsync` | **M0 PASS** | 预检 ZIP 路径边界、逐文件安全落盘（推荐 `scanZip + loadFromZip + io.save`） |
| HTTP 下载 | `web.timeouts(...)`、`web.get(url, headers, cb)` | **M0 PASS** | `index.json`、`mirrors.json`、ZIP 包下载与镜像回退 |
| 热加载新 App | `ac.noticeNewApp(appID)`、`ac.isLuaAppRunning`、`ac.getAppWindows` | **M0 PASS** | 安装后免重启游戏当场加载运行 |
| 运行中卸载 | `ac.uninstallApp(appID)` | **M0 PASS** | 标准彻底卸载（失败回退清单逐文件删除） |
| 哈希校验与 JSON | `ac.checksumSHA256(data)`、`io.checksumSHA256(file, cb)`、`JSON.parse`、`JSON.stringify`、`string.versionCompare`、`ac.storage`、`ac.store`、`ac.setAppOpen` | **SDK 核查存在**（`ac_apps/lib.lua` / `AppShelf` 在用） | 校验包与文件 SHA-256、解析索引、版本比较；M3 集成测试首轮核验 |
| 文件监听暂停 | `ac.pauseFilesWatching(bool)` | **M0 仅确认 `type==function`，行为待测** | 写盘前 `pcall` 调用保护，不强假设必生效 |
| 商店自身重载 | `ac.restartApp()` | **M0 仅确认 `type==function`，`e3` 未实测** | 自更新末尾 `pcall` 触发，必须配 2s 超时提示兜底 + `LAZY = FULL` 重开窗口兜底 |

---

## 4. 契约版本策略与兼容性规范

所有 JSON 契约（`index.json`、`manifest.json`、`mirrors.json`）统一采用 **SemVer 2.0（`MAJOR.MINOR.PATCH`）** 管理 `schemaVersion`：

1. **主版本号（`MAJOR`）**：破坏性变更（删除/重命名必填字段、变更字段类型、改变安装目录语义）。主版本升级时必须同步提升 `index.json` 中的 `$meta.minClientVersion`。
2. **次版本号（`MINOR`）**：向后兼容的新增可选字段或放宽枚举值。老客户端**必须忽略不认识的可选字段**，对不认识的 `type` 条目静默跳过。
3. **修订号（`PATCH`）**：文档澄清、正则修复、注释补充，不影响既有合法数据。
4. **Schema `$id` 说明**：各 Schema 文件中的 `$id`（`https://openshelf.ac/schemas/v2/*.schema.json`）为逻辑唯一标识符，不要求在线可访问；M2 CI 始终以仓库本地 `docs/contracts/*.schema.json` 为校验基准。

---

## 5. 开源合规红线（强制）

OpenShelf 只做**开源社区合集索引与安全分发**，以下规则为不可妥协的红线（由 M2 CI 强门禁 + M3 详情页展示共同保障）：

1. **仅收明确开源协议**：`license` 字段强制命中 `index.schema.json` 的 OSI/FSF SPDX 白名单（如 `MIT`、`Apache-2.0`、`BSD-*`、`GPL-*`、`LGPL-*`、`MPL-2.0`、`ISC`、`Unlicense` 等）。无 LICENSE 文件、协议为 `NOASSERTION` 或含「禁止再分发」条款的仓库**一律拒收**。
2. **强制署名与溯源**：每条插件必须完整提供 `author`（原作者）、`repo_url`（上游开源仓库）、`upstream`（固定提交与上游链接），且客户端详情页必须可见展示。
3. **保留协议文本**。索引抓取并校验仓库许可证，原始直链不修改上游文件。单独分发的伴随 ZIP 必须随包保留许可声明，见[打包规范](packaging.md)。
4. **原作者撤下机制（Opt-out）**。维护者移除索引条目，将仓库加入 `security/opt-out.json`，后续构建不再抓取。

## 6. 二期扩展预留位

| 扩展点 | 一期约束 | 二期扩展方式 |
|---|---|---|
| `type` | 仅生成和安装 `lua_app` | Schema 已预留 `ppfilter`、`car`、`track`、`misc`，不支持的类型跳过 |
| `install_target` | `apps/lua/<app_id>` | 按类型限定安装范围，例如 PPFilter 的 `system/cfg/ppfilters/`。示例不授予写盘权限 |
| `extensions` | 可选对象 | 附加非核心元数据，如依赖、评分、多语言描述 |

## 7. 未决项与待验证清单（Master Open Items）

沿用客户端的实测清单与编号，已解决事项保留在表内供追溯。

| 编号 | 类别 | 待验证 / 未决事项 | 来源 | 责任阶段 | 影响与兜底方案 |
|---|---|---|---|---|---|
| `OPEN-01` | 运行时 API | `ac.restartApp()` 实机自重载行为（M0 `e3` 未点击测试） | M0 `FINDINGS.md` / `self-update.md` | M3 | 已有 2s 超时提示 + `LAZY = FULL` 关闭重开窗口兜底，不阻塞 M2/M3 |
| `OPEN-02` | 运行时 API | `ac.checksumSHA256(bytes)`（同步）与 `io.checksumSHA256(path, cb)`（异步）在 CSP `0.3.1` 下的返回值格式（是否固定为 64 位小写 hex）及大包（>10MB）耗时 | `API-NOTES.md` / `manifest.md` | M3 | 须统一 `string.lower()` 规范化；大包若同步卡顿则切异步落盘校验 |
| `OPEN-03` | 运行时 API | `ac.pauseFilesWatching(true/false)` 对第三方 `apps/lua/` 写盘是否实际生效（M0 仅测 `type == function`） | `API-NOTES.md` / `manifest.md` | M3 | 已用 `pcall` 包裹并叠加「`manifest.ini` 最后落盘」原子提交点，不单点依赖 |
| `OPEN-04` | 运行时 API | `io.extractFromZipAsync` 使用 `ac.FolderID.Root` + `{ filter, crucial }` 的行为（若 M3 选择异步解压而非 `scanZip+loadFromZip+io.save`） | `packaging.md` | M3 | 默认契约推荐 `scanZip + loadFromZip + io.save`（M0 已测通且与官方 `AppShelf` 一致），无需阻塞 |
| `OPEN-05` | 兼容性 | 更老版本 CSP（如 `0.2.x`）是否支持 `ac.noticeNewApp` / `ac.uninstallApp` 与 `apps/lua` 写盘 | M0 `FINDINGS.md` | 后续迭代 | 一期明确锁定基线 `0.3.1 (build 4302)`，不承诺更低版本 |
| `OPEN-06` | 权限环境 | 非 Program Files 安装路径、或非管理员/受限 UAC 权限启动 AC 时的 `apps/lua` 写盘表现 | M0 `FINDINGS.md` | M3 | 写盘前探测 `io.available()` 与探测写，失败时给出明确权限排查指引与手动 ZIP 下载入口 |
| `OPEN-07` | 国内镜像 | 生产环境可用的免费/公益 GitHub Release 镜像代理候选清单、WinHTTP 302 跳转与国内实机延迟/限速测试 | M0 `FINDINGS.md` / `mirrors.md` | M2 + M3 | 依赖 `mirrors.json` 在线热更新 + 玩家自定义前缀 + `direct` 直连兜底，上线后可随时热切 |
| `OPEN-08` | CM 协议 | `acmanager://install?url=<github_zip>` 与 `<mirror_zip>` 在最新版 Content Manager 实机端到端安装及覆盖升级测试 | `acmanager-protocol.md` | M3 / 发布前 | 已核查 `gro-ove/actools` 源码证实格式；同时必配「拖拽 ZIP 进 CM」与「手工解压至 AC 根目录」双兜底 |
| `OPEN-09` | 托管命名 | 已确定为 `AssettoCN/openshelf` 与 `AssettoCN/openshelf-index` | 全局 | M2 | 已解决，首次本体 Release 发布另见 [自更新](self-update.md) |
| `OPEN-10` | 性能边界 | `index.json` 插件数量增长到 200+ 条后，CSP `JSON.parse()` 解析与单帧渲染耗时及预览图按需懒加载策略 | `index.md` | M3 | 一期预计数十条以内无压力；`index.json` 保持单文件简洁字段，图片按需异步加载缓存 |
