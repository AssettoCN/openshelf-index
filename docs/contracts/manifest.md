# OpenShelf 本地安装清单契约规范（`manifest.json`）

- **Schema**：[`manifest.schema.json`](./manifest.schema.json)（JSON Schema Draft 2020-12）
- **可校验示例**：[`examples/manifest.example.json`](./examples/manifest.example.json)
- **契约版本** `2.0.0`。只在校验版本、路径和文件摘要后使用清单进行升级或删除。
- **适用阶段**：M3（游戏内 Lua 商店安装、版本对比、增量更新、完整性检测与干净卸载）

---

## 1. 存放位置决策

### 1.1 规范路径

每个经由 OpenShelf 安装的 Lua 应用，其本地安装清单固定存放在：

```text
<AC_ROOT>/apps/lua/<app_id>/.openshelf/manifest.json
```

> **注意区分**：
> - `apps/lua/<app_id>/manifest.ini`：CSP 与 Content Manager 原生读取的 INI 应用清单（上游插件自带，用于声明窗口、脚本入口和 `[ABOUT] VERSION`）。
> - `apps/lua/<app_id>/.openshelf/manifest.json`：OpenShelf 独占生成的安装记录与文件清单，**严禁出现在打包后的 ZIP 内**（详见 [`packaging.md`](./packaging.md)）。

### 1.2 选型理由（对比集中目录方案）

| 维度 | 应用内目录 `apps/lua/<app_id>/.openshelf/manifest.json`（采纳） | 集中目录 `apps/lua/openshelf/data/manifests/`（弃用） |
|---|---|---|
| 生命周期一致性 | 玩家通过资源管理器、CM 或 `ac.uninstallApp()` 删除应用时，清单随目录自然移除，无「幽灵已装记录」 | 玩家手动删 App 后集中目录残留脏清单，必须额外做双向对账 |
| 商店重装/自更新 | 重装或升级 `apps/lua/openshelf/` 不丢失其他已装插件的清单 | 升级商店时若误删自身目录，所有插件清单全部丢失 |
| M0 权限验证 | M0 已实测第三方 Lua App 可直接写入 `apps/lua/` 下子目录（`io.save(..., true)`） | 同等可写，但耦合商店自身目录 |
| CSP 运行时影响 | M0 与 `AppShelf` 均证实 CSP 仅加载 `manifest.ini` 与 `<app_id>.lua`，忽略 `.openshelf/` 子目录 | 无影响 |

> **OpenShelf 自身用户设置与索引缓存**（全局级、非单插件级）则存放在 CSP 官方 `ac.storage` / `ac.FolderID.ScriptConfig`（`Documents/Assetto Corsa/cfg/extension/state/lua/apps/openshelf/`），与单插件安装清单职责分离。

---

## 2. 字段语义与校验规则

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schemaVersion` | `string` | 是 | 固定为 `2.0.0`。 |
| `plugin_id` | `string` | 是 | 对应 `index.json` 的 `plugin_id`。 |
| `app_id` | `string` | 是 | 对应目录名 `apps/lua/<app_id>`，读入时必须校验与当前所在目录名一致。 |
| `type` | `string` | 是 | 与索引共享 `lua_app`、`ppfilter`、`car`、`track`、`misc`。一期仅管理 Lua 应用。 |
| `version` | `string` | 是 | 当前已安装版本号，与该目录 `manifest.ini` `[ABOUT] VERSION` 一致。 |
| `source` | `object` | 是 | 来源溯源对象：`index_url`、`canonical_url`、`download_url`（实际命中镜像）、`mirror_id`、`repo_url`、`upstream_tag`、`author`、`license`。 |
| `installed_at` | `string` | 是 | 首次安装 UTC 时间（RFC 3339）；后续升级保留原 `installed_at` 不变。 |
| `updated_at` | `string` | 是 | 最近一次安装或升级的 UTC 时间（RFC 3339）。 |
| `installer_version` | `string` | 是 | 写入该清单的 OpenShelf 客户端版本号。 |
| `install_target` | `string` | 是 | 与索引一致，Lua 应用必须等于 `apps/lua/<app_id>`。 |
| `upstream` | `object` | 是 | 保存上游的 `commit_sha`（40 位小写十六进制）。 |
| `download` | `object` | 是 | 原样保存索引中的 `mode`、`url`、`extract_subpath`、`hash_type`、`sha256` 和可选 `size`。 |
| `hash` | `object` | 是 | `algorithm` 固定为 `sha256`，另含 `archive_sha256` 和 `files_digest_sha256`，两者都是 64 位小写十六进制。 |
| `files` | `FileEntry[]` | 是 | 该包实际写入到 `apps/lua/<app_id>/` 下的所有受管文件列表（不含 `.openshelf/manifest.json` 自身）。 |
| `untracked_policy` | `string` | 否 | 默认 `"keep"`。控制清单卸载时对插件运行时自动生成的用户配置文件的处理策略。 |
| `extensions` | `object` | 否 | 预留扩展槽。 |

`source.download_url` 记录实际命中的下载地址，`source.canonical_url` 必须等于 `download.url`。`mirror_id` 和 `upstream_tag` 可选。仅显式启用调试的本机代理可在实际下载地址使用 HTTP。

- `hash.archive_sha256` 是本次收到的 ZIP 字节摘要。`release_zip` 必须核对 `download.size`，且 `download.hash_type` 为 `whole_sha256`，`download.sha256` 等于该摘要。
- `hash.files_digest_sha256` 是所有受管文件的规范化摘要。`archive_zip` 的 `download.hash_type` 为 `content_sha256`，`download.sha256` 必须等于该摘要。相同提交重新压缩后，整包摘要可能变化。
- [示例清单](examples/manifest.example.json) 取自本仓 E2E ZIP，包含三个实际文件和两种摘要。旧版清单缺失必要信息时，重新校验原包并生成新清单，禁止根据不完整的记录删除文件。

### 2.1 `files[]` 单条结构与路径规范

路径总长不超过 200 字符，拒绝路径重复、大小写或 Unicode NFC 冲突、设备名和链接。每条记录包含三个字段。
- `path`：相对于 `apps/lua/<app_id>/` 的 POSIX 路径（统一使用 `/` 分隔符，无前导 `/`、无 `..`、不得以 `.openshelf/` 开头），例如 `"manifest.ini"`、`"comfy_map.lua"`、`"assets/icon.png"`。
- `sha256`：该文件解压后内容的 64 位小写十六进制 SHA-256（可通过 CSP 原生 `ac.checksumSHA256(content)` 同步计算，见 `ac_apps/lib.lua:3290`）。
- `size`：文件精确字节数（`#content`）。

### 2.2 `files_digest_sha256` 计算规范

为便于快速校验 `files[]` 列表整体是否被外部篡改或损坏，定义确定性摘要算法：

1. 将 `files[]` 按 `path` 的 UTF-8 字节序升序排列；
2. 逐条拼接 `<path>\t<sha256>\n`（UTF-8 编码、LF 换行、小写十六进制 `sha256`）；
3. 对拼接结果计算 SHA-256 并输出 64 位小写十六进制字符串。

---

## 3. 核心生命周期流程（M3 实现规范）

### 3.1 本地已装状态识别与版本对比

客户端扫描 `apps/lua/` 下每个目录 `<dir>` 时，按以下优先级判定状态：

1. **托管安装（Managed）**：存在 `apps/lua/<dir>/.openshelf/manifest.json` 且 JSON 合法，同时存在 `apps/lua/<dir>/manifest.ini`。
   - 版本号读取顺序：优先取 `manifest.json` 的 `version`，并与 `manifest.ini` `[ABOUT] VERSION` 交叉核对；若两者不一致（例如玩家在 CM 中手动覆盖了新版），在 UI 标记「已外部修改」并以 `manifest.ini` 版本展示。
   - 更新判定：`string.versionCompare(indexEntry.version, localVersion) > 0`。
2. **外部手动安装（Unmanaged / External）**：不存在 `.openshelf/manifest.json`，但存在 `apps/lua/<dir>/manifest.ini` 且 `<dir>`（大小写不敏感）匹配某条 `index.json` 的 `app_id`。
   - UI 展示为「已安装（非 OpenShelf 管理）」，允许玩家选择「覆盖并纳管安装」（安装完成后生成 `.openshelf/manifest.json`）。
3. **未安装（Not Installed）**：目录或 `manifest.ini` 不存在。

### 3.2 首次安装与增量更新（原子提交 + 清理废弃旧文件）

依据 M0 实测可用的 API（`io.scanZip`、`io.loadFromZip`、`io.createFileDir`、`io.save(..., true)`、`io.deleteFile`、`io.deleteDir`、`ac.checksumSHA256`、`ac.noticeNewApp`）与 CSP `AppShelf` 实践：

1. **下载与校验**：通过镜像链下载 ZIP 至内存。对 `release_zip` 校验整包 SHA-256，并核对必填的 `size` 字节数。对 `archive_zip` 核对唯一的 `<repo>-<commit_sha>/` 顶层目录，再对 `extract_subpath` 选中的文件按 §2.2 计算内容摘要。两种直链均在写盘前检查所选目录中的 `manifest.ini` 版本。
2. **选择安装文件**：直链从 `extract_subpath` 指定目录中取文件，保留其相对结构。所选目录须包含 `manifest.ini` 和 `<app_id>.lua`，并排除不安全路径和 `.openshelf/`。
3. **读取旧清单（仅升级时）**：若已存在旧 `.openshelf/manifest.json`，记录 `oldFilesMap[path] = sha256` 与原始 `installed_at`。
4. **暂停文件监听（防御半成品重载）**：`pcall(ac.pauseFilesWatching, true)`（务必在 `finally`/收尾逻辑中恢复为 `false`）。
5. **增量写入文件**：
   - 遍历所选目录内除 `manifest.ini` 外的所有文件，以所选目录为基准计算 `relPath`；
   - 计算新内容 `newSha = ac.checksumSHA256(content)`；
   - **增量跳过优化**：若为升级且 `oldFilesMap[relPath] == newSha` 且磁盘文件存在且大小一致（或可选复核磁盘 SHA-256），可跳过重复写盘；否则 `io.createFileDir(dest)` + `io.save(dest, content, true)`；
   - 记录 `{ path = relPath, sha256 = newSha, size = #content }` 到 `newFiles[]`。
6. **清理旧版本废弃文件（仅升级时）**：
   - 找出存在于 `oldFilesMap` 但不在 `newFiles` 中的路径 `obsoletePath`；
   - 安全检查：先核对磁盘文件是否存在，仅删除受管旧文件（`io.deleteFile`），不触碰用户自行创建的未追踪文件（如插件生成的 `settings.ini`、日志、导出数据）；
   - 自底向上清理因删除旧文件产生的空子目录（`io.deleteDir`）。
7. **最后写入 `manifest.ini`（原子提交点）**：
   - 与 CSP 官方 `AppShelf/BackgroundInstall.lua` 一致，将 `manifest.ini` 放在所有业务文件之后通过 `io.save(..., true)` 写入，确保中途失败时旧版本标识不会提前更新。
8. **写入 `.openshelf/manifest.json`**：
   - 将 `manifest.ini` 的记录也放入 `newFiles[]`，排序并计算 `files_digest_sha256`，通过 `io.save(manifestPath, JSON.stringify(manifest), true)` 原子落盘。
9. **恢复文件监听并热加载**：
   - `pcall(ac.pauseFilesWatching, false)`；
   - 调用 `ac.noticeNewApp(app_id)`（M0 实测确认新装 App 当场加载并运行；升级已运行 App 时由 CSP 文件监控触发或提示重载）。

### 3.3 基于文件清单的干净卸载

OpenShelf 提供清晰的两级卸载语义，均完全基于 M0 实测 API：

#### 模式 A：标准干净卸载（优先使用 `ac.uninstallApp` + 清单兜底）

1. 仅当 `untracked_policy` 为 `remove_on_full_uninstall` 且玩家明确选择「彻底卸载（含目录）」：
   - 优先调用 `ac.uninstallApp(app_id)`（M0 `e2` 实测通过：返回 `true`、卸载运行中脚本并将目录移入 Windows 回收站，避免运行中文件锁风险）。
   - 延迟 `0.6s` 后检查 `io.dirExists(appDir)`；若仍残留，回退至模式 B 逐文件清理。
2. 若玩家勾选「保留我的本地配置/导出数据」，或 `ac.uninstallApp(app_id)` 返回 `false`：执行**模式 B（清单精确卸载）**。

#### 模式 B：基于 `manifest.json` 的精确文件卸载

1. 读取并校验 `apps/lua/<app_id>/.openshelf/manifest.json`；
2. 对 `files[]` 中每一条 `entry`：
   - 再次校验 `entry.path` 满足安全正则（无 `..`、非绝对路径、不越出 `apps/lua/<app_id>/`）；
   - 先删除 `manifest.ini`（阻止 CSP 再次加载），再逐一 `io.deleteFile(appDir .. '/' .. entry.path)`；
3. 删除 `apps/lua/<app_id>/.openshelf/manifest.json`，调用 `io.deleteDir(appDir .. '/.openshelf')`；
4. 收集涉及的所有子目录，按路径深度**从深到浅**依次调用 `io.deleteDir()`（CSP 的 `io.deleteDir` 仅删除空目录，天然保护含未追踪用户文件的目录！）；
5. 若 `apps/lua/<app_id>` 最终为空，调用 `io.deleteDir(appDir)` 完成彻底清理；若因保留用户配置而不为空，向用户提示保留的目录路径并提供「在资源管理器打开」（`os.showInExplorer`）。

---

## 4. 损坏恢复与边界处理

- **清单缺失但目录存在**：视为「非 OpenShelf 管理」状态，不执行清单删除；彻底卸载时需用户二次确认后走 `ac.uninstallApp(app_id)`。
- **清单 JSON 损坏**：备份损坏文件为 `.openshelf/manifest.json.corrupt`，降级视为「非托管状态」，允许用户点击「修复/重新安装」重建合法清单。
- **写盘失败（权限/占用）**：由于 `manifest.ini` 与 `.openshelf/manifest.json` 在最后两步才更新，任意前置文件 `io.save` 返回 `false` 时立即中止并报错提示，不把损坏状态写进清单。
