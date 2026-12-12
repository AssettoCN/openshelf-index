# OpenShelf 商店本体自更新契约（`self-update.md`）

**契约版本 2.0.0**

本体保留标识 `openshelf`，不能出现在 `plugins[]` 中。更新使用 [index.schema.json](index.schema.json) 的 `$meta.selfUpdate`，与普通插件下载分开处理。

## 1. 发布信息

| 字段 | 必填 | 含义 |
| --- | --- | --- |
| `version` | 是 | OpenShelf 客户端 SemVer |
| `release_url` | 是 | `AssettoCN/openshelf` 最新正式 Release 的 HTTPS ZIP 直链，或仅供引导的 `https://github.com/AssettoCN/openshelf/releases/latest` 页面 |
| `sha256` | 是 | 本体 ZIP 原始字节的 SHA-256，64 位小写十六进制 |
| `changelog_zh` | 是 | 中文更新说明 |
| `critical` | 否 | 默认 `false`。需要醒目提示时设为 `true`，用户仍需确认 |
| `min_csp_build` | 否 | 该更新要求的最低 CSP build |

生成器保留仓库 `index.json` 中已审核的本体信息。发布新客户端时，维护者将最新正式 Release 的版本、具体 ZIP 资产 URL、实测整包摘要和说明一起更新并提交审核。不得根据版本号推测资产是否存在。

冻结 v2 时尚无本体 Release。当前 `0.2.0` 的摘要取自[站点 ZIP](../downloads/openshelf-0.2.0.zip)，低于 v2 客户端门槛。`releases/latest` 是发布入口，禁止将 HTML 页面当 ZIP 下载，当前记录不启用自动更新。

## 2. 更新检测

1. 检查索引版本及必填字段。缺失或损坏时丢弃候选，保留本地状态。
2. 将远程 `version` 与本地 `apps/lua/openshelf/manifest.ini` 中 `[ABOUT] VERSION` 比较。只提示更高版本，不自动降级。版本低于 `minClientVersion` 或只有页面地址时，禁止自动安装。
3. 若 `min_csp_build` 高于当前 build，提示先更新 CSP。`critical` 或本机版本过低时突出显示中文说明。更新必须由用户确认，避免中断驾驶。

## 3. 下载、校验和替换

1. 按[镜像契约](mirrors.md)下载具体 Release 资产，限制为 100 MiB，核对 `selfUpdate.sha256`。校验失败即丢弃并换源。
2. 在内存中按[伴随包布局](packaging.md)预检。仅允许 `apps/lua/openshelf/`，必含 `openshelf.lua` 和 `manifest.ini`，INI 版本必须匹配。拒绝预置 `.openshelf/` 和不安全路径。
3. 读取此前受管文件清单，备份待替换的旧文件，尝试暂停文件监听。先写资源与模块，再写主入口，最后写 `manifest.ini`。仅清理旧清单中记录且已废弃的文件。保留 `ac.storage` 与 `ScriptConfig` 的用户设置和缓存。
4. 保存本体的安装版本和文件摘要，所有退出路径均恢复文件监听。缺少普通插件清单所需的提交信息时禁止伪造插件清单。成功后触发下节重载流程。

## 4. `ac.restartApp()` 重载与 M0 未测项兜底策略

### 4.1 依据 M0 实测状态的约束

- M0（客户端 `poc/FINDINGS.md`）已证实 `ac.restartApp` 在 CSP `0.3.1`（build `4302`）中存在且 `type(ac.restartApp) == 'function'`（`ac_apps/lib.lua:16244`）；
- **但 M0 实测时 `e3`（点击按钮触发 `ac.restartApp()`）未执行实测**，属于已登记的待验证项！

### 4.2 强制实现的重载兜底逻辑（M3）

因此 M3 必须同时实现正常路径与兜底路径：

1. **调用前写标记**：通过 `ac.store('.openshelf.self_update_pending', remote.version)` 与 `ac.store('.openshelf.self_update_ts', os.time())` 写入会话内临时标记。
2. **调用重载**：延迟 `0.1s`（让 UI 帧与磁盘写入完成）后调用 `local ok, err = pcall(ac.restartApp)`。
3. **重载成功判定**：脚本重新初始化时，读取 `ac.load('.openshelf.self_update_pending')` 且当前 `manifest.ini` 版本等于该值 → 清除标记，弹出 `ui.toast`：「OpenShelf 已更新至 vX.Y.Z」。
4. **重载失败/超时兜底**：
   - 若 `pcall(ac.restartApp)` 返回 `false`，**或**调用后 `2.0s` 内当前脚本实例仍存活（`setTimeout(..., 2.0)` 仍被触发），则提示手动重载；
   - 立即在商店顶部展示绿色/黄色提示条：「**新版 vX.Y.Z 文件已写入完成，请关闭并重新打开 OpenShelf 窗口（或在下次进游戏时生效）**」，不反复循环调用 `ac.restartApp()`。

使用 `LAZY = FULL` 时可引导用户关闭再重开窗口。实际重载效果仍需实机验证。

## 5. 失败场景与回滚策略

| 故障发生阶段 | 磁盘状态 | 客户端处理策略 |
|---|---|---|
| 下载失败 / SHA-256 不匹配 | 零写盘，原版 100% 完整 | 自动切换镜像；全失败时提示网络错误与重试按钮 |
| ZIP 预检失败（越界 / 缺 `manifest.ini` / 版本不符） | 零写盘，原版 100% 完整 | 拒绝更新并记录 `ac.warn`，提示包元数据异常 |
| 写盘中途失败（如 UAC / 权限不足 / 杀软拦截） | `manifest.ini` 尚未更新，但部分 `.lua` 可能已覆盖 | 恢复 `ac.pauseFilesWatching(false)`；若失败发生在写入第一个文件之后，优先尝试用内存缓存的原版关键文件尽力回写还原；同时提示玩家可点击「手动下载 ZIP」覆盖修复 |
| 新版启动即崩溃（极端 bug） | 新版文件已落盘 | 引导页与 README 始终提供历史稳定版 ZIP 与 `acmanager://install` 降级链接 |

---

## 6. 待实机验证项（M3 补测）

1. **[待验证-SU01]** 在 CSP `0.3.1`（build `4302`）中实测 `ac.restartApp()`（补完 M0 `e3`）：确认修改磁盘上的 `openshelf.lua` 后调用 `ac.restartApp()` 是否能立即载入新代码并保留 `ac.store` 标记。
2. **[待验证-SU02]** 实测 `ac.pauseFilesWatching(true/false)` 对第三方 `apps/lua/` 目录的写盘保护效果，确认写入 `openshelf.lua` 过程中不会触发 CSP 提前半重载。
3. **[待验证-SU03]** 实测 `LAZY = FULL` 下关闭再重开窗口是否能 100% 重载已替换的新版脚本作为 `ac.restartApp()` 兜底。
