# OpenShelf 一键装入 Content Manager 协议规范（`acmanager://`）

- **契约版本**：`2.0.0`
- **适用场景**。安装 OpenShelf 本体或单个插件的伴随 ZIP。每个安装链接只含一个 `url`，分别提供拖拽和手动解压入口。
- **源码核查来源**：[gro-ove/actools](https://github.com/gro-ove/actools)（Content Manager 官方开源仓库，以下行号来自原客户端契约核查时的 `master` 分支）：
  - `AcManager/Tools/ArgumentsHandler.Commands.cs`（第 41–78 行、第 214–225 行）
  - `AcManager.Tools/Helpers/CustomUriRequest.cs`（第 28–47 行）
  - `AcManager.Tools/Helpers/CustomUriSchemeHelper.cs`（第 10–44 行）
  - `AcManager.Tools/ContentInstallation/ContentScanner.cs`（第 507–535 行）

---

## 1. 已核查的 Content Manager `acmanager://` 协议格式

### 1.1 规范 URI 格式（推荐）

根据 `CustomUriRequest.Parse()` 与 `ArgumentsHandler.Commands.cs` 的 `case "install":` 实现，Content Manager 原生支持的一键安装 URI 格式为：

```text
acmanager://install?url=<percent-encoded HTTPS ZIP URL>
```

#### 源码核实要点

1. **URI 解析规则**（`CustomUriRequest.cs:35`）：
   - 剥离 `acmanager:` 后匹配正则 `^/((?:/[\w\.-]+)+)/?([?&][^#]*)?(?:#(.*))?`；
   - `Path` 转为小写（即 `"install"`）；
   - `Params` 使用 .NET `HttpUtility.ParseQueryString(...)` 解析标准查询参数。
2. **安装命令分发**（`ArgumentsHandler.Commands.cs:214-225`）：
   ```csharp
   case "install":
       var urls = custom.Params.GetValues(@"url") ?? new string[0];
       ...
       return (await urls.Select(
               x => ContentInstallationManager.Instance.InstallAsync(x, new ContentInstallationParams(true) {
                   CarId = custom.Params.Get(@"car")
               })).WhenAll()).Any() ? ArgumentHandleResult.Successful : ArgumentHandleResult.Failed;
   ```
   - 支持单次传入一个或多个 `url=` 参数；
   - 交给 `ContentInstallationManager.Instance.InstallAsync(...)` 下载、扫描并弹出 CM 顶部下载/安装队列。
3. **Windows 协议注册机制**（`CustomUriSchemeHelper.cs:11-44`）：
   - CM 在 `HKCU\Software\Classes\acmanager` 注册自定义 URL 协议（`URL Protocol = ""`），命令为 `"<ContentManager.exe>" "%1"`。

### 1.2 禁止使用或不适用格式说明

| 格式 | 状态 | 说明 |
|---|---|---|
| `acmanager://install?url=<encoded_url>` | **推荐采用** | CM 当前主路径支持格式（`ArgumentsHandler.Commands.cs:214`）。 |
| `acmanager:install/<url>`（无 `//`） | **禁止使用** | 源码标注 `[Obsolete]`（`ProcessUriRequestObsolete`），兼容性差且参数解析受限。 |
| `https://acstuff.club/s/...` / `acstuff.ru/s/...` | **不适用** | 仅 x4fab 官方域名短链服务，无法直接托管外部 GitHub Release 链接。 |

---

## 2. 构造本体和单插件安装链接

`acmanager://install?url=<plugin_zip>` 的 `<plugin_zip>` 是一次百分号编码后的完整 HTTPS 直链。本体取 `app_id = openshelf`，插件取索引中原样的 `app_id`。

1. 只选择符合 [packaging v2](packaging.md) 的单应用包，根布局为 `apps/lua/<app_id>/`。包内需有 `manifest.ini`、`<app_id>.lua` 和许可证。先核对包的实际内容与摘要。多应用源码 ZIP、平铺或多层外包装的上游 ZIP 不能直接用于 CM。若没有合规伴随包，则仅提供商店内安装。
2. URL 必须直接返回 ZIP，可经过 HTTPS 重定向。禁止登录页、中间 HTML 页面和 Release 详情页。镜像链接先按[镜像规则](mirrors.md)完成拼接。
3. 按 RFC 3986 将内层 URL 转为 UTF-8 字节，只保留 `A-Z a-z 0-9 - . _ ~`，其余字节转为大写 `%HH`。空格为 `%20`，加号为 `%2B`，已有的百分号为 `%25`。外层协议和 `?url=` 不编码。解码一次应恢复完整原址及原有查询串。
4. 引导页同时显示应用名、版本、来源、ZIP 的整包 SHA-256 和手动下载按钮。CM 不能使用 OpenShelf 的子目录选择与 `content_sha256` 校验。伴随包另算整包摘要。CM 安装完成后应用按[外部安装](manifest.md)识别。

以下为链接编码示例，域名仅用于说明。

```text
https://downloads.example.invalid/fixture_hud-1.2.3.zip?region=cn&v=1
acmanager://install?url=https%3A%2F%2Fdownloads.example.invalid%2Ffixture_hud-1.2.3.zip%3Fregion%3Dcn%26v%3D1

https://downloads.example.invalid/openshelf-0.2.0.zip
acmanager://install?url=https%3A%2F%2Fdownloads.example.invalid%2Fopenshelf-0.2.0.zip
```

GitHub README 可能过滤自定义协议。可链接到静态引导页，由玩家点击该页上的 `acmanager://` 按钮。

## 3. 手动 ZIP 兜底安装方案

先从发布页下载同一份伴随 ZIP，验证 SHA-256 和文件布局。下列步骤也适用于 OpenShelf 本体。

### A. 拖拽 ZIP 到 Content Manager

将 ZIP 拖到 CM 主窗口，打开右上角下载/安装列表。确认只显示目标 Lua 应用并核对名称与版本，然后点击 **Install**。

### B. 手动解压到 AC 根目录

将 ZIP 解压至 `assettocorsa/`。核对 `apps/lua/<app_id>/manifest.ini` 与 `apps/lua/<app_id>/<app_id>.lua`，避免多套一层目录。在游戏的 **All Apps** 中开启目标应用。已有安装时先备份用户数据。

## 4. 常见问题排查指引（给引导页使用）

- **点击 `acmanager://` 无反应或浏览器报错**：打开 Content Manager → `Settings` → `Content Manager` → `General` → 检查并开启 **`acmanager://` URLs / Register protocol**（必要时以管理员权限点击一次修复注册表）。
- **CM 右上角提示下载失败 / 超时**：通常是 GitHub 直连受限，改点「一键安装（国内镜像）」或改用浏览器下载 ZIP 后拖拽进 CM。
- **Linux / Steam Deck（Proton/Wine）**：需提前配置 `x-scheme-handler/acmanager` 桌面 MIME 关联，否则直接使用兜底方案 B 解压至 `assettocorsa/` 目录。

---

## 5. 待实机验证项（M3 / 发布前必测）

尽管已从 `gro-ove/actools` 源码完整核实协议解析与 `LuaAppContentEntry` 扫描逻辑，但仍需在真实 Windows + 现行 CM 版本上完成以下实机验证（同步登记于 [`overview.md`](./overview.md)）：

1. **[待验证-CM01]** 实机点击 `acmanager://install?url=<github_release_zip>`（含 GitHub 302 跳转至 `objects.githubusercontent.com`）能否在当前最新版 CM 中无弹窗报错直接下载并识别为 `Lua app "OpenShelf"`。
2. **[待验证-CM02]** 实机点击 `acmanager://install?url=<domestic_mirror_zip>` 时，所选国内代理返回头（`Content-Type` / `Content-Disposition`）能否被 CM 正确识别为 `.zip` 归档（部分反代若丢失 `.zip` 后缀或返回 `application/octet-stream` 时 CM 是否仍能按文件头识别）。
3. **[待验证-CM03]** 已安装旧版 `apps/lua/openshelf/` 时，再次通过 `acmanager://install` 安装新版 ZIP，CM 是否展示 *"Update for the Lua app 'OpenShelf'"* 并保留或覆盖目录（确认是否影响 `ac.storage` 中的用户设置——因 `ac.storage` 存于 `Documents/Assetto Corsa/cfg/extension/state/`，理论上不受影响，需实机确认）。

4. **[待验证-CM04]** 用单插件伴随 ZIP 复核协议安装、拖拽和解压路径，确认仅目标应用发生变化。
