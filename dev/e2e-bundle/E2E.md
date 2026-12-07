# OpenShelf M2 → M3 本地联调

种子为 **测试仪表（Fixture HUD）v1.2.3**，索引 ID `fixture_hud`，CSP 应用 ID `FixtureHUD`，MIT 许可证。需要 Python 3.12+、M3 OpenShelf v0.1.0，以及 Assetto Corsa 的 CSP 0.3.1（build 4302）或更新版本。

## 1. 启动本地服务

在运行游戏的电脑上，从 `openshelf-index` 仓库根目录执行，验收期间保持终端开启。

```powershell
python dev/e2e-bundle/serve.py
```

在第二个终端确认索引和 ZIP 可用。

```powershell
curl.exe -fsS http://127.0.0.1:8765/index.json
curl.exe -fsSI http://127.0.0.1:8765/fixture_hud-1.2.3.zip
```

默认索引包含一个插件，ZIP 应返回 `200 OK`、`Content-Type: application/zip` 和 `Content-Length: 1349`。如果端口占用，运行 `python dev/e2e-bundle/serve.py --port 8876 --prefix /e2e`，然后使用终端打印的索引地址和镜像前缀。服务只绑定 `127.0.0.1`。

## 2. 将 M3 指向本地服务

1. 确认 M3 的 `apps/lua/openshelf/` 已安装在 `<AC_ROOT>\apps\lua\openshelf\`，初次验收时 `<AC_ROOT>\apps\lua\FixtureHUD\` 应不存在。
2. 进入驾驶会话，从游戏内右侧 App 栏打开 **OpenShelf**。进入 **设置与镜像**，把 **自定义镜像前缀** 填成 **`http://127.0.0.1:8765/{encoded_url}`**，保留末尾的占位符。使用其他端口或路径时，粘贴服务打印的 `M3 custom mirror prefix`。
3. 勾选 **自定义前缀也应用于 index.json 索引拉取**、**仅使用自定义镜像** 和 **允许本机 HTTP 代理**。点击 **保存镜像设置**。
4. 点击 **测试当前镜像**，确认连通成功，终端出现索引请求的 `200`。回到 **发现商店**，点击 **刷新**，然后确认界面没有显示「离线缓存模式」。

这些设置由 `apps/lua/openshelf/openshelf.lua` 的 `ac.storage` 持久化，对应 `customMirrorPrefix`、`applyCustomToIndex`、`customMirrorOnly` 和 `allowLocalHttp`。M3 的 `lib/mirrors.lua` 用该前缀重写索引和下载地址，`serve.py` 将这些请求映射到已打包的文件。索引中的规范下载地址保持 HTTPS，以满足 `index.schema.json`。M3 的后台镜像更新可能先尝试内置的 `mirrors.json` 源，索引和种子 ZIP 仍由本地服务提供。

## 3. 游戏内验收

| 步骤 | 预期结果 |
| --- | --- |
| **浏览** | 「发现商店」看到「测试仪表」，也可搜索 `Fixture HUD`。打开详情，确认版本 `1.2.3`、许可证 `MIT`。测试条目使用占位预览图，可忽略预览请求的 `404`。 |
| **安装** | 点击 **一键安装 v1.2.3**。服务终端出现种子 ZIP 的 `200`，客户端完成大小和 SHA-256 校验、写入安装清单，并提示安装成功。 |
| **当场加载** | 在同一驾驶会话观察 `Fixture HUD` 窗口是否自动出现，窗口正文为 `https://example.invalid/`。若只在 App 栏出现，手动打开并记录自动弹窗未出现。客户端日志应出现 `ac.noticeNewApp("FixtureHUD") => true`。 |
| **版本** | 商店详情显示 `[已安装 v1.2.3]`，「已安装」页也显示版本 `1.2.3`。卸载前留存 `FixtureHUD/manifest.ini` 和 `FixtureHUD/.openshelf/manifest.json`。 |
| **卸载** | 在种子详情确认已勾选 **卸载时保留插件生成的用户配置与数据（基于 manifest 干净卸载）**，然后在「已安装」页点种子的 **卸载**。确认行消失，回「发现商店」可再次看到安装按钮。确认磁盘上的 `<AC_ROOT>\apps\lua\FixtureHUD\` 已移除，记录 App 栏和窗口是否当场消失。 |

安装时客户端生成 `.openshelf/manifest.json`，其中的 `version` 应为 `1.2.3`，`hash.archive_sha256` 应与索引的 `download.sha256` 相同。

## 4. 回传证据

- **环境与截图**。回传 OpenShelf 版本、CSP 版本和 build，以及商店首次看到种子、同一会话内热加载窗口和已安装版本、卸载后恢复安装按钮的截图。失败时附错误原文和发生步骤。
- **客户端日志**。在「设置与镜像」点 **打开缓存/日志目录**，取 `openshelf.log` 和 `index.cache.json`。常见位置为 `Documents\Assetto Corsa\cfg\extension\state\lua\apps\openshelf\`，以界面显示的缓存目录为准。保留索引刷新、安装校验、`noticeNewApp` 及卸载对应的日志。
- **服务日志**。复制服务终端内索引和 ZIP 请求的路径及 HTTP 状态码。
- **安装与卸载文件证据**。回传卸载前从 `<AC_ROOT>\apps\lua\FixtureHUD\` 复制的 `manifest.ini` 和 `.openshelf\manifest.json`，以及卸载后确认该目录已移除的结果。

验收后可在「设置与镜像」恢复先前的镜像设置并点 **保存镜像设置**，再按 `Ctrl+C` 停止服务。

## 重新生成与校验

随仓文件由现有 M2 离线 fixture 流水线生成。已有物料可直接启动。若需重建，从仓库根目录依次执行，每一步成功后再执行下一步。

```powershell
python -m pip install -r requirements.txt
$work = Join-Path '.build' ('e2e-' + [guid]::NewGuid().ToString('N'))
python scripts/pipeline.py --work $work fetch --fixture
python scripts/pipeline.py --work $work security-scan
python scripts/pipeline.py --work $work package
python scripts/pipeline.py --work $work build-index
python scripts/pipeline.py --work $work validate
Copy-Item -Path "$work/dist/*" -Destination 'dev/e2e-bundle/'
python scripts/pipeline.py validate --directory dev/e2e-bundle
```

扫描的 `SEC-W002` 是现有 fixture 对 `os.openURL` 的测试用例。窗口函数只显示文本，联调流程只调用窗口函数。可在上述工作目录的 `scan-report.json` 中查看该警告。
