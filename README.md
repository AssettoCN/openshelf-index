# OpenShelf 索引

`AssettoCN/openshelf-index` 是 [OpenShelf 统一契约 2.0.0](docs/contracts/overview.md) 的唯一来源。`docs/contracts/` 包含八份规范、三份 JSON Schema 和可校验示例。v2 客户端门槛约定为 `0.3.0`。客户端仓库为 `AssettoCN/openshelf`。

OpenShelf 扫描白名单内的开源 CSP Lua 应用，发布 `index.json` 和 `mirrors.json`。下载地址指向原作者的具体 GitHub Release ZIP 或固定提交的源码 ZIP。索引记录安装子目录、SHA-256 和扫描状态。客户端兼容基线为 CSP `0.3.1`（build `4302`）。

公网入口见 [index.json](https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/index.json) 和 [mirrors.json](https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/mirrors.json)。地址、包裹层和内容哈希规则见 [索引契约](docs/contracts/index.md)。

## 添加应用

1. 核对上游公开仓库和根目录 `LICENSE`。在 [whitelist.json](whitelist.json) 填写 `repo`（`owner/repo`）、SPDX `license`、`author`、`category`、`name`、`name_zh`、`description_zh` 和可选的 HTTPS `preview`。`plugin_id` 是索引标识，`app_id` 是安装目录和 Lua 入口名，区分大小写。
2. 对于源码条目，填写 `upstream.commit_sha`（40 位提交 SHA）及 `version`（应用清单版本）。默认从仓库根下的 `app_id` 目录安装，可用 `source_subpath` 指定相对目录。对于 Release 条目，流水线从上游最新正式 Release 选择唯一的 ZIP 资产，可填写 `asset_pattern` 消除歧义，再以具体标签和资产 URL 下载。若 ZIP 内存在多份清单，用 `source_subpath` 指定相对于 ZIP 根的路径，`.` 可显式选择根目录。
3. 确认目标目录已有 `manifest.ini` 和 `<app_id>.lua`，且 `[ABOUT] VERSION` 与索引版本匹配。流水线读取原始文件用于扫描和哈希。收到原作者撤下请求时移除白名单条目，在 [security/opt-out.json](security/opt-out.json) 中加入上游仓库。
4. 查看 `scan-report.json`。任何 `DENY` 都会阻断。未豁免的 `WARN` 会进入 `allowlist_candidates`，维护者审核上游对应行后，可在 [security/allowlist.json](security/allowlist.json) 补齐带文件 SHA-256 的审批、理由和有效期。

八个固定提交的种子为 AISplineEditor、CarMirrorsConfigurator、DynamicReturn、Flashlight、InternetRadio、Radar、TimeShift 和 TrackCoordinatesHelper，来自 [CSP 官方 MIT 源码](https://github.com/ac-custom-shaders-patch/app-csp-defaults/blob/7b9a279919ecc44cf0903dbb30547c53d03a2561/LICENSE)。

## 重建和验证

需要 Python 3.12 或更新版本。选择新的 `--work` 目录生成候选。可用 `GH_TOKEN` 读取 GitHub 元数据。

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/validate_contracts.py
python scripts/pipeline.py --work .build/fixture build --fixture
python scripts/pipeline.py --work .build/seed build --source-only
python scripts/pipeline.py --work .build/seed validate
```

`build --fixture` 使用本仓编写的测试应用。`build --source-only` 生成八个提交固定的种子，`build` 则扫描全部启用的白名单条目。扫描的临时 ZIP 会在构建内清理。`dist/` 只有通过校验的 `index.json` 和 `mirrors.json`，外层目录保留扫描报告与摘要供审核。

离线验证可直接运行 `python scripts/validate_contracts.py`。它检查三份 Schema、根目录索引与镜像、镜像配置、契约示例和 [E2E 测试包](dev/e2e-bundle/E2E.md)。后两条 `seed` 命令用于联网构建和验证新候选。发布前复核扫描报告，在分支上提交 `dist/` 下两份 JSON，并运行 `python scripts/pipeline.py validate --directory .`。

v2 将 Lua 安装位置放在 `install_target`，兼容要求放在 `compatibility`，下载摘要统一为 `download.sha256`，按 `hash_type` 区分整包和选定子树。根目录保留历史扫描结果，新构建使用[扫描规则 2.0.0](docs/contracts/security-scan.md)。本体发布前须按[自更新契约](docs/contracts/self-update.md)更新 `$meta.selfUpdate`。当前 `0.2.0` 的站点 ZIP 用于核对历史摘要，未启用 v2 自动更新。

## GitHub Actions

所有 PR 先验证仓库契约与示例。

| 触发方式 | 结果 |
| --- | --- |
| Fork PR、手动 `fixture` | 运行离线测试，生成测试元数据。 |
| 同仓 PR、每天 02:17 UTC、手动 `upstream` | 先验证仓库索引和离线测试，再扫描真实上游 ZIP，生成候选元数据。 |
| 从 `main` 手动运行 `upstream` 并启用 `commit_index` | 将候选的两份 JSON 提交到独立审核分支。 |

运行详情页的候选产物仅包含两份 JSON。扫描结果见 **Summary** 或 `openshelf-audit`。同仓 PR 可查看机器人发布的扫描摘要。镜像策略由 [config/mirrors.json](config/mirrors.json) 驱动。
