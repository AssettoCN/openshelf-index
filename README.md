# OpenShelf 索引

OpenShelf M2 从 GitHub Release 获取白名单内的开源 CSP Lua 应用，规整并扫描后输出 ZIP、SHA-256 校验文件、`index.json` 和 `mirrors.json`。客户端兼容基线为 CSP `0.3.1`（build `4302`）。

## 添加应用

1. 核对上游公开仓库、Release 标签及其根目录 `LICENSE`。在 [whitelist.json](whitelist.json) 填写 `repo`（`owner/repo`）、SPDX `license`、`author`、`category`、`name`、`name_zh`、`description_zh` 和可选的 HTTPS `preview`。`plugin_id` 是索引标识，`app_id` 是 `apps/lua/` 下区分大小写的应用目录和入口脚本名。
2. 流水线选取上游最新正式 Release。多个 ZIP、7z 或 RAR 资产可用 `asset_pattern` 通配符选定其一。合集需用 `source_subpath` 指定应用根目录。入口脚本不同名时可设置 `source_app_id`，并检查代码是否依赖原目录名或文件名。
3. 保持 `manifest.ini` 的 `[ABOUT] VERSION` 与 Release 标签一致。维护者确认确有必要时，可设置 `sync_manifest_version: true` 记录并执行版本同步。包内许可证须与该发布提交的仓库许可证一致。流水线会补齐缺失的许可证和可识别的仓库根目录署名文件。
4. 查看扫描日志及逐文件报告。`DENY` 会阻断，`WARN` 提交人工复核。豁免在 [security/allowlist.json](security/allowlist.json) 中按插件、文件、规则和完整 SHA-256 记录审批理由与期限。收到原作者撤下请求时移除白名单条目，在 [security/opt-out.json](security/opt-out.json) 加入上游仓库，并下架已发布的资产。

当前示例为 [Retro Engineering Telemetry](https://github.com/toastbuilds/assetto-corsa-retro-telemetry/blob/v0.1.4/LICENSE) 与 [CMRT Retro Delta Bar](https://github.com/toastbuilds/assetto-corsa-retro-delta-bar/blob/v0.1.16/LICENSE)，均为 MIT。`preview.icon` 使用上游作者头像。

## 本地离线验证

需要 Python 3.12 或更新版本。安装依赖后，测试及 fixture 构建可断网运行。处理真实 7z/RAR 还需要系统共享库 `libarchive`，Windows 可用 `LIBARCHIVE` 指定 DLL 的绝对路径。

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
python scripts/pipeline.py --work .build/fixture fetch --fixture
python scripts/pipeline.py --work .build/fixture security-scan
python scripts/pipeline.py --work .build/fixture package
python scripts/pipeline.py --work .build/fixture build-index
python scripts/pipeline.py --work .build/fixture validate
```

再次运行 `fetch` 时使用新的 `--work` 目录。`dist/` 内有两份经 Schema 校验的 JSON、ZIP 和 `.zip.sha256`。ZIP 使用固定的 DEFLATE 实现、压缩级别和条目时间戳。同一工作目录下的 `scan-report.json` 与 `scan-summary.md` 包含规则、文件、行号、上下文和豁免记录。去掉 `--fixture` 可验证真实上游候选，GitHub API 可以使用环境变量 `GH_TOKEN`。

## GitHub Actions

工作流加入默认分支后，在 **Actions → OpenShelf index → Run workflow** 手动触发，也可通过 CLI 运行。

```sh
gh workflow run index.yml --ref main -f source=fixture
gh workflow run index.yml --ref main -f source=upstream
gh workflow run index.yml --ref main -f source=upstream -f commit_index=true
```

| 触发方式 | 结果 |
| --- | --- |
| Fork PR、手动 `fixture` | 验证离线用例，生成带测试 URL 的候选产物。 |
| 同仓 PR、每天 02:17 UTC、手动 `upstream` | 先运行离线用例，再获取并扫描真实上游资产，生成供审核的候选产物。 |
| 从 `main` 手动运行 `upstream` 并启用 `commit_index` | 额外把两份 JSON 提交到当次运行独立的 `automation-index-candidate-<run>-<attempt>` 分支。 |

在运行详情页的 **Artifacts** 下载 `openshelf-candidate-fixture` 或 `openshelf-candidate-upstream`，在 **Summary** 或 `openshelf-audit` 查看扫描报告。同仓 PR 会收到报告摘要。工作流只上传 Actions artifacts 和手动候选分支上的 JSON。真实索引中的 ZIP 下载地址使用契约约定的 Release URL，待审核后实际发布对应资产才可下载。

镜像策略由 [config/mirrors.json](config/mirrors.json) 驱动，当前启用 GitHub 直连兜底。上线前需为客户端提供可公开访问的索引、镜像和已审核资产，并将候选索引中的 `$meta.selfUpdate` 替换为已发布商店包的元数据或省略该可选字段。候选占位版本 `0.0.0` 使用保留域名，最低客户端版本为 `0.1.0`。

## 仓库结构

| 路径 | 用途 |
| --- | --- |
| [scripts/pipeline.py](scripts/pipeline.py) | `fetch`、`security-scan`、`package`、`build-index`、`validate` 命令 |
| [scripts/](scripts/) | 上游抓取、归档规整、扫描规则及 Schema 和语义校验 |
| [docs/contracts/](docs/contracts/) | OpenShelf M1 的索引和镜像 Schema 快照 |
| [tests/](tests/) | 离线源资产、端到端用例和安全门禁回归用例 |
| [.github/workflows/index.yml](.github/workflows/index.yml) | 定时、手动和 PR 的候选流水线 |
