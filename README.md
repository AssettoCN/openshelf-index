# OpenShelf 索引

OpenShelf 从 GitHub Release 或固定提交的源码获取白名单内的开源 CSP Lua 应用，规整并扫描后生成 ZIP、SHA-256 校验文件、`index.json` 和 `mirrors.json`。客户端兼容基线为 CSP `0.3.1`（build `4302`）。

公网入口见 [index.json](https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/index.json) 和 [mirrors.json](https://raw.githubusercontent.com/AssettoCN/openshelf-index/main/mirrors.json)。镜像配置同时列出客户端使用的 jsDelivr、Fastly jsDelivr 和 GitHub Raw。jsDelivr 的分支缓存可能晚于 GitHub Raw 更新。

## 添加应用

1. 核对上游公开仓库和根目录 `LICENSE`。在 [whitelist.json](whitelist.json) 填写 `repo`（`owner/repo`）、SPDX `license`、`author`、`category`、`name`、`name_zh`、`description_zh` 和可选的 HTTPS `preview`。`plugin_id` 是索引标识，`app_id` 是 `apps/lua/` 下区分大小写的应用目录和入口脚本名。
2. 对于源码种子，填写 `repo_url`、`upstream.commit_sha`（完整提交 SHA）和 `version`（对应子目录 `manifest.ini` 中的 `[ABOUT] VERSION`）。`app_id` 对应源码仓库的顶层应用目录。流水线获取该提交的源码 ZIP，只读取对应目录。索引通过 `upstream.commit_sha` 和 `upstream.release_tag` 记录提交，并用 `upstream.release_url` 链接该目录。
3. 对于 Release 条目，流水线选取上游最新正式 Release。可用 `asset_pattern` 选择 ZIP、7z 或 RAR 资产，或用 `source_subpath` 指定合集内的应用目录。`manifest.ini` 的 `[ABOUT] VERSION` 须与标签版本一致，确需同步时可显式设置 `sync_manifest_version: true`。两种来源都可用 `source_app_id` 指定不同名的入口脚本。流水线会补齐所选提交的许可证和可识别的仓库根目录署名文件。
4. 查看扫描日志及逐文件报告。`DENY` 会阻断，`WARN` 提交人工复核。豁免在 [security/allowlist.json](security/allowlist.json) 中按插件、文件、规则和完整 SHA-256 记录审批理由与期限。收到原作者撤下请求时移除白名单条目，在 [security/opt-out.json](security/opt-out.json) 加入上游仓库，并下架已发布的资产。

首批种子为 Radar、Flashlight、CarMirrorsConfigurator 和 TimeShift，来自 [CSP 官方 MIT 源码](https://github.com/ac-custom-shaders-patch/app-csp-defaults/blob/7b9a279919ecc44cf0903dbb30547c53d03a2561/LICENSE)。Radar、Flashlight 和 TimeShift 扫描无告警。CarMirrorsConfigurator 的两条 `SEC-W002` 均来自用户点击按钮后在系统资源管理器中打开后视镜设置文件或目录。

## 发布种子

在新分支运行以下命令。每次抓取使用新的 `--work` 目录。

```sh
python scripts/pipeline.py --work .build/seed fetch --source-only
python scripts/pipeline.py --work .build/seed security-scan
python scripts/pipeline.py --work .build/seed package
python scripts/pipeline.py --work .build/seed build-index
python scripts/pipeline.py --work .build/seed validate
```

复核 `.build/seed/scan-summary.md` 后，将 `dist/` 中的 `index.json`、`mirrors.json` 复制到仓库根目录。按每个条目的 `download.sha256` 和 `download.filename` 将 ZIP 和 `.zip.sha256` 放到 `packages/<sha256>/`。保留原有哈希目录，确保缓存中的旧索引仍能下载对应 ZIP。提交两份 JSON 与新增包，通过同一个 PR 合并到 `main`。

合并后用 `curl -fsS` 获取公网 JSON 和 `download.url`，校验下载 ZIP 的 SHA-256 与索引一致。Release 条目使用 `releases/download/<plugin_id>-v<version>/`，应在将条目加入公开索引前发布相应资产。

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

在运行详情页的 **Artifacts** 下载 `openshelf-candidate-fixture` 或 `openshelf-candidate-upstream`，在 **Summary** 或 `openshelf-audit` 查看扫描报告。同仓 PR 会收到报告摘要。上游候选包含白名单中启用的源码与 Release 条目。工作流上传候选文件供审核，手动发布流程负责将审核通过的 ZIP 与公开 JSON 上架。

镜像策略由 [config/mirrors.json](config/mirrors.json) 驱动，当前启用 GitHub 直连兜底。公开索引的最低客户端版本为 `0.1.0`。离线 fixture 使用 `$meta.selfUpdate` 的 `0.0.0` 占位数据。

## 仓库结构

| 路径 | 用途 |
| --- | --- |
| [scripts/pipeline.py](scripts/pipeline.py) | `fetch`、`security-scan`、`package`、`build-index`、`validate` 命令 |
| [scripts/](scripts/) | 上游抓取、归档规整、扫描规则及 Schema 和语义校验 |
| [docs/contracts/](docs/contracts/) | OpenShelf M1 的索引和镜像 Schema 快照 |
| [tests/](tests/) | 离线源资产、端到端用例和安全门禁回归用例 |
| [.github/workflows/index.yml](.github/workflows/index.yml) | 定时、手动和 PR 的候选流水线 |
