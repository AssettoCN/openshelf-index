# OpenShelf 直链索引契约

`index.json` 的 `$meta.schemaVersion` 为 `1.1.0`。每个第三方条目在 `plugins` 中记录原作者仓库、版本、许可证、下载与安全扫描信息。结构见 [index.schema.json](index.schema.json)，完整实例见 [index.json](../../index.json)。

## 下载与上游字段

| 字段 | `release_zip` | `archive_zip` |
| --- | --- | --- |
| `download.mode` | `release_zip` | `archive_zip` |
| `download.url` | `https://github.com/<owner>/<repo>/releases/download/<tag>/<asset>.zip`，使用已发布 Release 的具体资产 URL | `https://github.com/<owner>/<repo>/archive/<commit_sha>.zip`，提交为 40 位小写十六进制 SHA |
| `download.extract_subpath` | 从 ZIP 根开始的目标相对目录。`.` 表示 ZIP 根目录 | 从 GitHub 仓库包裹层内开始的目标相对目录，例如 `Radar` |
| `download.hash_type` | `whole_sha256` | `content_sha256` |
| `download.hash` | 原始 ZIP 字节的 SHA-256，小写 64 位十六进制 | 目标目录的规范化文件清单 SHA-256，小写 64 位十六进制 |
| `download.size` | 必填，ZIP 的准确字节数，上限 100 MiB | 可省略。若提供，仅作为下载大小提示，完整性以内容哈希为准 |
| `upstream.release_tag` | 具体 Release 标签 | 与 `upstream.commit_sha` 相同，保留既有溯源字段 |
| `upstream.release_url` | 对应的 Release 页面 | 精确提交下的目标目录页面 |
| `upstream.asset_name` | Release 资产原始文件名 | 省略 |
| `upstream.commit_sha` | Release 标签解析出的完整提交 SHA | 与 ZIP URL 中的完整提交 SHA 一致 |

`repo_url` 必须与 `upstream.owner` 和 `upstream.repo` 一致，`upstream.provider` 为 `github`。Release 需要显式标签和资产文件名。源码归档只接受完整提交路径。禁止 `HEAD.zip`、分支或标签源码归档、`releases/latest/download`、GitHub API 和索引仓自托管的包 URL。镜像提供的候选地址仍须按本条目的哈希规则验证。索引流水线会检查 Release URL 与 GitHub 返回的具体资产 URL 一致。

`app_id` 是应用的大小写敏感 ID。`install_path` 固定为 `apps/lua/<app_id>`。目标目录需包含 `manifest.ini` 和 `<app_id>.lua`，且清单版本须与索引版本一致。`license` 是 SPDX 标识，`license_url` 指向该提交的原始许可证。安装保留上游目录内的文件名和原始字节。

第三方下载字段适用于 `plugins[].download`。客户端自更新元数据 `$meta.selfUpdate.download` 继续使用整包校验字段 `filename`、`url`、`size` 和 `sha256`。

## 定位应用和校验

1. 读取 ZIP 条目名并校验路径。目录分隔符为 `/`。拒绝绝对路径、反斜线、空路径段、`.` 和 `..` 路径段、控制字符、Windows 非法字符与设备名，以及末尾有空格或点的路径段。拒绝加密条目、符号链接和其他非普通文件或目录条目。路径重复、大小写冲突、Unicode NFC 规范等价冲突及文件与目录冲突均视为失败。
2. 对于 `release_zip`，先校验整个 ZIP 的 `size` 和 SHA-256，再以 ZIP 根为基准找 `extract_subpath`。对于 `archive_zip`，索引生成器和客户端都先验证并剥去唯一顶层目录 `<repo>-<commit_sha>/`，再在该目录下找 `extract_subpath`。例如 `Radar` 指向 ZIP 中的 `app-csp-defaults-7b9a279919ecc44cf0903dbb30547c53d03a2561/Radar/`。
3. 读取选定子树中的普通文件。对于 `archive_zip`，按下节计算内容哈希，匹配后才能安装。两种模式均将目标目录**里面的文件**写入 `install_path`，保留其相对路径。包裹层、子目录本身和同级内容均留在安装目录之外。客户端生成的 `.openshelf/` 元数据不得由上游提供，也不参与下载校验。

## `content_sha256` 规范化算法

1. 枚举所选子目录下的全部普通文件，包括隐藏文件及空文件，跳过目录条目。取每个文件相对于该子目录的原始路径，用 `/` 分隔。保持路径大小写及 Unicode 字符序列原样，编码为 UTF-8。
2. 计算每个文件解压后的**原始字节**的 SHA-256，将结果编码为 64 个小写十六进制 ASCII 字节。换行、BOM 和其他文件字节均保持原样。
3. 按相对路径的 UTF-8 字节升序排列各行，以无符号字节做字典序比较，不使用区域排序规则。每行依次拼接路径字节、一个 TAB（`0x09`）、该文件的十六进制摘要和一个 LF（`0x0a`）。最后一行同样包含 LF。路径校验已排除 TAB、LF 和 CR。
4. 拼接所有行，无 BOM、标题或额外分隔符。计算所得字节串的 SHA-256，输出小写十六进制 `download.hash`。ZIP 时间戳、条目顺序、压缩级别和空目录不进入哈希。

测试向量包含 `hello.txt`（UTF-8 字节 `hello\n`）和 `nested/empty.txt`（零字节）。清单各行如下，`\t` 和 `\n` 表示单个 TAB 和 LF 字节。

```text
hello.txt\t5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03\n
nested/empty.txt\te3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n
```

结果为 `f63ad5aab03a436b86bf0c98ddd6d11f9f998eeb695f0d0f4a4ab0062fee3329`。

## 扫描与发布

生成器扫描上游 ZIP 中将安装的原始文件。在发现 `DENY` 或发生下载、路径、扫描或校验错误时，整次构建失败。未豁免的 `WARN` 计入 `security.warnings_count`，状态为 `passed_with_warnings`。扫描报告的 `allowlist_candidates` 按插件 ID、规则 ID、目标相对路径、文件 SHA-256 列出待维护者审核的告警。已审批且未过期的 `WARN` 豁免规则记录在条目的 `security.allowlisted_rules` 中。构建结束前清理临时 ZIP，发布产物含索引与镜像元数据。
