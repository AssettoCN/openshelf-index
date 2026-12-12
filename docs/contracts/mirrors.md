# OpenShelf 镜像源、自动回退与在线热更新契约（`mirrors.json`）

- **Schema**：[`mirrors.schema.json`](./mirrors.schema.json)（JSON Schema Draft 2020-12）
- **可校验示例**：[`examples/mirrors.example.json`](./examples/mirrors.example.json)
- **契约版本**：`2.0.0`
- **适用阶段**：M2（镜像配置维护与发布）、M3（客户端下载器、URL 拼接、回退熔断与在线更新）

---

## 1. 设计原则

1. **零服务器成本**：不自建中转服务器，复用静态 CDN（如 jsDelivr 加速 `index.json`/`mirrors.json`/图标等仓库 raw 文件）+ 多个公益/社区 GitHub Release 加速代理 + GitHub 官方直连兜底。
2. **绝不直连 `api.github.com`**：索引源（`index_sources`）与包下载（`mirrors`）全部面向静态 URL。
3. **镜像即不可信传输通道**：任何第三方镜像代理都可能失效、限速、返回拦截页甚至被劫持。因此**契约强制要求**：
   - `fallback_policy.verify_sha256_before_accept` 恒为 `true`；
   - 任意镜像下载的 ZIP 若未通过[当前模式的校验](index.md)，**立即丢弃并记为该镜像失败，自动切换下一候选镜像**；
   - 默认仅允许 `https://`（仅玩家显式配置本地调试代理时可额外豁免）。
4. **基于 M0 实测的网络能力**：底层全部使用 CSP `web.get(url, headers, callback)` 与 `web.timeouts(resolve, connect, send, receive)`（M0 `d` 项已实测通过）。

---

## 2. `mirrors.json` 结构与字段语义

### 2.1 顶层结构

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `$meta` | `object` | 是 | `schemaVersion`、`version`（与 `index.json` `$meta.mirrorsVersion` 对齐）、`generatedAt`、`ttlSeconds`、`selfUrls[]` |
| `index_sources` | `IndexSource[]` | 是 | 获取 `index.json` 本身的候选 URL 列表（按 `priority` 升序） |
| `mirrors` | `MirrorRule[]` | 是 | 重写包下载 URL / 预览图 raw URL 的镜像规则列表（按 `priority` 升序） |
| `fallback_policy` | `FallbackPolicy` | 是 | 超时、重试、熔断与校验策略 |
| `extensions` | `object` | 否 | 预留扩展位 |

### 2.2 `mirrors[]` 规则类型与 URL 拼接算法

客户端拿到一个规范 URL `canonical_url`（例如 `https://github.com/owner/repo/releases/download/v1/app.zip`）与资源类别 `resource_type`（`"release"` | `"archive"` | `"raw"` | `"index"`）后，按如下规则过滤并拼接：

1. **过滤条件**：
   - `mirror.enabled == true`；
   - `mirror.supports` 包含 `resource_type` 或 `"all"`；
   - `prefix` 与 `template` 必填 `match_hosts`，`canonical_url` 主机名须按第 4 节精确匹配，`direct` 不带此字段；
   - 当前镜像未处于熔断冷却期（详见第 3 节）。

2. **URL 拼接规则**（按 `mirror.type`）：
   - **`"prefix"`**：
     - 规范化 `url_template` 确保以 `/` 结尾，直接拼接完整 `canonical_url`：
       ```text
       final_url = ensure_trailing_slash(url_template) + canonical_url
       ```
     - 示例：`https://gh-proxy.example.com/` + `https://github.com/org/repo/releases/download/v1/a.zip`
       → `https://gh-proxy.example.com/https://github.com/org/repo/releases/download/v1/a.zip`
   - **`"template"`**：
     - 从 `canonical_url` 提取以下变量，再替换 `url_template` 中的占位符（若所需占位符无法从 URL 解析出，则跳过该镜像）：
       | 占位符 | 含义 | GitHub Release 示例值 | GitHub Raw 示例值 |
       |---|---|---|---|
       | `{url}` | 原始完整 `canonical_url` | `https://github.com/a/b/releases/download/v1/f.zip` | `https://raw.githubusercontent.com/a/b/main/x.png` |
       | `{encoded_url}` | RFC 3986 URL 编码后的 `canonical_url` | `https%3A%2F%2Fgithub.com%2F...` | `https%3A%2F%2Fraw.githubusercontent.com%2F...` |
       | `{owner}` | 仓库所有者 | `a` | `a` |
       | `{repo}` | 仓库名 | `b` | `b` |
       | `{tag}` | Release 标签（仅 Release URL） | `v1` | *(不适用)* |
       | `{filename}` | Release 文件名（仅 Release URL） | `f.zip` | *(不适用)* |
       | `{branch}` | 分支/引用名（仅 Raw URL） | *(不适用)* | `main` |
       | `{path}` | 仓库内相对路径（仅 Raw URL） | *(不适用)* | `x.png` |
   - **`"direct"`**：
     - 原样返回 `canonical_url`。

> **关键约束**：`mirrors.json` 中必须始终包含唯一一条 `type == "direct"`、`enabled == true` 的兜底规则（固定 `priority: 900`，`supports` 仅含 `all`），确保所有代理不可用时仍能尝试直连。

---

## 3. 自动回退顺序、失败判定与熔断机制

### 3.1 候选下载链优先级顺序（从高到低）

官方生产顺序固定为 **GHFast → GH-Proxy.com → jsDelivr / Fastly → GitHub 官方直连**。按优先级从小到大尝试，跳过禁用、熔断及不适用的规则，按最终 URL 去重。

| 来源 | 索引优先级 | 下载优先级 | 适用资源 |
| --- | --- | --- | --- |
| 玩家自定义前缀 | 0（手动启用） | 0 | 仅本机配置 |
| GHFast | 5 | 10 | 索引、Raw、Release ZIP 和固定提交源码 ZIP |
| GH-Proxy.com | 6 | 20 | 同上 |
| jsDelivr | 10 | 30 | 索引与 Raw |
| Fastly jsDelivr | 20 | 40 | 索引与 Raw |
| GitHub 官方直连 | 900 | 900 | 原始 HTTPS 地址 |

`release_zip` 对应 `release`，`archive_zip` 对应 `archive`。两类 ZIP 跳过仅支持 Raw 的 CDN。`index_sources` 存放完整地址，不再重复附加代理。自定义前缀用于索引时，只改写官方 Raw 原址。全部失败时读取最后验证通过的本地缓存。离线测试和审核分支可仅提供对应索引直连。

### 3.2 失败判定条件（触发回退）

满足以下**任一条件**均判定为本次尝试失败：
- `web.get` 回调返回非空 `err`（DNS 失败、连接超时、TLS 失败、读取超时等）；
- HTTP 状态码不在 `200..299`（对于 `retryable_http_statuses` 如 `408/429/500/502/503/504`，允许按 `max_retries_per_mirror` 重试后再切换；对于 `403/404` 立即切换下一镜像不重试）；
- 响应体为空，或响应头 `Content-Type` 明显为 `text/html`（代理拦截页/限流页）；
- **对 ZIP 包**，`release_zip` 核对整包字节数和摘要，`archive_zip` 核对固定提交及所选子树的规范化内容摘要。校验失败立即切换镜像。
- **对 JSON 文件**：`JSON.parse(response.body)` 失败或缺少必填 `$meta.schemaVersion`。

### 3.3 超时配置与会话级熔断器

- 客户端启动或更新 `mirrors.json` 时，调用 `web.timeouts(resolve_timeout_ms, connect_timeout_ms, send_timeout_ms, receive_timeout_ms)`（默认值对齐 M0 实测经验：`4000 / 6000 / 10000 / 20000` ms）。
- **会话级熔断（Circuit Breaker）**：
  - 客户端在内存中维护每个 `mirror.id` 的连续失败次数 `failCount[id]` 与熔断截止时间 `openUntil[id]`；
  - 同一镜像连续失败达到 `circuit_breaker_failures`（默认 3 次）或发生一次 **SHA-256 校验篡改失败**，立即进入熔断状态，持续 `circuit_breaker_cooldown_sec`（默认 300 秒）；
  - 冷却期内跳过该镜像；**但如果所有非熔断镜像全部失败**，则临时忽略熔断状态再做一轮半开探测，避免全员误伤导致彻底不可用；
  - 任意一次请求成功即清零该镜像的 `failCount`。

---

## 4. 玩家自定义镜像前缀

### 4.1 精确主机匹配

优先级 `0` 仅供本机玩家自定义前缀。远程配置不能占用该值。自定义前缀与线上 `prefix`、`template` 使用相同的源站检查。

1. 使用 URL 解析器拆分原始 HTTPS URL，拒绝用户信息、畸形主机和非默认端口。端口不参与主机比较，只允许省略端口或显式 `443`。
2. 取小写 ASCII 主机名，与 `match_hosts` 中的完整主机逐一做相等比较。自定义规则默认仅含 `github.com`、`raw.githubusercontent.com`。不接受通配符、前导点、尾点、路径、端口或子域自动继承。
3. 禁用任意后缀匹配。例如 `evil-github.com`、`a.github.com`、`github.com.evil.test`、`github.com@evil.test` 均不匹配 `github.com`。拒绝重写未命中源站的 URL，不能从路径或查询串推断源站。回环 HTTP 例外只针对本机代理地址。

### 4.2 用户设置

为满足国内玩家自建 Cloudflare Worker / 反代 / 私有代理需求，客户端设置面板**必须**提供「自定义镜像前缀」配置项（保存在 `ac.storage`）：

- **输入格式**：
  - 简洁前缀模式（推荐）：例如 `https://my-gh-proxy.example.com/`（自动补齐末尾 `/` 并按 `prefix` 模式拼接）；
  - 高级模板模式：若用户输入包含 `{url}` 或 `{encoded_url}`，则按 `template` 模式替换。
- **优先级**：固定为 `0`（最高），但**失败后仍自动回退**到内置/在线 `mirrors[]` 与 `direct`（除非玩家显式勾选「仅使用自定义镜像」）。
- **安全约束**：
  - 默认校验必须以 `https://` 开头；仅当用户额外勾选「允许 HTTP（仅限本机代理如 `http://127.0.0.1`）」时放行 `http://127.0.0.1` / `http://localhost`；
  - 依然强制执行 **SHA-256 校验**，不可关闭。
- **快速测试按钮**：设置面板应提供「测试当前镜像」按钮，向当前首选 `index_sources` 发送轻量化 `web.get` 并展示延迟与状态码。

---

## 5. `index.json` 与 `mirrors.json` 在线热更新机制

为避免镜像代理失效后必须发新版客户端才能修复，采用「**随包内置兜底 + 在线静默热更新**」双层机制：

### 5.1 三层来源与存储路径

1. **随包内置只读默认件**：`apps/lua/openshelf/defaults/mirrors.default.json`（随 OpenShelf 本体发布，只读，绝不覆盖）。
2. **本地热更新缓存件**：存放在 `ac.FolderID.ScriptConfig` 下：
   - `mirrors.cache.json`
   - `index.cache.json`
   - `cache_meta.json`（记录 `mirrors_fetched_at`、`mirrors_version`、`index_fetched_at`、`index_revision`）
3. **远程最新件**：通过 `$meta.selfUrls[]` 与 `index_sources[]` 异步拉取。

### 5.2 启动与刷新时序

1. **冷启动（0ms 阻塞 UI）**：
   - 立即加载本地缓存 `mirrors.cache.json`（若不存在或解析失败，回退至 `defaults/mirrors.default.json`）；
   - 若存在 `index.cache.json`，立即渲染上次列表，同时在后台异步刷新 `index.json`。
2. **索引刷新触发镜像热更新**：
   - 成功拉取新版 `index.json` 后，比较 `index.$meta.mirrorsVersion` 与本地已加载 `mirrors.$meta.version`；
   - 若版本号不同，**或**距上次成功拉取 `mirrors.json` 超过 `mirrors.$meta.ttlSeconds`（默认 6 小时），则在后台依次尝试当前已知 `mirrors.$meta.selfUrls[]`（以及 `index.$meta.mirrorsUrl` 通过当前可用镜像拼接的地址）拉取新版 `mirrors.json`。
3. **原子生效与坏包防御**：
   - 新拉取的 `mirrors.json` 必须通过基础结构校验（`$meta.schemaVersion` 为 `2.0.0`、`index_sources` 非空、`mirrors` 包含启用的 `direct` 兜底、`fallback_policy.verify_sha256_before_accept == true`）；
   - 校验通过后通过 `io.save(..., true)` 原子写入 `mirrors.cache.json`，并立即刷新内存中的镜像表与 `web.timeouts`（无需重启游戏或重载 App）；
   - 校验失败则丢弃远端响应，保持当前可用配置不变并记录 `ac.warn`。
4. **全线失联时的紧急自救**：
   - 若所有 `index_sources[]` 全部失败，客户端先触发一次 `mirrors.json` 紧急刷新（轮询 `selfUrls[]` + 内置默认 `selfUrls[]`），若成功拿到新版镜像列表，再自动重试一次 `index.json` 拉取。

---

## 6. 待验证项

国内真实网络下各候选的延迟、可用性与 WinHTTP 302、TLS 兼容性见 [OPEN-07](overview.md)。修改 [config/mirrors.json](../../config/mirrors.json) 后重新构建。生成器刷新时间戳和版本，保留生产候选及 `extensions`。
