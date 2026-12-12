# OpenShelf 插件打包与规整契约（`packaging.md`）

**契约版本 2.0.0**

索引构建只读取、扫描、校验上游原始 ZIP 并生成元数据。`release_zip` 与 `archive_zip` 的定位和摘要按[索引契约](index.md)执行，不增删文件、不改变字节。以下标准布局适用于本体和单独发布的 [CM 单插件伴随包](acmanager-protocol.md)。

## 1. 标准输出 ZIP 目录布局

每份伴随 ZIP 只含一个应用，内部路径如下：

```text
<plugin_id>-<version>.zip
└── apps/
    └── lua/
        └── <app_id>/
            ├── manifest.ini          # [必需] CSP Lua App 清单
            ├── <app_id>.lua          # [必需] 主入口脚本（与目录名完全一致）
            ├── LICENSE               # [伴随包必需] 上游开源协议原文
            ├── icon.png              # [可选] 应用图标（推荐 64x64 或 128x128 PNG）
            └── ...                   # [可选] 子模块 Lua、图片、字体、音频、配置模板等资源
```

CM 可按此前缀识别单个应用，手动解压到 AC 根目录会写入同一路径。禁止伴随包夹带其他应用或 `extension/`、`content/`、`system/` 等目录。安装前校验全部条目，再逐文件写入，最后提交 `manifest.ini`。直接解压至 AC 根目录的 CSP API 行为见 [OPEN-04](overview.md)。

## 2. 必需文件与 `manifest.ini` 规范

### 2.1 必需文件清单

| 文件路径（相对 `apps/lua/<app_id>/`） | 必需性 | 校验规则 |
|---|---|---|
| `manifest.ini` | **必需** | 有效 UTF-8（允许 UTF-8 BOM，保留原始字节）INI 文件；必须包含 `[ABOUT]` 节，且 `NAME`、`AUTHOR`、`VERSION` 均非空；至少包含一个 `[WINDOW_...]` 节或 `[SERVICE]` 节。 |
| `<app_id>.lua` | **必需** | 必须与 `<app_id>` 大小写严格一致；非空有效 UTF-8 文本；禁止为空文件或字节码。 |
| `LICENSE` / `LICENSE.txt` / `LICENSE.md` | **合规要求** | 仓库根目录必须有可验证的协议，已有随包协议须与上游一致。伴随包必须保留许可证原文。 |

### 2.2 版本校验

`manifest.ini` 的 `[ABOUT] VERSION` 必须与索引一致。Release 标签去除前导 `v` 后比较，源码包使用提交锁定的版本。版本冲突时停止构建。

## 3. 选择原始应用目录

| 上游 ZIP 形态 | `download.extract_subpath` |
| --- | --- |
| 标准 AC 布局 | `apps/lua/<app_id>` |
| 单应用目录 | `<app_id>` |
| Release 外包装 | 从 ZIP 根到唯一 `manifest.ini` 所在目录的完整相对路径 |
| Release 平铺 | `.` |
| 固定提交源码归档 | 验证并剥去唯一 `<repo>-<commit_sha>/`，再选 `source_subpath` 或 `<app_id>` |

Release 内找不到清单则拒绝构建。多清单必须用 `source_subpath` 明确指定目标。仅安装目标子树，保留其中全部文件的原始内容和相对路径。

## 4. 资产检查

### 4.1 伴随包整理

制作独立伴随包前，可排除 `__MACOSX`、`.DS_Store`、`Thumbs.db`、`desktop.ini`、编辑器和版本控制目录、临时备份文件。整理后重新计算整包摘要。原始直链模式禁止静默剥离文件。所选目录根下出现 `.openshelf/` 时拒绝，防止上游伪造安装清单。

### 4.2 硬拒绝清单（Reject List — 立即中止流水线）

遇到以下任一情况，M2 必须报错并阻断打包：

1. **路径安全违规**：
   - 压缩包内任何条目含 `..` 路径段、以 `/` 或 `\` 开头、含 Windows 盘符（`C:`）、含空字节 `\0` 或控制字符；
   - 包含符号链接（symlink）或硬链接条目。
2. **大小写冲突（Windows 兼容）**：
   - 同一目录下存在仅大小写不同的两个文件路径（如 `Icon.png` 与 `icon.png`），在 Windows NTFS 上会互相覆盖。
3. **非法文件名**：
   - 任何路径段包含 Windows 非法字符 `< > : " | ? *`，或为保留设备名（`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`），或相对路径总长 `> 200` 字符。
4. **ZIP 炸弹与体积超限**：
   - 单包文件总数 `> 2000`；
   - 解压后总大小 `> 100 MiB`（`104,857,600` 字节）；
   - 压缩比 `uncompressed / compressed > 100`（且解压后 `> 10 MiB`）；
   - 最终产出 `.zip` 文件大小 `> 100 MiB`（对齐 `index.schema.json` `download.size` 上限）。
5. **允许/禁止扩展名策略**：
   - **禁止列表（硬拒绝，与 `SEC-D010` 对齐）**：`.exe`, `.dll`, `.sys`, `.msi`, `.msp`, `.bat`, `.cmd`, `.ps1`, `.psm1`, `.vbs`, `.vbe`, `.js`, `.jse`, `.wsf`, `.wsh`, `.scr`, `.com`, `.cpl`, `.hta`, `.reg`, `.lnk`, `.pif`, `.luac`, `.so`, `.dylib`, `.py`, `.pyd`, `.pyc`。
   - **推荐允许资产类型**：`.lua`, `.ini`, `.json`, `.txt`, `.md`, `.csv`, `.toml`, `.yaml`, `.yml`, `.png`, `.jpg`, `.jpeg`, `.webp`, `.dds`, `.bmp`, `.svg`, `.ttf`, `.otf`, `.wav`, `.ogg`, `.mp3`, `.fx`, `.hlsl`（以及无扩展名 `LICENSE` / `README` / `CHANGELOG` / `NOTICE` / `THIRD_PARTY_NOTICES`）。未知或非推荐扩展名触发 `PACK-W001`（WARN），交由人工核查。
6. **未通过静态安全扫描**：详见 [`security-scan.md`](./security-scan.md)。

---

## 5. 伴随包的确定性 ZIP 生成、SHA-256 计算与命名规范

### 5.1 命名规范

| 对象 | 命名格式 | 示例 |
|---|---|---|
| 标准 ZIP 资产文件名 | `<plugin_id>-<version>.zip` | `comfy_map-1.4.2.zip`、`csp_data_logger-0.9.0.zip`、`openshelf-0.1.0.zip` |
| 商店本体仓库 Release Tag | `v<version>` | `v0.1.0` |

### 5.2 确定性 ZIP 打包规则

为保证同一上游源码重复构建产出完全一致的 SHA-256（可复现构建）：
1. 所有条目路径统一转为 POSIX 正斜杠 `/` 与 UTF-8 编码（设置 ZIP flag bit 11 UTF-8 标志）；
2. **不包含显式空目录条目**（除非为空目录必需；文件条目隐含父目录，兼容 `io.scanZip` + `io.createFileDir`）；
3. 条目按路径 UTF-8 字节序升序写入；
4. 压缩算法统一使用标准 **DEFLATE**（级别 6，兼容 CSP 内置 miniz/zlib 与 Content Manager SharpCompress；**禁止** Deflate64、LZMA、Zstd 或加密 ZIP）；
5. 统一固定 ZIP 条目修改时间戳为该版本 `updated_at`（或 `2026-01-01 00:00:00 UTC`），统一 POSIX 权限为 `0644`。

### 5.3 SHA-256 与文件大小计算

- 打包完成后，对最终 `.zip` 文件计算：
  - `sha256`：小写 64 位十六进制 SHA-256（等价 `sha256sum <file>`）；
  - `size`：精确字节数（整数）。
- 同步生成伴随校验文件 `<plugin_id>-<version>.zip.sha256` 上传至同一 Release（格式：`<sha256>  <filename>\n`），方便人工复核；伴随包与原始直链分别校验，不能相互替换摘要。
