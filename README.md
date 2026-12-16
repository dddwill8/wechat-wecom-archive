# wxarchive — macOS 微信 (4.x) & 企业微信 (5.x) 聊天记录本地归档

把 Mac 上加密的**个人微信 4.x** 与**企业微信 5.x** 本地聊天记录，完整还原为**可全文检索、可离线交互浏览、可按需切片导出 Markdown、可长期归档或投喂大模型**的纯本地开放数据：文字、引用回复、多层嵌套合并转发、语音转文字、外链卡片、图片、视频、各类办公文件全部解开并落盘为普通文件。

> **项目说明**：本项目为独立维护的深度魔改与架构扩展版本，已与早期基础版本彻底解耦，内置个人微信 + 企业微信双端解密与同构归档引擎。

```bash
# 个人微信（macOS 4.x，默认）
python3 -m wxarchive run

# 企业微信（macOS 5.x，支持多企业账号批量归档）
python3 -m wxarchive -p wecom key
python3 -m wxarchive -p wecom run --all --no-capture
```

---

## 1. 核心特性

- **个人微信 + 企业微信双端同构**：通过 `-p {wechat,wecom}` 切换目标客户端，底层共用同一套归一化 SQLite Schema（含 `FTS5 trigram` 中文子串全文索引）、JSONL、Markdown 与离线 Web 界面。
- **企业微信 5.x 无感多账号归档**：
  - 自动一对一绑定沙盒内 `WXWork/Data/<vid>/` 与 `Documents/Profiles/<32位Hash>/` 两套命名空间；
  - **无需重启企业微信**：在线只读扫描运行中主进程内存，调用内置的 `CommonCrypto` 多线程 C 校验器，**一次扫描即可解锁内存中所有已加载的企业账号**；
  - **WAL 离线事务合并 + 双库互补融合**：离线按页解密合并 `*-wal` 已提交帧，无需退出客户端即可读取最新消息；自动融合 `data/message.db` 与 `Messages1/Info.db`（结合 `conv_snapshot` 快照补全会话名）并跨库幂等去重；
  - **四级明文附件定位与魔数修缀**：联合字节大小、内容 MD5、`_HD` 高清 Hash 目录与 `CacheMapping/*.db` 精准匹配原图与办公文档，自动按文件头魔数修正无后缀或伪后缀缓存文件。
- **无限层「合并转发聊天记录」与内部媒体还原**：
  - 递归解包个人微信（`<recorditem>` / `datatype=17`）与企业微信（无 `.proto` 依赖解析多层 Protobuf `ct=4` / `ct=123` 图文混排）的任意层嵌套合并转发树；
  - 个人微信通过 `Rec/`、`RecTmp/Bubble` 与 `hardlink.db` 硬链接表联合索引，企业微信通过内嵌媒体描述符，将**合并转发包内部的图片、视频、文件**一并精准提取落盘。
- **语音转文字离线提取与增量补齐**：自动提取个人微信 `packed_info_data`（Protobuf）与企业微信语音消息中已缓存的转写文本；个人微信历史语音后续在客户端点过「转文字」后，重跑增量同步会自动补齐正文并刷新全文索引。
- **干净无污染的引用与卡片解析**：彻底剥离原始 XML / 二进制噪声标签，还原「发送者：被引用摘要」（含引用图片、语音、视频、名片及嵌套卡片）。
- **新一代单文件离线浏览界面 (`index.html`)**：
  - 双击即看、零服务端依赖，全量消息按页流畅懒加载（无条数截断）；
  - 支持会话切换、关键词实时检索（正文 / 引用 / 链接）、自定义日期区间与快捷时间片（近 7/30/90 天、今年）；
  - 支持多层合并转发面包屑下钻弹窗、图片点击灯箱放大预览（Lightbox）、视频内联播放；
  - 内置**消息勾选模式**（支持单选、`Shift+点击` 连选、`↑ 选以上` / `↓ 选以下` 快捷批选）与**交互式 Markdown 导出弹窗**（支持一键复制或下载 `.md`，可选 Obsidian / Typora 友好的本机绝对路径或相对路径，并自动生成等价 CLI 独立打包命令）。
- **定向 Markdown + 媒体切片打包 (`md` 子命令)**：支持按会话、起止时间、关键词过滤导出独立文件夹（`chat.md` + 仅含该片段引用附件的精简 `media/`），开箱即可分享、归档或喂给 AI。
- **极简依赖与幂等增量**：仅依赖 `pycryptodome` 与 `zstandard` 两个第三方 Python 包；密钥首次抓取缓存至 `keys.json`（权限 `0600`）后即可重新开启 SIP，日常 `--no-capture` 增量同步不重复入库、不打断工作。

---

## 2. 归档产物目录结构

### 个人微信（默认 `./wxarchive_data`）

```text
wxarchive_data/
├── index.html        # 离线交互式浏览界面（双击即看，含时间筛选、勾选导出 MD、合并转发弹窗）
├── archive.db        # 归一化 SQLite 数据库（带 FTS5 trigram 中文全文索引）
├── export.jsonl      # 每行一条结构化 JSON 消息（含嵌套合并转发树，便于脚本与大模型消费）
├── chats.md          # 按会话汇总导出的全量 Markdown
├── md_exports/       # 执行 `md` 子命令时的默认定向切片导出目录（按需生成）
├── media/            # 解密/提取后的高清图片、视频、办公文件（含合并转发内部媒体）
├── decrypted/        # 解密并完成 WAL 离线合并的原始微信 SQLCipher 数据库镜像（自动跳过微信客户端本地 *_fts.db 分词索引缓存库）
└── keys.json         # 数据库密钥缓存（权限 0600，严禁提交到 Git）
```

### 企业微信（`-p wecom`，默认 `./wecom_data`）

多企业身份共用根级密钥池 `keys.json`，各企业账号归档产物按 16 位成员 ID（`vid`）物理隔离：

```text
wecom_data/
├── keys.json         # 多企业账号密钥池缓存（权限 0600，一次扫描解锁全部已加载企业）
└── <vid>/            # 每个企业账号独立目录
    ├── index.html    # 企业微信离线交互式浏览界面
    ├── archive.db    # 与个人微信 100% 同构的归一化 SQLite 库
    ├── export.jsonl  # 全量消息 JSONL
    ├── chats.md      # 按会话汇总的全量 Markdown
    ├── md_exports/   # 执行 `md` 子命令时的默认定向切片导出目录（按需生成）
    ├── media/        # 精准匹配并修正真实扩展名后的高清图片、视频、文件
    └── decrypted/    # 解密并完成 WAL 离线合并的 data/、profile/ 与 cache_mapping/ 数据库
```

---

## 3. 环境要求与安装

> **⚠️ 仅支持 macOS。** Windows 版微信与企业微信的进程内存结构、数据库路径及加密细节与 macOS 版完全不同，本项目代码不适用 Windows（Windows 个人微信用户可参考 [PyWxDump](https://github.com/xaoyaoo/PyWxDump) 或 [chatlog](https://github.com/sjzar/chatlog)）。

- **操作系统**：macOS（个人微信 `lldb` 寄存器断点取密钥针对 **Apple Silicon `arm64`**；企业微信内存段扫描支持 Apple Silicon / Intel）
- **目标客户端**：微信 macOS **4.x** 桌面版，和 / 或 企业微信 macOS **5.x** 桌面版（已登录）
- **Python 环境**：Python **3.9+**（自带 SQLite ≥ 3.34 以支持 FTS5 `trigram` 中文分词）
- **Python 依赖**：仅 `pycryptodome`、`zstandard`
- **系统工具链**：
  - 首次提取密钥需要 Xcode Command Line Tools 自带的 `lldb`（企业微信首次提取还需同工具链自带的 `clang` 编译本地校验器），且提取期间需**临时关闭 SIP**（提取落盘后可立即重新开启）；
  - 终端（Terminal / iTerm2 / IDE）需在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中开启授权，否则无法读取微信 / 企业微信的 `~/Library/Containers/...` 沙盒目录；
  - *可选*：安装 `ffmpeg`（`brew install ffmpeg`），用于在个人微信遇到 `wxgf`（HEVC 动图/图片容器）时自动抽取首帧转为 PNG。

```bash
# 1) 确保已安装 Xcode Command Line Tools（提供 lldb 与 clang）
xcode-select --install

# 2) 克隆仓库并安装依赖
git clone https://github.com/dddwill8/wechat-wecom-archive.git && cd wechat-wecom-archive
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

---

## 4. 快速开始

### A. 个人微信（默认 `-p wechat`）

```bash
# 1) 环境、账号、缓存密钥与媒体密钥派生自检
python3 -m wxarchive doctor

# 2) 首次全流程归档（若尚无有效密钥，会自动重启一次微信捕捉密钥并缓存至 keys.json）
python3 -m wxarchive run

# 3) 日常增量同步（直接复用缓存密钥，不重启微信，此时 SIP 已重开也可正常跑）
python3 -m wxarchive run --no-capture

# 4) 双击或在终端打开离线浏览界面
open wxarchive_data/index.html
```

### B. 企业微信（`-p wecom`）

企业微信**无需重启客户端**。若你加入了多个企业，建议先在运行中的企业微信左侧栏依次点选切换加载一遍需要归档的企业，以便一次把所有企业的密钥全部扫出：

```bash
# 1) 查看本机所有企业微信账号（vid / Profile 绑定 / 在线 WAL / 密钥与归档状态）
python3 -m wxarchive -p wecom doctor

# 2) 在线提取所有已加载企业的数据库密钥（需临时关闭 SIP，完成后可重开 SIP）
python3 -m wxarchive -p wecom key

# 3) 日常增量归档：一次性批量同步所有已解锁的企业账号（含 WAL 离线合并，无需退出企微）
python3 -m wxarchive -p wecom run --all --no-capture

#    或仅同步默认主企业 / 指定企业账号：
python3 -m wxarchive -p wecom run --no-capture
python3 -m wxarchive -p wecom --vid <账号vid> run --no-capture

# 4) 打开对应企业账号的离线浏览界面
open wecom_data/<账号vid>/index.html
```

### C. 命令行检索与定向 Markdown 切片导出

```bash
# 列出已归档的全部会话、消息数与时间跨度
python3 -m wxarchive list
python3 -m wxarchive -p wecom --vid <账号vid> list

# 中文子串全文检索（个人微信 / 企业微信通用）
python3 -m wxarchive search "方案评审" --limit 50
python3 -m wxarchive -p wecom search "合同"

# 按会话 + 时间段导出带图片与附件的独立 Markdown 打包目录（生成 chat.md + media/）
python3 -m wxarchive md --talker "产品研发群" --from 2026-01-01 --to 2026-06-30 -o ./export_rd
python3 -m wxarchive -p wecom --vid <账号vid> md --talker "项目组" --keyword "里程碑"

# 若只想生成单个 .md 文件并直接引用本机归档库中的媒体绝对路径（适合直接放进本机 Obsidian）
python3 -m wxarchive md --talker "文件传输助手" --no-copy-media -o ~/Desktop/notes.md
```

---

## 5. 命令行参数参考

> **参数位置提示**：全局参数（`-p`、`-w`、`--wxid` / `--vid`）需写在**子命令之前**；子命令专属参数（如 `--all`、`--no-capture`、`--talker`）写在**子命令之后**。

### 全局参数与环境变量

| 参数 / 环境变量 | 说明 |
|---|---|
| `-p {wechat,wecom}`, `--platform` | 目标平台：`wechat`（个人微信，默认）或 `wecom`（企业微信） |
| `-w DIR`, `--workdir DIR` | 指定工作目录（个人微信默认 `./wxarchive_data` 或环境变量 `WXARCHIVE_DIR`；企业微信默认 `./wecom_data` 或环境变量 `WECOM_ARCHIVE_DIR`） |
| `--wxid ID` / `--vid ID` | 指定个人微信 `wxid` 或企业微信账号 `vid`（支持 `Profile Hash` 前缀匹配；未指定时自动选择主账号） |

### 子命令一览

| 子命令 | 主要可选参数 | 功能说明 |
|---|---|---|
| `doctor` | — | 检查客户端、SIP、工具链、Python 依赖、FTS5、账号目录、密钥有效性与归档统计 |
| `key` | `[--seconds 45] [--no-restart] [--max-dump-mb 1536]` | 提取并缓存数据库密钥到 `keys.json`（`--seconds` ≥ 1 与 `--no-restart` 仅个人微信断点模式使用；`--max-dump-mb` ≥ 0 仅企业微信内存导出使用，`0` 表示不限） |
| `decrypt` | `[--all]` | 解密原始数据库到 `decrypted/`（个人微信与企业微信均自动执行 `*-wal` 已提交帧离线合并与校验回退，个人微信自动跳过微信客户端本地 `*_fts.db` 分词索引缓存库，`--all` 批量解密全部已解锁企业） |
| `export` | `[--all] [--max-media-mb 50] [--viewer-limit 0]` | 基于已解密的库执行媒体解码/匹配、归一化入库，并生成 `index.html` / `export.jsonl` / `chats.md`（`--max-media-mb` ≥ 0 默认 50，`0` 表示不限体积；`--viewer-limit` ≥ 0 限制离线 HTML 嵌入消息条数，`0` 表示全部） |
| `run` | `[--no-capture] [--all] [--max-media-mb 50] [--viewer-limit 0] [--seconds 45] [--no-restart] [--max-dump-mb 1536]` | 一键跑通全流程：密钥检查/提取 → 解密 → 媒体处理 → 增量入库 → 导出全部产物（各数值参数边界同上：`--seconds` ≥ 1、`--max-dump-mb` ≥ 0、`--max-media-mb` ≥ 0 且 `0` 不限、`--viewer-limit` ≥ 0 且 `0` 导出全部） |
| `list` | — | 按最近活跃时间倒序列出已归档的所有会话 ID、会话名、消息数与起止日期 |
| `search <关键词>` | `[--limit 30]` | 基于 SQLite FTS5 `trigram` 进行极速中文子串全文检索（`--limit` ≥ 1，默认 30） |
| `md` | `[-t/--talker 会话] [--from 起始] [--to 结束] [-k/--keyword 词] [-o/--out 路径] [--no-copy-media]` | 按会话（支持模糊匹配）、时间范围（`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM`）、关键词切片导出带图 Markdown |

---

## 6. 消息与媒体支持矩阵

| 内容类型 | 个人微信 4.x | 企业微信 5.x | 处理细节说明 |
|---|:---:|:---:|---|
| 文字消息 | ✅ | ✅ | 剥离 XML / Protobuf 包装、控制字符与个人微信群聊 `wxid:` 发送者前缀（含引用及历史迁移发言人反补，支持存量增量清洗），保留原文段落与换行 |
| 引用回复 | ✅ | ✅ | 还原「发送者：被引用摘要」（含引用文本、媒体类型及嵌套卡片标题），无原始标签泄漏 |
| **合并转发聊天记录（含多层嵌套）** | ✅ | ✅ | 递归还原为树形结构，界面支持多层面包屑弹窗下钻与单组导出 MD；**转发包内部的图片 / 视频 / 文件一并提取** |
| 图文混排消息 | — | ✅ | 企业微信 `ct=123` 多图混排自动转为转发卡片树，单图配文自动扁平化为带文字的图片气泡 |
| 外链 / 公众号 / 小程序 / 在线文档 | ✅ | ✅ | 提取标题、摘要与可点击 `url`（企业微信额外支持内嵌 JSON 应用卡片与在线文档链接） |
| 图片 | ✅ | ✅ | 个人微信 `.dat`（V2 三段式大图/V0）离线解密为 PNG/JPG/GIF/WebP（按 `_h > 原图 > _t` 三级画质排序，支持跨月与 `hardlink.db` 兜底，`wxgf` 有 `ffmpeg` 时自动转 PNG，增量同步自动自愈升级存量损坏/截断图、降级图、缺失图与低清缩略图并清理孤儿旧文件）；企业微信优先匹配 `_HD` 原图并按文件头魔数修正真实后缀 |
| 视频 | ✅ | ✅ | 本地已缓存的 `.mp4` / `.mov` 明文拷贝落盘，前端可直接内联播放（单文件超 `--max-media-mb` 默认 50MB 时只记路径不重复拷贝） |
| 办公与常规文件 | ✅ | ✅ | `pdf` / `docx` / `xlsx` / `pptx` / `zip` 等按安全文件名拷贝并在浏览界面与 Markdown 中生成附件链接 |
| **语音（含转文字）** | ✅ 转写 + 时长 | ✅ 转写 + 缓存 | 自动提取客户端本地已生成的「语音转文字」文本入库并支持全文检索；`.silk` / `.amr` 音频未内置转码为 MP3 |
| 表情包 | ⚠️ 元数据 | ⚠️ 部分缓存 | 个人微信记录表情 `[表情]` 与 `md5`；企业微信若命中本地静态表情缓存则附带图片 |
| 位置 / 名片 / 系统提示 | ✅ | ✅ | 提取位置 POI 名称、名片昵称、群成员变动与系统通知摘要（个人微信结构化清洗 `<sysmsg>` 撤回与模板占位符噪声，支持存量增量清洗） |
| **未同步到电脑的手机历史记录** | ❌ | ❌ | 桌面客户端仅存储本地已同步的消息；如需归档更早历史，请先通过手机端「聊天记录迁移与备份 → 迁移到电脑」同步 |

---

## 7. 底层原理与架构设计

个人微信 4.x 与企业微信 5.x 在 macOS 上的存储与加密体系截然不同，本项目在底层分别实现专有引擎，并在入库层统一收敛：

| 维度 | 个人微信（macOS 4.x） | 企业微信（macOS 5.x） |
|---|---|---|
| **沙盒容器路径** | `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid>/` | `~/Library/Containers/com.tencent.WeWorkMac/Data/`（自动关联 `WXWork/Data/<vid>/` 与 `Documents/Profiles/<Hash>/`） |
| **数据库加密方案** | **SQLCipher 4**：4096B 页，文件头 16B Salt，每页末尾 80B 保留区（16B IV + 64B HMAC-SHA512），`PBKDF2-HMAC-SHA512`（256000 / 64000 / 4000 轮）派生 32B `encKey`，AES-256-CBC 解密 | **wxSQLite3 变体 AES-128-CBC**：4096B 页，无页尾保留区；每页独立 `key = MD5(raw_key(16B) + LE32(page_no) + "sAlT")`，独立 `IV = MD5(4步 LCG(page_no + 1))`；第 1 页 `offset 16..24` 保留 8B SQLite 头明文碎片作 64 位自校验 |
| **WAL 实时消息支持** | 离线解析 `*-wal` 已提交帧（校验 WAL 累积校验和与每页 HMAC-SHA512），按帧内 `page_no` 解密覆盖合并至主库镜像并经 `PRAGMA quick_check(1)` 校验（异常自动回退主库镜像），无需退出微信客户端 | 离线解析 `*-wal` 提交帧，按帧内真实 `page_no` 独立解密并覆盖合并到主库镜像，无需退出客户端 |
| **密钥提取机制** | 重启微信瞬间由 `lldb` 在 `CCKeyDerivationPBKDF` 下断点，直接读取寄存器入参拿 32B 原始密钥 | 无需重启，`lldb` 只读导出主进程可写内存段至 `0700` 临时目录，即时编译 8 线程 C 校验器匹配所有账号第 1 页，完毕立即物理清除内存切片 |
| **消息体编码** | 按会话分表 `Msg_<md5>`，`zstd` 压缩 XML + `packed_info_data` Protobuf | `data/message.db` + `Messages1/Info.db` 双库融合，纯 Python 无 `.proto` 解析多层 Protobuf / XML / 内嵌 JSON，结合 `conv_snapshot` 补全会话名 |
| **媒体还原策略** | `.dat` V2（AES-128-ECB 头 + 中间明文段 + 单字节 XOR 尾）与 V0（单字节 XOR），支持 PNG/JPG/GIF/WebP/wxgf，由 `kvcomm` 统计文件名中的 UIN `code` 与 `wxid` 经 `MD5(f"{code}{wxid}")[:16]` **纯离线派生**密钥；普通图片与合并转发联合跨月目录、`Rec/`、`RecTmp/Bubble` 与 `hardlink.db` 兜底，并支持增量画质与存量坏图自愈升级 | 本地附件为明文，经「`字节数 + 内容 MD5` → `32位 Hash (_HD 优先)` → `文件名 + 字节数` → `>=4KB 全局唯一字节数`」四级索引定位，并按魔数修正扩展名 |

### 代码模块结构

```text
wxarchive/
├── cli.py          # 统一 CLI 路由分发（-p wechat / -p wecom）与通用查询/切片导出命令
├── paths.py        # 个人微信 4.x 容器、多账号与 kvcomm UIN 发现
├── keycap.py       # 个人微信 lldb CCKeyDerivationPBKDF 断点密钥捕获
├── sqlcipher.py    # 个人微信 SQLCipher 4 按页解密、HMAC-SHA512 校验、两遍流式 WAL 离线合并、quick_check 回退与原子 0600 落盘
├── media.py        # 个人微信离线媒体密钥派生、.dat V2/V0 解密、wxgf 转码与 RecIndex 合并转发媒体索引
├── parser.py       # 个人微信消息 XML / 引用 / 嵌套合并转发 / 语音转文字解析
├── markdown.py     # 双端共享的安全文件名/终端文本净化、时间格式化、合并转发与全量/定向 Markdown 渲染导出工具
├── archive.py      # 统一 SQLite Schema、原子 0600 写盘与个人微信增量入库/定向切片导出构建器
├── viewer.py       # 双端自适应的单文件离线交互式 HTML 浏览与导出界面生成器（原子 0600 落盘，支持 --viewer-limit）
└── wecom/          # 企业微信 5.x 专有引擎子包
    ├── paths.py    # 企业微信多账号发现、<vid> 与 <Profile Hash> 自动绑定、conv_snapshot 解析
    ├── keycap.py   # 在线可写内存段导出 + CommonCrypto/pthread 多线程 C 密钥扫描器
    ├── crypto.py   # wxSQLite3 AES-128-CBC 按页解密、LCG IV 派生、两遍流式 WAL 离线合并、quick_check 回退与原子 0600 落盘
    ├── pb.py       # 零外部依赖的轻量 Protobuf Wire-Format 解码工具
    ├── parser.py   # 企业微信混合编码消息、多层合并转发树、图文混排与内嵌 JSON 卡片解析
    ├── media.py    # 企业微信四级明文附件索引、共享 Downloads 隔离、CacheMapping 解析与文件头魔数后缀修正
    └── builder.py  # 企业微信双套库互补融合、跨库指纹去重与归一化入库构建器
```

---

## 8. 已知限制与常见问题

- **关于关闭 SIP**：macOS 开启 SIP（System Integrity Protection）时会阻止 `lldb` 附加受保护的桌面客户端进程。关闭 SIP 属于全局安全降级，建议遵循**「首次抓密钥时临时关闭 → 抓完存入 `keys.json` 后立即重开」**的原则。只要客户端不重置本地库密钥，后续日常 `run --no-capture` 完全不需要关闭 SIP。
- **本地未缓存的媒体无法凭空恢复**：工具只做纯本地离线提取，不会联网向腾讯服务器拉取资源。你在客户端里从未点开下载过的高清大图/大文件，或已被客户端自动清理的过期视频，界面中会如实提示「本地未缓存该媒体文件」。
- **企业微信部分企业账号未扫出密钥**：企业微信进程内存中只驻留当前登录运行期间实际加载过的企业密钥。若 `doctor` 显示某个历史企业账号未解锁，只需打开企业微信并在左侧栏点击切换到该企业，重跑一次 `python3 -m wxarchive -p wecom key` 即可增量写入密钥池。
- **找不到数据目录**：请确认终端已获得 macOS「完全磁盘访问权限」，且微信 / 企业微信已在当前 macOS 用户下登录并产生过本地消息库。

---

## 9. 隐私安全与免责声明

本工具的设计初衷是**让你在自己的电脑上，完整掌控属于你自己的聊天数据**。

- **100% 纯离线运行**：全程无任何联网请求、无遥测、无上传，所有数据仅保存在你指定的本地目录中。
- **严防敏感产物泄露**：`keys.json`、`decrypted/`、`archive.db`、`export.jsonl`、`chats.md`、`index.html` 及 `media/` 均包含高敏感个人或企业通信内容。仓库 `.gitignore` 已默认拦截 `wxarchive_data/`、`wecom_data/`、`out_*/`、`export_*/`、`md_exports/`、`*keys*.json` 与 `*.db*`；如使用 `-w` 或 `md -o` 指定了自定义输出目录，请务必确保不要将其提交至公开或共享的代码仓库。
- **合规边界与免责声明**：本项目仅供个人对本人合法登录账号的本机数据进行备份与检索自用。群聊及企业会话中包含他人的发言或商业信息，擅自传播、公开发布或用于非授权用途可能违反《个人信息保护法》、企业数据安全规范及客户端用户协议。请使用者自行判断并严守法律与合规边界；因使用本工具造成的任何后果由使用者自行承担。

---

## 10. 致谢与开源协议

- **致谢**：本项目早期基于 [honghaifeng/wechat-archive](https://github.com/honghaifeng/wechat-archive) 的 macOS 个人微信 4.x 归档实现起步，感谢原作者在 SQLCipher 4 解密与 `.dat` 离线媒体密钥派生上的开源整理。在此基础上，本仓库已作为个人魔改项目完成全面重构并彻底与上游解耦独立演进（新增企业微信 5.x 全链路多账号解密与 WAL 合并引擎、多层合并转发及内部媒体精准还原、语音转文字提取、定向 Markdown 切片打包及新一代交互式离线浏览界面等）。
- **开源协议**：本项目代码以 [MIT License](LICENSE) 开源。
