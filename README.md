# wxarchive

> macOS **个人微信 4.x** & **企业微信 5.x** 聊天记录纯离线本地归档、全文检索与 Markdown 切片工具。

[![Platform](https://img.shields.io/badge/platform-macOS-000000?style=flat-square&logo=apple)](https://github.com/dddwill8/wechat-wecom-archive)
[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Offline](https://img.shields.io/badge/mode-100%25%20纯离线%20·%20零服务端-2ea44f?style=flat-square)](#隐私安全与免责声明)
[![License](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)
[![LINUX DO](https://img.shields.io/badge/LINUX_DO-友情链接-2b2d42?style=flat-square)](https://linux.do)

把 Mac 本地加密的**个人微信 4.x** 与**企业微信 5.x** 聊天记录，纯离线解开并整理为普通开放文件——生成可全文检索的 SQLite 数据库、结构化 JSONL、按需切片的 Markdown，以及双击即看的单文件离线交互界面 (`index.html`)。无论是长期留档备份、跨会话翻找资料，还是把关键聊天片段导出进 Obsidian / Typora 或投喂给大模型，都能开箱即用。

> **⚠️ 仅支持 macOS**：Windows 版微信与企业微信的进程内存结构、数据库路径和加密细节与 macOS 版完全不同，本项目不适用于 Windows（Windows 个人微信用户可参考 [PyWxDump](https://github.com/xaoyaoo/PyWxDump) 或 [chatlog](https://github.com/sjzar/chatlog)）。

[核心特性](#核心特性) · [使用方法](#使用方法) · [归档产物目录](#归档产物目录) · [命令行参数速查](#命令行参数速查) · [消息与媒体支持矩阵](#消息与媒体支持矩阵) · [常见问题](#常见问题) · [底层原理与架构设计](#底层原理与架构设计) · [隐私安全与免责声明](#隐私安全与免责声明) · [致谢与友情链接](#致谢与友情链接)

---

## 核心特性

- **双端同构归档**：通过 `-p {wechat,wecom}` 一键切换个人微信 4.x 与企业微信 5.x，底层输出同一套归一化 SQLite（含 `FTS5 trigram` 中文子串索引）、JSONL、Markdown 与离线浏览界面。
- **企业微信无感多账号同步**：无需重启客户端，一次在线扫描即可解锁当前内存中所有已加载的企业账号；支持 WAL 离线事务合并与多企业按账号物理隔离。
- **完整还原复杂消息与附件**：文字、引用回复、**多层嵌套合并转发（连同转发包内的图片、视频与文件）**、图文混排、外链/公众号/小程序卡片、已缓存语音转文字、高清图片、视频与办公文件均自动解开落盘并修正真实后缀。
- **零服务端单文件离线浏览 (`index.html` / `archive_hub.html`)**：双击即看、内嵌紧凑 JSON 载荷并按会话建立前端索引，打开默认直达最近活跃会话底部（空库安全回退空状态，离开底部自动浮现「↓ 回到底部」），全量消息按页懒加载无截断；采用气泡上方题头完整展示长昵称与时间、系统提示居中灰字条排版，文件附件渲染为带格式徽标与可读体积的结构化卡片，外链/应用消息呈层次化卡片；支持左侧会话实时搜索（匹配备注与 ID 并展示最后活跃日期）、「当前会话 / 全部会话」检索范围切换（全局检索同步标记并置顶命中会话）、消息类型胶囊快筛（图片视频 / 文件 / 链接卡片 / 合并转发 / 语音）、带中文输入法守卫与防抖的关键词高亮检索、日期区间与快捷时间片筛选、搜索/全局结果一键「定位上下文」跳回原会话对应位置，以及合并转发面包屑下钻、增强型图片灯箱（当前容器队列按钮与 `←`/`→` 翻页、滚轮与按钮缩放、放大后拖拽查看长图）、视频内联播放、跟随系统与手动切换的深色模式（独立页与导航壳页自动联动同步）、勾选批选与交互式 Markdown 导出弹窗；通过 `wxarchive sync` / `wxarchive hub` 可生成双端统一离线导航壳页 `archive_hub.html`，在同一页面内按需懒加载切换个人微信与所有已归档企业微信账号并保留各自浏览现场（已打开会话、搜索词与滚动位置；超上限时自动按最近最少使用回收后台页面，内嵌时自动收起重复的顶底状态栏与重复主题按钮；企业微信账号默认自动展示纯离线提取的企业名称，多账号同名时自动消歧，仍支持 `--alias` 自定义覆盖）。
- **定向 Markdown 切片打包 (`md`)**：支持按会话、起止时间、关键词精准导出独立打包目录（`chat.md` + 精简 `media/`）或直链本机绝对路径的单文件 `.md`，适配知识库沉淀、分享归档与 AI 上下文投喂。
- **极简依赖与安全增量**：仅依赖 `pycryptodome` 与 `zstandard`；首次抓取密钥缓存至 `0600` 权限的 `keys.json` 后即可重新开启 SIP，日常 `--no-capture` 幂等增量同步、不重复入库，自动补齐新增语音转文字与自愈升级损坏/低清图片，并在单账号 `media/` 内按文件内容哈希自动去重（macOS 同盘优先使用 APFS `clonefile` 写时复制克隆，绝不改动源端权限）、自动合并存量重复附件并回收无引用孤儿文件；本轮无新增消息、无资料变动且无自愈变更时，自动跳过 `archive.db` 构建时间戳刷新及重复重写导出文件与导航壳页，实现定时同步零无效写盘。

---

## 使用方法

### 1. 环境要求与安装

- **系统与架构**：macOS（个人微信 `lldb` 抓密钥针对 **Apple Silicon `arm64`**；企业微信内存扫描支持 Apple Silicon / Intel）
- **客户端**：已登录的微信 macOS **4.x** 和/或 企业微信 macOS **5.x** 桌面版
- **Python 与工具链**：Python **3.9+**（自带 SQLite ≥ 3.34 支持 FTS5 `trigram`），以及 Xcode Command Line Tools（提供 `lldb` 与 `clang`）
- **可选依赖**：`ffmpeg`（`brew install ffmpeg`），用于在个人微信遇到 `wxgf`（HEVC 图片/动图容器）时自动抽取首帧转为 PNG

```bash
# 1) 安装 Xcode Command Line Tools（如已安装可跳过）
xcode-select --install

# 2) 克隆仓库并创建虚拟环境
git clone https://github.com/dddwill8/wechat-wecom-archive.git
cd wechat-wecom-archive
python3 -m venv .venv && source .venv/bin/activate

# 3) 可编辑安装（自动安装 pycryptodome 与 zstandard，并注册 wxarchive 命令）
pip install -e .
```

> **提示**：如果你更习惯 `pip install -r requirements.txt` 而不做可编辑安装，将下文命令中的 `wxarchive` 替换为 `python3 -m wxarchive` 即可，所有参数完全一致。

### 2. 首次运行前的一次性准备

1. **开启终端「完全磁盘访问权限」**
   前往「系统设置 → 隐私与安全性 → 完全磁盘访问权限」，为你使用的终端（Terminal / iTerm2 / IDE）开启授权并重启终端，否则无法读取微信 / 企业微信的 `~/Library/Containers/...` 沙盒目录。
2. **仅在首次提取密钥时临时关闭 SIP**
   macOS 开启 SIP 时会拦截 `lldb` 附加客户端进程。建议严格按以下一次性流程操作：
   - 重启进入 macOS 恢复模式，在终端执行 `csrutil disable` 后重启回系统；
   - 运行首次抓密钥命令（密钥将写入 `0600` 权限的 `keys.json`）；
   - **抓取成功后立即回到恢复模式执行 `csrutil enable` 重开 SIP**；
   - 此后日常增量同步使用 `--no-capture` 复用缓存密钥，**不再需要关闭 SIP**。

### 3. 个人微信（默认 `-p wechat`）

```bash
# 1) 环境、账号、密钥与媒体密钥派生自检
wxarchive doctor

# 2) 首次全流程归档（无有效密钥时会自动重启一次微信抓取密钥并缓存至 keys.json）
wxarchive run

# 3) 日常增量同步（重开 SIP 后直接运行：复用缓存密钥、不重启微信、离线合并最新 WAL）
wxarchive run --no-capture

# 4) 打开离线交互浏览界面
open wxarchive_data/index.html
```

> 若只想先完成密钥采集再处理数据，也可以先单独执行 `wxarchive key`，确认写入 `keys.json` 并重开 SIP 后再运行 `wxarchive run --no-capture`。

### 4. 企业微信（`-p wecom`）

企业微信**无需重启客户端**。若你加入了多个企业，建议先在运行中的企业微信左侧栏依次点击切换一遍目标企业，让它们的密钥都加载到进程内存中，一次扫全：

```bash
# 1) 查看本机所有企业账号（vid / 企业名称 / Profile 绑定 / 在线 WAL / 密钥与归档状态）
wxarchive -p wecom doctor

# 2) 在线扫描提取全部已加载企业的数据库密钥（完成后即可重开 SIP）
wxarchive -p wecom key

# 3) 日常增量归档：批量同步所有已解锁的企业账号（含 WAL 离线合并，无需退出企微）
wxarchive -p wecom run --all --no-capture

#    也可仅同步默认主企业，或指定单个企业账号：
wxarchive -p wecom run --no-capture
wxarchive -p wecom --vid <账号vid> run --no-capture

# 4) 打开对应企业账号的离线浏览界面
open wecom_data/<账号vid>/index.html
```

> **语音转文字提示**：若旧版 `keys.json` 是在 `Profile` 绑定前抓取，导致 `VOICE_RECORDS/voice_records.db` 等 Profile 核心库未解锁（`wxarchive -p wecom doctor` 或 `sync` 会提示缺失的库路径），可在打开企业微信并临时关闭 SIP 状态下补跑一次 `wxarchive -p wecom key`，随后运行 `wxarchive sync`（或 `wxarchive -p wecom run --all --no-capture`）即可自动解密并回填历史语音转文字。

### 5. 双端日常一键同步与统一浏览导航 (`sync` / `hub`)

首次分别为个人微信与企业微信抓取并缓存 `keys.json`、重开 SIP 后，日常只需一条命令即可一次性增量同步双端（默认免抓密钥、不重启客户端）并生成/刷新双端统一离线导航壳页 `archive_hub.html`。企业微信账号在导航壳页、单账号 `index.html` 与命令行输出中默认自动展示纯离线提取的企业名称（同名企业多账号自动附带成员名或尾号消歧）；如需自定义名称，仍可通过 `--alias` 覆盖（置空 `ID=` 清除后自动回退至企业名称）：

```bash
# 1) 一次性增量同步个人微信 + 全部已解锁企业微信账号，刷新 archive_hub.html 并自动打开浏览器
wxarchive sync --open

# 2) 为账号设置持久化自定义别名（覆盖默认企业名称，写入对应 archive.db 的 meta 表，后续增量同步自动保留）
wxarchive hub --alias wxid_xxx=个人主号 --alias 1688851234567890=某某科技 --open

#    企微也支持通过唯一 vid 尾号或 Profile Hash 前缀匹配；置空（ID=）可清除自定义别名并自动回退至企业名称：
wxarchive hub --alias 7890=研发部企微
wxarchive hub --alias 7890=

# 3) 仅刷新导航壳页（不重新解密同步），支持自定义输出路径与归档目录
wxarchive hub --hub ./archive_hub.html --wechat-dir ./wxarchive_data --wecom-dir ./wecom_data
```

> **提示**：原有单端 `wxarchive run` / `export`（含 `-p wecom`）在未显式传入 `-w/--workdir` 且默认 `archive_hub.html` 已存在时，完成后会自动顺带刷新该导航壳页。

### 6. 使用离线浏览界面与交互导出

双击打开 `index.html` 即可纯本地查阅全部归档记录（无需启动任何本地服务）：

- **默认视角与会话查找**：打开页面默认进入最近活跃的第一个会话并滚动到最新消息底部（无会话时安全展示空状态），滚动离开底部时右下角自动浮现「↓ 回到底部」快捷按钮；左侧栏顶部固定提供「搜索会话 / 备注 / ID」输入框，实时按会话展示名与 ID 过滤，每个会话副标题同步展示最后活跃日期。
- **范围检索、类型快筛与高亮**：顶部搜索栏提供「当前会话 / 全部会话」切换按钮（支持中文输入法防误触与输入防抖，全局检索下左侧会话列表自动标记命中条数并置顶有命中的会话）；筛选栏支持组合时间区间、快捷时间片（近 7/30/90 天、今年）与消息类型胶囊（全部 / 图片视频 / 文件 / 链接卡片 / 合并转发 / 语音）；命中关键词时在正文（保留可点击链接且不破坏 `href`）、引用与合并转发卡片预览内做转义安全高亮。
- **一键定位聊天上下文**：在「全部会话」视角或处于关键词 / 类型 / 时间筛选态时，每条消息会显示所属会话角标与「定位上下文」按钮；点击后自动切换到该消息所属会话、清空当前遮挡过滤、自动展开覆盖该历史消息的分页窗口，并将目标消息滚动到视口中央短暂高亮闪烁。
- **气泡排版、附件卡片与深色模式**：发言人与时间整合在气泡上方题头完整展示，不再因窄栏截断长群昵称或企业微信部门姓名；系统提示渲染为居中灰字条（勾选模式下仍保留复选框以兼容整段导出）。常规办公附件展示为带格式类型徽标（如 `PDF`、`XLSX`、`DOCX`、`ZIP`、`FILE`）、完整文件名与可读字节体积的结构化卡片（未知大小或为 0 时自动隐藏体积），外链与应用卡片优化标题、摘要与域名层次。页面默认跟随系统明暗配色，独立浏览页与 `archive_hub.html` 顶栏均支持手动切换浅色 / 深色主题并本地记忆（壳页切换或懒加载子账号页面时自动同步主题状态）。
- **多媒体、长图灯箱与嵌套记录**：点击合并转发卡片可多层面包屑弹窗下钻；点击主消息流或合并转发弹窗内的图片进入灯箱预览时，自动收集当前容器内的图片队列，支持按钮与键盘 `←` / `→` 前后翻页（显示 `当前 / 总数`），支持滚轮及 `＋` / `－` / `1:1` / `重置` 缩放并在放大后拖拽平移浏览长截图，`Esc` 或点击空白遮罩关闭并重置状态；视频支持内联播放。
- **勾选批选与 Markdown 导出**：开启顶部「勾选模式」后，支持单选、`Shift+点击` 连续区间选择，以及 `↑ 选以上` / `↓ 选以下` 快捷批选；点击导出即可打开交互式 Markdown 弹窗，一键复制（适合直接粘贴给 AI）、下载 `.md`（可选 Obsidian / Typora 友好的本机绝对路径或相对路径），或直接复制等价的 CLI 独立打包命令。

### 7. 常用进阶场景

```bash
# 查看已归档的所有会话、消息数与时间跨度
wxarchive list
wxarchive -p wecom --vid <账号vid> list

# 中文子串全文检索（个人微信 / 企业微信通用）
wxarchive search "方案评审" --limit 50
wxarchive -p wecom search "合同"

# 按会话 + 时间段导出带附件的独立 Markdown 目录（生成 chat.md + 精简 media/）
wxarchive md --talker "产品研发群" --from 2026-01-01 --to 2026-06-30 -o ./export_rd
wxarchive -p wecom --vid <账号vid> md --talker "项目组" --keyword "里程碑"

# 生成单个 .md 并直接引用本机归档库中的媒体绝对路径（适合直接放进本机 Obsidian）
wxarchive md --talker "文件传输助手" --no-copy-media -o ~/Desktop/notes.md

# 指定自定义工作目录 / 指定个人微信号
wxarchive -w ~/Archives/wechat --wxid <账号wxid> run --no-capture

# 控制大文件拷贝阈值与离线 HTML 体积（0 表示不限）
wxarchive run --no-capture --max-media-mb 100 --viewer-limit 50000
```

---

## 归档产物目录

执行 `wxarchive sync` 或 `wxarchive hub` 后，默认会在当前目录生成双端统一离线导航壳页：

```text
archive_hub.html      # 双端统一离线导航壳页（权限 0600，相对路径 iframe 切换个人微信与多企微账号）
```

### 个人微信（默认 `./wxarchive_data`）

```text
wxarchive_data/
├── index.html        # 离线交互式浏览界面（双击即看，含时间筛选、勾选导出 MD、合并转发弹窗）
├── archive.db        # 归一化 SQLite 数据库（带 FTS5 trigram 中文全文索引）
├── export.jsonl      # 每行一条结构化 JSON 消息（含嵌套合并转发树，便于脚本与大模型消费）
├── chats.md          # 按会话汇总导出的全量 Markdown
├── md_exports/       # 执行 `md` 子命令时的默认定向切片导出目录（按需生成）
├── media/            # 解密/提取后的高清图片、视频、办公文件（含合并转发内部媒体；单账号内按内容哈希自动去重，macOS 同盘优先 APFS clonefile 克隆并自动清理无引用孤儿文件）
├── decrypted/        # 解密并完成 WAL 离线合并的核心归档库镜像（仅保留 4 类核心库，未变动库增量跳过重解并自动清理无关旧库）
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
    ├── media/        # 精准匹配并修正真实扩展名后的高清图片、视频、文件（单账号内按内容哈希自动去重，macOS 同盘优先 APFS clonefile 克隆并自动清理无引用孤儿文件）
    └── decrypted/    # 解密并完成 WAL 离线合并的 data/、profile/ 与 cache_mapping/ 数据库（过滤 FTS 缓存库，未变动库增量跳过重解并自动清理残留旧库）
```

---

## 命令行参数速查

> **参数位置规则**：全局参数（`-p`、`-w`、`--wxid` / `--vid`）必须放在**子命令之前**；子命令专属参数（如 `--all`、`--no-capture`、`--talker`）放在**子命令之后**。

### 全局参数与环境变量

| 参数 / 环境变量 | 说明 |
|---|---|
| `-p {wechat,wecom}`, `--platform` | 目标平台：`wechat`（个人微信，默认）或 `wecom`（企业微信） |
| `-w DIR`, `--workdir DIR` | 指定工作目录（个人微信默认 `./wxarchive_data` 或 `WXARCHIVE_DIR`；企业微信默认 `./wecom_data` 或 `WECOM_ARCHIVE_DIR`；`sync` / `hub` 请改用 `--wechat-dir` / `--wecom-dir`） |
| `--wxid ID` / `--vid ID` | 指定个人微信 `wxid` 或企业微信账号 `vid`（企微支持 `Profile Hash` 前缀匹配；省略时自动选主账号） |
| `WXARCHIVE_HUB` | 统一离线导航壳页默认输出路径环境变量（默认 `./archive_hub.html`，可被 `--hub PATH` 覆盖） |

### 子命令一览

| 子命令 | 主要参数与默认值 | 功能说明 |
|---|---|---|
| `sync` | `[--wxid ID] [--hub PATH] [--wechat-dir DIR] [--wecom-dir DIR] [--alias ID=NAME]... [--open] [--max-media-mb 50] [--viewer-limit 0]` | 双端日常免抓密钥增量同步（个人微信 + 全部已解锁企业微信），应用别名并刷新 `archive_hub.html`（企微默认自动展示企业名称，`--open` 自动打开）；无数据变更且导出文件与页面模板均一致时静默跳过重复生成 `export.jsonl`、`chats.md`、`index.html` 与 `archive_hub.html`（仅 `index.html` 页面模板升级时只刷新 `index.html`，不重写数据库与另两份导出；参数变化或文件缺失时自动重生成） |
| `hub` | `[--hub PATH] [--wechat-dir DIR] [--wecom-dir DIR] [--alias ID=NAME]... [--open]` | 仅应用 `--alias`（覆盖默认企业名称，`ID=` 清除后自动回退）并只读扫描双端有效归档生成/刷新统一导航壳页 `archive_hub.html` |
| `doctor` | — | 检查客户端、SIP、工具链、Python 依赖、FTS5、账号目录（企微附带企业名称）、密钥有效性与归档统计 |
| `key` | `[--seconds 45] [--no-restart] [--max-dump-mb 1536]` | 提取并缓存数据库密钥到 `keys.json`（个人微信断点模式用 `--seconds` ≥ 1 与 `--no-restart`；企微内存导出用 `--max-dump-mb` ≥ 0，`0` 不限） |
| `decrypt` | `[--all]` | 解密原始数据库到 `decrypted/`（双端自动离线合并 `*-wal` 并校验回退；个人微信仅解密核心归档库，双端对未变动库增量跳过重解并清理 `decrypted/` 残留旧库；`--all` 批量解密已解锁企微） |
| `export` | `[--all] [--max-media-mb 50] [--viewer-limit 0]` | 基于已解密库执行媒体处理、归一化入库并生成全部导出产物（`--max-media-mb` ≥ 0，`0` 不限；`--viewer-limit` ≥ 0，`0` 导出全部）；无数据变更且导出文件与页面模板均一致时静默跳过重复生成 `export.jsonl`、`chats.md`、`index.html` 与 `archive_hub.html`（仅 `index.html` 页面模板升级时只刷新 `index.html`，不重写数据库与另两份导出；参数变化或文件缺失时自动重生成） |
| `run` | `[--no-capture] [--all] [--max-media-mb 50] [--viewer-limit 0] [--seconds 45] [--no-restart] [--max-dump-mb 1536]` | 一键跑通全流程：密钥检查/提取 → 解密 → 媒体处理 → 增量入库 → 导出全部产物（各数值参数边界同上）；无数据变更且导出文件与页面模板均一致时静默跳过重复生成 `export.jsonl`、`chats.md`、`index.html` 与 `archive_hub.html`（仅 `index.html` 页面模板升级时只刷新 `index.html`，不重写数据库与另两份导出；参数变化或文件缺失时自动重生成） |
| `list` | — | 按最近活跃时间倒序列出已归档会话 ID、名称、消息数与起止日期 |
| `search <关键词>` | `[--limit 30]` | 基于 SQLite FTS5 `trigram` 执行中文子串全文检索（`--limit` ≥ 1） |
| `md` | `[-t/--talker 会话] [--from 起始] [--to 结束] [-k/--keyword 词] [-o/--out 路径] [--no-copy-media]` | 按会话（模糊匹配）、时间范围（`YYYY-MM-DD` 或 `YYYY-MM-DD HH:MM`）与关键词切片导出带图 Markdown |

---

## 消息与媒体支持矩阵

| 内容类型 | 个人微信 4.x | 企业微信 5.x | 处理说明 |
|---|:---:|:---:|---|
| 文字消息 | ✅ | ✅ | 清洗包装标签、控制字符与个人微信群聊 `wxid:` 发送者前缀（含历史迁移发言人反补与存量清洗），保留原段落换行 |
| 引用回复 | ✅ | ✅ | 还原「发送者：被引用摘要」（含引用文本、媒体及嵌套卡片标题），无原始标签泄漏 |
| 合并转发（含多层嵌套） | ✅ | ✅ | 递归还原为树形结构，支持界面多层面包屑弹窗与单组导 MD；**转发包内的图片/视频/文件一并提取** |
| 图文混排 | — | ✅ | 企微 `ct=123` 多图混排转为转发树，单图配文扁平化为带文字的图片气泡 |
| 外链 / 公众号 / 小程序 / 在线文档 | ✅ | ✅ | 提取标题、摘要与可点击 `url`（企微额外支持内嵌 JSON 应用卡片与在线文档） |
| 图片 | ✅ | ✅ | 个人微信离线解密 `.dat` 为 PNG/JPG/GIF/WebP（优先高清图，支持 `wxgf` 抽帧与增量坏图/低清图自愈升级）；企微结合 `file.db` 元数据桥接（含超长下载标识与合并转发子项序号）优先匹配 `_HD` 原图、按魔数修缀，并支持存量普通图片与合并转发子图增量自愈升级及内部 CDN 长链剥离 |
| 视频 | ✅ | ✅ | 拷贝本地已缓存的 `.mp4` / `.mov` / `.m4v` / `.webm` 并支持内联播放（企微按真实视频体积、MD5、容器白名单路径与 `file.db` 元数据桥接严格区分真视频与首帧封面，支持存量首帧图污染纠偏；超 `--max-media-mb` 默认 50MB 时只记路径不重复拷贝） |
| 办公与常规文件 | ✅ | ✅ | `pdf` / `docx` / `xlsx` / `pptx` / `zip` 等按安全文件名拷贝并在界面与 Markdown 中生成附件链接 |
| 语音（含转文字） | ✅ 转写 + 时长 | ✅ 转写 + 时长 + 可播音频 | 提取语音秒级时长（`[语音 N″]`）与本地已生成的「语音转文字」正文（企微支持 `voice_records.db` 与 `extra_content` / `local_extra_content` / `local_extra_content_translate_info` 多附加列增量补全及存量无时长 `[语音]` 自愈）入库并支持全文检索；命中 `.m4a` / `.mp3` 等浏览器原生音频时内联 `<audio>` 播放，`.silk` / `.amr` 不再误报未缓存或生成无效附件链接 |
| 表情包 | ⚠️ 元数据 | ⚠️ 部分缓存 | 个人微信记录 `[表情]` 与 `md5`；企微命中本地静态表情缓存时附带图片 |
| 位置 / 名片 / 系统提示 | ✅ | ✅ | 提取位置 POI、名片昵称、群变动与系统提示（个人微信清洗 `<sysmsg>` 撤回与模板占位符噪声，支持存量清洗） |
| 未同步到电脑的手机历史记录 | ❌ | ❌ | 仅读取桌面端本地已同步数据；更早历史请先在手机端「聊天记录迁移与备份 → 迁移到电脑」后再归档 |

---

## 常见问题

- **Q：关闭 SIP 安全吗？抓完密钥后必须一直关着吗？**
  不需要一直关着。关闭 SIP 仅用于在首次提取密钥时允许 `lldb` 附加客户端进程。只要密钥成功写入 `keys.json`，请**立即重开 SIP**；除非客户端更换本地库密钥，后续日常 `wxarchive run --no-capture` 全程在 SIP 开启状态下即可正常运行。
- **Q：为什么部分高清大图、视频或旧文件没有导出来？**
  本工具 100% 纯离线读取本地磁盘，不会联网向服务器拉取资源。在客户端里从未点开下载的大图/文件，或已被客户端自动清理的过期视频，界面中会如实提示「本地未缓存该媒体文件」。
- **Q：历史语音或模糊图片在客户端重新点过「转文字」/「查看原图」后，重跑同步会更新吗？**
  会。再次运行 `run --no-capture` 或 `wxarchive sync` 时，个人微信与企业微信均会自动补齐语音秒级时长与新增的语音转文字正文（企微含 `voice_records.db` 与 `extra_content` / `local_extra_content` / `local_extra_content_translate_info` 多附加列）并刷新全文索引，同时借助 `file.db` 元数据桥接与本地缓存索引对存量损坏、缺失、低清缩略图（含企微合并转发子图与 `_HD` 高清图升级）及旧版视频首帧封面污染执行原地增量自愈，在单账号 `media/` 内自动归并存量重复内容附件并基于全表活跃物理引用安全清理孤儿残留文件。若企业微信的旧 `keys.json` 是在 `Profile` 绑定前抓取导致 `voice_records.db` 未解锁，可在打开企微并临时关闭 SIP 状态下补跑一次 `wxarchive -p wecom key`，随后 `wxarchive sync` 即可自动解密并回填历史语音转文字。
- **Q：企业微信有多个企业，但某个企业账号没有扫出密钥？**
  企业微信内存中只驻留本次运行期间实际加载过的企业密钥。若 `wxarchive -p wecom doctor` 显示某企业未解锁，只需打开企微左侧栏点选切换到该企业，再重跑一次 `wxarchive -p wecom key` 即可增量补入密钥池。
- **Q：提示找不到数据目录或读取权限不足？**
  请确认当前终端已在 macOS「系统设置 → 隐私与安全性 → 完全磁盘访问权限」中勾选授权并重启终端，且微信 / 企业微信已在当前系统用户下登录并产生过本地消息库。

---

## 底层原理与架构设计

个人微信 4.x 与企业微信 5.x 在 macOS 上的存储与加密体系截然不同，本项目在底层分别实现专有引擎，并在入库层统一收敛：

| 维度 | 个人微信（macOS 4.x） | 企业微信（macOS 5.x） |
|---|---|---|
| **沙盒容器路径** | `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid>/` | `~/Library/Containers/com.tencent.WeWorkMac/Data/`（自动关联 `WXWork/Data/<vid>/` 与 `Documents/Profiles/<Hash>/`） |
| **数据库加密方案** | **SQLCipher 4**：4096B 页，文件头 16B Salt，每页末尾 80B 保留区（16B IV + 64B HMAC-SHA512），`PBKDF2-HMAC-SHA512`（256000 / 64000 / 4000 轮）派生 32B `encKey`，AES-256-CBC 解密 | **wxSQLite3 变体 AES-128-CBC**：4096B 页，无页尾保留区；每页独立 `key = MD5(raw_key(16B) + LE32(page_no) + "sAlT")`，独立 `IV = MD5(4步 LCG(page_no + 1))`；第 1 页 `offset 16..24` 保留 8B SQLite 头明文碎片作 64 位自校验 |
| **WAL 实时消息支持** | 离线解析 `*-wal` 已提交帧（校验 WAL 累积校验和与每页 HMAC-SHA512），按帧内 `page_no` 解密覆盖合并至主库镜像并经 `PRAGMA quick_check(1)` 校验（异常自动回退主库镜像），无需退出微信客户端 | 离线解析 `*-wal` 提交帧，按帧内真实 `page_no` 独立解密并覆盖合并到主库镜像并经 `PRAGMA quick_check(1)` 校验回退，无需退出客户端 |
| **密钥提取机制** | 重启微信瞬间由 `lldb` 在 `CCKeyDerivationPBKDF` 下断点，直接读取寄存器入参拿 32B 原始密钥 | 无需重启，`lldb` 只读导出主进程可写内存段至 `0700` 临时目录，即时编译 8 线程 C 校验器匹配所有账号第 1 页，完毕立即物理清除内存切片 |
| **消息体编码** | 按会话分表 `Msg_<md5>`，`zstd` 压缩 XML + `packed_info_data` Protobuf | `data/message.db` + `Messages1/Info.db` 双库融合，纯 Python 无 `.proto` 解析多层 Protobuf / XML / 内嵌 JSON，结合 `conv_snapshot` 补全会话名 |
| **媒体还原策略** | `.dat` V2（AES-128-ECB 头 + 中间明文段 + 单字节 XOR 尾）与 V0（单字节 XOR），支持 PNG/JPG/GIF/WebP/wxgf，由 `kvcomm` 统计文件名中的 UIN `code` 与 `wxid` 经 `MD5(f"{code}{wxid}")[:16]` **纯离线派生**密钥；普通图片与合并转发联合跨月目录、`Rec/`、`RecTmp/Bubble` 与 `hardlink.db` 兜底，并按 `_h > 原图 > _t` 三级画质排序与增量坏图自愈升级；明文视频/文件同盘优先 macOS APFS `clonefile` 写时复制克隆（`0600` 原子发布、不改源权限），单账号 `media/` 内按 `(size, sha256, ext)` 去重归并并基于活跃 `(st_dev, st_ino)` 清理孤儿残留 | 本地附件为明文，经「`字节数 + 内容 MD5` → `CacheMapping / file.db / lookup_keys / 32位 Hash (_HD 优先)` → `文件名 + 字节数` → `>=4KB 全局唯一字节数`」四级索引定位（共享 `Downloads/` 严格隔离防串号，并按类型与魔数防图片误充视频），自动剥离内部媒体 CDN 长链，支持 `voice_records.db` 转文字与存量无损增量自愈；同盘优先 macOS APFS `clonefile` 写时复制克隆（`0600` 原子发布、不改源权限），单账号 `media/` 内按 `(size, sha256, ext)` 去重归并并基于活跃 `(st_dev, st_ino)` 清理孤儿残留 |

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
├── hub.py          # 双端已归档账号只读发现、meta 别名管理与统一离线导航壳页（archive_hub.html）生成器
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

## 隐私安全与免责声明

本工具的设计初衷是**让你在自己的电脑上，完整掌控属于你自己的聊天数据**：

- **100% 纯离线运行**：全程无任何联网请求、无遥测、无上传，所有数据仅保存在你指定的本地目录中；密钥、解密库与归档产物默认按 `0600` / `0700` 权限原子落盘。
- **严防敏感产物泄露**：`keys.json`、`decrypted/`、`archive.db`、`export.jsonl`、`chats.md`、`index.html`、`archive_hub.html` 及 `media/` 均包含高敏感个人或企业通信内容。仓库 `.gitignore` 已默认拦截 `wxarchive_data/`、`wecom_data/`、`archive_hub.html`、`out_*/`、`export_*/`、`md_exports/`、`*keys*.json` 与 `*.db*`；如使用 `-w`、`--hub` 或 `md -o` 指定自定义输出路径，请务必避免将其提交到公开或共享仓库。
- **合规边界与免责声明**：本项目仅供个人对本人合法登录账号的本机数据进行备份与检索自用。群聊及企业会话中包含他人的发言或商业信息，擅自传播、公开发布或用于非授权用途可能违反《个人信息保护法》、企业数据安全规范及客户端用户协议。请使用者自行判断并严守法律与合规边界；因使用本工具造成的任何后果由使用者自行承担。

---

## 致谢与友情链接

### 友情链接

- **[LINUX DO](https://linux.do)** — 新的理想型社区，真诚、友善、团结、专业。

### 致谢

本项目早期基于 [honghaifeng/wechat-archive](https://github.com/honghaifeng/wechat-archive) 的 macOS 个人微信 4.x 归档实现起步，感谢原作者在 SQLCipher 4 解密与 `.dat` 离线媒体密钥派生上的开源整理。在此基础上，本仓库已作为独立维护项目完成全面重构并与上游彻底解耦演进（新增企业微信 5.x 全链路多账号解密与 WAL 合并引擎、多层合并转发及内部媒体还原、语音转文字提取、定向 Markdown 切片打包及新一代交互式离线浏览界面等）。

### 开源协议

本项目代码以 [MIT License](LICENSE) 开源。
