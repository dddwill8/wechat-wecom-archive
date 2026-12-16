# 项目工程规范

## 运行环境与解释器

- 固定使用仓库内虚拟环境解释器：`.venv/bin/python`
- 非登录 shell 一律显式调用 `.venv/bin/python`，严禁将 `/opt/homebrew/bin` 前置到 `PATH`。

## 架构红线与禁改区

- **依赖边界**：保持仅依赖 `pycryptodome` 与 `zstandard`（标准库优先），离线浏览产物保持单文件离线 HTML（零服务端依赖）。
- **严禁触碰真实数据**：严禁读取、修改、删除或移动工作区内的本机真实归档目录（`wxarchive_data/`、`wecom_data/`、`out_*/`）及 `~/Library/Containers/` 下的微信 / 企业微信真实容器数据。
- **纯离线测试**：所有自动化测试必须 100% 在 `tempfile` 临时目录或内存中使用合成样本运行，严禁依赖本机真实数据库、密钥或外部网络。
- **工作流保护**：严禁修改 `.agents/skills/` 下的任何文件，严禁手动编辑或提交 `scratch/ship-queue/state.json`（及整个 `scratch/` 目录）。

## 验证命令

每次提交或更新 PR 前，必须完整运行以下两条验证命令并确认全部通过：

1. `.venv/bin/python -m compileall -q wxarchive tests`
2. `.venv/bin/python -m unittest discover -s tests -v`

- 队列合入前自动验证配置路径：`.agents/ship-queue.toml`
- Swarm 锁定模型：`gemini-4-neon-medium`

## Issue / PR / Review 规范

- **Issue 必填小标题**：
  - `## 背景与目标`
  - `## 前置依赖`
  - `## 改动范围`
  - `## 不许动什么`
  - `## 实现要求`
  - `## 验收口径`
- **PR 规范**：
  - 首行写 `Fixes #<编号>`
  - 正文列出改动文件、全部验证命令的退出码与末行输出
- **Review 分级**：
  - `BLOCKER`：安全漏洞、丢数据 / 坏数据、触碰禁改区、验证未过、缺验收项
  - `SHOULD_FIX`：边界异常漏处理、关键回归缺测试、文档未同步
  - `OPTIONAL`：非阻塞性改进建议
- **沟通风格**：保持简洁直接。
