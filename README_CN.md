<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-light.svg">
    <img alt="Agent Autofill" src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/wordmark-light.svg" width="284">
  </picture>
</p>

<p align="center">
  <strong>AI Agent 专属的本地自动填充保险库</strong> &mdash; 在本机安全记忆并填写账号、表单与 2FA 验证码，密码和 OTP 明文永不进入模型上下文。
</p>

<p align="center">
  <a href="https://pypi.org/project/agent-autofill/"><img alt="PyPI" src="https://img.shields.io/pypi/v/agent-autofill?style=flat-square&labelColor=132d3e&color=006859"></a>
  <a href="https://github.com/lifan-builds/agent-autofill/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/lifan-builds/agent-autofill/ci.yml?branch=main&style=flat-square&label=CI&labelColor=132d3e&color=006859"></a>
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE"><img alt="License: AGPL-3.0-only" src="https://img.shields.io/badge/license-AGPL--3.0--only-1e3a4c?style=flat-square&labelColor=132d3e"></a>
</p>

<p align="center">
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/README.md">English</a> · 简体中文 ·
  <a href="https://clifan.com/agent-autofill/demo/">在线交互演示</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4">30 秒对比视频</a> ·
  <a href="https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md">完整文档</a> ·
  <a href="https://clifan.com/agent-autofill/">官网</a>
</p>

<p align="center">
  <a href="https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/media/agent-autofill-split-30s.mp4"><img src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/media/agent-autofill-demo-10s.gif" alt="分屏对比：普通 Agent 会把密码和 2FA 验证码直接暴露在提示词日志中；Agent Autofill 仅向模型返回不透明句柄，由本地浏览器完成安全填充" width="100%"></a>
</p>

## 快速开始

一条命令自动为本机检测到的客户端（**Claude Code、Antigravity、Codex、Cursor、DeepSeek Harness**）注册本地 MCP 服务与 Skill，并运行 10 秒纯内存合成数据自检：

```bash
uvx --from agent-autofill agent-autofill plugin-setup --all && uvx agent-autofill demo
```

运行 `uvx agent-autofill init` 创建本机加密保险库，搭配 Playwright MCP、OpenCLI 或 [`faster-mac-use`](https://github.com/lifan-builds/faster-mac-use) 后，只需对 Agent 说：*“用 Agent Autofill 帮我登录 example.com。”* 想先零安装体验？打开[在线合成数据演示](https://clifan.com/agent-autofill/demo/)或观看 [33 秒产品导览](https://github.com/lifan-builds/agent-autofill/raw/refs/heads/main/docs/assets/agent-autofill-tour.mp4)。

## 零明文不透明句柄架构

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-light.svg">
    <img alt="零明文不透明句柄架构：Agent 按站点源请求一次性句柄，本机 Keychain 与 Fernet 保险库在内存中解密并经本地回环直接填充浏览器，明文永不进入大模型上下文或日志" src="https://raw.githubusercontent.com/lifan-builds/agent-autofill/main/docs/assets/architecture-light.svg" width="100%">
  </picture>
</p>

| 核心能力 | 实现机制 |
| --- | --- |
| **零明文登录与 Chrome 双写** | Keychain + Fernet 加密 SQLite 保险库签发 60 秒一次性、绑定来源的填充句柄；`generate_and_store_password` 本地生成强密码并同步至 Chrome 密码管理器。 |
| **零完全磁盘访问（Zero-FDA）短信 2FA** | 通过 `faster-mac-use` 无障碍只读快照从 `Messages.app` 提取短信/iMessage 验证码，无需完全磁盘访问权限、不复制 `chat.db`，同时支持只读 Gmail OAuth 与 IMAP。 |
| **无明文语义表单匹配** | `match_form_fields` 仅凭页面字段标签对已保存的身份、地址与偏好分组评分排序，匹配阶段不发送任何隐私值。 |
| **原生 Rust 服务端选项** | 可选 `agent-autofill-rs` 直接复用同一套 Keychain 与 Fernet 保险库（免迁移），支持全部 31 个 MCP 工具与 `fill-server`，并通过 `zeroize` 擦除内存敏感数据。 |

> [!IMPORTANT]
> 本项目坚持纯信息代理与本地优先（macOS 优先，Linux/Windows 核心存储与 CI 已通过）。Broker 绝不直接操控浏览器、发送外发消息或提交表单；执行 Agent 在任何外部提交前必须请求人工即时确认，涉及支付与财务信息强制人工确认。

<details>
<summary><strong>安装选项、客户端配置、Chrome 扩展与首次引导</strong></summary>

- **单客户端免安装配置（`--claude | --codex | --cursor | --antigravity | --dsh`）：** `uvx --from agent-autofill agent-autofill plugin-setup --claude`（Claude 写入 `~/.claude.json`，Codex 写入 `~/.codex/config.toml`，Cursor 写入 `~/.cursor/mcp.json`）。
- **持久化安装与手动导出配置：** 运行 `uv tool install agent-autofill`（或 `pipx install agent-autofill`）后执行 `agent-autofill mcp-install --client claude --write`（去掉 `--write` 仅打印 stdio JSON，便于接入 OpenCLI 等自定义框架）。可与 Playwright MCP（`claude mcp add playwright -- npx @playwright/mcp@latest`）或一体化方案（`uvx --from faster-mac-use fmu setup --antigravity --with-autofill`）配合使用；仅安装 Skill：`npx skills add lifan-builds/agent-autofill`。
- **macOS 首次使用与诊断：** `agent-autofill start`（支持 `--mode demo`、`--mode vault`、`--web` 本地 `/setup` 引导页）、`agent-autofill doctor --strict --task login`（支持 `login | profile | email | messages`）、`agent-autofill inbox-web`（本地只读清单页）、`agent-autofill update --check` / `agent-autofill update`（Homebrew 用户可执行 `brew upgrade agent-autofill`）。
- **可选 Chrome 扩展（无需克隆仓库）：** 从最新 Release 下载并解压 [`agent-autofill-chrome-extension.zip`](https://github.com/lifan-builds/agent-autofill/releases/latest/download/agent-autofill-chrome-extension.zip)，在 `chrome://extensions` 开启开发者模式后加载已解压扩展；启动 `agent-autofill fill-server`，在弹窗中点击 **Pair this browser session** 并执行 `agent-autofill pair-browser --agent-id <agent> --extension-id <id>`。

</details>

<details>
<summary><strong>安全模型、交付模式与零 FDA 2FA</strong></summary>

- **本地加密与脱敏边界：** SQLite 字段均以 macOS Keychain 密钥经 Fernet 加密；IMAP/OAuth 凭据仅存于 Keychain；本地审阅与填充 HTTP 服务严格绑定回环地址（`127.0.0.1` / `localhost` / `::1`）；密码、完整卡号、安全码、邮箱令牌、短信正文和 OTP 绝不写入日志、清单或审计记录。
- **两种显式交付模式：** **直连（`direct`）** 仅向 Agent 返回已批准的指定字段；**扩展桥接 / `delivery="fmu"`** 返回 60 秒一次性来源绑定句柄，密码明文不进入 Agent 输入。通过 `agent-autofill policy form-submission --confirmation always|non-financial` 配置提交确认策略（财务表单始终强制确认）。
- **安全密码生成与 Chrome 同步：** `generate_and_store_password` 直接加密入库（`overwrite=true` 轮换密码并立即作废旧句柄），支持 `signup` / `password_change` / `chrome_save` 双写模式；可用 `agent-autofill chrome passwords-status` 检查同步状态，或通过 `agent-autofill chrome passwords-export --confirm-export` 导出 `0600` 权限 CSV。
- **统一验证码获取（TOTP + 短信 + 邮件）：** 运行 `agent-autofill messages-add && agent-autofill messages-test` 开启基于 `Messages.app` 无障碍接口的来源匹配验证码读取（需在 iPhone 开启短信转发；显式传 `--database` / `--backend db` 仍保留只读 `chat.db` 支持）。`request_otp` 优先读取已保存的 TOTP（`credentials add-totp --credential-id ID`），再在 0–30 秒内轮询短信与邮件（可通过 `otp-alias add` 绑定发件域名或短信品牌）。

</details>

<details>
<summary><strong>MCP 工具面、表单记忆、原生 Rust 与典型流程</strong></summary>

- **精简默认工具面 + 路由器：** `agent-autofill-server` 默认暴露 13 个核心工具（`get_task_context`、`match_form_fields`、`request_credential`、`request_otp`、`request_messages_auth_code`、`write_records` 等）及 `autofill_tools` 路由器（`list` / `describe` / `call` 覆盖全部 31 个操作）。如需客户端逐个审批 31 个独立工具，启动时附加 `--profile full`。
- **三大安全工作流（[Skill 规范](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/SKILL.md)）：** ① **复用已存信息**（先元数据匹配、按源按需短暂读取、外部提交前二次确认）；② **提议新增记录**（遇缺失字段单卡片提供“仅用一次 / 保存到保险库 / 跳过”，批准后经 `write_records` 写入）；③ **从 Chrome 导入**（本地只读读取常用资料与地址分组，详见 `docs/chrome-seed-onboarding.md`；v20 密码与 Passkey 安全跳过）。`record_form_mapping_feedback` 仅记录字段 ID 映射反馈。
- **原生 Rust 服务（`agent-autofill-rs`）：** 完整实现全部 31 个 MCP 工具、Gmail OAuth、IMAP、Messages 与 `fill-server`，与 Python 版共享同一加密库（[编译与验证指南](https://github.com/lifan-builds/agent-autofill/blob/main/rust/README.md#build-and-verify)），客户端配置指向 `agent-autofill-rs serve --service <client>` 即可。

</details>

<details>
<summary><strong>文档导航与本地开发验证</strong></summary>

- **文档索引：** [文档首页](https://github.com/lifan-builds/agent-autofill/blob/main/docs/index.md) · [快速上手](https://github.com/lifan-builds/agent-autofill/blob/main/docs/getting-started.md) · [Chrome 数据导入](https://github.com/lifan-builds/agent-autofill/blob/main/docs/chrome-seed-onboarding.md) · [交付模式](https://github.com/lifan-builds/agent-autofill/blob/main/docs/access-modes.md) · [CLI 手册](https://github.com/lifan-builds/agent-autofill/blob/main/docs/cli.md) · [架构指南](https://github.com/lifan-builds/agent-autofill/blob/main/docs/agent-autofill.md) · [故障排查](https://github.com/lifan-builds/agent-autofill/blob/main/docs/troubleshooting.md) · [支持矩阵](https://github.com/lifan-builds/agent-autofill/blob/main/docs/support-matrix.md) · [扩展指南](https://github.com/lifan-builds/agent-autofill/blob/main/browser_extension/README.md) · [Rust 文档](https://github.com/lifan-builds/agent-autofill/blob/main/rust/README.md) · [评测集](https://github.com/lifan-builds/agent-autofill/blob/main/evals/form_filling/README.md) · [更新日志](https://github.com/lifan-builds/agent-autofill/blob/main/CHANGELOG.md) · [安全策略](https://github.com/lifan-builds/agent-autofill/blob/main/SECURITY.md) · [llms.txt](https://github.com/lifan-builds/agent-autofill/blob/main/llms.txt)
- **测试与校验命令：**

```bash
python3 -m pytest -q tests && node --test tests/agent_autofill/*.test.cjs
ruff check agent_autofill tests && mypy agent_autofill && python3 scripts/check_legal.py
(cd rust && cargo test && cargo clippy --all-targets -- -D warnings)
```

</details>

## 社区与开源协议

感谢 [LINUX DO](https://linux.do) 开源开发者社区的讨论与反馈。

- **核心引擎、CLI、Python/Rust MCP 服务与 Chrome 扩展：** 采用 [AGPL-3.0-only](https://github.com/lifan-builds/agent-autofill/blob/main/LICENSE) 开源，附带 [ATTRIBUTION.md](https://github.com/lifan-builds/agent-autofill/blob/main/ATTRIBUTION.md) 与 [NOTICE](https://github.com/lifan-builds/agent-autofill/blob/main/NOTICE) 中的第 7 条署名条款（本机自用无传染义务；若对外托管或提供网络服务则触发 AGPL 第 13 条源码公开义务）。
- **Agent Skill（`.agents/skills/agent-autofill/` 与 `agent_autofill/bundle/skills/agent-autofill/`）：** 采用 [MIT License](https://github.com/lifan-builds/agent-autofill/blob/main/.agents/skills/agent-autofill/LICENSE)。
- **商标声明（[TRADEMARKS.md](https://github.com/lifan-builds/agent-autofill/blob/main/TRADEMARKS.md)）：** 复制或修改版本须在 README 及 `--version` / About / MCP `serverInfo` 输出中保留以下署名，标明改动，且不得使用 `Agent Autofill`、`agent-autofill` 或 `lifan-builds` 名称：

> Based on Agent Autofill by lifan-builds (https://github.com/lifan-builds/agent-autofill)

Copyright © 2026 [lifan-builds](https://github.com/lifan-builds)。欢迎按照 [CONTRIBUTING.md](https://github.com/lifan-builds/agent-autofill/blob/main/CONTRIBUTING.md) 与 [CLA.md](https://github.com/lifan-builds/agent-autofill/blob/main/CLA.md) 提交 PR。
