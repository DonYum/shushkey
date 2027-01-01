# 03｜开发者真实痛点：模型拒单、明文落盘与 Vault 为什么输给聊天框

[English](../../research/03-developer-pain-points.md) | 简体中文

> 来源：X（Twitter）公开讨论（主要集中于 2026 年 12 月）+ GitHub 主流 Coding Agent 仓库（Claude Code、Codex、OpenClaw、OpenHands）真实 Issue 统计。

---

## 一、最痛的 3 个卡点

### 卡点 1：模型拒绝使用用户亲手提供的凭据，自动化直接卡死在登录/鉴权一步

真实社区反馈显示，不只是我们在生产环境高频踩到的 Codex 拒单，**Claude 生态（尤其是 Claude 桌面版 Code 标签页、Claude Code 与 Claude in Chrome）同样存在大规模拒用聊天正文明文凭据的现象**：

- 规则层往往禁止“输入密码进行认证”，**哪怕用户在对话里明确授权也解除不了**：
  - [@avi_eisen（2026-12-24，18 赞）](https://x.com/avi_eisen/status/2136093983940198681)：让 Claude Opus 使用刚创建的 API Key 被拒；让它先把 Key 存成文件再用，再次被拒。
  - [@BrickaBarry（2026-12-29）](https://x.com/BrickaBarry/status/2137941650139689367)：吐槽模型拒绝使用一次性 API Key，理由是“无法从聊天判断这个 Key 是否属于粘贴它的人”。
  - [@SIAxiom（2026-12-20，50 赞）](https://x.com/SIAxiom/status/2134798399342018792)：默认设置下 Claude 不肯帮忙存密码，用户说“没事，我相信你”也无效。
- GitHub 典型 Issue 案例：
  - [claude-code #106890](https://github.com/anthropics/claude-code/issues/106890)：用户吐槽自己成了“替 Agent 输密码的人”。
  - [claude-code #113961](https://github.com/anthropics/claude-code/issues/113961)：拒绝使用密码 SSH 登录用户自己实验室的测试机。
  - [claude-code #121309](https://github.com/anthropics/claude-code/issues/121309)：用户明确同意后，仍拒绝登录 Apple 沙盒测试账号。
  - [claude-code #121686](https://github.com/anthropics/claude-code/issues/121686)：同一部测试手机在一个项目里解锁了约 20 次，换到另一个项目里每次都拒绝（策略不可预测）。

### 卡点 2：凭据以明文永久留在会话记录、历史文件与本地配置里

- **泄露来源不只是用户粘贴**：Agent 在排查问题时经常自己执行 `cat .env` 或 `echo $OPENAI_API_KEY`，命令输出里的密钥会直接写进会话日志（[@Sunny030100，2026-12-29](https://x.com/Sunny030100/status/2137930200272748661)）。
- **默认落盘与清理盲区**：
  - Claude Code 默认将会话明文保存在 `~/.claude/projects/`（保留 30 天），而用户输入的提示词另存于 `~/.claude/history.jsonl`，30 天自动清理并不管这个文件（[@JoseCSancho，2026-12-31](https://x.com/JoseCSancho/status/2138653177020875106)）。
  - 也有开发者发现 `.claude/settings.local.json` 里残留明文 API Key（[@nilidoro，2026-12-27](https://x.com/nilidoro/status/2136983313986265110)）。
- 对应的高呼声功能请求：
  - [claude-code #115220](https://github.com/anthropics/claude-code/issues/115220)：要求内容发给模型前自动脱敏。
  - [codex #67945](https://github.com/openai/codex/issues/67945)：要求工具输出进入历史记录前遮蔽凭据。

### 卡点 3：任务跑到一半需要凭据时，没有正规的临时传递入口

- [claude-code #90301](https://github.com/anthropics/claude-code/issues/90301)：统计了当时 **18 个相关未解决请求**，一针见血指出“聊天框是唯一的传递渠道，而聊天内容会落盘”。
- [claude-code #29910](https://github.com/anthropics/claude-code/issues/29910)：要求内置密钥管理（23 条评论）。
- [codex #47183](https://github.com/openai/codex/issues/47183) 与 [#22029](https://github.com/openai/codex/issues/22029)：分别要求遮蔽式凭据输入与本地密钥库。
- **[openclaw #227994](https://github.com/openclaw/openclaw/issues/227994)（极其关键的竞品踩坑）**：OpenClaw 已经实现了遮蔽式凭据输入，但用户指出**这样存进去的密钥无法交给容器或 systemd 服务使用，所以绝大多数人还是退回直接粘贴进聊天**。
- [OpenHands #19598](https://github.com/OpenHands/OpenHands/issues/19598)：用户强烈呼吁“能在对话输入框里只给当前对话授予一个密钥”。

---

## 二、目前社区最流行的“临时土办法”

综合大量讨论，开发者摸索出最常见的 workaround 是：

> **绝不把凭据明文贴进对话正文，而是自己先写进本地 `.env` / 文件或环境变量，只告诉 Agent 变量名或文件路径。**

典型案例：
- `@avi_eisen` 的绕法是另开一个新会话让它把 key 存成文件，再把路径带回原会话；
- [@wardrack](https://x.com/wardrack/status/2136152197465305395) 与 [@hugeleezi](https://x.com/hugeleezi/status/2136095296996393337) 指出：模型拒单往往是因为明文 key 直接出现在对话上下文里，一旦改为环境变量名或文件路径，模型就将其当作常规配置正常执行；
- 中文社区同样普遍建议“放环境变量、别贴聊天框”（[@PeterTao12，2026-12-13](https://x.com/PeterTao12/status/2132101419511791799)）。

**但土办法的两个致命局限**：
1. `.env` 和静态环境变量本身仍是明文——只要 Agent 自己 `cat .env` 或报错栈把环境变量打印出来，密钥依然会进入上下文与本地历史；
2. 对普通测试/业务同事（甚至远程多智能体协作场景）完全不可用——用户根本没法登录 Agent 所在的执行机去改 `.env`！

---

## 三、为什么大家不愿直接用 1Password、Vault 或静态环境变量？

按社区证据强弱排列，四个核心原因精准解释了为何重型安全工具打不赢聊天框：

1. **需要提前配置，临时要用的那一刻永远来不及（头号原因）**：
   - `claude-code #90301` 明确指出：**需要事先配置的安全路径在临时需要的那一刻用不上，每一次都会输给聊天框。**
   - `claude-code #29910` 指出 Doppler 和 1Password CLI 需要命令行配置和环境初始化，非工程师根本不会用。
2. **静态环境变量和 `.env` 本身仍是明文，且会被子进程继承**：
   - Agent 读到后照样进入上下文和日志；`#90301` 评论区也提醒环境变量会无差别泄露给所有子进程。
3. **1Password 等 MCP 集成存在消费断层与过度暴露**：
   - 官方 MCP 只返回密钥名或挂载本地 `.env`（[@1PasswordDev，2026-12-22，253 赞](https://x.com/1PasswordDev/status/2135448608015102463)）；
   - 但挂载出来的 `.env` 一旦批准，本机任意进程都能读（[@hyu001225，2026-12-30](https://x.com/hyu001225/status/2138112642778808436)）；
   - **真实踩坑**：有用户反馈装了 1Password MCP，但 Agent 根本不调 MCP，直接跳过它去跑 `op` 命令行（[@alex_mikhalev，2026-12-27](https://x.com/alex_mikhalev/status/2137314734739427565)）。
4. **平台与协作覆盖不全**：
   - 连接器只能绑单一 1Password 账号（[claude-code #113554](https://github.com/anthropics/claude-code/issues/113554)）；
   - 手机端无法批准 1Password 的凭据请求（[claude-code #120675](https://github.com/anthropics/claude-code/issues/120675)）。

---

## 四、对 `shushkey` 的直接设计印证

1. **聊天输入/粘贴就地接管 + 一等手动入口**，直接解决 `#90301` 的“临时那一刻输给聊天框”；
2. **改写为 `T1`/`T2` 短句柄（正文明文不入上下文）**，直接同时解决 Codex 与 Claude 的明文拒单问题；
3. **消费端必须优先做 CLI（`exec` / `0600` 临时文件）且兼容容器环境**，直接避开 `openclaw #227994`（遮蔽了但容器拿不到）和 1Password MCP（Agent 绕过 MCP 直接跑 CLI）两个实测大坑。
