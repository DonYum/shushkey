# shushkey 前期调研文档索引

[English](../../research/README.md) | 简体中文

本目录汇总了 `shushkey` 立项前完成的全部一手调研材料，包括：

1. **生产级多智能体协作平台的真实痛点复盘**（已脱敏，不含内部域名与具体业务隐私）；
2. **主流产品文档与开源代码直接调研**（OneCLI、Infisical Agent Vault、KnoxCall、Shipkey、HASP、Sigillo、fnox、Kontext CLI、Devin、OpenHands、MCP URL Mode Elicitation 等）；
3. **X（Twitter）与 GitHub 过去 12 个月（2026-01 至 2027-01）四轮定向深挖**（涵盖热门开源项目、编码 Agent 真实吐槽与 issue、三条技术路线争论与实测、同类重合度与安全质疑、命名评估）。

---

## 文档列表

| 文档 | 核心内容 |
|---|---|
| [01-background-and-problem.md](./01-background-and-problem.md) | 为什么立项：多智能体协作中的凭据死锁、真实线上拒单与明文落盘样本、为什么不能简单“禁止传凭据”、检验方案的两道试金石 |
| [02-industry-landscape.md](./02-industry-landscape.md) | 行业 4 大流派全景 + 20+ 代表项目对照表（含核心机制、X/GitHub 传播亮点、已知 CVE/issue 与吐槽原帖） |
| [03-developer-pain-points.md](./03-developer-pain-points.md) | 开发者最痛的 3 个卡点（Codex/Claude 拒单、明文落盘、无中途传递入口）、最流行的土办法，以及 1Password/Vault/静态 env 为什么输给聊天框 |
| [04-architecture-tradeoffs.md](./04-architecture-tradeoffs.md) | 出口 MITM 代理 vs 受控子进程注入+多编码脱敏 vs MCP URL Mode Elicitation：原理、正反方争论，以及在浏览器登录/DB/SSH/多 Agent 交接/中途补授权 5 个真实场景下的表现 |
| [05-positioning-security-and-naming.md](./05-positioning-security-and-naming.md) | 差异化定位（对照 Seedguard/Hermes/secretgate）、安全圈 3 大质疑正面回应、命名排雷与 `shushkey` 核验过程、2 个待补研盲区 |
| [06-v1-design-principles.md](./06-v1-design-principles.md) | 吸收全部调研与多轮安全评审后收敛出的 V1 模块形态、前端拦截、能力令牌、消费交付、旧 CLI 兜底与历史明文治理底线 |
| [07-browser-agent-login-secrets.md](./07-browser-agent-login-secrets.md) | 浏览器 / Playwright Agent 自动登录专项调研：DOM/截图/trace/HAR/storageState 回流路径、预登录态/受控填表/站点源绑定模式对比与真实失败案例 |
| [08-realtime-secret-detection-pitfalls.md](./08-realtime-secret-detection-pitfalls.md) | 聊天框实时凭据检测与粘贴改写踩坑调研：熵陷阱、中文/成对凭据漏检、协议 ID/图片误报、草稿/Undo/IME 与多行 `.env` 前端 UX 雷区 |

---

## 一页纸核心结论

1. **真实痛点不是伪需求，且是跨平台共性问题**：
   - 在多智能体协作和 Coding Agent 生态中，用户既要给临时账号密码（测试站登录、临时 API Key、`.env`），又会被 Codex/Claude 等模型拒单或面临明文永久落盘。
   - `claude-code #90301` 一语道破本质：**需要提前配置的安全路径，在临时需要凭据的那一刻永远会输给聊天框。**
2. **行业已分化出 4 大流派，但正好留了一块真空白**：
   - 出口代理（OneCLI / Varlock / iron-proxy / Infisical）偏重「提前配好 Vault + HTTP API 出口替换」；
   - 本地 Broker（HASP / Sigillo / 2password / fnox）偏重「单机开发者手动录入」；
   - 封闭平台会话凭据（Devin / OpenHands）无法复用到外部多智能体系统；
   - 协议层（MCP URL Mode Elicitation）只有拉起外链的协议壳，缺少托管、生命周期与消费引擎，且在无头/子 Agent 场景支持薄弱。
   - **真正尚未被独立开源库做透的空白**：**面向多人 × 多 Agent 协作的「对话输入无感检测转短句柄 + 绑任务/指定 Agent 隔离 + 运行中途免重启补授权 + 单条子命令消费与多编码脱敏」**。
3. **两个最直接的参照系**：
   - **交互闭环看 [Seedguard](https://github.com/Investorquab/Seedguard)**（检测聊天 → 占位符 → 运行中限时授权 → 输出脱敏，但绑死 Hermes 且拦截点过晚）；
   - **底层交付看 [HASP](https://gethasp.com/)**（24h 硬上限、env/`0600` 文件/`.env` 三种交付、11 编码流式脱敏、链式审计，但纯单机手动录入）。
4. **V1 坚决守住 4 条底线**：
   - **纯 Go 核心库 + 薄 CLI**（宿主通过 Go module 嵌入复用已有 DB/主密钥，首版不做独立微服务）；
   - **检测早于草稿保存 + 手动框选一等公民 + 评论留语义标签**（`密码：[凭据 $T1]`，不静默改写、不拦死用户）；
   - **`T1` 只是标签，鉴权靠宿主作用域能力令牌**（绑工单 + 指定 Agent + 运行窗口，换 Agent/复制工单不继承，补授权仅限人类发起）；
   - **诚实声明安全边界**（非 E2E、单条子命令按需注入而非包住整个 Agent 外层、显式 PATH 安全、多编码脱敏防意外泄露而非防恶意脚本读取）。
