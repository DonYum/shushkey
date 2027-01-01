# shushkey

> **Paste your `.env` or test password into any agent. They get `T1`, not your password.**
>
> 面向多智能体协作（MAS）的轻量独立 Go 核心库与 CLI：**对话流临时凭据交接引擎（Conversational Ephemeral Secret Handoff）**。

---

## 为什么做 shushkey（立项背景）

在真实的生产级多智能体协作平台（以工单、评论、群聊驱动多个编码与自动化 Agent 协同工作）中，团队很快会撞上一个极高频、极难受的**三难死锁**：

1. **不给凭据，任务卡死**：大量真实研发与测试任务绕不开临时凭据——例如让 Playwright/浏览器 Agent 登录测试环境复现 Bug、连接测试数据库排查数据、或携带一次性测试 API Key 验证接口。
2. **发进聊天框，泄密又拒单**：用户顺手把测试账号密码或 `.env` 贴进工单评论后，一方面明文立刻落盘到聊天记录、草稿、标题生成与 LLM 上下文里；另一方面，**Codex、Claude 等主流编码 Agent 的安全策略会直接拒绝使用聊天正文里出现的明文凭据**，导致“用户冒着泄密风险给了密码，Agent 反而拒干”。
3. **重型密钥库在“临时那一刻”永远输给聊天框**：现有企业密钥库（1Password、Doppler、Vault、静态环境变量或 HTTP 出口代理）都要求提前在后台配置 Vault、域名路由与环境变量；对普通业务/测试同事或临时一次性账号密码，临时要用的那一刻大家永远会退回直接粘贴进聊天框。

**一刀切地“在平台禁止凭据传输”不可接受**——那会让以前能做完的事在多智能体平台上直接卡死。我们需要一个专门解决**“人机对话流里随手交付临时凭据”**的轻量独立模块，既能原生嵌入多智能体平台，也能复用到任意 Coding Agent / MAS 生态中。

---

## 核心理念与工作流

```text
用户粘贴/输入密码或 .env（早于草稿落盘与发送）
        │
        ▼  [1. 实时检测 + 手动框选一等入口 + 改写前预览]
评论/聊天正文仅保存带语义标签的短句柄：
  "测试站登录账号：demo_qa，密码：[凭据 $T1]"
        │
        ▼  [2. 宿主加密暂存 + 作用域能力令牌]
凭据密文绑定 (workspace, task/thread, target_agent, run_window)
  • 默认限时过期 / 单次运行内可重试 / 阅后即焚（句柄失效）
  • 同工单改派或换另一个 Agent 拿同一个 T1 → 直接拒绝
  • 任务跑到一半普通成员可补授权 → 原任务免重启继续执行
        │
        ▼  [3. 按需单条子命令消费 + 多编码流式脱敏]
Agent 通过 shushkey exec / shushkey file（0600 临时文件）按需注入单条命令
  • 不平铺整个外层 Agent 进程环境
  • stdout/stderr 实时做 11 种编码流式脱敏，防止意外回流进 LLM 上下文
```

### 两个最核心的验证场景

1. **任务中途免重启补授权**：Agent 执行到一半发现缺少测试站密码，普通团队成员在对话中就地补发一次临时授权，原任务不重启、不丢上下文直接接着跑。
2. **多 Agent 协作下的严格权限隔离**：同一工单改派给另一个 Agent，或被复制/转交后，旧的 `T1` 授权绝不自动继承；仅仅复制 `T1` 文本本身不具备任何权限。

---

## 与现有方案的关系（为什么不只是一个重复造轮子）

经过对 2026–2027 年行业 4 大流派与 20+ 开源/商业项目的深度调研，业界已有工具绝大多数解决的是 **「密钥已经提前放进 Vault 后，Agent 怎么调用外部 HTTP API」**；而在 **「多人 × 多 Agent 协作对话流中的临时凭据交接」** 这一象限仍存在明显空白：

| 最相近参照 | 做到什么程度 | 与 `shushkey` 的核心差异 |
|---|---|---|
| **[Seedguard](https://github.com/Investorquab/Seedguard)** | 交互闭环最接近：检测聊天密钥 → 替换 `[[sg:...]]` → 运行中按工具限时授权 → 输出脱敏 | 绑死在 Hermes Agent 的 Python 插件，按单 Agent 工具授权；且曾被质疑拦截点晚于本地会话落盘 |
| **[HASP](https://gethasp.com/)** | 底层引擎最接近：24h 上限短授权、env / `0600` 临时文件 / `.env` 三种交付、11 编码流式脱敏、链式审计 | 单机开发者手动提前录入，无聊天粘贴自动检测改写，无多 Agent 协作与中途补授权 |
| **[secretgate](https://github.com/maxgfr/secretgate)** | 独立本地工具，跨 Claude Code / Codex / OpenCode 做提示词与文件占位符替换（含 Base64/Hex） | 侧重文件写回还原，不做按任务/指定 Agent 的限时授权与中途补授权 |
| **OneCLI / Varlock / iron-proxy / Infisical Agent Vault** | 出口 MITM 代理在网络边界替换占位符，密钥不进沙箱 | 强依赖提前配 Vault 与域名路由，对网页表单登录（Playwright）、临时账号密码、SSH/本地脚本覆盖弱 |

---

## 诚实的安全边界（Security Model）

`shushkey` 坚持**不夸大安全承诺**，明确区分「防意外泄露与上下文污染」和「防恶意代码读取」：

- **不是端到端加密（Non-E2E）**：嵌入宿主平台时，宿主服务端主密钥负责加解密与鉴权审计。
- **`T1` 不是 Bearer Token**：`T1`/`T2` 只是给人和对话流看的短引用标签；真正鉴权靠宿主签发的作用域能力令牌（绑定工作区、任务、目标 Agent 与运行窗口）。
- **`exec` / `env` / `file` 属于“防意外泄露层”**：一旦把真实凭据注入某个子进程或临时文件，受控脚本如果被提示词注入并刻意打印、编码变形或外传，11 种编码流式脱敏只能拦住绝大多数意外泄露，无法 100% 阻止恶意脚本主动外泄。高敏场景应优先配合受信代理工具代办（如受控登录器或未来扩展的 HTTP 出口代理）。
- **“阅后即焚”的准确含义**：指本地/平台句柄一次性失效与密文销毁，**不等于**自动撤销上游第三方系统里的真实密码，也无法抹除子进程内存里已经读取的副本。

---

## 文档导航

当前仓库已完成前期调研、技术选型拍板（**Go 核心库 + 零依赖 TS 前端检测包 + 开放 4 接口 Host HTTP 协议，MIT 协议**）与 V1 技术设计稿编写，进入实现阶段：

### 设计与决策文档（[`docs/design/`](./docs/design/)）
- [ADR-001｜技术选型与架构决策记录（Go vs Rust 量化评估、性能分析、MIT 协议）](./docs/design/adr-001-tech-stack.md)
- [V1 详细技术设计稿（数据模型、能力令牌、开放 4 接口协议、检测/前端规范、11 编码脱敏与测试矩阵）](./docs/design/v1-architecture.md)

### 前期调研文档（[`docs/research/`](./docs/research/README.md)）
- [调研总览与一页纸结论](./docs/research/README.md)
- [01｜立项背景与真实痛点拆解](./docs/research/01-background-and-problem.md)
- [02｜行业 4 大流派与 20+ 代表项目全景调研](./docs/research/02-industry-landscape.md)
- [03｜开发者真实痛点：模型拒单、明文落盘与 Vault 为什么输给聊天框](./docs/research/03-developer-pain-points.md)
- [04｜三条技术路线横向对比与 5 大场景实测反馈](./docs/research/04-architecture-tradeoffs.md)
- [05｜差异化定位、安全圈 3 大质疑与命名核验](./docs/research/05-positioning-security-and-naming.md)
- [06｜V1 架构与产品设计底线清单](./docs/research/06-v1-design-principles.md)
- [07｜浏览器 / Playwright Agent 自动登录专项调研](./docs/research/07-browser-agent-login-secrets.md)
- [08｜聊天框实时凭据检测与粘贴改写踩坑调研](./docs/research/08-realtime-secret-detection-pitfalls.md)

---

## Roadmap

- [x] 生产场景痛点量化分析与问题拆解
- [x] 行业 4 大流派 + 20+ 项目深度调研（含 X/GitHub 2026–2027 一手社区反馈、浏览器登录与实时检测踩坑专项）
- [x] 定位、安全边界、命名（`shushkey`）、技术选型（ADR-001）与 MIT 开源协议确认
- [x] V1 详细技术设计稿（`docs/design/v1-architecture.md`）
- [ ] Phase 1：Go 核心库（0 三方依赖）+ 薄 CLI + 零依赖 TS 前端检测包 + 跨语言 Golden Tests
- [ ] Phase 2：多智能体平台嵌入式集成试点（验收「运行中途免重启补授权」与「换 Agent 拒权」）

## License

[MIT](./LICENSE)
