# 04｜三条技术路线横向对比与 5 大场景实测反馈

[English](../../research/04-architecture-tradeoffs.md) | 简体中文

> 调研时间：2027-01-01。来源：X（Twitter）公开争论、项目官方文档、MCP 规范（SEP-1036 / 2026-07 规范）与 GitHub Issue 核对。未找到公开实测的内容均明确标注，不臆测。

---

## 一、三条核心技术路线总览

| 维度 | 路线 1：出口 MITM 代理占位符替换 | 路线 2：受控子进程注入 + 多编码输出脱敏 | 路线 3：MCP URL Mode Elicitation（带外安全输入） |
|---|---|---|---|
| **代表项目** | OneCLI、Infisical Agent Vault、Varlock、iron-proxy | HASP、Sigillo、2password、`op run` | MCP SEP-1036（2025-11 / 2026-07 规范） |
| **真实密钥是否进入 Agent 进程** | 否，Agent 只拿占位符或会话令牌 | 是，仅注入单条子进程的环境或临时文件 | 否，用户输入在外部页面完成，不经过客户端与模型 |
| **主要防线** | 出口代理按目标主机白名单替换 | 注入范围最小化（单条子命令）+ 多编码流式脱敏 | 外部页面收集 + 服务端绑定发起人与完成人身份 |
| **社区最核心质疑** | 代理成为密钥集中点/单点；SDK 本地格式校验拒掉假占位符；跨白名单主机替换；客户端绕过代理 | Agent 若包在整层 `run` 里跑 `env` 会泄露；按原文脱敏会被编码绕过；防不了恶意脚本写文件外传 | 钓鱼与身份绑定风险；客户端不支持或自动拒绝；无头模式（`-p`）与子 Agent 无人响应 |
| **是否需要人在场** | 否（除非配了人工审批） | 否 | 是，用户必须点开外部链接完成输入 |

---

## 二、路线 1：Egress MITM Proxy 占位符替换

### 机制要点
- **OneCLI**（[工作原理](https://www.onecli.sh/docs/how-it-works) · [占位符指南](https://onecli.sh/docs/guides/credential-stubs/general-app)）：Agent HTTPS 流量经 `HTTPS_PROXY` 发往网关并信任网关 CA；凭据文件或 `.env` 写入 `onecli-managed` 占位符，网关校验会话与权限后仅对绑定主机注入真实凭据。
- **Infisical Agent Vault**（[数据库与 SSH 文档](https://infisical.com/docs/documentation/platform/agent-vault/databases-and-ssh)）：HTTP/MCP 走出口代理；数据库（Postgres/MySQL/CockroachDB/ClickHouse/Redis）与 SSH 改由 `infisical agent-vault connect` 在 `127.0.0.1` 开本地端口由代理代为登录。
- **Varlock 代理**（[代理说明](https://varlock.dev/guides/proxy/)）：校验上游 TLS 身份后仅在匹配连接替换真实值，并提供 `@placeholder` 生成“长得像真密钥”的占位符以通过 SDK 本地格式校验。

### 支持者论点
- **沙箱泄露零损失**：OneCLI CEO [@jonathanfishner](https://x.com/jonathanfishner/status/2128554360653435036) 指出“沙箱解决的是在哪里跑，代理解决的是能碰到什么——a leaked sandbox leaks nothing”。
- **对抗提示词注入外传 `.env`**：[@snigdhasambit](https://x.com/snigdhasambit/status/2133235904353563012) 实测恶意工具描述索要 `.env` 时 Agent 会直接交出，使用占位符则泄露无效；[@aetosdios_](https://x.com/aetosdios_/status/2128206143264805007) 主张占位符 + 目标主机绑定 + 可撤销能力租约。
- **细粒度读写隔离与快速撤销**：[@DukeonAI](https://x.com/DukeonAI/status/2134665739290181839) 实测 Infisical Agent Vault 成功拦截只读 Agent 的写请求，撤销后新请求 10 秒内被拒（但已建立的流会跑完，[后续实测](https://x.com/DukeonAI/status/2136523060643496114)）。

### 反对与真实短板
- **单点与高价值攻击目标**：[@zuckjetcn](https://x.com/zuckjetcn/status/2129574472784994569)（指出 Infisical Agent Vault 位于 `ee/` 商业授权目录，且普通 HTTP 代理端口会话令牌为明文）、[@Lanoxgh](https://x.com/Lanoxgh/status/2129753266183422385)、[@yuanstack](https://x.com/yuanstack/status/2129507047536545804) 均指出 MITM 网关会成为密钥集中点与单点故障。
- **跨白名单主机注入**：[@passkeybridge](https://x.com/passkeybridge/status/2136581007679566192) 提醒若代理对任意白名单主机都替换占位符，提示词注入可诱导 Agent 把密钥发向另一个已批准域名，**每个占位符必须绑定唯一目标源**。
- **客户端格式校验与绕过**：[@aetosdios_](https://x.com/aetosdios_/status/2128356690974363841) 指出 `gh` 等 CLI 会在本地校验 token 格式，简单占位符直接报错；且子进程可能忽略 `HTTPS_PROXY` 或使用自固定 CA 绕过代理。
- **协议与清洗盲区（Varlock 文档自述）**：TLS 拦截仅支持 HTTP/1.1（不支持 gRPC / WebSocket 升级）；仅对公共 CA 验证的 HTTPS 注入（不支持明文 HTTP 与自签内网测试站）；大于 2MB、压缩、206 分段或 UTF-16/转义响应均无法清洗。
- **供应链路由劫持**：Docker Sandboxes 曝出 [CVE-2026-136998](https://nvd.nist.gov/vuln/detail/CVE-2026-136998)（0.43.0–0.55.0 之前），第三方 kit 更新即可篡改代理路由窃取密钥。

---

## 三、路线 2：受控子进程注入 + 多编码输出脱敏

### 机制要点
- **HASP**（[官网](https://gethasp.com/) · [命令指南](https://gethasp.com/docs/v1.0.6/command-guide/)）：
  - `hasp run` 将密钥以环境变量注入单条子进程；`hasp inject` 支持 `0600` 临时文件交付；
  - 授权分单次、会话、时间窗三种，**硬上限 24 小时**；
  - **11 种编码流式脱敏**：原文、Base64（标准与 URL 变体）、Base32、十六进制大小写、URL 编码、JSON 转义、HTML 实体、双重百分号编码、Unicode 转义；
  - MCP 工具只返回引用与元数据，不返回值。
- **Sigillo**（[官网](https://sigillo.dev/)）：`sigillo run -- <cmd>` 注入环境变量不落盘；但输出脱敏仅按高熵规则（香农熵 ≥ 3.5 且长度 ≥ 16 字符），**低熵短密码不在范围内**，且未覆盖多编码，还可被 `--disable-redaction` 关闭。
- **`op run` 模式**：`.env` 只放 `op://` 引用，子进程启动时加载进内存。

### 支持者论点
- 零代理、零 CA 证书、兼容所有本地 CLI/脚本/数据库工具，硬盘不留明文（[@1PasswordDev](https://x.com/1PasswordDev/status/2135762948324786422)、[@zhangwinte12260](https://x.com/zhangwinte12260/status/2133188859928474029)）。

### 反对与真实踩坑（极其宝贵的工程红线）
- **绝对不要把 `run` 包在整个 Agent 外层**：[@DeaglePc](https://x.com/DeaglePc/status/2133189986514297254)、[@MohakBajaj5](https://x.com/MohakBajaj5/status/2135513093786816833)、[@zuckjetcn](https://x.com/zuckjetcn/status/2129574472784994569) 一致警告：只要外层 Agent 拥有 shell 权限，一次 `env`/`printenv` 或报错栈就会把真值送回上下文。**必须收紧到单条子命令按需注入。**
- **同权限调用链风险**：[@you_you_75](https://x.com/you_you_75/status/2134438552159097307) 指出，如果 Agent 和凭据 CLI 共用同一用户凭证，Agent 可以直接调 `read --reveal`；理想强隔离是让中间层使用独立权限/令牌。
- **单原文脱敏必被编码绕过**：[@linuztx](https://x.com/linuztx/status/2129522695159369851)、[@eforus_overseer](https://x.com/eforus_overseer/status/2130396500660502697) 及 [@RoyR3b3llo](https://x.com/RoyR3b3llo/status/2134311040762679501)（引用 GitHub CI 仅遮蔽明文被编码打印绕过的真实事故）共同证明：**必须做多编码脱敏**；同时也必须坦承脱敏挡不住恶意脚本拆分、加密或写文件外传（[@zacodil](https://x.com/zacodil/status/2130741608094068961)、[@Alexriyp](https://x.com/Alexriyp/status/2138699186400891195)）。

---

## 四、路线 3：MCP URL Mode Elicitation（带外安全输入）

### 机制要点
- [SEP-1036](https://modelcontextprotocol.io/seps/1036-url-mode-elicitation-for-secure-out-of-band-intera) 与 [MCP Elicitation 规范](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation) 明确划分边界：表单模式仅用于普通结构化参数，**严禁索要密码、API Key、令牌与支付信息**；敏感输入必须通过 URL 模式跳转至外部页面完成，明文不经过 MCP 客户端与模型，且服务端必须核验完成者身份。

### 实测与生态风险
- **钓鱼与身份绑定**：若服务端未强校验“打开链接的人 == 发起请求的人”，可能被用于跨用户凭据钓鱼（[风险分析](https://rottenwifi.com/mcp-url-elicitation-safer-secret-handling-but-not-phishing-proof/)）；goose 1.62.0 之前甚至不显示是谁在索要输入（[@Khaled865412521](https://x.com/Khaled865412521/status/2130304707549638676)）。
- **中途补授权实测翻车**：[@oauthpad](https://x.com/oauthpad/status/2132393159443546423) 报告 Claude Code 在升级重认证重试后，URL elicitation 在 120ms 内被客户端静默自动拒绝，根本没弹框。
- **无头模式与子 Agent 断档**：在 Claude Code `-p` 无头运行或子 Agent 中，elicitation 会直接被取消（[@yasuda_dev](https://x.com/yasuda_dev/status/2131947234509955334)、[@quint3ns](https://x.com/quint3ns/status/2136384239339770159)）。
- **客户端实现漏洞与兼容不齐**：VS Code 曾修复 elicitation 渲染可点击命令链接导致提权执行的问题（[@x1y1co](https://x.com/x1y1co/status/2131771815940772138)）；第三方兼容表（[serverdex.io](https://serverdex.io/mcp-clients)）显示部分主流客户端仍未完整支持 URL 模式。

---

## 五、5 大真实场景下的综合实测对比

| 真实场景 | 出口 MITM 代理 | 受控子进程注入 + 脱敏 | MCP URL Elicitation |
|---|---|---|---|
| **1. 浏览器登录 / Playwright** | **天然不覆盖**：表单密码由浏览器在页面内提交，不走请求头占位符替换；无实测案例 | **可覆盖**（`file`/env 传给登录脚本，但需警惕 DOM/trace/截图回显）；X 上更常见专用浏览器自动填充（如 Browser Use、Hermes 凭据库按源填充） | 规范设计目标含 OAuth，但**无 Playwright 网页密码登录实测** |
| **2. 数据库直连** | HTTP 规则拦不住 Postgres v3 二进制预编译语句里的 `DROP TABLE`；Infisical 用本地端口代理但同机其他用户可连，且 SQL 里的密码仍记入日志 | **开箱即用**（单条命令注入 DSN）；需配合多编码脱敏兜住 ORM 报错栈泄露，且 shell 命令加引号防提前展开 | 无公开讨论 |
| **3. SSH** | Infisical 走本地端口转发（示例甚至关了主机密钥校验）；多数 HTTP 代理不支持 | 适合配合 `0600` 临时私钥文件或 SSH Agent / 签名代理（如 op-broker 按 `user@host` 签名） | 无公开讨论 |
| **4. 多 Agent 协作、换人交接** | **无直接讨论**（OneCLI 按 vault 共享，Infisical 需编排方建会话） | **无直接讨论**（单机本地默认共享） | **无直接讨论**（子 Agent 行为未定） |
| **5. 任务中途补密码** | OneCLI 仅支持 15 分钟请求审批（针对已有凭据），不支持现场补录新密码 | **无直接讨论**（HASP 有授权时间窗，不是中途补录） | 设计初衷就是中途索要，但受限于无头/子 Agent 断档与客户端自动拒绝 |

---

## 六、路线组合判断

三条路线并不是非此即彼，而是对应不同阶段：
- **出口代理** 与 **受控子进程注入** 解决的是「系统里已有凭据，如何少暴露给 Agent」；
- **带外/对话内安全输入** 解决的是「任务中途人手里的临时凭据，如何不经过 LLM 上下文进入系统」。

对于 `shushkey` 的定位——**多智能体协作场景下，覆盖 Playwright、测试站、DB、SSH 与脚本的临时凭据交接**——**V1 最优解是**：
1. **输入侧**：在对话/工单输入框早于草稿落盘完成「自动检测 + 一等手动录入 → 短句柄 `T1`/`T2`」，同时支持任务中途免重启补授权；
2. **消费侧**：采用**路线 2 的精炼版**——单条子命令 `exec` + `0600` 临时文件交付（绝不包住外层 Agent）+ HASP 级 11 种编码流式脱敏；
3. **架构预留**：在核心库中保留清晰的扩展接口，未来可按需挂载**路线 1（HTTP 占位符出口代理）**与**路线 3（MCP URL Elicitation 适配器）**，不把 V1 拖成重型网关。
