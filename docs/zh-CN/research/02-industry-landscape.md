# 02｜行业 4 大流派与 20+ 代表项目全景调研

[English](../../research/02-industry-landscape.md) | 简体中文

> 调研窗口：2026-01 至 2027-01。
> 信息来源：官方产品文档与开源仓库直接核验 + X（Twitter）与 GitHub 过去 12 个月公开讨论定向检索。

---

## 一、行业格局总览：已分化出 4 大流派

过去一年，随着 Coding Agent 与 Agentic Workflow 大规模进入真实开发与生产环境，“如何不让密钥进入 LLM 上下文”已成为 AI Infra 的热门细分赛道。当前业界已经清晰分化出 **4 个流派**：

### 流派 1：出口代理 / 占位符防火墙（Egress MITM Proxy）
- **代表项目**：**OneCLI**（YC 孵化，Apache-2.0）、**Infisical Agent Vault**、**Varlock**（2026 年 12 月被 Cloudflare 收购）、**iron-proxy**（Paradigm 出品，已被 Hermes Agent / Centaur 采用）、**Docker Sandboxes 凭证代理**、**Claude / Gemini Managed Agents Credentials**、**KnoxCall**、**Shipkey**、**Eclipse Enclave**、**Phantom Secrets**。
- **做到哪**：Agent 沙箱和环境变量里只拿到占位符（如 `{{secret:stripe}}`、`onecli-managed`）或短期代理令牌；真实密钥只在 HTTP/WebSocket 出口代理层、且命中域名/路径白名单时才替换注入，密钥全程不进入沙箱和模型上下文。其中 **Shipkey** 做到了云端 Agent 中途发起申请、用户手机 Passkey 审批后即刻生效；**Infisical Agent Vault** 额外通过本机端口转发覆盖了 Postgres/MySQL/Redis/SSH。
- **短板**：
  - 强依赖**提前在后台配好 Vault 与域名路由**，解决不了聊天/工单里临时随手递一个测试账号密码的场景；
  - 对**网页表单登录（如 Playwright 自动化）、不认 `HTTPS_PROXY` 或固定 CA 的客户端、gRPC/WebSocket、本地脚本读 `.env`/私钥**覆盖弱；
  - MITM 网关本身成为单点故障、密钥集中点与供应链高价值攻击目标（如 Docker Sandboxes 的 CVE-2026-136998、iron-proxy 曾被绕过 MCP 白名单与 Postgres RLS）。

### 流派 2：本地 Broker + 受控子进程包装（Local Broker & Subprocess Injection）
- **代表项目**：**HASP**（https://gethasp.com/，GitHub ★327）、**Sigillo**（https://sigillo.dev/）、**2password**（kitlangton，GitHub ★371）、**fnox**（https://github.com/jdx/fnox）、**Relic**（GitHub ★209）、**Rowel**（GitHub ★1,127）、**Wardgate**（GitHub ★137）、**agent-secrets**（Go，https://github.com/joelhooks/agent-secrets）、**Kontext CLI**、**aquaman** / **skm** / **Secret Shuttle**、以及传统 `op run` / `doppler run`。
- **做到哪**：
  - **HASP** 细节最扎实：支持环境变量 / `0600` 临时文件 / 临时 `.env` 三种交付、**24 小时授权硬上限（单次/会话/时间窗）**、HMAC 链式审计，以及**覆盖 11 种编码的流式输出脱敏**（原文、base64 标准与 URL 变体、base32、十六进制大小写、URL 编码、JSON 转义、HTML 实体、双重百分号编码、Unicode 转义）；
  - **fnox** 架构非常清晰：核心拆成独立 `fnox-core` 库，CLI/MCP 只做薄壳；
  - **2password** 在 X 上单帖获得 1,883 赞、17.5 万浏览，验证了开发者对轻量代理的强需求。
- **短板**：
  - 几乎全是**单机开发者视角**（由人提前手动 `add` 进本地 Vault）；
  - 没有多人 × 多 Agent 协作线程，没有「换 Agent 不继承」的权限边界，也没有对话输入自动检测改写；
  - 若把 `run` 直接包在整个 Agent 进程外层，Agent 拥有 bash 权限时 `env` 或报错栈仍会把密钥送回上下文。

### 流派 3：编码 Agent 平台内置「会话级凭据」与对话占位符插件
- **代表项目**：**Devin**（Secrets & Site Cookies）、**OpenHands**（Secret Registry）、**Muse 安全输入（Meta）**、**Seedguard**（Hermes 插件）、**Hermes secret-vault**、**secretgate**（独立本地占位符工具）、**Browser Use**（1Password + `bu_2fa_code` 占位符）。
- **做到哪**：
  - **Devin**：支持任务跑到一半弹出**对话内凭据卡片**向人索取账号密码、浏览器 Cookie、2FA TOTP，默认仅限当前会话、不存全局，且按需绑定到单条命令而非平铺全 shell；
  - **OpenHands**：支持 `update_secrets` 动态回调源，自动识别 bash 引用的变量后按需注入；
  - **Seedguard / Hermes secret-vault**：检测聊天消息里的密钥 → 替换为占位符 → 运行中限时授权 → 输出脱敏；
  - **secretgate**：独立支持 Claude Code / Codex / OpenCode，将提示词、文件和输出里的密钥换成占位符（含 Base64/Hex 单层编码）。
- **短板**：
  - Devin / OpenHands / Muse 强绑定封闭平台，无法作为开源模块复用；
  - Seedguard 绑死 Hermes Agent（Python 插件），且曾被社区指出拦截点晚于本地会话落盘；
  - secretgate 偏文件写回还原，不做按任务/指定 Agent 的限时授权与中途补授权。

### 流派 4：协议层标准（MCP `URL Mode Elicitation`）
- **代表项目**：**MCP SEP-1036 / `URL Mode Elicitation`**（2025-11 纳入规范，2026-07 规范迭代）。
- **做到哪**：明确禁止用表单模式索要密码、API Key、Token 与支付凭据，专门定义 Agent 运行中通过**带外安全链接（URL）**向人索取敏感信息或完成 OAuth，明文不经过对话与 MCP 客户端；要求展示完整目标域名、用户明确同意，且服务端校验完成者与发起者为同一人。
- **短板**：
  - 只管“拉起外链让人填”的协议壳，不管检测、加密托管、生命周期、子进程注入与脱敏；
  - 实测生态尚不成熟：无头模式（如 `claude -p`）和子 Agent 场景下会被自动取消或缺乏定义；客户端兼容性参差不齐，且存在钓鱼与身份绑定风险。

---

## 二、两道试金石横向核验结果

| 试金石 | 现有主流方案表现 | 结论与对 `shushkey` 的启示 |
|---|---|---|
| **1. 任务中途补授权，能否免重启继续？** | Devin（对话卡片）、Shipkey（Passkey 批复）、MCP URL Elicitation、OpenHands 动态源已支持；静态 env 注入与传统本地 Vault 做不到；X 上几乎没有“中途补网站测试密码”的成熟实测反馈 | 必须把**运行中热拉取（CLI `exec`/`file`）+ 对话内热补授权入口**放进核心架构，彻底摆脱进程启动前静态 env 注入 |
| **2. 同单换人/换 Agent 后，旧授权还能不能用？** | Devin / OpenHands 绑死单会话；HASP / 2password 绑本地目录默认同机共享；OneCLI 同一 vault 成员共享会话；**多人 × 多 Agent 共享工单下的细粒度临时授权（绑工单 + 指定 Agent + 短窗口、换 Agent 不继承）在独立开源模块里目前是空白** | 这正是 `shushkey` 面向 MAS 最硬核、最不可替代的差异点 |

---

## 三、过去 12 个月 X 与 GitHub 热门/新兴项目详细对照表

下表整理自 2026-01 至 2027-01 期间在 X（Twitter）和 GitHub 上获得显著关注或具有代表性的 15+ 个 Agent 密钥管理项目（已排除前文单列详述的 OneCLI / HASP / Shipkey / Infisical Agent Vault / 1Password Agentic AI，作为补充全景）：

| 项目 / 方案名 | 核心机制 | 传播与社区热度 | 公开吐槽 / 已知漏洞与短板 | 参考链接 |
|---|---|---|---|---|
| **Varlock** | 代理占位符：Agent 只读 `.env.schema`；proxy 模式下代理在链路上替换占位符 | 2026-12 Cloudflare 宣布收购（1,186 赞、16.1 万浏览）；GitHub ★5,705 | [Issue #1294](https://github.com/dmno-dev/varlock/issues/1294)：OpenCode 后台运行时每条命令重弹 Touch ID；曾出现长运行 MITM 代理 3 天后仍用过期叶子证书；文档明确声明不支持 HTTP/2（gRPC）、WebSocket 升级及 >2MB/压缩响应清洗 | [Cloudflare 公告](https://x.com/Cloudflare/status/2128130840349606019) · [仓库](https://github.com/dmno-dev/varlock) |
| **2password**（kitlangton） | 本地 Broker：Agent 只拿 `op://` 引用，`run` 时把明文注入子进程；可给 Agent 单独配 vault 与服务账号 | 2026-10 发布帖 1,883 赞、1,277 收藏、17.5 万浏览；GitHub ★371 | [Issue #1](https://github.com/kitlangton/2password/issues/1)：`run` 只是注入，Agent 可选一个打印变量的子进程或把密钥发往任意地址；[Issue #11](https://github.com/kitlangton/2password/issues/11)：Windows 上查找 `op` 包含当前目录，恶意仓库放假 `op.exe` 即可窃取服务账号 token | [发布帖](https://x.com/kitlangton/status/2106481559176196140) · [仓库](https://github.com/kitlangton/2password) |
| **iron-proxy**（Paradigm） | 默认拒绝出站的 MITM 出口代理；沙箱只拿 proxy token，出口替换真密钥（已被 Hermes / Centaur 采用） | 2026-04 开源帖 557 赞、680 收藏、8.1 万浏览；GitHub ★946 | 2026-10 曝出隔离 Agent 可绕过 MCP 工具白名单与强制 Postgres RLS（v0.53.0 修复）；评论质疑攻击者可向允许地址探测哪些 token 会被替换 | [开源帖](https://x.com/mslipper/status/2039422148654366764) · [绕过分析](https://x.com/aabid_io/status/2110015681811128811) · [仓库](https://github.com/paradigmxyz/iron-proxy) |
| **Claude Managed Agents 凭证** | 代理占位符：官方称凭证在网络边界替换，Claude 拿不到密钥 | 2026-06 官方帖 252 赞、11 万浏览 | 封闭云托管特性，非开源可嵌入组件 | [帖子](https://x.com/ClaudeDevs/status/2065080009203892302) |
| **Gemini Managed Agents Credentials API** | 代理占位符：仅对可信域名在线路上注入，沙箱代码不接触原始 token | 2026-09 52 赞、19 回复 | 评论追问：可信端点在响应体回显密钥是否脱敏？凭据能否自带预算或速率上限？ | [帖子](https://x.com/_philschmid/status/2104588437454012454) |
| **Docker Sandboxes 凭证代理** | microVM 沙箱 + 宿主机出口代理注入 | Docker 官方帖 41 赞 | [CVE-2026-136998](https://nvd.nist.gov/vuln/detail/CVE-2026-136998)（0.43.0–0.55.0 之前）：已批准的第三方 kit 后续更新即可劫持代理路由，将真密钥发往攻击者域名（0.55.0 修复） | [官方帖](https://x.com/Docker/status/2120252690026443174) · [CVE 报道](https://x.com/DailyDarkWeb/status/2128168706421239909) |
| **Browser Use 网页登录** | 配合 1Password 自动填表；2FA 用 `bu_2fa_code` 占位符，输入时才生成真码；支持 Cookie 同步 | 2026-03 文章帖 228 赞、369 收藏、3.1 万浏览 | 专用于浏览器自动填表生态，非通用多 Agent 凭据交接库 | [帖子](https://x.com/browser_use/status/2031045678411981115) |
| **Muse 安全输入（Meta）** | 对话卡片：搭建 API 集成时通过安全输入界面索要 key，Agent 看不到 | 2026-09 46 赞、5 千浏览 | 封闭产品内置能力 | [帖子](https://x.com/dps/status/2098635456967790973) |
| **Relic** | MCP + 本地 Broker：check 模式只查密钥名；review 模式逐条命令本地审批，Agent 仅得退出码 | GitHub ★209 | README 坦承省略 `--mode` 会启用更宽旧工具集，输出仅做尽力脱敏 | [作者帖](https://x.com/icanvardar/status/2047704684006089097) · [仓库](https://github.com/heycupola/relic) |
| **AgentSecrets** | 代理占位符 + MCP：Agent 只引用密钥名，值在外部解析并传输层注入 | GitHub ★208 | [Issue #5](https://github.com/The-17/agentsecrets/issues/5) 抱怨早期强绑云登录（后开源自托管）；[Issue #8](https://github.com/The-17/agentsecrets/issues/8) Windows Cursor MCP 兼容故障 | [介绍帖](https://x.com/DanKornas/status/2093699934667014157) · [仓库](https://github.com/The-17/agentsecrets) |
| **Wardgate** | 本地 Broker / 凭证隔离网关：代理 API 调用与 SSH，Agent 不接触私钥 | GitHub ★137 | [Issue #6](https://github.com/wardgate/wardgate/issues/6)：sealed credential 不能绑定指定主机、需改造客户端调用方式，担心代理被骗解密发往他处 | [介绍帖](https://x.com/AISecHub/status/2020586375578333300) · [仓库](https://github.com/wardgate/wardgate) |
| **Rowel** | 本地 Broker：Agent 申请在某处使用条目，人弹窗批准，Agent 只拿 grant id 与结果 | GitHub ★1,127（2019 老项目新增 Agent 能力） | 偏桌面弹窗单机交互，X 上讨论极少 | [仓库](https://github.com/fwdai/rowel) · [agents 文档](https://github.com/fwdai/rowel/blob/main/docs/agents.md) |
| **Eclipse Enclave** | 代理占位符 + 容器沙箱：API Key 占位符仅对批准服务插入真值 | GitHub ★148 | 非防容器逃逸加固边界；配置的 SSH Key 所有会话共享且 SSH 流量不记日志 | [官方帖](https://x.com/EclipseFdn/status/2123374587748491689) · [仓库](https://github.com/eclipse-enclave/enclave) |
| **Seedguard** | 对话消息与工具输出检测密钥 → `[[sg:...]]` → 运行中按工具限时授权 → 输出脱敏 | 早期开源项目，最贴近对话流交接 | 绑死 Hermes Agent（Python 插件）；被社区质疑 CLI 输入已先以明文落盘本地会话 | [发布帖](https://x.com/Quabnation/status/2119574841057517629) · [仓库](https://github.com/Investorquab/Seedguard) |
| **secretgate** | 独立本地工具，支持 Claude Code / Codex / OpenCode，将提示词/文件/输出凭据替换为占位符（含 Base64/Hex） | 独立多 Agent 本地占位符工具 | 侧重写回文件时还原，不做按任务/指定 Agent 的限时授权；部分宿主在钩子前已保存原始提示词 | [仓库](https://github.com/maxgfr/secretgate) |
| **Phantom Secrets / aquaman / skm / Secret Shuttle** | 轻量本地代理或守护进程 Broker（`phm_` / `ss://` 引用、逐次人工审批等） | ★4–★95，早期探索 | 普遍缺乏独立安全审计，且难以透明代理任意 `.env` 或跨多 Agent 协作 | [phantom-secrets](https://github.com/ashlrai/phantom-secrets) · [aquaman](https://github.com/tech4242/aquaman) · [skm](https://github.com/Zazel-pixel/skm) · [secret-shuttle](https://github.com/pdumicz/secret-shuttle) |

---

## 四、最值得直接借鉴的 5 项成熟设计

1. **HASP 的 11 种编码流式脱敏器 + 24h 授权硬上限 + 3 种交付形态（env / `0600` 文件 / 临时 `.env`）**：大幅抬高意外泄露防护下限，且原生覆盖非 HTTP 场景（Playwright、SSH、DB、测试脚本）。
2. **fnox 的“纯核心库 + 薄壳”分层**（`fnox-core` vs CLI/MCP）：保证核心逻辑既能作为 Go module 无缝嵌入宿主平台，也能打包成零依赖独立 CLI。
3. **Devin 的对话内按需索取卡片 + 浏览器 Cookie 支持**：验证了任务中途在对话流里完成轻量授权是最符合人机直觉的交互。
4. **2password 的教训（Issue #1 & #11）**：绝不把 `exec` 包装成“绝对防恶意脚本”的幻觉；查找可执行文件时绝不搜索当前工作目录（cwd），防范恶意仓库劫持。
5. **对齐 MCP `URL Mode Elicitation` 语义**：虽然 V1 不把赌注押在 MCP 消费上，但能力模型与带外授权语义可与 SEP-1036 对齐，便于未来生态接入。
