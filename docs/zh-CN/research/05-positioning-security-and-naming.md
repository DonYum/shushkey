# 05｜差异化定位、安全圈 3 大质疑与命名核验

[English](../../research/05-positioning-security-and-naming.md) | 简体中文

## 一、定位核验：避免夸大“首创”，打准真正的行业空白

在 X 与 GitHub 定向检索后，确认“把聊天里的密钥替换成占位符”这个思路已经出现少量早期探索项目，因此对外叙事**绝不应自称行业首个聊天占位符工具**，而应精准锚定尚未被做透的真正空白：

### 高度重合项目对照
1. **[Seedguard](https://github.com/Investorquab/Seedguard)**（[X 发布帖](https://x.com/Quabnation/status/2119574841057517629)）：目前交互闭环最接近。检测聊天消息和工具输出里的密钥，替换为 `[[sg:...]]`，运行中给指定工具限时授权并做输出脱敏。但它是**绑定 Hermes 的 Python 插件**，按工具授权，不是面向多 Agent 与工单任务的独立通用库，且因拦截晚于本地会话写入遭到社区质疑。
2. **[Hermes secret-vault](https://hermes-agent.nousresearch.com/marketplace/secret-vault)**：在网关聊天里将粘贴密钥转为 `{{SECRET:name}}`，工具执行时还原并清理输出，同样强绑定单一框架。
3. **[secretgate](https://github.com/maxgfr/secretgate)**：独立本地工具，支持 Claude Code / Codex / OpenCode，将提示词、文件和工具输出里的凭据转为占位符（含 Base64/Hex 单层编码），但主场景是写回文件还原，不做按任务/指定 Agent 的限时授权与中途补授权。
4. **其他相邻参考**：仅做前端遮盖的 [Secret Sanitizer](https://github.com/souvikghosh957/secret-sanitizer-extension)、[AegisContext](https://github.com/Mrinanka/aegiscontext)；Go 限时租约工具 [agent-secrets](https://github.com/joelhooks/agent-secrets)；通用扫描 [Gitleaks](https://github.com/gitleaks/gitleaks)、[LiteLLM 密钥检测](https://docs.litellm.ai/docs/proxy/guardrails/secret_detection)。

### `shushkey` 真正的差异化空白
目前没有发现一个独立开源项目把以下四点完整拼成闭环：
1. **轻量独立 Go 核心库 + 薄 CLI**（可零重型基础设施嵌入任意多智能体系统，也可单机使用）；
2. **早于草稿持久化的对话输入检测 + 一等手动框选**，改写为带语义标签的极短句柄（`T1`/`T2`）；
3. **原生面向多人 × 多 Agent 协作的作用域能力模型**（绑工单 + 指定目标 Agent + 短运行窗口，换 Agent/复制工单不继承）；
4. **任务运行中免重启补授权** + 单条子命令 `exec`/`0600` 文件交付 + 11 种编码流式脱敏。

### 对外传播叙事与两个王牌演示镜头
参考 X 上高热 AI Infra 开源帖范式（具体日常痛点 → 一句话前后对比 → 直观录屏演示）：
- **一句话定位**：`Paste your .env into any agent. They get T1, not your password.`
- **两个最具说服力的演示镜头**：
  1. 任务跑到一半缺测试站密码，普通成员在聊天里补一次授权，**原任务免重启直接接着完成**；
  2. 同一工单改派给另一个 Agent，**拿同一个 `T1` 发起调用当场被拒**。

---

## 二、安全圈最可能质疑的 3 个硬问题（及我们的正面回应）

如果把 `shushkey` 开源到 X / Hacker News / 安全社区，下面三个质疑几乎必然出现，必须在 README、API 设计与文档里正面回应、绝不回避：

### 质疑 1：「一旦通过环境变量或文件把真值交给 Agent，Agent 就能读到它」
- **尖锐点**：被提示词注入的 Agent 在授权期内仍可滥用凭据，或通过拆分、二次编码、写进工作区文件绕过多编码脱敏；删除本地句柄也不等于撤销上游真实密码或清掉进程内存副本。
- **正面设计回应**：
  - 明确将 `exec` / `env` / `file` 定位为**「上下文隔离与防意外泄露层」**，而非“防恶意代码读取沙箱”；
  - 强防御场景（需要 Agent“能用但绝不能读”）应优先交给受信工具代办（如受控登录器或预留的 HTTP 出口占位符代理）；
  - 将“阅后即焚”精准表述为**「本地/平台句柄一次性失效与密文销毁」**，不误导用户以为上游密码已失效。

### 质疑 2：「绑定任务和 Agent，靠什么身份验证？复制 `T1` 怎么办？」
- **尖锐点**：`T1`、`T2` 只是人眼友好的短编号，不能充当鉴权凭证。若多个 Agent 跑在同一系统用户下，一个 Agent 可能冒充另一个，甚至自己给自己发起补授权；派生子任务时权限如何继承也必须明确。
- **正面设计回应**：
  - `T1` 严禁作为 Bearer Token；真正鉴权依靠**宿主在调度/启动任务时下发的作用域能力令牌（Scoped Capability Token）**，内含不可伪造签名，绑定 `(workspace, task_id, target_agent_id, run_id, exp)`；
  - 默认禁止隐式继承：同一次运行内允许重试，但**换 Agent、改派、复制工单、衍生子任务默认全部不继承**；
  - **补授权 / 续期必须校验人类操作者身份**，Agent 永远只能发起“申请”，无权自行批准或扩大作用域。

### 质疑 3：「自动检测一定会漏，而且拦截点往往已经太晚」
- **尖锐点**：`123456` 这类低熵短密码正则检不出来；规则太激进又会误伤代码和哈希。[Seedguard](https://x.com/Quabnation/status/2119579733381746802) 被质疑 CLI 输入先落盘进了本地会话；secretgate 也记录了部分宿主会在钩子触发前保存原始提示词。
- **正面设计回应**：
  - **拦截点必须前移到「草稿自动保存 / 同步给其他 Agent / 标题生成 / 上下文压缩」之前**；
  - **手动框选 / 一键标记为临时凭据作为一等 UI 控件**，与自动检测平级；
  - 命中时提供改写前后对比，保留语义标签（如 `密码：[凭据 $T1]`），允许一键取消/原样发送；**转存失败时保留编辑态并停止发送，绝不静默退回明文**。

---

## 三、命名排雷与 `shushkey` 最终核验

### 第一批淘汰候选名（已排除）
| 候选名 | 淘汰原因 |
|---|---|
| `passby` | 含义“路过”，安全工具极易被读成 `bypass`（绕过）；Go 社区联想到 pass by value；已有 Elixir HTTP mock 库与客流公司 PassBy |
| `passlip` | 语义模糊，极易误读为 `payslip`（工资单） |
| `hushpass` | X 与搜索结果主要关联成人内容；GitHub 已有同名加密文件分享与密码管理器，另有 `PassHush` |
| `handpass` | 主要是澳式/盖尔式足球与冰球术语，欧美开发者不直观；GitHub 已有二维码分享工具 |
| `chatslip` | `slip` 带“说漏嘴/失误”的负面联想，不适合安全工具 |

### 第二批核验与最终选定：**`shushkey`**
在排除上述雷区后，对 `shushkey`、`keychit`、`lendpass`、`stubenv`、`veilref` 等新短名进行了 GitHub、npm、PyPI 及主流域名解析核验（公开检索，不含商标查询）：

| 候选名 | 含义与 CLI 手感 | GitHub 精确同名 | npm / PyPI | `.com / .dev / .sh / .io` DNS |
|---|---|---|---|---|
| **`shushkey`（最终选定）** | `shush`（嘘）+ `key`，两音节轻快易记，传达“悄悄递钥匙、不进聊天记录”；`shushkey exec -- ...` | **0** | 均空 | **全未解析** |
| `keychit` | `chit` = 临时凭条/借条，贴合 `T1` 语义 | 0 | 均空 | 全未解析 |
| `lendpass` | 借出可收回的临时通行证（略带借贷联想） | 0 | 均空 | `.com` 已解析，其余未解析 |
| `stubenv` | 偏环境变量占位桩，格局较窄 | 0 精确 | 均空 | 全未解析 |
| `veilref` | 遮蔽引用，偏冷峻库名 | 未核（限流） | 均空 | 全未解析 |

最终选定 **`shushkey`**，并创建独立开源仓库 `github.com/DonYum/shushkey`。

---

## 四、后续编码前仍值得深挖的 2 个实现级盲区

宏观格局与架构方向已完全收敛；在进入前端检测与浏览器登录适配细节前，仅剩 2 个直接影响落地质量的细分方向值得按需补研：

1. **聊天/输入框实时凭据检测的误报漏报与前端拦截坑**：
   - 中文标签（如 `密码：xxx`、`账号/口令`）与低熵短密码的检出率 vs 代码示例/JWT/哈希/测试假数据的误报平衡；
   - 拦截粘贴和提交前改写时，如何避免草稿自动保存、IME 输入法组合键、Undo 栈或标题生成抢先落盘明文；
   - 多行 `.env` 与“账号+密码成对粘贴”的成熟前端 UX 交互模式。
2. **浏览器 / Playwright 登录防回流实战**：
   - 防止测试账号密码通过页面 DOM 快照、Playwright trace、截图、network log 或输入框回显重新流入 LLM 上下文；
   - 对比 `shushkey file`/环境变量方案与「受控填表 / 预登录态注入 / 站点源绑定（如 Browser Use、Hermes 浏览器凭据库）」在轻量接入成本与安全性上的权衡。
