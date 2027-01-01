# shushkey V1 详细技术设计稿

[English](../../design/v1-architecture.md) | 简体中文

- **版本**：v1.0-draft
- **关联决策**：[`adr-001-tech-stack.md`](./adr-001-tech-stack.md)
- **前期调研依据**：[`../research/01`~`08`](../research/README.md)

---

## 1. 目标与非目标

### 1.1 V1 必须达成的端到端验收目标
1. **早于草稿的无感接管 + 一等手动入口**：用户在聊天/工单输入框粘贴或输入密码、`.env` 或账号密码对时，在内容进入草稿自动保存、标题生成、上下文压缩与数据库之前即完成检测与预览改写，正文仅保留带语义标签的极短句柄（如 `测试站密码：[secret $T1]`；如需 `[凭据 $T1]` 等中文格式，可通过 Go 的 `Placeholder` 或 TS 的 `placeholder` 自定义，旧文本中的 `[凭据 $T1]` 仍可识别并跳过）；漏检的低熵短密码可通过一等手动框选按钮一键转存。
2. **任务运行中途免重启补授权（试金石 A）**：Agent 执行到一半缺凭据时，普通团队成员在对话线程中补发一次临时授权（生成 `$T2`），原任务无需重启容器或重建会话，直接调用 `shushkey exec` / `shushkey file` 拉取解密并继续完成。
3. **多 Agent 协作严格作用域隔离（试金石 B）**：默认授权强绑定 `(workspace, task/thread, target_agent, run_window)`；同次运行内允许重试，但**改派给其他 Agent、复制工单或另一 Agent 复制 `$T1` 文本发起请求一律拒绝**。
4. **通用非 HTTP 消费 + 多编码防回流**：通过单条子命令 `exec`、`0600` 临时文件（含 `--format dotenv` 无缝对接 Playwright MCP `--secrets`）覆盖浏览器登录、数据库、SSH 与测试脚本；`exec` 对 `stdout`/`stderr` 实施 **11 种编码流式 Aho-Corasick 脱敏**。

### 1.2 V1 明确非目标（仅预留接口）
- 不构建独立微服务、不引入第二套数据库或 Redis 强依赖；
- 不实现个人长期凭据库（Personal Vault），仅预留接口；
- 不实现 HTTP MITM 占位符出口代理与 MCP URL Mode Elicitation 服务端，仅预留扩展接口；
- 不宣称端到端加密（E2E）或“100% 阻止恶意脚本外泄”。

---

## 2. 仓库与模块分层

```text
shushkey/
├── LICENSE                      # MIT License
├── go.mod                       # github.com/DonYum/shushkey (Go 1.24+)
├── rules/
│   ├── rules.json               # 单一真源检测规则表（Go 与 TS 共享）
│   ├── embed.go                 # 仅依赖标准库 embed，导出 RulesJSON 供 detect/ 导入
│   └── golden_test.json         # 跨语言一致性回归测试集（中英文、.env、成对、误报、ReDoS）
├── detect/                      # [0 三方依赖] Go 检测与语义改写引擎（go:embed rules.json）
├── vault/                       # [0 三方依赖] 生命周期状态机、AES-256-GCM+AAD Sealer、Store/Auditor 接口
├── token/                       # [0 三方依赖] 作用域能力令牌签发与验签（skt1.<payload>.<hmac>）
├── redact/                      # [0 三方依赖] 11 编码展开 + Aho-Corasick 流式滑动窗口脱敏器
├── runner/                      # [0 三方依赖] 单条子命令 exec、0600 临时文件/dotenv、严格 PATH 解析
├── hostapi/                     # [0 三方依赖] 开放 4 接口 Host HTTP 协议类型、Client 与可选 Server Handler
├── store/
│   └── local/                   # 单机加密文件存储（纯 Go，支撑独立 CLI 与 Demo）
├── cmd/
│   └── shushkey/                # main 包构建独立 CLI，cli 子包导出 NewRootCmd()
└── js/
    └── detect/                  # [0 运行时依赖] 纯 TypeScript 同步前端检测与预览辅助包（<10KB）
```

**依赖红线**：`detect`、`vault`、`token`、`redact`、`runner`、`hostapi`、`store/local`、`rules` 仅允许依赖 Go 标准库和仓库内部包。CI 检查包括测试在内的传递依赖。

---

## 3. 核心数据模型与加密设计

### 3.1 凭据实体（`vault.Secret`）

```go
type Kind string

const (
    KindPassword     Kind = "password"      // 登录密码 / 口令
    KindAPIKey       Kind = "api_key"       // API Key / Token
    KindEnv          Kind = "env"           // .env 键值对或单值环境变量
    KindCookie       Kind = "cookie"        // 浏览器 Cookie
    KindStorageState Kind = "storage_state" // Playwright storageState JSON
    KindTOTP         Kind = "totp"          // 2FA TOTP 种子或一次性验证码
    KindSSHKey       Kind = "ssh_key"       // 临时私钥
    KindGeneric      Kind = "generic"
)

type Status string

const (
    StatusActive   Status = "active"
    StatusConsumed Status = "consumed" // 单次读后失效
    StatusRevoked  Status = "revoked"  // 人工主动撤销
    StatusExpired  Status = "expired"  // 超过 TTL
    StatusPurged   Status = "purged"   // 失效后显式 Purge 清理
)
```

关键字段（对应宿主表 `ephemeral_secrets`，无外键设计，便于不同宿主集成）：

| 字段 | 类型 | 说明 |
|---|---|---|
| `id` | UUID / ULID | 内部唯一主键 |
| `workspace_id` | string | 所属工作区/租户 |
| `scope_id` | string | 所属工单 / 会话 / 线程 ID |
| `handle` | string | 作用域内单调递增短标签：`T1`, `T2`, `T3`…（**绝不随页面刷新重置复用**，规避 `pasteshield #175`） |
| `label` | string | 给人和 Agent 看的语义标签（如 `测试站密码`、`DB_PASSWORD`），不含明文 |
| `kind` | Kind | 凭据类型 |
| `ciphertext` | []byte | AES-256-GCM 密文（`Sealer.Seal(plaintext, aad)`）；撤销（`revoked`）、过期（`expired`）或耗尽（`consumed`）时即清零密文，仅在显式调用 `Purge` 后转为 `purged` |
| `target_agent_id` | string | **必填**，仅允许该目标 Agent 消费 |
| `run_id` | string | 可选；若非空则进一步锁死单次运行（同次运行内允许重试） |
| `allowed_origins` | []string | 可选，站点源白名单（如 `["https://staging.example.com"]`），供浏览器工具核验 |
| `single_use` | bool | 若为 true，首次成功消费后（或同 run 结束后）标为 `consumed` 并清密文 |
| `max_reads` | int | 可选最大读取次数上限（默认如 20 次防循环滥用；单次模式为 1） |
| `read_count` | int | 已成功消费次数 |
| `created_by_user_id` | string | **必须是人类操作者 ID**（补授权/创建严禁 Agent 自批） |
| `expires_at` | timestamp | 过期时间，**硬上限 `24h`**（借鉴 HASP；默认建议 `2h` 或任务结束即失效） |
| `status` | Status | `active` / `consumed` / `revoked` / `expired` / `purged` |
| `created_at` / `revoked_at` / `purged_at` | timestamp | 审计时间戳 |

### 3.2 不可变审计表（`ephemeral_secret_audits`）
记录每一次 `create` / `grant` / `resolve_ok` / `resolve_denied` / `revoke` / `expire` / `purge` 事件：
- 字段：`id`, `workspace_id`, `scope_id`, `secret_id`, `handle`, `action`, `actor_type` (`human`/`agent`/`system`), `actor_id`, `run_id`, `deny_reason`, `client_meta`, `created_at`。
- **严禁记录任何明文或密文片段**；可选扩展 `prev_hash` + HMAC 链式防篡改（借鉴 HASP）。

### 3.3 加密抽象（`vault.Sealer`）
```go
type Sealer interface {
    Seal(plaintext, aad []byte) ([]byte, error)
    Open(ciphertext, aad []byte) ([]byte, error)
}
```
- **AAD 强上下文绑定**：固定格式 `shushkey:v1|<workspace_id>|<scope_id>|<secret_id>|<handle>`。即使攻击者替换数据库行或跨工单挪用密文，GCM 鉴权也会直接失败。
- **内置标准实现**：`vault.AESGCMSealer`（Go 标准库 `crypto/aes` + `crypto/cipher`，12 字节 `crypto/rand` nonce）。
- **宿主嵌入适配**：宿主（例如已有 KMS 托管密钥环与密钥轮换机制的平台）只需用 ~20 行包装代码把现有 `Keyring` 适配为 `vault.Sealer`，完全复用既有主密钥与轮换能力。

---

## 4. 作用域能力令牌与开放 4 接口 Host HTTP 协议

### 4.1 令牌设计（`token/`）
**核心原则：`T1` / `T2` 只是聊天正文里的可读标签，永远不是 Bearer Token。**

任务调度/启动时，宿主只向 Agent 执行环境注入环境变量：
- `SHUSHKEY_HOST_URL`（宿主端点）
- `SHUSHKEY_CAPABILITY_TOKEN`（作用域能力令牌）
- `SHUSHKEY_SCOPE_ID`（当前工单/会话 ID）

令牌采用零三方依赖的紧凑签名格式：`skt1.<base64url(json_payload)>.<base64url(hmac_sha256)>`（签名版本位预留 `skt2` 支持 Ed25519 非对称验签）：
```json
{
  "v": 1,
  "jti": "01J...",
  "wid": "ws_123",
  "sid": "issue_456",
  "aid": "agent_alpha",
  "rid": "run_789",
  "iat": 1798771200,
  "exp": 1798778400
}
```

### 4.2 消费鉴权流程（强校验，绝不信任客户端自报身份）
当 Agent 执行 `shushkey exec --map PASS=T2 -- ...` 时：
1. CLI 向宿主发起 `POST /v1/secrets/T2/resolve`，携带 `Authorization: Bearer <SHUSHKEY_CAPABILITY_TOKEN>`；
2. 宿主验签令牌并校验未过期（`now < exp`）；
3. 宿主根据令牌里的 `(wid, sid)` + 路径参数 `T2` 查询 `ephemeral_secrets`；
4. 逐项校验，**任一失败即写 `resolve_denied` 审计并返回明确错误码**：
   - `status == active` 且 `now < expires_at`（否则 `410 secret_expired` / `410 secret_revoked` / `410 secret_consumed`）；
   - `secret.target_agent_id == token.aid`（**换 Agent 拿同一个 `T1`/`T2` → 立即 `403 scope_agent_mismatch`**）；
   - 若 `secret.run_id != ""`：`secret.run_id == token.rid`（**改派/复制工单/旧运行 → 立即 `403 scope_run_mismatch`**）；
   - `allowed_origins` 非空时，`origin` 必须非空且精确匹配白名单，否则返回 `403 origin_not_allowed`。未配置白名单时允许省略来源；
   - `max_reads == 0 || read_count < max_reads`；
5. 校验通过后，原子递增 `read_count`（若 `single_use` 触发则同步置 `consumed` 并物理清空 `ciphertext`），用 AAD 解密明文，仅在本次 HTTPS 响应体中返回（响应头强制 `Cache-Control: no-store`），并写 `resolve_ok` 审计。

### 4.3 运行中免重启热补授权闭环
1. Agent 运行到第 5 步发现缺少登录密码，在评论里回复请求成员补充；
2. **人类成员**在输入框粘贴密码或手动框选 → 前端早于草稿调用 `POST /v1/secrets`（携带**人类登录态**，宿主强制校验操作者为人类成员，绝不接受 Agent 令牌），指定 `scope_id`、`target_agent_id`（默认当前正在执行的 Agent）、`run_id`（可选绑定当前活跃运行）与 TTL → 返回新句柄 `T2`；
3. 评论正文写入 `测试站密码：[secret $T2]`；
4. 正在运行中的 Agent 收到新评论通知，直接用**已有的 `SHUSHKEY_CAPABILITY_TOKEN`** 执行 `shushkey exec --map TEST_PASS=T2 -- ...` → 命中第 4.2 节校验当场解密成功 → **原任务免重启直接继续！**

### 4.4 开放 4 接口 Host HTTP 规范（`hostapi/`）
| 接口 | 鉴权主体 | 用途 |
|---|---|---|
| `POST /v1/secrets` | **仅人类用户** | 创建临时凭据并返回单调句柄（`T1`/`T2`）与自然语言授权摘要 |
| `POST /v1/secrets/{handle}/resolve` | **作用域能力令牌** | 按 `(wid, sid, aid, rid)` 校验并返回解密值 + 元数据（`kind`、`allowed_origins`） |
| `POST /v1/secrets/{handle}/revoke` | **人类用户（创建者/管理员）** | 立即撤销并物理清零密文，后续任何请求立即失败 |
| `GET /v1/secrets/{handle}/audit` | **人类用户** | 查询该句柄的创建、授权、消费与拒绝审计记录（不含明文） |

---

## 5. 检测引擎与前端早于草稿拦截规范（吸收报告 #8 全部踩坑）

### 5.1 统一规则真源（`rules/rules.json` + `rules/golden_test.json`）
Go `detect/` 与 TypeScript `js/detect/` 共享同一份 `rules/rules.json`，并运行同一套 `golden_test.json`（CI 强制两边输出字节级一致的匹配区间与改写结果）。

对会触发 GitHub Secret Scanning 的合成样本，统一将输入拆成 `input_parts`、期望匹配值拆成 `value_parts`，在 Go 和 TS 测试运行时按顺序无分隔拼接。禁止提交真实凭据。两端同时校验原文的 UTF-8 字节偏移（`byte_start/end`）与 UTF-16 码元偏移（`utf16_start/end`），均为从零开始的半开区间。含中文、零宽字符或代理对时也要能按两组偏移还原原值。

**三层检测流水线**：
1. **预处理归一化**：NFKC 归一化 + 去除零宽字符（规避 `Presidio #2396`）+ CJK 边界感知（规避 `Presidio PR #2454`）；同时保留原始字符偏移映射用于精准改写。
2. **三层规则匹配（按置信度分级，重叠匹配按最长优先）**：
   - **L1 确定性厂商前缀**：OpenAI `sk-`（要求独立边界且含数字，规避 `litellm PR #39879`）、GitHub `ghp_`/`github_pat_`、AWS `AKIA...`（排除 `AKIA...EXAMPLE`）、PEM 私钥块、数据库连接串带密码段等。
   - **L2 中英文上下文与成对凭据规则**：
     - 统一词表：`密码`、`密碼`、`口令`、`密钥`、`访问令牌`、`私钥`、`令牌`、`password`、`passwd`、`pwd`、`secret`、`api_key`、`token`、`access_token`、`client_secret`；
     - 支持半角 `:` / 全角 `：` / `=` / Markdown 加粗 `**密码：**` / 标签换行后下一行取值（规避 `pasteshield #173/#192/#201/#202`）；
     - **成对账号密码规则**：识别 `账号密码：admin / <pw>`、`login: admin:<pw>`、`用户名 xxx 密码 yyy`——**只遮蔽密码段，完整保留用户名**（规避 `pasteshield #186`）；
     - **多行 `.env` 解析**：支持未加引号密码包含 `#`、`,`、`;` 不断裂（规避 `pasteshield #172`）；空赋值 `FOO_PASSWORD=\nBAR=1` 严禁跨行误吃下一行（规避 `gitleaks #1828`）。
   - **L3 代码感知字符对随机度打分**（仅在有敏感关键词上下文时触发，替代纯香农熵，规避 `litellm PR #40190` & `gitleaks #1830`）：对中文密码类标签后 ≥6 位纯数字可提示转存，其余密钥标签要求通过随机度门槛。
3. **显式误报放行白名单**：
   - 代码类型与引用：`password: string`、`secret: number`、`process.env.SECRET`、`os.Getenv(...)`、`getpass.getpass()`、`${VAR}`、`changeme`、`********`；
   - 协议与媒体字段：UUID、Git SHA、纯 64 位 Hex 无上下文哈希、Data URI / Base64 图片（规避 `Seedguard #4`）、工具调用 ID 字段（规避 `Seedguard #1`）、算法名（`密钥：AES-256-GCM`、`令牌：JWT/RS256`）。

**跨语言实现与线性性能约束（Go `detect/` 与 TS `js/detect/` 共守）**：
- **单源嵌入方式**：因 Go `//go:embed` 禁止跨父目录引用，`rules/` 通过仅依赖标准库 `embed` 的 `rules/embed.go` 导出 `RulesJSON` 供 `detect/` 直接导入，前端在构建期静态内联同一份 `rules/rules.json`，严禁在多处复制规则副本。
- **RE2 线性语法与防退化底线**：`rules/rules.json` 中所有正则必须同时兼容 Go RE2 与 JS `RegExp`（禁用反向引用、环视断言与嵌套量词）；避免大区间有界量词（如 `{20,200}` 在 RE2 下会展开数百 NFA 状态），改用无上界量词配合 `min_len`/`max_len` 长度校验；L1 规则通过 `literal_hint`/`literal_hints` 做快筛，PEM 扫描缓存下一个 `-----END ` 偏移，保证 100KB 异常/对抗输入仍保持 $O(n)$ 线性耗时（前端 `<50ms`）。
- **NFKC 与原始标点双轨保留**：Go 端使用零三方依赖的 NFKC 兼容映射与 JS `String.prototype.normalize("NFKC")` 对齐；预处理在剥离零宽字符并建立双偏移映射的同时保留原始码点，使散文模式可准确以全角标点（如 `，`、`（`、`）`、`。`）截断凭据值，而不破坏 `.env` 赋值行内未加引号的 ASCII `,`、`;`、`#`。
- **确定性重叠消歧与标签继承**：候选匹配按「区间更长优先 → 层级 `L1 > L2 > L3` → 起始偏移升序 → `rule_id` 字典序」确定性去重；当 `L1` 与 `L2/L3` 命中完全相同区间时，保留 `L1` 命中并继承后者的上下文语义标签（如 `OPENAI_API_KEY`）。

### 5.2 前端早于草稿拦截与 UX 规范（`js/detect` + 宿主编辑器集成）
1. **同步就绪 + 捕获阶段拦截**：`js/detect` 零异步加载，同步绑定编辑器（含**工单标题框**与**评论/描述框**）的 `paste` 捕获事件，在明文写入草稿自动保存、云端同步、标题生成（如 `chattitle`）与上下文压缩之前即截断并弹出内联预览条；同时监听 `.env`/`.pem`/`.key` 文件粘贴与拖放（规避 `pasteshield #85`）。
2. **一等手动入口**：输入框工具栏常驻「插入/标记临时凭据」按钮，且选中任意文本可一键转为临时凭据（彻底兜底 `123456` 这类低熵短密码）。
3. **透明预览与自然语言授权摘要**：
   - 展示改写前后对比，保留语义标签：`登录密码：[secret $T1]`（默认格式；如需中文 `[凭据 $T1]` 可通过 Go 的 `Placeholder` 或 TS 的 `placeholder` 自定义，旧文本中的中文占位符仍可识别并跳过）；
   - 明确展示授权范围：「仅 `<目标 Agent>` 在本工单本次运行可用，2 小时后自动作废」；
   - 提供「转为临时凭据（推荐）」与「原样发送」两个按钮；点击「原样发送」后在当前编辑会话记录该片段 hash，按 Enter 发送时**不再二次拦停**（规避 `pasteshield #103`）；
   - **Fail-Closed**：调用 `POST /v1/secrets` 失败时，保留编辑器原文编辑状态并报错，**严禁静默退回明文提交**。
4. **细节体验守卫**：
   - 提示条按编辑器上方/独立插槽定位，**严禁遮挡发送按钮**（规避 `pasteshield #97`）；
   - 键盘聚焦或鼠标悬停时不自动消失（规避 `pasteshield #67`）；
   - 跳过 `event.isComposing` / `keyCode === 229` 的 Enter（规避输入法选词冲突）；
   - 转存替换为 `$T1` 后不让 Ctrl+Z 将明文悄无声息恢复进提交区（规避 `SafePaste #29`）。

---

## 6. 消费执行与多编码流式脱敏（`runner/` + `redact/`）

### 6.1 核心 CLI 命令（独立二进制 `shushkey` + 宿主内置子命令）
`cmd/shushkey` 保留 `main` 包，支持标准的 `go build ./cmd/shushkey` 与 `go install ./cmd/shushkey`。宿主 CLI 导入 `github.com/DonYum/shushkey/cmd/shushkey/cli`，通过 `root.AddCommand(cli.NewRootCmd())` 复用命令树。`scan` 在本地读取输入并输出脱敏元数据，无需连接宿主。

```bash
# 1. 单条子命令环境变量注入 + 11 编码流式脱敏（绝不包住外层 Agent）
shushkey exec --map TEST_PASS=T1 --map API_KEY=T2 -- pytest tests/login.spec.ts

# 2. 临时 0600 文件注入（支持 raw / dotenv，命令退出时覆写并删除）
shushkey exec --file-map CRED_FILE=T1 -- python3 scripts/run.py

# 3. 原生无缝桥接 Playwright MCP --secrets <dotenv>
shushkey exec --dotenv-flag=--secrets --map LOGIN_PASSWORD=T1 -- npx @playwright/mcp

# 4. 独立拉取短寿命 0600 临时文件（输出路径，默认自动定时清理或由 trap 删除）
shushkey file --format dotenv --map LOGIN_PASSWORD=T1 --ttl 5m
```

### 6.2 进程执行安全底线（`runner/`）
- **严格 PATH 解析（防 `2password #11`）**：自实现可执行文件查找，明确跳过相对路径 `.` 与当前工作目录（`cwd`），防止恶意仓库投放同名假二进制窃取令牌或环境变量。
- **最小环境暴露**：仅将 `--map` 显式指定的键注入该单条子命令，并从子进程环境**剥离 `SHUSHKEY_CAPABILITY_TOKEN`**（防止被包装的第三方脚本反向读取能力令牌去拉其他句柄！）。
- **临时文件清理**：`0600` 权限创建于受限目录（`0700` 私有临时目录），注册信号处理（`SIGINT`/`SIGTERM`）与进程组退出钩子，退出时覆写清零并 `unlink`。dotenv 拒绝原始 CR、LF 与 NUL。SIGKILL 或断电可能绕过清理。

### 6.3 11 编码流式 Aho-Corasick 脱敏器（`redact/`）
- **编码展开集合（对标 HASP）**：
  1. 原文（raw）
  2. Base64 标准编码（含无填充变体）
  3. Base64 URL 安全编码
  4. Base32 编码
  5. Hex 小写
  6. Hex 大写
  7. URL 百分号编码（`url.QueryEscape` / `PathEscape`）
  8. 双重 URL 百分号编码
  9. JSON 字符串转义
  10. HTML 实体转义
  11. Unicode `\uXXXX` 转义
- **两条必守防坑规则**：
  - **最长优先匹配**（规避 `browser-use #4609`）：当短凭据是长凭据的子串时，Aho-Corasick 命中重叠区间按最长串优先替换，绝不切碎长凭据导致局部泄露；
  - **短凭据边界保护**（规避 `playwright-mcp #1106`）：原文长度 `< 4` 字符的极短凭据，仅在独立词/空白/标点边界匹配替换，避免误伤 `[ref=e24]` 等 DOM/日志标识符。
- **流式滑动窗口**：接管子进程 `stdout` / `stderr` 管道，维护长度为 `maxPatternLen - 1` 的尾部保留窗口，防止密钥刚好被 chunk 边界截断而漏脱敏；内存占用 $O(\text{maxPatternLen})$，单趟 $O(n)$ 吞吐可达数百 MB/s。

---

## 7. 宿主平台上线防回退与治理配套

1. **旧版 CLI / 守护进程防回退兜底**：
   - 执行机旧 CLI 若不支持 `secret exec` / `shushkey` 命令，服务端下发的系统提示词与错误响应明确提示「当前执行机 CLI 版本过旧，无法读取 `$T1` 临时凭据，请提示用户升级守护进程/CLI，**严禁要求用户在评论区重新发送明文密码**」。
2. **历史明文凭据只读审计清单**：
   - 上线首版同步提供只读排查命令，复用 `detect` 引擎扫描历史工单与评论，仅输出 `(issue_ref, comment_id, created_at, rule_type)` 定位清单（**绝不回显明文**），供各项目负责人定向轮换历史测试密码。
3. **浏览器自动化安全建议（注入到相关 Agent 指南）**：
   - 登录步骤期间关闭截图或禁止回传登录页截图；
   - 将 `storageState` / trace / HAR 视作含密产物，不提交代码库；优先使用 `shushkey exec --dotenv-flag=--secrets` 桥接 Playwright MCP。

---

## 8. 测试策略与 V1 实施里程碑

### 8.1 必过测试矩阵
- **跨语言检测一致性测试**：Go `detect` 与 TS `js/detect` 跑同一份 `rules/golden_test.json`（覆盖中英文标签、成对账号密码、多行 `.env` 含 `#`/空行、代码误报白名单、CJK/零宽字符、100KB 大文本无 ReDoS 耗时断言）。
- **状态机与安全隔离单测**：
  - 篡改 AAD 解密失败；
  - 篡改能力令牌任一字段验签失败；
  - 同次运行内重试成功 vs **换 Agent 消费被拒（403）** vs **复制/换工单消费被拒（403）** vs **Agent 伪造创建/补授权被拒（403）**；
  - 人工撤销后立刻拒绝（410）；`single_use` 首次后清密文；超过 24h TTL 创建被拒；
  - 子进程环境不包含 `SHUSHKEY_CAPABILITY_TOKEN`；当前目录放同名恶意脚本不执行（`2password #11` 回归测试）。
- **脱敏回归测试**：11 种编码全命中；chunk 跨边界截断仍完整脱敏；子串嵌套最长优先（`browser-use #4609`）；短串不破坏 `[ref=e24]`（`playwright-mcp #1106`）；10MB 随机流吞吐基准测试。
- **端到端验收场景**：
  1. 粘贴含密码评论 → 草稿与 DB 零明文 → 评论显示 `密码：[secret $T1]` → Agent `exec` 消费成功且输出已脱敏；
  2. 任务运行中途人工补授权 `$T2` → 运行中 Agent 免重启直接消费 `$T2` 完成任务；
  3. 同一工单改派给第二个 Agent → 拿 `$T1`/`$T2` 调用当场返回 `403 scope_agent_mismatch`。

### 8.2 实施拆解（可并行推进）
- **Phase 1（`shushkey` 独立仓库基础能力，并行）**：
  - `M1`：Go 工程脚手架 + `rules/rules.json` + `detect/` + `js/detect/` + 跨语言 Golden Tests
  - `M2`：`vault/`（状态机 + AES-256-GCM/AAD + 审计）+ `token/` + `store/local/`
  - `M3`：`redact/`（11 编码 Aho-Corasick 流式脱敏）+ `runner/`（`exec`/`0600` 文件/Playwright dotenv 桥/防 cwd 劫持）+ `hostapi/` + `cmd/shushkey/`
- **Phase 2（宿主多智能体平台嵌入式集成，依赖 Phase 1 评审通过）**：
  - `M4`：宿主服务端适配（2 张无外键迁移表 + sqlc + 复用 `datakey` + 4 接口 HTTP + 调度器下发能力令牌 + 旧 CLI 提示词防回退 + 历史明文只读清单）
  - `M5`：宿主 CLI 嵌入 `shushkey` 命令树 + 前端输入框早于草稿拦截/一等手动框选/热补授权卡片 + 标题生成/上下文压缩路径核验
  - `M6`：端到端双试金石验收（中途免重启补授权 + 换 Agent 拒权）与安全终审上线
