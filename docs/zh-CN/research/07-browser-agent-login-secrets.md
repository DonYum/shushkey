# 07｜浏览器 Agent 自动登录：凭据交付与防回流专项调研

[English](../../research/07-browser-agent-login-secrets.md) | 简体中文

> 调研日期：2027-01-01。来源：X（Twitter）中英文公开讨论、Playwright MCP / Browser Use / Stagehand / Hermes Agent / 1Password / Bitwarden / Claude Saved Logins 官方文档、GitHub Issue 与社区论坛。

---

## 一、核心结论

### 1. 防止密码回流进 LLM 上下文：没有银弹，必须分路径治理
主流做法是 **“模型只拿到名字或占位符，由执行层工具在页面里替换为真实值，再对工具返回的文本做字符串脱敏”**。但官方文档与真实 Issue 一致表明：**文本脱敏覆盖不了截图、trace/HAR、storageState 文件与页面自身脚本**。

| 回流路径 | 业界主流做法 | 已知缺口与真实踩坑 |
|---|---|---|
| **工具返回文本（快照、填表确认）** | Playwright MCP `--secrets`（响应脱敏、输入替换）；Browser Use `sensitive_data`（多编码替换为 `<secret:name>`）；Hermes 凭据库登记到脱敏器 | Playwright MCP 文档明言“convenience, not a security boundary”；Browser Use 旧版 [#5679](https://github.com/browser-use/browser-use/issues/5679) 因动作名判断为 `'input'` 而非 `input_text`，导致历史文件明文写入密码；[#4609](https://github.com/browser-use/browser-use/issues/4609) 因脱敏顺序未按最长优先，子串先被替换导致长 secret 残留泄露 |
| **控制台日志** | Playwright MCP 0.0.77 / CLI 0.1.15（2026-06 起）开始脱敏 `console.log` | 依赖文本匹配，Base64、拼接或拆行仍可能绕过（[Bug0](https://bug0.com/blog/playwright-mcp-cli-secret-redaction-2026)） |
| **DOM / 无障碍快照** | Playwright MCP 全量脱敏快照 | [#1106](https://github.com/microsoft/playwright-mcp/issues/1106)：极短 secret（如 `e2`）会作为子串误伤 `[ref=e24]` 破坏定位；Browser Use 因此规定 `<4` 字符仅独立出现时脱敏 |
| **截图** | **无通用内置打码机制** | Browser Use 文档明言截图与评审（judge）截图均不脱敏，可见输入框里的明文会以图片形式进入模型 |
| **Playwright trace / HTML 报告** | 无按字段遮蔽 | [#19992](https://github.com/microsoft/playwright/issues/19992) 与 [#35848](https://github.com/microsoft/playwright/issues/35848)：trace 保留完整 DOM/请求/cookie，v1.52 起 HTML 报告默认记录 `fill` 值（含密码框） |
| **Network log / HAR** | 无自动遮蔽 | trace 与 HAR 记录完整认证头与请求体；Playwright MCP `browser_cookie_list` / `browser_network_request` 均会直接返回敏感值 |
| **storageState / 登录态文件** | 复用登录避开反复输密码 | 导出为明文 JSON，本身即等价凭据（Playwright [认证文档](https://github.com/microsoft/playwright/blob/main/docs/src/auth.md) 严禁提交仓库） |
| **目标页面自身脚本** | 站点源绑定（Origin binding） | 防的是“填到钓鱼/错误站点”，防不住正确站点自身的恶意脚本或“显示密码”按钮回显 |

### 2. 相比环境变量注入，业界反复采用的三类轻量模式
单纯把密码放进环境变量只能避免它出现在提示词里，模型写的代码依然可以读出并打印。业界围绕浏览器登录收敛出三种更受认可的模式（共同点是**由工具层持有凭据或登录态，模型只发“填哪个”的指令**）：

1. **预登录态注入（开发者最常直接推荐）**：
   - 人先登录一次，复用持久化浏览器配置（`user_data_dir`）、`storageState` JSON 或通过 `--cdp-endpoint` 接管已登录浏览器，密码全程不出现。
   - **代价**：`storageState` 与配置目录本身就是凭据，本机未鉴权的 CDP 调试端口存在同机越权风险，且仍会被 2FA / 会话过期打断。
2. **受控填表（按名称或占位符填入，模型看不到值）**：
   - **Playwright MCP**：`--secrets <dotenv>`，输入占位符时在页面替换，工具响应脱敏；
   - **Browser Use**：模型只调 `type_secret('password')`，2FA 用 `bu_2fa_code` 动态生成 6 位 TOTP；
   - **Stagehand**：`act("type %password% ...", { variables })` 或先 `observe()` 找选择器再由宿主代码填入（旧版曾有 [#805](https://github.com/browserbase/stagehand/issues/805) 偶发把字面量 `"password"` 填入框内的坑）；
   - **1Password for Agents / Claude Saved Logins**：用户审批后由执行层直填页面，模型不可见；Bitwarden 社区反馈其 MCP 会直接把密码库返回给模型，且浏览器插件在无焦点/后台标签页无法自动填充。
3. **站点源绑定（Origin Binding）**：
   - **Hermes Agent 凭据库**（[文档](https://hermesagent.com/docs/user-guide/features/credential-vault)）：首次弹窗遮蔽录入并绑定精确站点源，直接写 DOM 字段（非按键），页面跳走、回退或焦点移动即拒绝填入；支持 TOTP 与 1Password/Bitwarden 只读对接；
   - **Browser Use**：`sensitive_data` 支持按域名/通配符限定输入目标 frame；
   - **重要区分**：导航白名单（`allowed_domains` / `allowed-origins`）不等于凭据的站点源绑定，且 Browser Use 曾多次出现 `allowed_domains` 通配符绕过；另外若表单 `action` 指向外部源，仅检查页面 URL 仍有外泄风险。

---

## 二、对 `shushkey` V1 技术选型与设计的 4 条直接影响

1. **多编码脱敏器必须自带两条防坑规则**：
   - 吸取 `browser-use #4609`：**按最长敏感值优先排序替换**（或 Aho-Corasick 最长匹配），防止短子串先替换破坏长凭据匹配；
   - 吸取 `playwright-mcp #1106`：**短凭据（`< 4` 字符）仅在独立边界匹配脱敏**，避免误伤 DOM ref（如 `[ref=e24]`）或常规日志字段。
2. **原生无缝桥接 Playwright MCP，V1 不重造浏览器引擎**：
   - Playwright MCP 已经原生支持 `--secrets <dotenv-file>`。`shushkey` 只要提供 **`shushkey file --format dotenv T1 T2`**（`0600` 临时 dotenv 文件，进程退出即擦除）与 **`shushkey exec --dotenv-flag=--secrets`**，就能零改造打通 Playwright MCP 的受控填表能力。
3. **凭据元数据预留 `allowed_origins`（站点源绑定）与凭据类型（`password` / `cookie` / `storage_state` / `totp`）**：
   - V1 在核心结构体中预留可选 `allowed_origins[]` 与 `kind`，既服务当前测试站登录说明与源校验，也为后续接入受控填表工具或浏览器凭据桥留好协议位。
4. **明确浏览器自动化安全操作规范**：
   - 能复用预登录态时优先复用，并将 `storageState` 按加密临时凭据托管（而非明文放仓库）；
   - 执行登录步骤期间关闭截图或禁止把登录截图回传给模型，trace / HAR / HTML 报告统一按含密产物处理。
