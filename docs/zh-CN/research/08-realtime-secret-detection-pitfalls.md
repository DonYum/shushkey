# 08｜聊天框实时凭据检测与粘贴改写：业界踩坑专项调研

[English](../../research/08-realtime-secret-detection-pitfalls.md) | 简体中文

> 调研日期：2027-01-01。来源：X 公开帖子、GitHub Issue/PR、README/CHANGELOG 与源码核验。覆盖 Seedguard、secretgate、Secret Sanitizer、Gitleaks、Presidio、LiteLLM `hide-secrets`、PasteShield、SafePaste、MaskGPT、redactproxy。

---

## 一、核心结论

1. **漏检与误报不能靠“调全局熵阈值”解决，必须按上下文收紧**：
   - 高熵阈值（如 4.5）在数学上（$\log_2 L$）永远无法命中 23 字符以下的短凭据（[litellm PR #40190](https://github.com/BerriAI/litellm/pull/40190)）；Gitleaks 曾因按字节长度算熵导致含中文字符串熵被低估（[gitleaks PR #2230](https://github.com/gitleaks/gitleaks/pull/2230)）；
   - 低熵短密码（如 `password: hunter2`）已被 [maxgfr/secretgate](https://github.com/maxgfr/secretgate/blob/main/README.md) 列为已知漏检——**靠自动检测不可能无误报地覆盖，必须把手动框选做为一等入口**；
   - 中文与混合排版高频漏检点：`密钥：`、`访问令牌：`、`私钥`、全角冒号 `：`、Markdown 加粗 `**密码：**`、标签与值换行、成对写法 `账号密码：admin / <pw>`（[pasteshield #173](https://github.com/963239327/pasteshield-secret-sanitizer/issues/173) / [#186](https://github.com/963239327/pasteshield-secret-sanitizer/issues/186) / [#192](https://github.com/963239327/pasteshield-secret-sanitizer/issues/192) / [#201](https://github.com/963239327/pasteshield-secret-sanitizer/issues/201) / [#202](https://github.com/963239327/pasteshield-secret-sanitizer/issues/202)）；
   - 灾难级误报点：改写工具调用 ID 导致会话持续 400（[Seedguard #1](https://github.com/Investorquab/Seedguard/issues/1)）、扫描图片 base64 导致 208 张图里 94 张报 400（[Seedguard #4](https://github.com/Investorquab/Seedguard/issues/4)）、改写 `<task-notification>`/模型名导致 64% 请求失效（[litellm PR #39879](https://github.com/BerriAI/litellm/pull/39879)）、改写 `secret: string` / `process.env.SECRET` / `getpass()`（[pasteshield #33](https://github.com/963239327/pasteshield-secret-sanitizer/issues/33) / [#45](https://github.com/963239327/pasteshield-secret-sanitizer/issues/45)）、改写 OAuth 刷新令牌与 JWT（[secretgate #25](https://github.com/secretgate/secretgate/pull/25) / [#66](https://github.com/secretgate/secretgate/issues/66)）。
2. **防止明文抢先落盘：拦截必须发生在原生粘贴落地之前，且覆盖标题框与辅助模型**：
   - 不阻止原生粘贴的方案（[SafePaste](https://github.com/necoz-oss/safe-paste/blob/main/docs/privacy-and-safety.md)、[MaskGPT](https://github.com/aatakansalar/MaskGPT/blob/main/content/content.js) `setTimeout(0)`）会让草稿自动保存先拿到明文；
   - 必须在捕获阶段 `preventDefault()` + `stopImmediatePropagation()` 直接写入占位符（[Secret Sanitizer](https://github.com/souvikghosh957/secret-sanitizer-extension/blob/main/content_script.js)）；
   - 切勿遗漏**工单/对话标题框**（[SafePaste #21](https://github.com/necoz-oss/safe-paste/issues/21)）与**标题生成/上下文压缩等辅助模型调用**（[Seedguard 已知限制](https://github.com/Investorquab/Seedguard#known-limitations-honest-list)）；
   - 输入法组合期间（`event.isComposing` 或 `keyCode === 229`）禁止拦截 Enter（[pasteshield #95](https://github.com/963239327/pasteshield-secret-sanitizer/issues/95)）。
3. **多行 `.env` 与成对粘贴的高频前端 UX 雷区**：
   - 提示条挡住发送按钮（[pasteshield #97](https://github.com/963239327/pasteshield-secret-sanitizer/issues/97)）；
   - 提示条在用户聚焦/悬停时仍 15 秒自动消失并丢焦点（[pasteshield #67](https://github.com/963239327/pasteshield-secret-sanitizer/issues/67)）；
   - 用户点了“原样发送”后按 Enter 又被二次拦下（[pasteshield #103](https://github.com/963239327/pasteshield-secret-sanitizer/issues/103)）；
   - 前端编号每次刷新从 1 开始导致旧占位符错指新密钥（[pasteshield #175](https://github.com/963239327/pasteshield-secret-sanitizer/issues/175)）；
   - `.env` 未加引号值含 `#`、`,`、`;` 时只打码一半（[pasteshield #172](https://github.com/963239327/pasteshield-secret-sanitizer/issues/172)）；空值 `.env` 跨行误伤下一行（[gitleaks #1828](https://github.com/gitleaks/gitleaks/issues/1828)）；粘贴 `.env` 文件变成附件绕过检测（[pasteshield #85](https://github.com/963239327/pasteshield-secret-sanitizer/issues/85)）；
   - 扩展/异步脚本加载前已经打开的标签页第一次粘贴漏检（[pasteshield #119](https://github.com/963239327/pasteshield-secret-sanitizer/issues/119) / [#131](https://github.com/963239327/pasteshield-secret-sanitizer/issues/131)）。

---

## 二、对 `shushkey` 检测与前端交互的 8 条硬性验收规则

1. **同步零延迟拦截**：前端检测模块必须随页面同步就绪（避免异步初始化窗口导致首次粘贴漏检），在编辑器捕获阶段先检测改写，再让内容进入草稿与自动保存；同时覆盖**标题输入框**与**正文框**。
2. **检测分级策略**：
   - 第一层：确定性厂商前缀 + 格式/长度规则（如 `sk-`、`ghp_`、PEM 私钥块等，避开示例值 `AKIA...EXAMPLE`）；
   - 第二层：中英文结构化/散文上下文规则（统一词表支持 `密码/密碼/口令/密钥/访问令牌/私钥/令牌`、全角 `：`、加粗 `**...**`、换行取值、`账号密码：user / pw` 仅遮密码留用户名、`.env` 行尾含 `#`/`,`/`;` 与空值不跨行）；
   - 第三层：字符对随机度打分替代纯香农熵（参考 [Secret Sanitizer 2.4.0](https://github.com/souvikghosh957/secret-sanitizer-extension/blob/main/CHANGELOG.md)），并显式放行代码类型注解（`password: string`）、环境变量引用（`process.env.SECRET`）、函数调用、UUID/Git SHA、图片 Base64 与协议 ID。
3. **CJK 与零宽字符归一化**：检测前做 NFKC 归一化、清理零宽字符，并兼容中日韩字符紧邻数字/英文无空格的边界（参考 [Presidio #2396](https://github.com/data-privacy-stack/presidio/issues/2396) / [PR #2454](https://github.com/data-privacy-stack/presidio/pull/2454)）。
4. **手动框选一等入口**：低熵短密码与非标准口令明确依靠手动框选一键转为临时凭据，不强行调低阈值制造误报风暴。
5. **句柄编号由服务端/任务作用域单调分配**：严禁前端刷新后从 `T1` 重置复用，彻底杜绝旧占位符错指新凭据。
6. **尊重用户显式决定**：记录用户对某段内容的「原样发送 / 本次忽略」选择，提交时不再重复拦截；也不把提示条摆在发送按钮上，聚焦/悬停时不自动消失。
7. **输入法与 Undo 边界**：跳过 `isComposing` / `keyCode === 229` 的 Enter；确认改写后不让 Ctrl+Z 悄悄把明文还原回提交正文。
8. **覆盖文件粘贴与拖放**：粘贴/拖放 `.env`、`.pem`、`.key` 等文本凭据文件时走同一套检测与转存提醒，避免变成明文附件绕过。
