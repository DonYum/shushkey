# 08: Real-Time Chat Secret Detection and Paste-Rewrite Pitfalls

English | [简体中文](../zh-CN/research/08-realtime-secret-detection-pitfalls.md)

> Research date: 2027-01-01. Sources: Public X posts, GitHub issues/PRs, READMEs/CHANGELOGs, and source-code inspection across Seedguard, secretgate, Secret Sanitizer, Gitleaks, Presidio, LiteLLM `hide-secrets`, PasteShield, SafePaste, MaskGPT, and redactproxy.

---

## 1. Core Findings

1. **False negatives and false positives cannot be solved by tuning a global entropy threshold—rules must tighten by context**:
   - A high Shannon entropy floor (e.g., 4.5) mathematically ($\log_2 L$) cannot match secrets shorter than 23 characters ([litellm PR #40190](https://github.com/BerriAI/litellm/pull/40190)); Gitleaks also under-scored strings containing CJK characters when computing entropy over UTF-8 byte lengths ([gitleaks PR #2230](https://github.com/gitleaks/gitleaks/pull/2230)).
   - Low-entropy short passwords (e.g., `password: hunter2`) are explicitly listed as known misses by [maxgfr/secretgate](https://github.com/maxgfr/secretgate/blob/main/README.md)—**automatic detection cannot catch them without false-positive storms, so manual selection must be a first-class entry point**.
   - High-frequency misses in Chinese and mixed formatting: `密钥：`, `访问令牌：`, `私钥`, fullwidth colon `：`, Markdown bold `**密码：**`, label/value split across lines, and paired credentials like `账号密码：admin / <pw>` ([pasteshield #173](https://github.com/963239327/pasteshield-secret-sanitizer/issues/173) / [#186](https://github.com/963239327/pasteshield-secret-sanitizer/issues/186) / [#192](https://github.com/963239327/pasteshield-secret-sanitizer/issues/192) / [#201](https://github.com/963239327/pasteshield-secret-sanitizer/issues/201) / [#202](https://github.com/963239327/pasteshield-secret-sanitizer/issues/202)).
   - Catastrophic false positives: rewriting tool-call IDs causing persistent HTTP 400 errors ([Seedguard #1](https://github.com/Investorquab/Seedguard/issues/1)), scanning base64 images breaking 94 of 208 images ([Seedguard #4](https://github.com/Investorquab/Seedguard/issues/4)), rewriting `<task-notification>`/model names failing 64% of requests ([litellm PR #39879](https://github.com/BerriAI/litellm/pull/39879)), flagging `secret: string` / `process.env.SECRET` / `getpass()` ([pasteshield #33](https://github.com/963239327/pasteshield-secret-sanitizer/issues/33) / [#45](https://github.com/963239327/pasteshield-secret-sanitizer/issues/45)), and corrupting OAuth refresh tokens or JWTs ([secretgate #25](https://github.com/secretgate/secretgate/pull/25) / [#66](https://github.com/secretgate/secretgate/issues/66)).
2. **Preventing premature plaintext persistence requires intercepting before native paste lands, including title fields and auxiliary model calls**:
   - Approaches that do not block native paste ([SafePaste](https://github.com/necoz-oss/safe-paste/blob/main/docs/privacy-and-safety.md), [MaskGPT](https://github.com/aatakansalar/MaskGPT/blob/main/content/content.js) `setTimeout(0)`) let draft auto-save capture plaintext first.
   - Interception must call `preventDefault()` + `stopImmediatePropagation()` in the capture phase and write the placeholder directly ([Secret Sanitizer](https://github.com/souvikghosh957/secret-sanitizer-extension/blob/main/content_script.js)).
   - Never overlook **issue/chat title inputs** ([SafePaste #21](https://github.com/necoz-oss/safe-paste/issues/21)) or **auxiliary model paths like title generation and context compaction** ([Seedguard known limitations](https://github.com/Investorquab/Seedguard#known-limitations-honest-list)).
   - Never intercept `Enter` during IME composition (`event.isComposing` or `keyCode === 229`, [pasteshield #95](https://github.com/963239327/pasteshield-secret-sanitizer/issues/95)).
3. **High-frequency frontend UX traps with multiline `.env` and paired pastes**:
   - Banner covering the Send button ([pasteshield #97](https://github.com/963239327/pasteshield-secret-sanitizer/issues/97));
   - Banner auto-dismissing after 15s while focused/hovered and stealing focus ([pasteshield #67](https://github.com/963239327/pasteshield-secret-sanitizer/issues/67));
   - Pressing Enter re-blocking content the user explicitly allowed via "Send as-is" ([pasteshield #103](https://github.com/963239327/pasteshield-secret-sanitizer/issues/103));
   - Client-side counters resetting to `1` on page refresh, causing old placeholders to resolve to new secrets ([pasteshield #175](https://github.com/963239327/pasteshield-secret-sanitizer/issues/175));
   - Unquoted `.env` values containing `#`, `,`, or `;` masked only halfway ([pasteshield #172](https://github.com/963239327/pasteshield-secret-sanitizer/issues/172)); empty `.env` assignments bleeding onto the next line ([gitleaks #1828](https://github.com/gitleaks/gitleaks/issues/1828)); pasted `.env` files attaching verbatim and bypassing text detection ([pasteshield #85](https://github.com/963239327/pasteshield-secret-sanitizer/issues/85));
   - Async extension/script initialization missing the very first paste on already-open tabs ([pasteshield #119](https://github.com/963239327/pasteshield-secret-sanitizer/issues/119) / [#131](https://github.com/963239327/pasteshield-secret-sanitizer/issues/131)).

---

## 2. Eight Mandatory Acceptance Rules for `shushkey` Detection and Frontend UX

1. **Synchronous zero-latency interception**: Frontend detection must initialize synchronously with the page (eliminating async first-paste races), intercept in capture phase before draft/auto-save runs, and cover **both title and body inputs**.
2. **Tiered detection pipeline**:
   - **L1**: Deterministic vendor prefixes + format/length checks (`sk-`, `ghp_`, PEM blocks, excluding example tokens like `AKIA...EXAMPLE`);
   - **L2**: Multilingual structured & prose context rules (English + Chinese keywords, fullwidth `：`, Markdown bold `**...**`, next-line values, paired `login: user / pw` masking only the password, `.env` values containing `#`/`,`/`;` without cross-line bleed on empty assignments);
   - **L3**: Code-aware pair-randomness scoring replacing raw Shannon entropy (inspired by [Secret Sanitizer 2.4.0](https://github.com/souvikghosh957/secret-sanitizer-extension/blob/main/CHANGELOG.md)), paired with explicit allowlists for type annotations (`password: string`), env references (`process.env.SECRET`), function calls, UUIDs/Git SHAs, Base64 data URIs, and protocol IDs.
3. **CJK and zero-width normalization**: Apply NFKC normalization, strip zero-width characters, and support CJK text adjacent to ASCII/digits without whitespace (inspired by [Presidio #2396](https://github.com/data-privacy-stack/presidio/issues/2396) / [PR #2454](https://github.com/data-privacy-stack/presidio/pull/2454)).
4. **First-class manual selection**: Handle low-entropy short passwords via one-click manual selection rather than lowering thresholds into false-positive noise.
5. **Server/scope-monotonic handle assignment**: Never reset counters to `T1` on frontend refresh, preventing stale placeholders from pointing to new secrets.
6. **Respect explicit user decisions**: Remember per-session "Send as-is / Ignore" fragment hashes so Enter does not re-block; never cover the Send button or auto-dismiss while focused/hovered.
7. **IME and Undo safety**: Ignore `Enter` during IME composition (`isComposing` / `keyCode === 229`); prevent `Ctrl+Z` from silently restoring plaintext after confirming a rewrite.
8. **Cover pasted and dropped files**: Intercept `.env`, `.pem`, `.key`, and SSH key files on paste/drop through the same warning and handoff flow so they cannot bypass detection as plaintext attachments.
