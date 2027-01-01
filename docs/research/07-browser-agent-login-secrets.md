# 07: Browser Agent Automated Login — Secret Delivery and Leak Prevention

English | [简体中文](../zh-CN/research/07-browser-agent-login-secrets.md)

> Research date: 2027-01-01. Sources: Public X (Twitter) discussions, official documentation for Playwright MCP, Browser Use, Stagehand, Hermes Agent, 1Password, Bitwarden, and Claude Saved Logins, plus GitHub issues and community forums.

---

## 1. Core Findings

### 1.1 Preventing Password Flowback into LLM Context: No Silver Bullet — Govern Every Path
The mainstream pattern is **"the model sees only a name or placeholder; the execution tool substitutes the real value in the page and redacts returned text."** However, official docs and real issues agree: **text redaction does not cover screenshots, traces/HARs, `storageState` files, or page scripts**.

| Leak Path | Mainstream Industry Practice | Known Gaps & Real Pitfalls |
|---|---|---|
| **Tool return text (snapshots, fill confirmations)** | Playwright MCP `--secrets` (redacts responses, substitutes inputs); Browser Use `sensitive_data` (multi-encoding replacement with `<secret:name>`); Hermes vault registers values with redactor | Playwright MCP docs explicitly warn it is "convenience, not a security boundary"; older Browser Use [#5679](https://github.com/browser-use/browser-use/issues/5679) checked `'input'` instead of `input_text`, logging plaintext passwords to history; [#4609](https://github.com/browser-use/browser-use/issues/4609) failed to sort longest-first, letting a short substring corrupt redaction of a longer secret |
| **Console logs** | Playwright MCP 0.0.77 / CLI 0.1.15 (Jun 2026+) began redacting `console.log` | String-match based; Base64, concatenation, or line splits still bypass ([Bug0](https://bug0.com/blog/playwright-mcp-cli-secret-redaction-2026)) |
| **DOM / accessibility snapshots** | Playwright MCP redacts full snapshots | [#1106](https://github.com/microsoft/playwright-mcp/issues/1106): very short secrets (e.g., `e2`) matched inside `[ref=e24]`, breaking element refs; Browser Use consequently restricts `<4`-char secrets to standalone boundaries |
| **Screenshots** | **No general built-in masking** | Browser Use docs note screenshots and judge screenshots are not redacted; plaintext in visible fields enters the model as pixels |
| **Playwright trace / HTML reports** | No per-field masking | [#19992](https://github.com/microsoft/playwright/issues/19992) and [#35848](https://github.com/microsoft/playwright/issues/35848): traces store full DOM/requests/cookies, and v1.52+ HTML reports record `fill` values (including password inputs) by default |
| **Network log / HAR** | No automatic masking | Traces and HARs record full auth headers and bodies; Playwright MCP `browser_cookie_list` and `browser_network_request` return sensitive values directly |
| **`storageState` / session files** | Reuse login state to avoid repeated passwords | Exported as plaintext JSON equivalent to credentials (Playwright [auth docs](https://github.com/microsoft/playwright/blob/main/docs/src/auth.md) forbid committing to repos) |
| **Target page scripts** | Origin binding | Prevents filling on phishing/wrong sites, not malicious scripts or "show password" toggles on the legitimate origin |

### 1.2 Three Lightweight Patterns Preferred Over Raw Env Injection
Putting passwords in environment variables merely keeps them out of the prompt—model-written scripts can still read and print them. The industry has converged on three patterns where **the tool layer holds credentials or login state and the model only instructs which handle to use**:

1. **Pre-authenticated state injection (most widely recommended by practitioners)**:
   - Human logs in once; agent reuses a persistent browser profile (`user_data_dir`), `storageState` JSON, or `--cdp-endpoint` attached to an authenticated browser—passwords never appear at all.
   - **Tradeoffs**: `storageState` and profile directories are themselves credentials, unauthenticated local CDP ports expose same-host access, and 2FA or session expiry still interrupts runs.
2. **Controlled form fill (fill by name/placeholder without exposing values to the model)**:
   - **Playwright MCP**: `--secrets <dotenv>` substitutes placeholders on input and redacts tool responses;
   - **Browser Use**: Model calls `type_secret('password')`; 2FA uses `bu_2fa_code` generated just-in-time;
   - **Stagehand**: `act("type %password% ...", { variables })` or `observe()` + host-side fill (older [#805](https://github.com/browserbase/stagehand/issues/805) occasionally typed literal `"password"` into the input);
   - **1Password for Agents / Claude Saved Logins**: Execution layer fills directly after user approval; Bitwarden community feedback noted its MCP returned vault entries directly to the model and browser extensions fail to autofill background tabs.
3. **Origin binding**:
   - **Hermes Agent Credential Vault** ([docs](https://hermesagent.com/docs/user-guide/features/credential-vault)): Masked first-time popup bound to an exact origin, writes directly to DOM fields (no keystrokes), aborts on navigation/back/focus loss, and supports TOTP plus read-only 1Password/Bitwarden bridges;
   - **Browser Use**: `sensitive_data` restricts target frames by domain/wildcard;
   - **Key distinction**: Navigation allowlists (`allowed_domains` / `allowed-origins`) are not credential origin binding—Browser Use saw multiple wildcard bypasses, and checking only page URL misses forms whose `action` posts cross-origin.

---

## 2. Four Direct Implications for `shushkey` V1 Design

1. **Bake two anti-pitfall rules directly into the multi-encoding redactor**:
   - From `browser-use #4609`: **Sort/prioritize longest match first** in Aho-Corasick overlap resolution so a short substring never fractures a longer secret;
   - From `playwright-mcp #1106`: **Restrict short secrets (`< 4` chars) to standalone word/punctuation boundaries** so DOM refs like `[ref=e24]` are never corrupted.
2. **Bridge Playwright MCP natively instead of reinventing a browser engine in V1**:
   - Playwright MCP already accepts `--secrets <dotenv-file>`. Providing **`shushkey file --format dotenv --map ...`** (`0600` temp dotenv wiped on exit) and **`shushkey exec --dotenv-flag=--secrets`** unlocks controlled autofill with zero Playwright changes.
3. **Reserve `allowed_origins` and browser-specific `kind` values (`password` / `cookie` / `storage_state` / `totp`) in core metadata**:
   - Supports fail-closed origin verification today and keeps protocol slots ready for future controlled autofill bridges.
4. **Document browser automation operational hygiene**:
   - Reuse pre-authenticated state where possible and store `storageState` as an encrypted ephemeral secret rather than plaintext in the repo;
   - Disable or suppress screenshots during login steps, and treat trace / HAR / HTML reports as secret-bearing artifacts.
