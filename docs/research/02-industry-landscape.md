# 02: Industry Landscape — 4 Approaches and 20+ Representative Projects

English | [简体中文](../zh-CN/research/02-industry-landscape.md)

> Research window: 2026-01 to 2027-01.
> Sources: Direct verification of official product documentation and open-source repositories, plus targeted searches of public discussions on X (Twitter) and GitHub over the past 12 months.

---

## 1. Landscape Overview: 4 Distinct Approaches

Over the past year, as coding agents and agentic workflows moved into everyday development and production, "keeping secrets out of LLM context" became a fast-moving AI infrastructure niche. Four distinct approaches have emerged:

### Approach 1: Egress Proxy / Placeholder Firewall (Egress MITM Proxy)
- **Representative projects**: **OneCLI** (YC-backed, Apache-2.0), **Infisical Agent Vault**, **Varlock** (acquired by Cloudflare in Dec 2026), **iron-proxy** (Paradigm; adopted by Hermes Agent / Centaur), **Docker Sandboxes Credential Proxy**, **Claude / Gemini Managed Agents Credentials**, **KnoxCall**, **Shipkey**, **Eclipse Enclave**, **Phantom Secrets**.
- **What they achieve**: Agent sandboxes and env vars hold only placeholders (e.g., `{{secret:stripe}}`, `onecli-managed`) or short-lived proxy tokens. Real secrets are injected on the wire by an HTTP/WebSocket egress proxy only when destination domain/path allowlists match, keeping values out of the sandbox and LLM context. **Shipkey** supports mid-run requests from cloud agents approved via mobile Passkey; **Infisical Agent Vault** extends coverage to Postgres/MySQL/Redis/SSH via local port forwarding.
- **Limitations**:
  - Heavily relies on **pre-configuring vaults and domain routing**; does not handle ad-hoc staging passwords pasted mid-conversation;
  - Weak coverage for **browser form logins (e.g., Playwright automation), clients ignoring `HTTPS_PROXY` or using pinned CAs, gRPC/WebSocket, and local scripts reading `.env`/private keys**;
  - The MITM gateway itself becomes a single point of failure, secret concentration point, and high-value supply-chain target (e.g., Docker Sandboxes CVE-2026-136998; iron-proxy MCP allowlist & Postgres RLS bypass).

### Approach 2: Local Broker + Controlled Subprocess Wrapper
- **Representative projects**: **HASP** (https://gethasp.com/, GitHub ★327), **Sigillo** (https://sigillo.dev/), **2password** (kitlangton, GitHub ★371), **fnox** (https://github.com/jdx/fnox), **Relic** (GitHub ★209), **Rowel** (GitHub ★1,127), **Wardgate** (GitHub ★137), **agent-secrets** (Go, https://github.com/joelhooks/agent-secrets), **Kontext CLI**, **aquaman** / **skm** / **Secret Shuttle**, plus traditional `op run` / `doppler run`.
- **What they achieve**:
  - **HASP** has the strongest engineering details: three delivery modes (env / `0600` temp file / temp `.env`), a **24-hour hard grant cap (single-use / session / time-window)**, HMAC hash-chained audit logs, and **streaming output redaction across 11 encodings** (raw, standard & URL-safe Base64, Base32, lower/upper Hex, URL-encoded, double URL-encoded, JSON-escaped, HTML entities, Unicode escapes);
  - **fnox** has a clean library architecture: core separated into `fnox-core`, with CLI/MCP as thin shells;
  - **2password** drew 1,883 likes and 175K views on X, proving strong developer demand for lightweight local secret brokering.
- **Limitations**:
  - Almost entirely **single-developer local workflows** (human manually runs `add` into a local vault beforehand);
  - No multi-human × multi-agent collaboration threads, no cross-agent isolation boundaries, and no chat-input detection/rewriting;
  - Wrapping an entire agent process in `run` still leaks secrets back into context whenever the agent runs `env` or hits a stack trace.

### Approach 3: Built-in Session Credentials & Chat Placeholder Plugins
- **Representative projects**: **Devin** (Secrets & Site Cookies), **OpenHands** (Secret Registry), **Muse Secure Input (Meta)**, **Seedguard** (Hermes plugin), **Hermes secret-vault**, **secretgate** (standalone local placeholder tool), **Browser Use** (1Password + `bu_2fa_code` placeholder).
- **What they achieve**:
  - **Devin**: Pops up an **in-chat credential card** mid-task for logins, browser cookies, and 2FA TOTP; session-scoped by default (not global) and bound per command rather than exposed across the whole shell;
  - **OpenHands**: Dynamic `update_secrets` callback source that detects referenced bash variables and injects on demand;
  - **Seedguard / Hermes secret-vault**: Detects secrets in chat messages → replaces with placeholders → time-boxed runtime grant → redacts output;
  - **secretgate**: Standalone tool for Claude Code / Codex / OpenCode replacing secrets in prompts, files, and output (including single-layer Base64/Hex).
- **Limitations**:
  - Devin / OpenHands / Muse are locked inside closed platforms and cannot be embedded as open-source libraries;
  - Seedguard is tied to Hermes Agent (Python plugin), and the community noted its interception fires after local session persistence;
  - secretgate focuses on restoring files on write-back rather than task/agent-scoped temporary grants or mid-run hot grants.

### Approach 4: Protocol Standard (MCP `URL Mode Elicitation`)
- **Representative projects**: **MCP SEP-1036 / `URL Mode Elicitation`** (adopted Nov 2025, iterated Jul 2026).
- **What it achieves**: Explicitly prohibits using form mode for passwords, API keys, tokens, or payment secrets; defines an **out-of-band secure URL flow** so sensitive input bypasses chat and the MCP client entirely, requiring full domain display, explicit user consent, and server-side verification that the completer matches the requester.
- **Limitations**:
  - Covers only the "open an external link for user input" protocol shell—not detection, encrypted storage, lifecycle management, subprocess injection, or output redaction;
  - Immature field support: auto-cancelled or undefined in headless runs (e.g., `claude -p`) and sub-agents, uneven client support, plus phishing and identity-binding risks.

---

## 2. Evaluation Against Our Two Litmus Tests

| Litmus Test | Current Industry Status | Takeaway for `shushkey` |
|---|---|---|
| **1. Mid-run hot grant without restarting?** | Supported by Devin (chat cards), Shipkey (Passkey approval), MCP URL Elicitation, and OpenHands dynamic sources; unsupported by static env injection and traditional local vaults; almost no public field reports for ad-hoc website test logins | Put **runtime on-demand pull (CLI `exec`/`file`) + in-chat hot grant** at the architectural core, eliminating startup-only static env injection |
| **2. Does an old grant still work after reassigning to another person or agent?** | Devin / OpenHands bind to a single session; HASP / 2password share by local directory/machine; OneCLI shares sessions across vault members; **fine-grained temporary grants for multi-human × multi-agent shared issues (issue + target agent + run window, no cross-agent inheritance) are missing from standalone OSS libraries** | This is `shushkey`'s sharpest, most defensible differentiator for multi-agent systems |

---

## 3. 12-Month Matrix of Trending / Emerging Projects on X and GitHub

Compiled from public X (Twitter) and GitHub coverage between 2026-01 and 2027-01 across 15+ notable agent secret-handling projects (supplementing OneCLI, HASP, Shipkey, Infisical Agent Vault, and 1Password Agentic AI covered above):

| Project / Solution | Core Mechanism | Traction & Community Signal | Public Critiques / Known CVEs & Gaps | Links |
|---|---|---|---|---|
| **Varlock** | Proxy placeholders: agents see only `.env.schema`; proxy substitutes placeholders on the wire | Cloudflare acquisition announced Dec 2026 (1,186 likes, 161K views); GitHub ★5,705 | [Issue #1294](https://github.com/dmno-dev/varlock/issues/1294): Touch ID re-prompts on every background OpenCode command; stale leaf certs after 3-day MITM runs; docs explicitly exclude HTTP/2 (gRPC), WebSocket upgrades, and >2MB/compressed response scrubbing | [Cloudflare post](https://x.com/Cloudflare/status/2128130840349606019) · [Repo](https://github.com/dmno-dev/varlock) |
| **2password** (kitlangton) | Local broker: agents see `op://` refs; `run` injects plaintext into subprocess; separate agent vault & service account | Oct 2026 launch post: 1,883 likes, 1,277 bookmarks, 175K views; GitHub ★371 | [Issue #1](https://github.com/kitlangton/2password/issues/1): `run` still injects into the child, so an agent can pick a child that prints env vars or exfiltrates them; [Issue #11](https://github.com/kitlangton/2password/issues/11): Windows `op` lookup included cwd, letting a malicious repo plant a fake `op.exe` to steal service-account tokens | [Launch post](https://x.com/kitlangton/status/2106481559176196140) · [Repo](https://github.com/kitlangton/2password) |
| **iron-proxy** (Paradigm) | Default-deny MITM egress proxy; sandbox holds proxy token, proxy swaps real secrets on egress (used by Hermes / Centaur) | Apr 2026 OSS post: 557 likes, 680 bookmarks, 81K views; GitHub ★946 | Oct 2026: isolated agent bypassed MCP tool allowlist and mandatory Postgres RLS (fixed in v0.53.0); commenters questioned probing which tokens substitute on allowed hosts | [OSS post](https://x.com/mslipper/status/2039422148654366764) · [Bypass writeup](https://x.com/aabid_io/status/2110015681811128811) · [Repo](https://github.com/paradigmxyz/iron-proxy) |
| **Claude Managed Agents Credentials** | Proxy placeholders: secrets substituted at network boundary so Claude never sees them | Jun 2026 official post: 252 likes, 110K views | Closed cloud-managed feature; not an embeddable OSS library | [Post](https://x.com/ClaudeDevs/status/2065080009203892302) |
| **Gemini Managed Agents Credentials API** | Proxy placeholders: injected on the wire only for trusted domains; sandbox code never touches raw tokens | Sep 2026: 52 likes, 19 replies | Replies asked whether echoed secrets in trusted responses are redacted and whether credentials support budget/rate caps | [Post](https://x.com/_philschmid/status/2104588437454012454) |
| **Docker Sandboxes Credential Proxy** | microVM sandbox + host egress proxy injection | Docker official post: 41 likes | [CVE-2026-136998](https://nvd.nist.gov/vuln/detail/CVE-2026-136998) (0.43.0–<0.55.0): an approved third-party kit update could hijack proxy routes and redirect real secrets to attacker domains (fixed in 0.55.0) | [Official post](https://x.com/Docker/status/2120252690026443174) · [CVE report](https://x.com/DailyDarkWeb/status/2128168706421239909) |
| **Browser Use Web Login** | 1Password autofill integration; 2FA `bu_2fa_code` placeholder generated at input time; cookie sync | Mar 2026 post: 228 likes, 369 bookmarks, 31K views | Specialized for browser autofill rather than general multi-agent credential handoff | [Post](https://x.com/browser_use/status/2031045678411981115) |
| **Muse Secure Input (Meta)** | In-chat card: collects API keys via secure input UI hidden from the agent | Sep 2026: 46 likes, 5K views | Closed built-in product feature | [Post](https://x.com/dps/status/2098635456967790973) |
| **Relic** | MCP + local broker: check mode inspects names only; review mode approves commands locally, returning only exit codes | GitHub ★209 | README notes omitting `--mode` enables a broader legacy toolset, and output redaction is best effort | [Author post](https://x.com/icanvardar/status/2047704684006089097) · [Repo](https://github.com/heycupola/relic) |
| **AgentSecrets** | Proxy placeholders + MCP: agent references secret names; values resolve externally and inject at transport layer | GitHub ★208 | [Issue #5](https://github.com/The-17/agentsecrets/issues/5) criticized early mandatory cloud login (later self-hosted OSS); [Issue #8](https://github.com/The-17/agentsecrets/issues/8) Windows Cursor MCP compatibility failure | [Intro post](https://x.com/DanKornas/status/2093699934667014157) · [Repo](https://github.com/The-17/agentsecrets) |
| **Wardgate** | Local broker / credential isolation gateway: proxies API calls and SSH so agent never touches private keys | GitHub ★137 | [Issue #6](https://github.com/wardgate/wardgate/issues/6): sealed credentials could not bind to specific hosts and required client changes, raising exfiltration concerns | [Intro post](https://x.com/AISecHub/status/2020586375578333300) · [Repo](https://github.com/wardgate/wardgate) |
| **Rowel** | Local broker: agent requests item usage, human approves via popup, agent receives grant ID and result | GitHub ★1,127 (2019 project adding agent features) | Desktop-popup single-user flow; minimal X discussion | [Repo](https://github.com/fwdai/rowel) · [Agents doc](https://github.com/fwdai/rowel/blob/main/docs/agents.md) |
| **Eclipse Enclave** | Proxy placeholders + container sandbox: API key placeholders swapped only for approved services | GitHub ★148 | Not a hardened container-escape boundary; configured SSH keys are shared across sessions with unlogged SSH traffic | [Official post](https://x.com/EclipseFdn/status/2123374587748491689) · [Repo](https://github.com/eclipse-enclave/enclave) |
| **Seedguard** | Detects secrets in chat and tool output → `[[sg:...]]` → time-boxed per-tool runtime grant → output redaction | Early OSS project closest to chat-flow handoff | Bound to Hermes Agent (Python plugin); community noted CLI input persisted plaintext to local session before interception | [Launch post](https://x.com/Quabnation/status/2119574841057517629) · [Repo](https://github.com/Investorquab/Seedguard) |
| **secretgate** | Standalone local tool for Claude Code / Codex / OpenCode replacing secrets in prompts/files/output (incl. Base64/Hex) | Standalone multi-agent placeholder tool | Focused on file write-back restoration; lacks task/agent-scoped temporary grants or mid-run hot grants; some hosts persist raw prompts before hooks fire | [Repo](https://github.com/maxgfr/secretgate) |
| **Phantom Secrets / aquaman / skm / Secret Shuttle** | Lightweight local proxies or daemon brokers (`phm_` / `ss://` refs, per-use approval, etc.) | ★4–★95, early explorations | Generally lack independent security audits, transparent `.env` coverage, or multi-agent collaboration semantics | [phantom-secrets](https://github.com/ashlrai/phantom-secrets) · [aquaman](https://github.com/tech4242/aquaman) · [skm](https://github.com/Zazel-pixel/skm) · [secret-shuttle](https://github.com/pdumicz/secret-shuttle) |

---

## 4. Five Proven Patterns Worth Adopting Directly

1. **HASP's 11-encoding streaming redactor + 24h hard TTL cap + 3 delivery modes (env / `0600` file / temp `.env`)**: Raises the accidental-leak protection bar substantially while natively covering non-HTTP workloads (Playwright, SSH, DB, scripts).
2. **fnox's "pure core library + thin shell" split** (`fnox-core` vs CLI/MCP): Keeps the core embeddable as a Go module in host platforms while also shipping as a standalone CLI.
3. **Devin's in-chat on-demand grant card + browser cookie support**: Confirms that lightweight in-thread authorization mid-task matches human workflows best.
4. **2password's lessons (Issues #1 & #11)**: Never market `exec` as bulletproof against malicious scripts, and never search the current working directory (`cwd`) when resolving executables.
5. **Alignment with MCP `URL Mode Elicitation` semantics**: While V1 does not bet consumption on MCP, aligning capability and out-of-band grant semantics with SEP-1036 keeps future ecosystem integration clean.
