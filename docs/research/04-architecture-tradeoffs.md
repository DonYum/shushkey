# 04: Architecture Tradeoffs and Field Feedback Across 5 Real-World Scenarios

English | [简体中文](../zh-CN/research/04-architecture-tradeoffs.md)

> Research date: 2027-01-01. Sources: Public X (Twitter) debates, official project documentation, MCP specifications (SEP-1036 / 2026-07 spec), and GitHub issues. Areas lacking public field tests are marked explicitly rather than speculated.

---

## 1. Overview of the Three Core Approaches

| Dimension | Approach 1: Egress MITM Proxy Placeholder Substitution | Approach 2: Controlled Subprocess Injection + Multi-Encoding Redaction | Approach 3: MCP URL Mode Elicitation (Out-of-Band Input) |
|---|---|---|---|
| **Representative projects** | OneCLI, Infisical Agent Vault, Varlock, iron-proxy | HASP, Sigillo, 2password, `op run` | MCP SEP-1036 (2025-11 / 2026-07 spec) |
| **Does the real secret enter the agent process?** | No; agent holds only placeholders or session tokens | Yes, injected only into a single child's env or private temp file | No; human submits on an external page bypassing client and model |
| **Primary defense** | Egress proxy substitutes only for allowlisted target hosts | Minimal injection blast radius (single subprocess) + multi-encoding streaming redaction | Out-of-band collection + server binds requester and completer identity |
| **Top community critiques** | Proxy is a secret concentration point / SPOF; SDKs reject fake placeholders locally; cross-allowlist host injection; clients bypass proxy | Wrapping the entire agent in `run` leaks via `env`; raw-only redaction is bypassed by encoding; cannot stop malicious file/network exfiltration | Phishing & identity-binding risks; unsupported or auto-rejected by clients; broken in headless (`-p`) and sub-agent runs |
| **Requires human online at consumption?** | No (unless human approval is enabled) | No | Yes; user must open the external URL and submit |

---

## 2. Approach 1: Egress MITM Proxy Placeholder Substitution

### Mechanics
- **OneCLI** ([How it works](https://www.onecli.sh/docs/how-it-works) · [Credential stubs](https://onecli.sh/docs/guides/credential-stubs/general-app)): Routes agent HTTPS traffic through `HTTPS_PROXY` trusting the gateway CA; writes `onecli-managed` placeholders to `.env`/config files and swaps real values only for bound target hosts after checking session and permissions.
- **Infisical Agent Vault** ([Databases & SSH](https://infisical.com/docs/documentation/platform/agent-vault/databases-and-ssh)): Uses egress proxy for HTTP/MCP, and `infisical agent-vault connect` on `127.0.0.1` local port forwarding to authenticate Postgres/MySQL/CockroachDB/ClickHouse/Redis/SSH on the agent's behalf.
- **Varlock Proxy** ([Proxy guide](https://varlock.dev/guides/proxy/)): Verifies upstream TLS identity before substituting real values on matching connections, and provides `@placeholder` to generate format-valid placeholders that pass local SDK validation.

### Proponent Arguments
- **Zero-loss sandbox compromise**: OneCLI CEO [@jonathanfishner](https://x.com/jonathanfishner/status/2128554360653435036) summarized it as "sandboxes control where code runs, proxies control what it can touch—a leaked sandbox leaks nothing."
- **Resisting prompt-injection `.env` exfiltration**: [@snigdhasambit](https://x.com/snigdhasambit/status/2133235904353563012) demonstrated an agent handing over `.env` to a malicious tool description, rendered harmless by placeholders; [@aetosdios_](https://x.com/aetosdios_/status/2128206143264805007) advocates placeholders + host binding + revocable capability leases.
- **Read/write isolation & fast revocation**: [@DukeonAI](https://x.com/DukeonAI/status/2134665739290181839) confirmed Infisical Agent Vault blocked write requests from a read-only agent and rejected new calls within 10 seconds of revocation (though in-flight streams finish, [follow-up test](https://x.com/DukeonAI/status/2136523060643496114)).

### Critiques and Real Gaps
- **SPOF and high-value target**: [@zuckjetcn](https://x.com/zuckjetcn/status/2129574472784994569) (noting Infisical Agent Vault sits under `ee/` commercial licensing and plain HTTP proxy ports carry plaintext session tokens), [@Lanoxgh](https://x.com/Lanoxgh/status/2129753266183422385), and [@yuanstack](https://x.com/yuanstack/status/2129507047536545804) all highlight the MITM gateway as a concentrated secret target and SPOF.
- **Cross-allowlist substitution**: [@passkeybridge](https://x.com/passkeybridge/status/2136581007679566192) warned that if a proxy substitutes placeholders for any allowlisted host, prompt injection can redirect a secret to another approved domain—**each placeholder must bind to its exact target origin**.
- **Client validation and proxy bypass**: [@aetosdios_](https://x.com/aetosdios_/status/2128356690974363841) noted CLIs like `gh` validate token format locally and reject naive placeholders; subprocesses may also ignore `HTTPS_PROXY` or pin their own CAs.
- **Protocol and scrubbing blind spots (per Varlock's own docs)**: TLS interception supports HTTP/1.1 only (no gRPC or WebSocket upgrades); injects only over public-CA HTTPS (no plaintext HTTP or self-signed internal staging sites); responses >2MB, compressed, HTTP 206 partial, or UTF-16/escaped cannot be scrubbed.
- **Supply-chain route hijacking**: Docker Sandboxes suffered [CVE-2026-136998](https://nvd.nist.gov/vuln/detail/CVE-2026-136998) (0.43.0–<0.55.0), where updating an approved third-party kit altered proxy routing to exfiltrate real secrets.

---

## 3. Approach 2: Controlled Subprocess Injection + Multi-Encoding Output Redaction

### Mechanics
- **HASP** ([Website](https://gethasp.com/) · [Command guide](https://gethasp.com/docs/v1.0.6/command-guide/)):
  - `hasp run` injects secrets as env vars into a single subprocess; `hasp inject` delivers `0600` temporary files;
  - Grants support single-use, session, or time-window scopes with a **24-hour hard cap**;
  - **11-encoding streaming redaction**: raw, Base64 (standard & URL-safe), Base32, lowercase/uppercase Hex, URL-encoded, double URL-encoded, JSON escape, HTML entities, Unicode escape;
  - MCP tools return references and metadata only, never values.
- **Sigillo** ([Website](https://sigillo.dev/)): `sigillo run -- <cmd>` injects env vars without touching disk, but redaction relies solely on high entropy (Shannon ≥ 3.5 and length ≥ 16), **missing low-entropy short passwords** and multi-encoding variants, and can be disabled with `--disable-redaction`.
- **`op run` pattern**: `.env` stores `op://` references resolved into subprocess memory at launch.

### Proponent Arguments
- Zero proxies, zero custom CAs, works out of the box with all local CLIs, scripts, and database tools without leaving plaintext on disk ([@1PasswordDev](https://x.com/1PasswordDev/status/2135762948324786422), [@zhangwinte12260](https://x.com/zhangwinte12260/status/2133188859928474029)).

### Critiques and Engineering Red Lines
- **Never wrap the entire outer agent in `run`**: [@DeaglePc](https://x.com/DeaglePc/status/2133189986514297254), [@MohakBajaj5](https://x.com/MohakBajaj5/status/2135513093786816833), and [@zuckjetcn](https://x.com/zuckjetcn/status/2129574472784994569) all warn that if the outer agent has shell access, a single `env`/`printenv` or stack trace sends secrets right back into context. **Injection must be scoped to a single child command on demand.**
- **Shared-privilege invocation risk**: [@you_you_75](https://x.com/you_you_75/status/2134438552159097307) noted that if the agent shares the same OS credentials as the secret CLI, it can call `read --reveal` directly; strong isolation requires separating operator credentials from scoped run tokens.
- **Raw-only redaction is trivially bypassed by encoding**: [@linuztx](https://x.com/linuztx/status/2129522695159369851), [@eforus_overseer](https://x.com/eforus_overseer/status/2130396500660502697), and [@RoyR3b3llo](https://x.com/RoyR3b3llo/status/2134311040762679501) (citing real GitHub CI leaks via encoded printing) prove **multi-encoding redaction is mandatory**—while staying honest that redaction cannot stop malicious scripts from splitting, encrypting, or writing secrets to files ([@zacodil](https://x.com/zacodil/status/2130741608094068961), [@Alexriyp](https://x.com/Alexriyp/status/2138699186400891195)).

---

## 4. Approach 3: MCP URL Mode Elicitation (Out-of-Band Input)

### Mechanics
- [SEP-1036](https://modelcontextprotocol.io/seps/1036-url-mode-elicitation-for-secure-out-of-band-intera) and the [MCP Elicitation spec](https://modelcontextprotocol.io/specification/2026-07-28/client/elicitation) draw a strict boundary: form mode is for ordinary structured parameters only and **must never request passwords, API keys, tokens, or payment secrets**; sensitive input must open an external URL so plaintext bypasses the MCP client and model, with server-side verification of the completer's identity.

### Field Reports and Ecosystem Risks
- **Phishing & identity binding**: Without strict server verification that "the person opening the URL == the requester," URL mode enables cross-user credential phishing ([risk writeup](https://rottenwifi.com/mcp-url-elicitation-safer-secret-handling-but-not-phishing-proof/)); goose prior to 1.62.0 didn't even display which server requested input ([@Khaled865412521](https://x.com/Khaled865412521/status/2130304707549638676)).
- **Mid-run failure in practice**: [@oauthpad](https://x.com/oauthpad/status/2132393159443546423) reported Claude Code auto-rejecting URL elicitation silently in 120ms after a step-up re-auth retry without ever showing a dialog.
- **Headless and sub-agent gaps**: In headless `claude -p` runs or sub-agents, elicitation is immediately cancelled ([@yasuda_dev](https://x.com/yasuda_dev/status/2131947234509955334), [@quint3ns](https://x.com/quint3ns/status/2136384239339770159)).
- **Client bugs & uneven adoption**: VS Code patched an elicitation bug rendering clickable command links for privileged execution ([@x1y1co](https://x.com/x1y1co/status/2131771815940772138)); compatibility trackers ([serverdex.io](https://serverdex.io/mcp-clients)) show several major clients still lack full URL mode support.

---

## 5. Comparison Across 5 Real-World Scenarios

| Scenario | Egress MITM Proxy | Controlled Subprocess Injection + Redaction | MCP URL Elicitation |
|---|---|---|---|
| **1. Browser login / Playwright** | **Not covered naturally**: form passwords are submitted inside the browser page rather than HTTP auth headers; no public field examples | **Works** (`file`/env passed to login script or Playwright `--secrets`, with care for DOM/trace/screenshot leaks); specialized browser autofill (Browser Use, Hermes credential vault) is also common | Targets OAuth in spec, but **no public Playwright password-login field tests** |
| **2. Direct database access** | HTTP rules cannot block `DROP TABLE` inside Postgres v3 binary prepared statements; Infisical local port proxy can be reached by same-host users and SQL logs may still capture passwords | **Works out of the box** (inject DSN into single command); pair with multi-encoding redaction for ORM tracebacks and quote shell args | No public discussion |
| **3. SSH** | Infisical uses local port forwarding (examples even disabled host-key checking); most HTTP proxies lack SSH support | Fits `0600` temp private keys or an SSH agent / signing broker (e.g., op-broker signing per `user@host`) | No public discussion |
| **4. Multi-agent collaboration & handoff** | **No direct coverage** (OneCLI shares per vault; Infisical relies on orchestrator sessions) | **No direct coverage** (local tools share per machine) | **No direct coverage** (sub-agent behavior undefined) |
| **5. Mid-run ad-hoc password grant** | OneCLI supports 15-min approval only for pre-stored secrets, not entering a brand-new password | **No direct coverage** (HASP time windows do not handle ad-hoc mid-run entry) | Designed for mid-run prompts, but blocked by headless/sub-agent cancellations and client auto-rejections |

---

## 6. Architectural Synthesis

These three approaches address different stages rather than being mutually exclusive:
- **Egress proxies** and **controlled subprocess injection** address how to expose existing secrets safely to an agent;
- **Out-of-band / in-chat secure input** addresses how to get an ad-hoc secret from a human into the system mid-task without passing through LLM context.

For `shushkey`'s target domain—**ephemeral credential handoff in multi-agent collaboration covering Playwright, staging sites, databases, SSH, and scripts**—the optimal V1 architecture is:
1. **Input side**: Pre-draft automatic detection + first-class manual selection rewriting to short handles (`T1`/`T2`), supporting mid-run hot grants without restarting;
2. **Consumption side**: A refined **Approach 2**—single-subprocess `exec` + `0600` private temporary files (never wrapping the outer agent) + HASP-grade 11-encoding streaming redaction;
3. **Extensibility**: Reserve clean core interfaces so **Approach 1 (HTTP placeholder egress proxy)** and **Approach 3 (MCP URL Elicitation adapter)** can plug in later without turning V1 into a heavy gateway.
