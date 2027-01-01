# shushkey V1 Technical Architecture

English | [简体中文](../zh-CN/design/v1-architecture.md)

- **Version**: v1.0-draft
- **Related Decision**: [`adr-001-tech-stack.md`](./adr-001-tech-stack.md)
- **Research Basis**: [`../research/01`–`08`](../research/README.md)

---

## 1. Goals and Non-Goals

### 1.1 V1 End-to-End Acceptance Goals
1. **Pre-draft seamless interception + first-class manual entry**: When a user pastes or types a password, `.env` block, or credential pair into a chat/issue editor, detection and rewrite preview run before draft auto-save, title generation, context compaction, or database persistence. The message body retains only a short semantically labeled handle (e.g., `Staging password: [secret $T1]`), while low-entropy short passwords can be converted via a first-class manual selection button.
2. **Mid-run hot grant without restarting (Litmus Test A)**: When an agent discovers mid-execution that it needs a credential, a human team member issues an ephemeral grant in the thread (creating `$T2`). The running agent continues without container restart or session reset by calling `shushkey exec` / `shushkey file` with its existing capability token.
3. **Strict multi-agent collaboration scope isolation (Litmus Test B)**: Grants bind tightly to `(workspace, task/thread, target_agent, run_window)`. Retries within the same run are permitted, but **reassigning to another agent, duplicating an issue, or another agent copying `$T1` to resolve it are all denied immediately**.
4. **General non-HTTP consumption + multi-encoding leak prevention**: Covers browser login, databases, SSH, and test scripts via single-subprocess `exec` and `0600` private temporary files (including `--format dotenv` / `--dotenv-flag=--secrets` for Playwright MCP); `exec` streams `stdout`/`stderr` through an **11-encoding Aho-Corasick redactor**.

### 1.2 Explicit V1 Non-Goals (Interfaces Reserved Only)
- No standalone microservice, second database, or Redis dependency;
- No long-lived Personal Secret Vault implementation (interfaces reserved only);
- No HTTP MITM placeholder egress proxy or MCP URL Mode Elicitation server implementation (extension points reserved only);
- No claim of end-to-end encryption (E2E) or "100% prevention of malicious script exfiltration".

---

## 2. Repository and Module Layout

```text
shushkey/
├── LICENSE                      # MIT License
├── go.mod                       # github.com/DonYum/shushkey (Go 1.24+)
├── rules/
│   ├── rules.json               # Single canonical detection rule source (shared by Go and TS)
│   ├── embed.go                 # Stdlib-only embed package exporting RulesJSON for detect/
│   └── golden_test.json         # Cross-language parity regression suite (EN/CJK, .env, pairs, false positives, ReDoS)
├── detect/                      # [0 external deps] Go detection and semantic rewrite engine
├── vault/                       # [0 external deps] Lifecycle state machine, AES-256-GCM+AAD Sealer, Store/Auditor interfaces
├── token/                       # [0 external deps] Scoped capability token signing and verification (skt1.<payload>.<hmac>)
├── redact/                      # [0 external deps] 11-encoding expansion + Aho-Corasick streaming sliding-window redactor
├── runner/                      # [0 external deps] Single-command exec, 0600 temp files/dotenv, strict PATH resolution
├── hostapi/                     # [0 external deps] Open 4-endpoint Host HTTP protocol types, Client, and optional Server Handler
├── store/
│   └── local/                   # Local encrypted file store (pure Go, powers standalone CLI and demo)
├── cmd/
│   └── shushkey/                # main package builds standalone CLI; cli subpackage exports NewRootCmd()
└── js/
    └── detect/                  # [0 runtime deps] Pure TypeScript synchronous frontend detection and preview helper (<10KB)
```

**Dependency Boundary**: `detect`, `vault`, `token`, `redact`, `runner`, `hostapi`, `store/local`, and `rules` may depend ONLY on the Go standard library and internal packages of this repository. CI enforces this across all transitive dependencies including tests.

---

## 3. Core Data Model and Encryption Design

### 3.1 Secret Entity (`vault.Secret`)

```go
type Kind string

const (
    KindPassword     Kind = "password"      // Login password / passcode
    KindAPIKey       Kind = "api_key"       // API key / token
    KindEnv          Kind = "env"           // .env key-value block or single env var
    KindCookie       Kind = "cookie"        // Browser cookie
    KindStorageState Kind = "storage_state" // Playwright storageState JSON
    KindTOTP         Kind = "totp"          // 2FA TOTP seed or one-time code
    KindSSHKey       Kind = "ssh_key"       // Ephemeral private key
    KindGeneric      Kind = "generic"
)

type Status string

const (
    StatusActive   Status = "active"
    StatusConsumed Status = "consumed" // Invalidated after single-use resolution
    StatusRevoked  Status = "revoked"  // Manually revoked by operator
    StatusExpired  Status = "expired"  // Past TTL
    StatusPurged   Status = "purged"   // Explicitly purged after invalidation
)
```

Key fields (corresponding to a foreign-key-free host table `ephemeral_secrets` for easy integration across hosts):

| Field | Type | Description |
|---|---|---|
| `id` | UUID / ULID | Internal unique primary key |
| `workspace_id` | string | Owning workspace / tenant |
| `scope_id` | string | Owning issue / session / thread ID |
| `handle` | string | Monotonically increasing short label within the scope: `T1`, `T2`, `T3`… (**never reset or reused on page refresh**, avoiding `pasteshield #175`) |
| `label` | string | Human- and agent-readable semantic label (e.g., `Staging password`, `DB_PASSWORD`), never containing plaintext |
| `kind` | Kind | Secret category |
| `ciphertext` | []byte | AES-256-GCM ciphertext (`Sealer.Seal(plaintext, aad)`); cleared on revocation (`revoked`), expiry (`expired`), or consumption (`consumed`), and transitions to `purged` only on explicit `Purge` |
| `target_agent_id` | string | **Required**; only this target agent may resolve the secret |
| `run_id` | string | Optional; when non-empty, further pins the grant to a single run (retries within the same run are allowed) |
| `allowed_origins` | []string | Optional origin allowlist (e.g., `["https://staging.example.com"]`) for browser adapter verification |
| `single_use` | bool | When true, marked `consumed` and ciphertext purged immediately on first successful resolution |
| `max_reads` | int | Optional read limit (e.g., default 20 to curb loops; 1 for single-use; explicit `0` means unlimited within the grant window) |
| `read_count` | int | Number of successful resolutions |
| `created_by_user_id` | string | **Must be a human operator ID** (agents may never self-approve creation or hot grants) |
| `expires_at` | timestamp | Expiration timestamp, **hard cap `24h`** (inspired by HASP; recommended default `2h` or end-of-task) |
| `status` | Status | `active` / `consumed` / `revoked` / `expired` / `purged` |
| `created_at` / `revoked_at` / `purged_at` | timestamp | Audit timestamps |

### 3.2 Immutable Audit Log (`ephemeral_secret_audits`)
Records every `create` / `grant` / `resolve_ok` / `resolve_denied` / `revoke` / `expire` / `purge` event:
- Fields: `id`, `workspace_id`, `scope_id`, `secret_id`, `handle`, `action`, `actor_type` (`human`/`agent`/`system`), `actor_id`, `run_id`, `deny_reason`, `client_meta`, `created_at`.
- **Never stores plaintext, ciphertext, or token fragments**; optionally extensible with `prev_hash` + HMAC hash chaining (inspired by HASP).

### 3.3 Encryption Abstraction (`vault.Sealer`)
```go
type Sealer interface {
    Seal(plaintext, aad []byte) ([]byte, error)
    Open(ciphertext, aad []byte) ([]byte, error)
}
```
- **Strict AAD context binding**: Fixed format `shushkey:v1|<workspace_id>|<scope_id>|<secret_id>|<handle>`. Swapping database rows or moving ciphertext across scopes causes GCM authentication to fail immediately.
- **Built-in standard implementation**: `vault.AESGCMSealer` (Go stdlib `crypto/aes` + `crypto/cipher`, 12-byte `crypto/rand` nonce).
- **Host embedding adapter**: A host platform with an existing KMS keyring and key rotation can wrap its keyring into `vault.Sealer` in ~20 lines of Go, reusing its master keys and rotation workflow.

---

## 4. Scoped Capability Tokens and Open 4-Endpoint Host HTTP Protocol

### 4.1 Token Design (`token/`)
**Core Principle: `T1` / `T2` are human-readable handles in chat text, never Bearer tokens.**

When scheduling/launching a task, the host injects only these environment variables into the agent execution environment:
- `SHUSHKEY_HOST_URL` (host endpoint)
- `SHUSHKEY_CAPABILITY_TOKEN` (scoped capability token)
- `SHUSHKEY_SCOPE_ID` (current issue/session ID)

Tokens use a zero-dependency compact signed format: `skt1.<base64url(json_payload)>.<base64url(hmac_sha256)>` (version prefix reserves `skt2` for Ed25519 asymmetric verification):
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

### 4.2 Resolution Authorization Flow (Fail-Closed; Never Trust Client-Claimed Identity)
When an agent runs `shushkey exec --map PASS=T2 -- ...`:
1. The CLI sends `POST /v1/secrets/T2/resolve` with `Authorization: Bearer <SHUSHKEY_CAPABILITY_TOKEN>`.
2. The host verifies the HMAC signature (constant-time) and checks expiry (`now < exp`).
3. The host looks up `ephemeral_secrets` using `(wid, sid)` from the signed token plus path parameter `T2`.
4. Every check is evaluated in order; **any failure records a `resolve_denied` audit entry and returns an explicit error code**:
   - `status == active` and `now < expires_at` (otherwise `410 secret_expired` / `410 secret_revoked` / `410 secret_consumed`);
   - `secret.target_agent_id == token.aid` (**different agent presenting the same `T1`/`T2` → immediate `403 scope_agent_mismatch`**);
   - If `secret.run_id != ""`: `secret.run_id == token.rid` (**reassignment / duplicated issue / stale run → immediate `403 scope_run_mismatch`**);
   - When `allowed_origins` is non-empty, `origin` must be non-empty and match the allowlist exactly, else `403 origin_not_allowed` (fail-closed; omitting origin is allowed only when no allowlist is configured);
   - `max_reads == 0 || read_count < max_reads`.
5. On success, atomically increment `read_count` (and if `single_use`, mark `consumed` and physically purge `ciphertext`), decrypt with AAD, return the plaintext only in this HTTPS response body (with `Cache-Control: no-store`), and write a `resolve_ok` audit event.

### 4.3 Mid-Run Hot Grant Loop (No Restart Required)
1. Mid-task, the agent discovers it needs a login password and posts a comment asking a team member to provide one.
2. A **human member** pastes the password or selects text manually → before draft save, the frontend calls `POST /v1/secrets` using the **human login session** (the host enforces that the caller is a human member and never accepts an agent token), passing `scope_id`, `target_agent_id` (defaulting to the currently executing agent), optional `run_id`, and TTL → receives handle `T2`.
3. The comment body persists `Staging password: [secret $T2]`.
4. The running agent receives the comment notification and immediately runs `shushkey exec --map TEST_PASS=T2 -- ...` using its **existing `SHUSHKEY_CAPABILITY_TOKEN`** → passes all section 4.2 checks → **continues immediately without restarting!**

### 4.4 Open 4-Endpoint Host HTTP Specification (`hostapi/`)
| Endpoint | Auth Principal | Purpose |
|---|---|---|
| `POST /v1/secrets` | **Human user only** | Create an ephemeral secret and return a monotonic handle (`T1`/`T2`) plus natural-language grant summary |
| `POST /v1/secrets/{handle}/resolve` | **Scoped capability token** | Verify `(wid, sid, aid, rid)` and return the decrypted value + metadata (`kind`, `allowed_origins`) |
| `POST /v1/secrets/{handle}/revoke` | **Human user (creator/admin)** | Immediately revoke and physically purge ciphertext so all future requests fail |
| `GET /v1/secrets/{handle}/audit` | **Human user** | Query creation, grant, resolution, and denial audit records for the handle (never includes plaintext) |

---

## 5. Detection Engine and Pre-Draft Frontend Interception Spec (Incorporating Research #08 Pitfalls)

### 5.1 Canonical Rule Source (`rules/rules.json` + `rules/golden_test.json`)
Go `detect/` and TypeScript `js/detect/` share a single `rules/rules.json` and run the exact same `golden_test.json` regression suite (CI enforces byte-exact match spans and rewritten output across both languages).

For synthetic samples that would trigger GitHub Secret Scanning, split the input into `input_parts` and expected matched values into `value_parts`, joining them with empty separators at test runtime in both Go and TS. Never commit real credentials. Both engines verify UTF-8 byte offsets (`byte_start`/`byte_end`) and UTF-16 code unit offsets (`utf16_start`/`utf16_end`) as 0-based half-open intervals, ensuring exact value recovery even with CJK characters, zero-width characters, or UTF-16 surrogate pairs.

**Three-Layer Detection Pipeline**:
1. **Preprocessing & Normalization**: NFKC normalization + zero-width character stripping (avoiding `Presidio #2396`) + CJK boundary awareness (avoiding `Presidio PR #2454`), while retaining original offset mappings for exact rewriting.
2. **Three-Tier Rule Matching (tiered by confidence, longest-match wins on overlap)**:
   - **L1 Deterministic Vendor Prefixes**: OpenAI `sk-` (requiring word boundaries and digits, avoiding `litellm PR #39879`), GitHub `ghp_`/`github_pat_`, AWS `AKIA...` (excluding `AKIA...EXAMPLE`), PEM private key blocks, database connection URIs with embedded passwords, etc.
   - **L2 Multilingual Context & Paired Credential Rules**:
     - Unified keyword lexicon covering English (`password`, `passwd`, `pwd`, `secret`, `api_key`, `token`, `access_token`, `client_secret`) and Chinese (`密码`, `密碼`, `口令`, `密钥`, `访问令牌`, `私钥`, `令牌`);
     - Supports ASCII `:`, fullwidth `：`, `=`, Markdown bold (`**password:**`), and label-on-line-1 / value-on-line-2 layouts (avoiding `pasteshield #173/#192/#201/#202`);
     - **Paired credential rules**: Recognizes `login: admin:<pw>`, `账号密码：admin / <pw>`, and `username xxx password yyy` — **masking only the password while preserving the username** (avoiding `pasteshield #186`);
     - **Multiline `.env` parsing**: Handles unquoted passwords containing `#`, `,`, `;` without truncating early (avoiding `pasteshield #172`); empty assignments like `FOO_PASSWORD=\nBAR=1` never bleed across newlines onto the next key (avoiding `gitleaks #1828`).
   - **L3 Code-Aware Pair-Randomness Scoring** (triggered only in sensitive keyword contexts, replacing raw Shannon entropy to avoid `litellm PR #40190` and `gitleaks #1830`): flags ≥6-digit numeric passcodes after Chinese password labels and requires passing the randomness threshold for other secret labels.
3. **Explicit False-Positive Allowlists**:
   - Code types and references: `password: string`, `secret: number`, `process.env.SECRET`, `os.Getenv(...)`, `getpass.getpass()`, `${VAR}`, `changeme`, `********`;
   - Protocol and media fields: UUIDs, Git SHAs, unlabelled 64-char hex digests, Data URI / Base64 images (avoiding `Seedguard #4`), tool-call ID fields (avoiding `Seedguard #1`), and algorithm names (e.g., `AES-256-GCM`, `JWT/RS256`).

**Cross-Language Implementation & Linear Performance Constraints (shared by Go `detect/` and TS `js/detect/`)**:
- **Single-source embedding**: Because Go `//go:embed` forbids parent-directory paths, `rules/embed.go` (importing only stdlib `embed`) exports `RulesJSON` for `detect/`, while `js/detect` inlines the exact same `rules/rules.json` at build time — never duplicate rule files.
- **RE2 linear syntax & anti-degradation baseline**: Every regex in `rules/rules.json` must be compatible with both Go RE2 and JS `RegExp` (no backreferences, lookarounds, or nested quantifiers). Avoid large bounded quantifiers (e.g., `{20,200}` expands hundreds of NFA states in RE2); use unbounded quantifiers paired with `min_len`/`max_len` checks. L1 rules pre-filter via `literal_hint`/`literal_hints`, and PEM scanning caches the next `-----END ` offset so adversarial 100KB inputs remain $O(n)$ (frontend `<50ms`).
- **Dual-track NFKC & raw punctuation preservation**: Go implements a zero-dependency NFKC compatibility map matching JS `String.prototype.normalize("NFKC")`. Preprocessing strips zero-width characters and builds dual offset maps while retaining raw code points, allowing prose mode to stop cleanly at fullwidth CJK punctuation (`，`, `（`, `）`, `。`) without breaking unquoted ASCII `,`, `;`, `#` inside `.env` assignments.
- **Deterministic overlap resolution & label inheritance**: Candidate matches deduplicate deterministically by `longer span -> higher layer (L1 > L2 > L3) -> earlier start offset -> lexicographical rule_id`. When `L1` and `L2/L3` match the exact same span, the `L1` match is kept while inheriting the contextual semantic label (e.g., `OPENAI_API_KEY`).

### 5.2 Frontend Pre-Draft Interception & UX Spec (`js/detect` + Host Editor Integration)
1. **Synchronous readiness + capture-phase interception**: `js/detect` loads synchronously with zero async init, attaching capture-phase `paste` listeners to both **title inputs** and **comment/description editors** before plaintext reaches draft auto-save, cloud sync, title generation, or context compaction; also intercepts pasted/dropped `.env`/`.pem`/`.key` files (avoiding `pasteshield #85`).
2. **First-class manual entry**: Persistent "Insert / Mark Ephemeral Secret" toolbar button plus one-click conversion of any selected span (cleanly covering low-entropy short passwords like `123456`).
3. **Transparent preview & natural-language grant summary**:
   - Displays a before/after diff preserving semantic labels: `Login password: [secret $T1]`;
   - States the authorization scope clearly: "Available only to `<Target Agent>` on this issue run; expires automatically in 2 hours";
   - Offers "Convert to ephemeral secret (recommended)" and "Send as-is" actions; choosing "Send as-is" records the fragment hash in the current editing session so pressing Enter does **not** re-block it (avoiding `pasteshield #103`);
   - **Fail-Closed**: If `POST /v1/secrets` fails, preserve the draft editor state and surface the error — **never silently fall back to sending plaintext**.
4. **UX Guardrails**:
   - Anchor the banner above the editor or in a dedicated slot; **never cover the Send button** (avoiding `pasteshield #97`);
   - Never auto-dismiss while focused or hovered (avoiding `pasteshield #67`);
   - Skip `Enter` events when `event.isComposing` or `keyCode === 229` (IME composition safety);
   - After replacing text with `$T1`, prevent `Ctrl+Z` from silently restoring plaintext into the submission buffer (avoiding `SafePaste #29`).

---

## 6. Consumption Execution and Multi-Encoding Streaming Redaction (`runner/` + `redact/`)

### 6.1 Core CLI Commands (Standalone `shushkey` Binary + Embedded Host Subcommand)
`cmd/shushkey` retains package `main` for standard `go build ./cmd/shushkey` and `go install ./cmd/shushkey`. Go hosts import `github.com/DonYum/shushkey/cmd/shushkey/cli` and mount `root.AddCommand(cli.NewRootCmd())`. `scan` operates strictly locally without contacting a host.

```bash
# 1. Single-subprocess env injection + 11-encoding streaming redaction (never wrap the outer agent)
shushkey exec --map TEST_PASS=T1 --map API_KEY=T2 -- pytest tests/login.spec.ts

# 2. Temporary 0600 file injection (raw or dotenv; wiped and unlinked on exit)
shushkey exec --file-map CRED_FILE=T1 -- python3 scripts/run.py

# 3. Seamless bridge to Playwright MCP --secrets <dotenv>
shushkey exec --dotenv-flag=--secrets --map LOGIN_PASSWORD=T1 -- npx @playwright/mcp

# 4. Standalone short-lived 0600 temp file (prints path; auto-cleans on TTL or signal)
shushkey file --format dotenv --map LOGIN_PASSWORD=T1 --ttl 5m
```

### 6.2 Process Execution Security Baseline (`runner/`)
- **Strict PATH resolution (mitigating `2password #11`)**: Custom executable lookup explicitly skips relative `.` and the current working directory (`cwd`), preventing a malicious repository from planting a fake binary to steal tokens or decrypted secrets.
- **Minimal environment exposure**: Injects only keys explicitly requested via `--map` into that single child process, and **strips `SHUSHKEY_CAPABILITY_TOKEN`** (and other `SHUSHKEY_*` internals) from the child environment so wrapped third-party scripts cannot resolve other handles.
- **Temporary file cleanup**: Created with `0600` permissions inside a `0700` private temporary directory; registers `SIGINT`/`SIGTERM` handlers and exit cleanup to overwrite and `unlink`. Dotenv values reject raw CR, LF, and NUL bytes. `SIGKILL` or power loss can bypass cleanup.

### 6.3 11-Encoding Streaming Aho-Corasick Redactor (`redact/`)
- **Expanded encoding set (aligned with HASP)**:
  1. Raw plaintext
  2. Standard Base64 (including unpadded variant)
  3. URL-safe Base64
  4. Base32
  5. Lowercase Hex
  6. Uppercase Hex
  7. URL percent-encoding (`url.QueryEscape` / `PathEscape`)
  8. Double URL percent-encoding
  9. JSON string escaping
  10. HTML entity escaping
  11. Unicode `\uXXXX` escaping
- **Two mandatory anti-pitfall rules**:
  - **Longest-match priority** (avoiding `browser-use #4609`): When a short secret is a substring of a longer secret, overlapping Aho-Corasick matches replace the longest span first so the outer secret is never partially leaked;
  - **Short-secret boundary protection** (avoiding `playwright-mcp #1106`): Secrets shorter than 4 characters match only on standalone word/whitespace/punctuation boundaries so DOM refs like `[ref=e24]` or ordinary identifiers are not corrupted.
- **Streaming sliding window**: Wraps child `stdout` / `stderr` pipes with a `maxPatternLen - 1` carry-over tail buffer so secrets split across chunk boundaries are still fully redacted; memory stays $O(\text{maxPatternLen})$ with single-pass $O(n)$ throughput at hundreds of MB/s.

---

## 7. Host Platform Rollout Guardrails and Governance

1. **Legacy CLI / Daemon Anti-Fallback Guardrail**:
   - When an older runner CLI lacks `shushkey` support, server system prompts and errors explicitly instruct: "This runner CLI is too old to resolve ephemeral secret `$T1`. Ask the user to upgrade the daemon/CLI; **never ask the user to paste plaintext passwords in comments**."
2. **Read-Only Historical Plaintext Audit**:
   - Ship a read-only scanner (`shushkey scan`) reusing the `detect` engine to locate suspected historical plaintext credentials by `(path/issue_ref, line/comment_id, rule_id, fingerprint)` (**never echoing plaintext**), enabling targeted rotation.
3. **Browser Automation Operational Guidance**:
   - Disable or suppress screenshots during login steps;
   - Treat `storageState`, traces, and HAR files as secret-bearing artifacts and never commit them; prefer `shushkey exec --dotenv-flag=--secrets` to bridge Playwright MCP.

---

## 8. Test Strategy and V1 Implementation Milestones

### 8.1 Mandatory Test Matrix
- **Cross-language detection parity**: Both Go `detect` and TS `js/detect` run `rules/golden_test.json` (covering EN/CJK labels, paired credentials, multiline `.env` with `#`/empty lines, false-positive allowlists, CJK/zero-width normalization, and 100KB anti-ReDoS latency assertions).
- **State machine and security isolation unit tests**:
  - Tampered AAD fails decryption;
  - Tampered capability token fields fail verification;
  - Retries within the same run succeed vs **different agent denied (`403`)** vs **duplicated/different scope denied (`403`)** vs **agent-forged create/grant denied (`403`)**;
  - Manual revocation returns `410` immediately; `single_use` purges ciphertext on first read; TTL > 24h rejected;
  - Child environment excludes `SHUSHKEY_CAPABILITY_TOKEN`; fake binary in `cwd` is never executed (`2password #11` regression test).
- **Redaction regression tests**: All 11 encodings matched; cross-chunk split redaction; longest-match overlap (`browser-use #4609`); short secret preserves `[ref=e24]` (`playwright-mcp #1106`); 10MB streaming throughput benchmark.
- **End-to-end acceptance scenarios**:
  1. Paste comment with password → zero plaintext in draft/DB → comment displays `Password: [secret $T1]` → agent consumes via `exec` with redacted output;
  2. Human issues mid-run grant `$T2` → running agent resolves `$T2` without restarting and completes the task;
  3. Issue reassigned to a second agent → resolving `$T1`/`$T2` returns `403 scope_agent_mismatch`.

### 8.2 Implementation Breakdown
- **Phase 1 (Standalone `shushkey` repository core, parallelizable)**:
  - `M1`: Go scaffolding + `rules/rules.json` + `detect/` + `js/detect/` + cross-language golden tests
  - `M2`: `vault/` (state machine + AES-256-GCM/AAD + audit) + `token/` + `store/local/`
  - `M3`: `redact/` (11-encoding Aho-Corasick streaming redactor) + `runner/` (`exec` / `0600` files / Playwright dotenv bridge / cwd hijack protection) + `hostapi/` + `cmd/shushkey/`
- **Phase 2 (Host multi-agent platform embedding)**:
  - `M4`: Host server integration (2 FK-free migration tables + KMS `Sealer` adapter + 4-endpoint HTTP handler + scheduler capability token injection + legacy CLI anti-fallback prompt + read-only historical scan)
  - `M5`: Host CLI embedding (`cli.NewRootCmd()`) + frontend pre-draft paste interception / manual selection / mid-run grant card + title-generation and compaction path audit
  - `M6`: End-to-end dual-litmus acceptance (mid-run hot grant + cross-agent denial) and final security sign-off
