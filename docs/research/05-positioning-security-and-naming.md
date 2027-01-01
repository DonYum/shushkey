# 05: Positioning, Top 3 Security Critiques, and Naming Verification

English | [简体中文](../zh-CN/research/05-positioning-security-and-naming.md)

## 1. Positioning Check: Target the Real Gap Without Overclaiming "First"

Targeted searches on X and GitHub confirmed that a few early explorations already replace chat secrets with placeholders. Our external positioning must **never claim to be the first chat-placeholder tool**, and instead anchor precisely on the unserved gap:

### Closest Overlapping Projects
1. **[Seedguard](https://github.com/Investorquab/Seedguard)** ([X launch post](https://x.com/Quabnation/status/2119574841057517629)): Closest interaction loop today—detects secrets in chat messages and tool output, replaces with `[[sg:...]]`, issues time-boxed per-tool runtime grants, and redacts output. However, it is a **Hermes-bound Python plugin** scoped per tool rather than a standalone multi-agent task library, and was criticized for intercepting after local session persistence.
2. **[Hermes secret-vault](https://hermes-agent.nousresearch.com/marketplace/secret-vault)**: Rewrites pasted secrets in gateway chat to `{{SECRET:name}}`, resolves during tool execution, and redacts output—likewise tightly bound to a single framework.
3. **[secretgate](https://github.com/maxgfr/secretgate)**: Standalone local tool for Claude Code / Codex / OpenCode replacing secrets in prompts, files, and tool output (including single-layer Base64/Hex), but optimized for restoring values when writing files back rather than task/agent-scoped temporary grants or mid-run hot grants.
4. **Adjacent references**: Frontend-only maskers [Secret Sanitizer](https://github.com/souvikghosh957/secret-sanitizer-extension) and [AegisContext](https://github.com/Mrinanka/aegiscontext); Go time-leased CLI [agent-secrets](https://github.com/joelhooks/agent-secrets); general scanners [Gitleaks](https://github.com/gitleaks/gitleaks) and [LiteLLM secret detection](https://docs.litellm.ai/docs/proxy/guardrails/secret_detection).

### Where `shushkey` Stands Apart
No standalone open-source project currently closes all four pieces end to end:
1. **Lightweight standalone Go core library + thin CLI** (embeddable in any multi-agent system with zero heavy infrastructure, and usable standalone);
2. **Pre-draft chat input detection + first-class manual selection**, rewriting to short semantically labeled handles (`T1`/`T2`);
3. **Native multi-human × multi-agent scoped capability model** (bound to issue + target agent + run window; no cross-agent or cross-issue inheritance);
4. **Mid-run hot grants without restarting** + single-subprocess `exec`/`0600` file delivery + 11-encoding streaming redaction.

### External Narrative & Two Flagship Demo Clips
Following proven AI-infra OSS launches on X (concrete daily pain → one-line before/after → crisp screen recording):
- **One-liner**: `Paste your .env into any agent. They get T1, not your password.`
- **Two flagship demos**:
  1. Mid-run, an agent hits a staging login wall; a teammate grants `$T2` in chat and **the running agent finishes without restarting**;
  2. The same issue is reassigned to a second agent; **presenting the same `T1` is denied immediately (`403`)**.

---

## 2. The 3 Hardest Security Critiques (and Our Direct Answers)

Any open-source release on X / Hacker News / security forums will immediately draw these three critiques. Our README, APIs, and docs must address them head-on:

### Critique 1: "Once a real value is injected via env or file, the agent can read it"
- **The sharp point**: A prompt-injected agent can still misuse an authorized secret or bypass multi-encoding redaction by splitting, re-encoding, or writing it to a workspace file; deleting a local handle neither revokes the upstream credential nor erases copies in child process memory.
- **Direct design response**:
  - Explicitly position `exec` / `env` / `file` as a **context-isolation and accidental-leak defense layer**, not a sandbox against malicious code exfiltration;
  - High-assurance use cases ("agent may use but must never read") belong in trusted brokered tools (controlled autofillers or a future HTTP egress proxy);
  - Describe single-use invalidation accurately as **local/host handle invalidation and ciphertext purge**, never implying upstream password revocation.

### Critique 2: "How do you authenticate task and agent identity? What if someone copies `T1`?"
- **The sharp point**: `T1` and `T2` are short human-readable labels, never authentication credentials. If multiple agents share an OS user, one agent could impersonate another or even self-grant; sub-task inheritance rules must also be explicit.
- **Direct design response**:
  - `T1` is never a Bearer token; authorization relies on a **host-signed Scoped Capability Token** injected at launch, binding `(workspace, task_id, target_agent_id, run_id, exp)`;
  - Deny implicit inheritance by default: retries within the same run succeed, while **agent reassignment, issue duplication, and child tasks never inherit grants**;
  - **Creation, mid-run hot grants, and extensions strictly require human operator authentication**—agents may only request, never approve or widen scope.

### Critique 3: "Automatic detection will always miss secrets, and interception usually fires too late"
- **The sharp point**: Regexes cannot catch low-entropy short passwords like `123456` without flooding false positives; [Seedguard](https://x.com/Quabnation/status/2119579733381746802) was criticized for CLI input hitting local session disk before interception, and secretgate documents hosts saving raw prompts before hooks fire.
- **Direct design response**:
  - **Move interception strictly ahead of draft auto-save, sync to other agents, title generation, and context compaction**;
  - **Make manual selection / one-click "Mark as ephemeral secret" a first-class UI control** alongside automatic detection;
  - Always show a before/after preview preserving semantic labels (`Password: [secret $T1]`) with cancel / send-as-is choices; **on save failure, keep the editor draft open and halt submission—never silently fall back to plaintext**.

---

## 3. Naming Audit and Final Selection: `shushkey`

### Eliminated Round-1 Candidates
| Candidate | Reason Eliminated |
|---|---|
| `passby` | Means "pass by"; in security tools easily misread as `bypass`; Go community associates with pass-by-value; existing Elixir HTTP mock library & PassBy company |
| `passlip` | Ambiguous; easily misread as `payslip` |
| `hushpass` | Search/X results skew toward adult content; existing GitHub encrypted file-sharing tool and password manager (`PassHush`) |
| `handpass` | Primarily Australian/Gaelic football and ice hockey terminology; existing GitHub QR sharing tool |
| `chatslip` | "Slip" implies accidentally leaking—wrong connotation for a security tool |

### Round-2 Verification and Winner: **`shushkey`**
Checked GitHub exact matches, npm, PyPI, and major domain DNS records (public lookup; not a legal trademark search):

| Candidate | Meaning & CLI Feel | Exact GitHub Repo | npm / PyPI | `.com / .dev / .sh / .io` DNS |
|---|---|---|---|---|
| **`shushkey` (Selected)** | `shush` + `key`; crisp two syllables conveying "quietly hand over a key without putting it in chat"; `shushkey exec -- ...` | **0** | Empty | **All unresolved** |
| `keychit` | `chit` = temporary voucher/IOU matching `T1` semantics | 0 | Empty | All unresolved |
| `lendpass` | Temporarily lent revocable pass (slight lending/fintech flavor) | 0 | Empty | `.com` resolved, rest unresolved |
| `stubenv` | Narrowly evokes env stubs only | 0 exact | Empty | All unresolved |
| `veilref` | Veiled reference; somewhat cold library name | Unchecked (rate-limited) | Empty | All unresolved |

Final selection: **`shushkey`** (`github.com/DonYum/shushkey`).

---

## 4. Two Implementation Areas Flagged for Follow-Up Deep Dives

With architecture and positioning converged, two implementation-level areas warranted dedicated follow-up research (captured in Docs #07 and #08):

1. **Real-time chat input secret detection & paste-rewrite UX pitfalls**:
   - Balancing recall for multilingual labels (e.g., `password:`, `密码：`) and short secrets against false positives on code, JWTs, hashes, and test placeholders;
   - Preventing draft auto-save, IME composition, Undo stacks, or title generation from leaking plaintext during interception;
   - Proven UX patterns for multiline `.env` blocks and paired username/password pastes.
2. **Browser / Playwright automated login leak prevention**:
   - Stopping credentials from leaking back into LLM context via DOM snapshots, Playwright traces, screenshots, network logs, or input echoing;
   - Weighing `shushkey file`/env delivery against controlled autofill, pre-authenticated state injection, and origin binding (Browser Use, Hermes credential vault).
