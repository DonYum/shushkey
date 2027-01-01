# 06: V1 Architecture and Product Design Non-Negotiables

English | [简体中文](../zh-CN/research/06-v1-design-principles.md)

> This document distills the preceding five research reports and multiple engineering/security reviews into **non-negotiable V1 design constraints** feeding into the V1 Technical Architecture spec.

---

## 1. Module Shape and Dependency Boundaries (Inspired by `fnox-core`)

- **Repository layout**: Split into **zero-dependency Go core libraries + thin CLI (`cmd/shushkey`) + optional adapters**.
- **Embedded-first; no heavy infrastructure in V1**:
  - Go host platforms import `shushkey` directly as a version-pinned Go module;
  - Persistence injects via a clean `Store` interface so hosts reuse their existing database (e.g., PostgreSQL) and master keys (e.g., KMS / AES-GCM sealer)—**no standalone microservice and no second database in V1**;
  - Ship a local encrypted file store (`store/local`) for standalone CLI usage and local demos.
- **Clear scope boundaries (reserve interfaces only in V1)**:
  - Long-lived Personal Secret Vault: interface reserved only;
  - HTTP placeholder egress proxy and MCP URL Mode Elicitation adapter: interfaces reserved only so V1 scope stays sharp.

---

## 2. Input Interception and Human-in-the-Loop UX Non-Negotiables

1. **Detection must fire before draft persistence**:
   - Run detection and preview at frontend paste/input time—before draft auto-save, cloud sync, issue title generation, or context compaction.
   - If the server also performs fallback detection, offer a safe conversion flow rather than silently mutating content.
2. **Manual selection/entry is a first-class citizen**:
   - Low-entropy short passwords (e.g., `123456`, staging passcodes) cannot be reliably caught by entropy regexes; provide an effortless toolbar button and highlight-to-convert action.
3. **Transparent preview, never silent rewrite, never trap the user**:
   - Show a before/after diff retaining semantic labels so agents know what each handle represents (e.g., `Login user: qa_demo, password: [secret $T1]`);
   - Offer one-click "Cancel / Send as-is";
   - **If saving the secret fails, keep the editor state intact and report the error—never silently fall back to sending plaintext**.
4. **Plain-language authorization summary**:
   - Show the four grant essentials at a glance: **who (target agent), which task/issue, what it permits, and when it expires**.

---

## 3. Handles, Capability Tokens, and Scope Isolation Non-Negotiables

1. **Decouple labels from credentials**:
   - `T1`, `T2` (or `$T1`) in chat text are short reference labels only—**never Bearer tokens**;
   - Authorization relies on a host-signed **Scoped Capability Token** issued at run launch, binding:
     - `workspace_id`
     - `issue_id` / `thread_id`
     - `target_agent_id`
     - `run_id` (or explicit grant window)
     - `expires_at` (subject to a hard cap such as `24h`)
2. **Strict collaboration isolation semantics**:
   - **Allow retries within the same run** (preventing transient network glitches or script retries from breaking a task on first read);
   - **Deny inheritance by default**: reassigning an issue to another agent, duplicating an issue, or another agent reading `T1` from comments → **denied immediately**;
   - **Human-exclusive grant authority**: creating, mid-run granting, extending, or widening scope requires verified human authentication; agents may only request, never self-approve.
3. **Full lifecycle and auditability**:
   - Support TTL expiration (24h hard cap, inspired by HASP), single-use invalidation (local handle invalidated & ciphertext purged), end-of-task cleanup, and instant manual revocation;
   - Record immutable audit entries for every create, grant, resolve, denial, expiration, and purge event (metadata and handle ID only; never plaintext).

---

## 4. Consumption Delivery, Redaction, and Runtime Security Non-Negotiables

1. **Default to single-subprocess on-demand injection; forbid outer-agent wrapping**:
   - Provide two core consumption commands:
     - `shushkey exec --map ENV_KEY=T1 -- <cmd> [args...]`: injects decrypted env vars into one trusted child command only;
     - `shushkey file --map KEY=T1` (and temporary `.env` rendering): writes a `0600` file inside a private `0700` temp directory (container-friendly, avoiding `openclaw #227994`) and wipes/unlinks on exit or TTL expiry.
   - **Never** wrap the entire outer agent process with `shushkey exec` (lesson from `op run` / `2password #1`).
2. **Prevent PATH hijacking (lesson from `2password #11`)**:
   - When resolving the child executable, **never search the current working directory (`.` / cwd)** so a malicious repository cannot plant a fake binary to steal tokens or decrypted secrets.
3. **Multi-encoding streaming output redaction (inspired by HASP)**:
   - `shushkey exec` wraps child `stdout` and `stderr` with streaming redaction across **11 encodings** (raw, standard/URL-safe Base64, Base32, lower/upper Hex, URL-encoded, double URL-encoded, JSON escape, HTML entities, Unicode escape);
   - Honestly document this as **defense-in-depth against accidental leaks**, not an absolute barrier against malicious exfiltration.
4. **Mid-run hot pull without restarting**:
   - When an agent hits a missing secret or expired handle mid-run and a human adds a new grant in the thread, the agent calls `shushkey exec` / `shushkey file` directly with its existing run capability token—**no container restart or new session required**.

---

## 5. Host Platform Rollout Guardrails (Preventing Regression to Plaintext)

When rolling out `shushkey` into an existing production multi-agent platform, ship two companion safeguards simultaneously:

1. **Legacy CLI / daemon anti-fallback guardrail**:
   - If an older runner CLI cannot resolve `T1`, return an explicit upgrade error;
   - Hard-code in the agent system prompt: **"If you cannot read ephemeral secret `$T1`, ask the user to upgrade the runner CLI/daemon—never ask the user to paste plaintext passwords into comments."**
2. **Read-only historical plaintext governance report**:
   - Shipping `shushkey` does not erase historical plaintext already persisted in databases;
   - Pair rollout with a read-only audit/scan utility (`shushkey scan`) reporting locations suspected of containing plaintext credentials without echoing the secrets themselves, so teams can rotate legacy test passwords methodically.
