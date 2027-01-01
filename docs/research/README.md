# shushkey Research Index

English | [简体中文](../zh-CN/research/README.md)

This directory compiles all primary research conducted prior to building `shushkey`, including:

1. **Production multi-agent collaboration pain-point retrospective** (sanitized, with no internal domains or private operational details);
2. **Direct inspection of leading product documentation and open-source repositories** (OneCLI, Infisical Agent Vault, KnoxCall, Shipkey, HASP, Sigillo, fnox, Kontext CLI, Devin, OpenHands, MCP URL Mode Elicitation, etc.);
3. **Four targeted research rounds across X (Twitter) and GitHub covering 12 months (2026-01 to 2027-01)** (covering trending OSS projects, real coding-agent complaints and issues, architecture debates and field tests, overlapping tools and security critiques, and naming verification).

---

## Document List

| Document | Core Contents |
|---|---|
| [01-background-and-problem.md](./01-background-and-problem.md) | Motivation: the credential deadlock in multi-agent collaboration, real production refusal and plaintext persistence samples, why simply banning credentials fails, and the two litmus tests |
| [02-industry-landscape.md](./02-industry-landscape.md) | Overview of 4 industry approaches + comparison matrix of 20+ representative projects (mechanisms, X/GitHub traction, known CVEs/issues, and community feedback) |
| [03-developer-pain-points.md](./03-developer-pain-points.md) | Top 3 developer bottlenecks (Codex/Claude refusals, plaintext persistence, no mid-run delivery channel), common workarounds, and why 1Password/Vaults/static env lose to the chat box |
| [04-architecture-tradeoffs.md](./04-architecture-tradeoffs.md) | Egress MITM proxy vs controlled subprocess injection + multi-encoding redaction vs MCP URL Mode Elicitation: mechanics, pros/cons, and behavior across 5 real-world scenarios |
| [05-positioning-security-and-naming.md](./05-positioning-security-and-naming.md) | Differentiation against Seedguard/Hermes/secretgate, direct answers to the 3 hardest security critiques, naming audit for `shushkey`, and 2 implementation areas requiring deeper research |
| [06-v1-design-principles.md](./06-v1-design-principles.md) | V1 non-negotiable design principles distilled from research and security reviews: module shape, frontend interception, capability tokens, consumption delivery, legacy CLI guardrails, and historical plaintext cleanup |
| [07-browser-agent-login-secrets.md](./07-browser-agent-login-secrets.md) | Deep dive into browser / Playwright agent login secrets: DOM/screenshot/trace/HAR/storageState leak paths, pre-authenticated state / controlled autofill / origin-binding patterns, and real-world failure cases |
| [08-realtime-secret-detection-pitfalls.md](./08-realtime-secret-detection-pitfalls.md) | Deep dive into real-time chat secret detection and paste rewriting: entropy traps, CJK/paired credential misses, protocol ID/image false positives, and draft/Undo/IME/`.env` frontend UX pitfalls |

---

## One-Page Executive Summary

1. **The pain point is real and platform-wide**:
   - Across multi-agent collaboration and coding-agent ecosystems, users regularly need to pass temporary credentials (staging logins, temporary API keys, `.env` snippets) yet get hit by Codex/Claude refusals or permanent plaintext persistence.
   - `claude-code #90301` captures the root cause: **any secure workflow that requires pre-configuration loses to the chat box the moment an ad-hoc credential is needed.**
2. **Four industry approaches have emerged, leaving a clear gap**:
   - Egress proxies (OneCLI / Varlock / iron-proxy / Infisical) optimize for pre-configured vaults + HTTP API egress substitution;
   - Local brokers (HASP / Sigillo / 2password / fnox) optimize for single-developer manual vault entry;
   - Closed platform session secrets (Devin / OpenHands) cannot be reused in external multi-agent systems;
   - Protocol standards (MCP URL Mode Elicitation) define only the out-of-band link handshake, lacking storage, lifecycle management, consumption tooling, and headless/sub-agent support.
   - **The remaining open-source gap**: **a standalone library for multi-human × multi-agent collaboration combining seamless pre-draft input rewriting to short handles + task/agent scope isolation + mid-run hot grants without restart + single-subprocess delivery with multi-encoding redaction**.
3. **Two primary reference points**:
   - **Interaction loop — [Seedguard](https://github.com/Investorquab/Seedguard)** (detect in chat → placeholder → time-boxed runtime grant → output redaction, though tied to Hermes and intercepting too late);
   - **Delivery core — [HASP](https://gethasp.com/)** (24h hard TTL cap, env / `0600` file / `.env` delivery, 11-encoding streaming redaction, hash-chained audit, though single-machine manual entry only).
4. **Four V1 non-negotiables**:
   - **Pure-Go core library + thin CLI** (host embeds via Go module reusing existing DB/master keys; no standalone microservice in V1);
   - **Pre-draft detection + first-class manual selection + semantic labels in chat** (`Password: [secret $T1]`; never rewrite silently, never hard-block users);
   - **`T1` is only a label; authorization relies on host-signed scoped capability tokens** (bound to issue + target agent + run window; never inherited across agent reassignment or issue duplication; human-only grants);
   - **Honest security boundaries** (not E2E; inject per single subprocess rather than wrapping the outer agent; strict PATH lookup; multi-encoding redaction defends against accidental leaks, not malicious scripts exfiltrating secrets).
