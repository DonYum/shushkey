# ADR-001: Technology Stack and Architecture Decisions (Go Core Library + Zero-Dependency TS Detection Package + Open 4-Endpoint Host Protocol)

English | [简体中文](../zh-CN/design/adr-001-tech-stack.md)

- **Status**: Accepted (2027-01-01)
- **License**: MIT License
- **Related Documents**: [`v1-architecture.md`](./v1-architecture.md), [`../research/`](../research/README.md)

---

## 1. Decision

`shushkey` V1 adopts **Option B (pure-Go core library / single-binary CLI + ultra-light zero-dependency TypeScript frontend detection package sharing `rules.json` + open 4-endpoint Host HTTP protocol)** under the **MIT** license.

Responsibilities:
1. **Go (targeting Go 1.24+, zero external dependencies in core packages)**: Implements the core libraries (`detect`, `vault`, `token`, `redact`, `runner`, `hostapi`), local encrypted storage (`store/local`), reusable `cobra` command tree, and standalone single-binary CLI (`cmd/shushkey`).
2. **TypeScript (zero runtime dependencies, <10KB gzipped)**: Implements the cross-platform browser/desktop/mobile real-time detection and rewrite preview package (`js/detect`), sharing the single canonical rule source `rules/rules.json` and cross-language golden test suite with the Go core.
3. **Open Host HTTP Protocol (4 standard endpoints)**: Standardizes secret creation/granting, capability-token resolution, revocation, and audit queries so any non-Go multi-agent system (Python, Node.js, Rust, etc.) can integrate directly with the standalone `shushkey` CLI.

---

## 2. Alternatives Considered (Go vs All-Rust vs Rust-WASM + Go Hybrid)

During architecture selection, we compared three technical paths and verified the actual language distribution of peer security infrastructure projects.

### 2.1 Language Verification of Peer Projects
- **Go**: HASP (`gethasp/hasp`), iron-proxy (`paradigmxyz/iron-proxy`), agent-secrets (`joelhooks/agent-secrets`)
- **Rust**: fnox (`jdx/fnox`), OneCLI (`onecli/onecli`)
- **Python / TypeScript**: Seedguard (Python), secretgate (TypeScript)

Conclusion: Security infrastructure tools are evenly split between Go and Rust, and the two projects closest to `shushkey`'s consumption core — **HASP** and **iron-proxy** — are both written in Go, proving Go is battle-tested in this domain.

### 2.2 Three-Way Comparison

| Dimension | Option A (All-Rust Engine + Host HTTP Protocol) | Option B (Pure-Go Core/CLI + Sync TS Detect Package, **Accepted**) | Option C (Rust `detect` to WASM + Go for Everything Else) |
|---|---|---|---|
| **Go host platform integration** | Host server must implement separate state/signature glue, and runners/containers must ship and maintain a second binary (adding a cross-version compatibility matrix) | Pin directly as a Go module to reuse host DB/KMS; mount the `cobra` command tree into the host CLI — **zero new services, zero second binary** | Go backend can run the `.wasm` via `wazero` (no CGO), but the build pipeline adds a Rust + WASM target |
| **Instant frontend paste interception (pre-draft)** | Requires bundling WASM; Chrome forbids synchronous main-thread compilation of WASM >4KB, creating a first-paste race before readiness; React Native/Expo cannot run WASM natively | **Synchronous zero-delay startup** (<10KB), works uniformly across Web / Desktop / Mobile (Expo/RN) with no async race | Same WASM async-init race and mobile gap |
| **Memory hygiene (`zeroize`)** | Scoped zeroing inside the CLI process | Under the `exec` subprocess injection threat model, child processes (Node/Python/Chromium) do not zero memory anyway; brief GC residue inside the CLI is not the real bottleneck | Covers only the detection layer, not consumption |
| **Multi-language ecosystem openness** | Could add PyO3 / napi-rs bindings later | Single-binary CLI + open 4-endpoint Host HTTP protocol already covers any Python/Node/Go MAS; shared `rules.json` is easy to reuse in other languages | `.wasm` can be reused from Node/Python |
| **Dependency & build complexity** | Multi-arch Rust cross-compilation release pipeline + dual-binary ops | **Lowest**: 0 external deps in Go core, 0 runtime deps in TS package, single toolchain per surface | Medium: must maintain Rust + WASM + Go toolchains |

---

## 3. Quantitative Performance Analysis (Why Performance Does Not Favor Rust)

Breaking down all four hot paths in `shushkey` shows that runtime language speed is never the bottleneck; only poor algorithms or backtracking regexes can cause latency spikes:

1. **Frontend real-time paste detection (the only human-perceived latency path)**:
   - Typical input ranges from a few dozen characters to tens of KB (`.env` files or error snippets). Non-backtracking regexes + keyword scanning process 10KB of text in **1–2ms** in V8 (well inside a 16ms frame budget).
   - Anti-ReDoS strategy: forbid nested quantifiers, scan line by line, enforce input/line/PEM bounds, and gate with dedicated ReDoS latency tests.
2. **Server-side encryption/decryption, capability verification, and storage I/O**:
   - Invoked only a handful of times per task. Go's standard library AES-256-GCM uses hardware AES-NI at GB/s throughput (microseconds per call); 99% of wall-clock time is an internal HTTP hop plus a primary-key DB lookup (~5–10ms total), where Rust offers no perceptible gain.
3. **CLI `exec` 11-encoding streaming output redaction (highest throughput path)**:
   - Typical 1–5 secrets expand across 11 encodings into ~10–50 patterns; using an **Aho-Corasick automaton (single-pass linear $O(n)$ scan + constant-memory sliding window)** reaches **hundreds of MB/s** in Go, far faster than build scripts or browser log output. The key is the algorithm (avoid looping `ReplaceAll` over 50 patterns), not the language.
4. **CLI cold start**:
   - A standalone Go binary cold-starts in **~5–10ms**, negligible compared to launching Playwright/Node/Python or a network round-trip.

---

## 4. Open-Source License (MIT)

We selected the **MIT License**: minimal legal friction for both commercial and open-source multi-agent platforms embedding the Go module or npm package, encouraging fast ecosystem adoption.
