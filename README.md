# shushkey

English | [简体中文](./README.zh-CN.md)

Hand ephemeral credentials to an agent on a specific task while keeping only short handles like `T1` in chat history. Operators can add grants mid-run without restarting the agent; the running agent reuses its scoped run capability token to inject values into a single trusted subprocess on demand. The Go core libraries have zero external dependencies, the standalone CLI uses Cobra, and the TypeScript detection package has zero runtime dependencies.

## Install

Build from the repository root with Go 1.24 or later. Examples below run in Bash.

```bash
go build -o ./shushkey ./cmd/shushkey
./shushkey --help
# Install into GOBIN or the default GOPATH/bin
go install ./cmd/shushkey
```

## Quick Start

### Offline scan for suspected secrets

```bash
printf '%s\n' 'DB_PASSWORD=demo-42!Example' | ./shushkey scan --json
./shushkey scan README.md
./shushkey scan ./docs
```

`scan` reads from standard input (no arguments or `-`), files, or directories. It never rewrites files, contacts a host, or creates grants. Output contains only the path, 1-based line number, rule ID, fingerprint, and 0-based half-open offsets `[start,end)` (`byte_*` for UTF-8 bytes and `utf16_*` for UTF-16 code units). Each invocation generates a fresh 32-byte key. The fingerprint is the first 96 bits of the HMAC-SHA256 output, suitable only for deduplication within a single invocation. Avoid placing sensitive data in file paths.

Directory walks skip `.git` directories, symlinks, and special files. Each input is capped at 4 MiB; exceeding the limit or encountering a read error exits non-zero, so scan large trees in batches. Detection follows the match-count, line-length, and PEM-length bounds in [rules/rules.json](rules/rules.json) and may miss matches outside those bounds. Matches still exit 0; `--json` outputs `[]` when nothing matches.

### Run a local handoff end to end

The example below uses synthetic values only. It starts a loopback demo server and issues a single run capability token for one agent. For demonstration purposes, the operator and agent run under the same OS user; isolate them in production.

```bash
(
  set -eu
  umask 077
  demo=$(mktemp -d)
  export SHUSHKEY_HOST_URL=http://127.0.0.1:8787 SHUSHKEY_SCOPE_ID=task
  SHUSHKEY_HUMAN_TOKEN=$(openssl rand -hex 32)
  export SHUSHKEY_HUMAN_TOKEN
  SHUSHKEY_MASTER_KEY=$(openssl rand -hex 32) \
  SHUSHKEY_SIGNING_KEY=$(openssl rand -hex 32) \
    ./shushkey serve --dir "$demo/db" --cap-file "$demo/run" \
      --grant-scope task --agent worker --run attempt &
  pid=$!
  trap 'kill "$pid" 2>/dev/null || true; wait "$pid" || true; rm -rf "$demo"' EXIT
  for i in {1..100}; do
    if [ -s "$demo/run" ]; then break; fi
    sleep 0.05
  done
  cap=$(cat "$demo/run")
  agent() (
    unset SHUSHKEY_HUMAN_TOKEN SHUSHKEY_MASTER_KEY SHUSHKEY_SIGNING_KEY
    export SHUSHKEY_CAPABILITY_TOKEN="$cap"
    exec ./shushkey "$@"
  )
  printf %s 'demo-one' | ./shushkey add --agent worker --run attempt
  agent exec --map KEY=T1 -- sh -c 'printf "%s\n" "$KEY"'
  printf %s 'demo-two' | ./shushkey add --agent worker --run attempt
  agent exec --map KEY=T2 -- sh -c 'printf "%s\n" "$KEY"'
  ./shushkey revoke T1
  ./shushkey audit T1
)
```

The two `add` commands print `T1` and `T2`, and both subprocesses print `[REDACTED]`. To bridge Playwright MCP before revoking the grants above (in an environment where the MCP package is installed and trusted), run:

```bash
agent exec --map A=T1 --map B=T2 --dotenv-flag=--secrets -- npx --no-install @playwright/mcp
```

The CLI appends `--secrets <path>`, writes a `0600` dotenv file, and strips `SHUSHKEY_*` environment variables from the child process. Dotenv values forbid raw CR, LF, and NUL bytes; pass multiline values as raw files with `--file-map`.

## Architecture

```mermaid
flowchart LR
  UI[Input Box] --> TS[TS detect]
  TS -->|Create after user confirmation| Host[hostapi]
  Host -->|Return handle| Chat[Thread]
  Chat -->|T1 / T2| Agent[Running Agent]
  Agent --> CLI[shushkey exec]
  CLI -->|Capability token & handle| Host
  Host --> Vault[vault Grants & Audit]
  Vault --> Store[Encrypted Store]
  Host -->|Short-lived value| CLI
  CLI --> Runner[runner]
  Runner -->|Env vars or 0600 file| Child[Trusted Child Process]
  Child -->|stdout / stderr| Mask[redact]
  Mask --> Agent
  Scan[shushkey scan] --> Go[Go detect]
  Rules[rules.json] --> TS
  Rules --> Go
```

## Embedding in a Go Host

Mount the same command tree directly onto an existing Cobra root command:

```go
package app

import (
    "github.com/DonYum/shushkey/cmd/shushkey/cli"
    "github.com/spf13/cobra"
)

func Register(root *cobra.Command) {
    root.AddCommand(cli.NewRootCmd())
}
```

HTTP hosts mount the four endpoints with `hostapi.NewHandler(v, signingKey, humanAuth)`. `humanAuth` verifies the human session and scope membership. Hosts call `token.Sign` with an independent signing key to issue capability tokens bound to workspace, scope, agent, and run ID. See [CLI and Wire Protocol](cmd/shushkey/README.md) for details.

## Security Boundaries

- The host can decrypt secrets. Use HTTPS in production and keep the master key, signing key, and operator credentials on the host. Run detection and rewriting before draft persistence, and avoid logging `detect.Match.Value` or raw input.
- Handles are meaningful only within their scope. Cross-agent or cross-scope requests are denied, and denial events are recorded under the scope signed into the token. When `--allow-origin` is set, resolution requires an exact matching `--origin`; browser adapters still need to verify the actual destination origin.
- Execute trusted programs only. Streaming redaction across 11 encodings limits accidental leaks on stdout and stderr, but cannot stop a malicious subprocess from exfiltrating values over the network, through files, or via custom encodings. Revocation stops future resolutions only; already delivered copies and upstream credentials remain valid.
- On normal exit and handled SIGTERM/SIGINT, the CLI overwrites and unlinks temporary files. SIGKILL, power loss, filesystem snapshots, and SSD wear-leveling can still leave copies behind, so physical erasure is best effort.

## Local Verification

```bash
go vet ./...
go test -race -v ./...
(cd js/detect && npm ci && npm run typecheck && npm test && npm run build && npm run size)
```

On Unix, the [end-to-end tests](integration/e2e_test.go) spin up a local HTTP server, real CLI binary, and helper processes to verify mid-run grants, denial audit trails, and `--secrets` file cleanup. Both the ESM and CJS TypeScript bundles must remain under 10,240 bytes gzipped.

## Documentation

### Design & Architecture ([`docs/design/`](./docs/design/))
- [ADR-001: Technology Stack & Architecture Decisions (Go vs Rust evaluation, performance analysis, MIT license)](./docs/design/adr-001-tech-stack.md)
- [V1 Technical Architecture (data model, capability tokens, 4-endpoint host protocol, detect/frontend spec, 11-encoding redaction, test matrix)](./docs/design/v1-architecture.md)

### Research ([`docs/research/`](./docs/research/README.md))
- [Research Index & One-Page Summary](./docs/research/README.md)
- [01: Background & Problem Breakdown](./docs/research/01-background-and-problem.md)
- [02: Industry Landscape (4 Approaches & 20+ Projects)](./docs/research/02-industry-landscape.md)
- [03: Developer Pain Points (Model Refusals, Plaintext Persistence, and Why Vaults Lose to Chat)](./docs/research/03-developer-pain-points.md)
- [04: Architecture Tradeoffs & 5 Real-World Scenarios](./docs/research/04-architecture-tradeoffs.md)
- [05: Positioning, Security Critiques & Naming Verification](./docs/research/05-positioning-security-and-naming.md)
- [06: V1 Design Principles & Non-Negotiables](./docs/research/06-v1-design-principles.md)
- [07: Browser & Playwright Agent Login Secrets](./docs/research/07-browser-agent-login-secrets.md)
- [08: Real-Time Chat Secret Detection & Paste-Rewrite Pitfalls](./docs/research/08-realtime-secret-detection-pitfalls.md)

### Chinese Documentation (中文文档)
- [简体中文 README](./README.zh-CN.md) · [中文设计与调研文档](./docs/zh-CN/research/README.md)

## License

[MIT](./LICENSE)
