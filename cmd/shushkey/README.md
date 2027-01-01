# shushkey

Build with `go build ./cmd/shushkey`. To embed the command tree in a Go host,
import `github.com/DonYum/shushkey/cmd/shushkey/cli` and call
`root.AddCommand(cli.NewRootCmd())`.

## Local demo

Use a private directory and three independent secrets. Keep the master key,
signing key and human bearer in the operator environment. The demo serves
only loopback and treats its configured human as the operator of one workspace.
For production, mount `hostapi.NewHandler` behind HTTPS with a real session
and scope membership check. Never supply the operator credentials to an agent.

```sh
# In the operator shell, with the three secrets already set (see serve --help)
shushkey serve --dir "$HOME/.shushkey" --cap-file "$HOME/.demo-run" \
  --grant-scope task --agent worker --run attempt
```

```sh
# In a second operator shell with SHUSHKEY_HUMAN_TOKEN set
export SHUSHKEY_HOST_URL=http://127.0.0.1:8787 SHUSHKEY_SCOPE_ID=task
printf '%s' 'example-only' | shushkey add --agent worker --run attempt
shushkey audit T1
```

Pass the host URL, scope ID and contents of the private capability file as
`SHUSHKEY_CAPABILITY_TOKEN` to a separate execution environment. For the first
grant in a new scope, try the following commands.

```sh
shushkey exec --map PASS=T1 -- sh -c 'printf "%s\n" "$PASS"'
shushkey exec --file-map CRED=T1 -- sh -c 'test -f "$CRED"'
shushkey exec --dotenv-flag=--secrets --map LOGIN_PASSWORD=T1 -- npx @playwright/mcp
shushkey file --format dotenv --map PASS=T1 --ttl 5m
```

The last command prints the path and remains in the foreground until timeout
or interruption. The operator can run `shushkey revoke T1` to stop future reads.
Revocation cannot recall already delivered values. File wiping is best effort
on journaling filesystems, snapshots and SSDs. Abrupt termination such as
SIGKILL bypasses cleanup. For execution, use a trusted child and trusted PATH.
PATH lookup checks symlink targets against the working directory and retains
the selected alias for multicall binaries and virtual environments.
An explicit path is honored. Output masking covers common representations,
and cannot contain deliberate exfiltration.

All three dotenv delivery modes use the same conservative quoting rules.
Values must be single-line UTF-8 without NUL, doubled or trailing backslashes,
or braced variable references. An apostrophe requires double quotes, so the
value must then contain no double quote, backslash, dollar sign or backtick.
Use a raw file for values outside this subset. Rejection happens after
resolution and can consume a single-use grant.

## Host wire format

Use JSON. A human bearer or an authenticated host session is required for
create, revoke and audit. The demo only accepts its configured human bearer.

* `POST /v1/secrets` accepts `vault.Grant` fields and `value` (standard padded
  Base64, at most 1 MiB decoded). The response contains `handle`, `summary`
  and `expires_at`. Omitted expiry defaults to two hours. An explicit
  `max_reads` of zero means unlimited within the grant window.
* `POST /v1/secrets/{handle}/resolve` accepts a signed bearer and an optional
  JSON object with `scope_id` and `origin`. The signed scope controls lookup.
  With a nonempty allowlist, a missing, empty or unlisted origin returns 403.
  The host returns `value` (Base64), `kind` and optional `allowed_origins`.
  Browser integrations must check the actual destination before use.
* `POST /v1/secrets/{handle}/revoke?scope_id=...` returns 204 on success.
* `GET /v1/secrets/{handle}/audit?scope_id=...` returns an array of events.

Use `token.Sign` to issue run capabilities. The signature is HMAC-SHA256 of
`skt1.` followed by the unpadded Base64URL payload, using an independent
signing key of at least 32 bytes. Times are Unix seconds. Keep signing keys
at the host. The single-use policy clears ciphertext on first successful
resolution, including when delivery later fails. Repeated mappings of the
same handle within one CLI invocation share one resolution.
