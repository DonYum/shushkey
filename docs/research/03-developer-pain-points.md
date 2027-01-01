# 03: Developer Pain Points — Model Refusals, Plaintext Persistence, and Why Vaults Lose to Chat

English | [简体中文](../zh-CN/research/03-developer-pain-points.md)

> Sources: Public X (Twitter) discussions (primarily Dec 2026) + real issues across major open-source coding-agent repositories (Claude Code, Codex, OpenClaw, OpenHands).

---

## 1. The Top 3 Bottlenecks

### Bottleneck 1: Models refuse to use credentials explicitly provided by the user, stalling automation at login/auth

Community evidence shows this is not unique to Codex refusals seen in production—**the Claude ecosystem (especially Claude Desktop Code tab, Claude Code, and Claude in Chrome) also exhibits widespread refusals on plaintext credentials in chat**:

- Policy layers frequently forbid "entering passwords to authenticate," **even when the user explicitly authorizes it in the conversation**:
  - [@avi_eisen (2026-12-24, 18 likes)](https://x.com/avi_eisen/status/2136093983940198681): Asked Claude Opus to use a newly created API key and was refused; asked it to save the key to a file first and use it, refused again.
  - [@BrickaBarry (2026-12-29)](https://x.com/BrickaBarry/status/2137941650139689367): Model refused a one-off API key, citing inability to verify from chat that the key belonged to the person pasting it.
  - [@SIAxiom (2026-12-20, 50 likes)](https://x.com/SIAxiom/status/2134798399342018792): Under default settings Claude refused to save a password even after the user replied "it's fine, I trust you."
- Representative GitHub issues:
  - [claude-code #106890](https://github.com/anthropics/claude-code/issues/106890): Users joked they had become "the human password typer for the agent."
  - [claude-code #113961](https://github.com/anthropics/claude-code/issues/113961): Refused password SSH login to the user's own lab test host.
  - [claude-code #121309](https://github.com/anthropics/claude-code/issues/121309): Still refused to log into an Apple sandbox test account after explicit user consent.
  - [claude-code #121686](https://github.com/anthropics/claude-code/issues/121686): Unlocked the same test phone ~20 times in one project, then refused every time in another project (unpredictable refusal policy).

### Bottleneck 2: Credentials persist permanently in plaintext across transcripts, history files, and local config

- **Leaks come from agent commands as well as user pastes**: While debugging, agents routinely run `cat .env` or `echo $OPENAI_API_KEY`, dumping secrets straight into session transcripts ([@Sunny030100, 2026-12-29](https://x.com/Sunny030100/status/2137930200272748661)).
- **Default persistence and cleanup blind spots**:
  - Claude Code stores plaintext transcripts under `~/.claude/projects/` (30-day retention), while raw user prompts are also written to `~/.claude/history.jsonl`, which the 30-day cleanup does not prune ([@JoseCSancho, 2026-12-31](https://x.com/JoseCSancho/status/2138653177020875106)).
  - Developers also found lingering plaintext API keys inside `.claude/settings.local.json` ([@nilidoro, 2026-12-27](https://x.com/nilidoro/status/2136983313986265110)).
- High-demand feature requests:
  - [claude-code #115220](https://github.com/anthropics/claude-code/issues/115220): Auto-redact secrets before sending content to the model.
  - [codex #67945](https://github.com/openai/codex/issues/67945): Mask secrets in tool output before persisting to history.

### Bottleneck 3: No legitimate ad-hoc channel when a secret is needed mid-run

- [claude-code #90301](https://github.com/anthropics/claude-code/issues/90301): Cataloged **18 open related requests**, pointing out that "the chat box is the only delivery channel, and chat is persisted to disk."
- [claude-code #29910](https://github.com/anthropics/claude-code/issues/29910): Request for built-in secret management (23 comments).
- [codex #47183](https://github.com/openai/codex/issues/47183) and [#22029](https://github.com/openai/codex/issues/22029): Requests for masked secret input and a local secret store.
- **[openclaw #227994](https://github.com/openclaw/openclaw/issues/227994) (critical peer pitfall)**: OpenClaw shipped masked credential input, yet users reported **secrets stored that way could not be handed to containers or systemd services, so most users fell back to pasting plaintext into chat**.
- [OpenHands #19598](https://github.com/OpenHands/OpenHands/issues/19598): Strong demand for granting a single secret scoped to the current conversation directly from the chat input.

---

## 2. The Most Common Community Workaround

Across discussions, developers converged on one makeshift workaround:

> **Never paste raw credentials into chat; manually write them into a local `.env`/file or environment variable first, and tell the agent only the variable name or file path.**

Typical examples:
- `@avi_eisen` worked around refusals by opening a separate session to write the key to a file and passing the path back to the original session;
- [@wardrack](https://x.com/wardrack/status/2136152197465305395) and [@hugeleezi](https://x.com/hugeleezi/status/2136095296996393337) noted that refusals trigger primarily when plaintext keys appear directly in conversation text; once referenced by env var name or file path, models treat them as normal config;
- Developers in the Chinese community similarly advise keeping keys in environment variables rather than pasting into chat ([@PeterTao12, 2026-12-13](https://x.com/PeterTao12/status/2132101419511791799)).

**Two fatal flaws of this workaround**:
1. `.env` files and static env vars are still plaintext—as soon as the agent runs `cat .env` or a traceback prints the env var, the secret enters context and local logs anyway;
2. Completely unusable for non-engineering teammates (QA/PM) or remote multi-agent platforms where users have no shell access to the runner machine.

---

## 3. Why Developers Do Not Just Use 1Password, Vaults, or Static Env Vars

Ranked by strength of community evidence, four concrete reasons explain why heavyweight tools lose to the chat box:

1. **Requires advance setup—always too slow at the moment of ad-hoc need (#1 reason)**:
   - `claude-code #90301` states it plainly: **a secure path requiring prior setup loses to the chat box every time an ad-hoc secret is needed.**
   - `claude-code #29910` notes that Doppler and 1Password CLI require CLI setup and environment bootstrapping that non-engineers will never perform.
2. **Static env vars and `.env` files remain plaintext and leak to every child process**:
   - Agents reading them still pull plaintext into context/logs, and `#90301` commenters highlight that shell env vars are inherited indiscriminately by every subprocess.
3. **1Password / MCP integrations suffer from consumption gaps and overexposure**:
   - The official MCP returns secret names or mounts a local `.env` ([@1PasswordDev, 2026-12-22, 253 likes](https://x.com/1PasswordDev/status/2135448608015102463));
   - Once mounted, any process on the host can read that `.env` ([@hyu001225, 2026-12-30](https://x.com/hyu001225/status/2138112642778808436));
   - **Real-world failure**: Users installed the 1Password MCP only for the agent to ignore MCP and invoke the `op` CLI directly ([@alex_mikhalev, 2026-12-27](https://x.com/alex_mikhalev/status/2137314734739427565)).
4. **Incomplete platform and team coverage**:
   - Connectors bind to a single 1Password account ([claude-code #113554](https://github.com/anthropics/claude-code/issues/113554));
   - Mobile clients cannot approve 1Password credential prompts ([claude-code #120675](https://github.com/anthropics/claude-code/issues/120675)).

---

## 4. Direct Design Validation for `shushkey`

1. **In-place chat paste interception + first-class manual entry** directly solves `#90301` ("losing to the chat box at the moment of need");
2. **Rewriting to short handles `T1`/`T2` (zero plaintext in context)** simultaneously resolves Codex and Claude plaintext refusals;
3. **CLI-first consumption (`exec` / `0600` temp files) compatible with containers** avoids both `openclaw #227994` (masked secrets unreachable by containers) and the 1Password MCP bypass (agents calling CLI instead of MCP).
