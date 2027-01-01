# 01: Background and Problem Breakdown

English | [简体中文](../zh-CN/research/01-background-and-problem.md)

## 1. Origin: A Real Deadlock in a Production Multi-Agent Platform

`shushkey` did not originate as an abstract security exercise; it grew out of a real production **issue-driven multi-agent collaboration platform** where human teammates collaborate in issue/comment threads and assign coding and browser-automation agents to investigate bugs, build features, and run end-to-end regressions.

Shortly after rollout, teams repeatedly ran into a workflow-breaking deadlock:

> **Without credentials, the agent cannot complete the task; paste credentials into the comment thread, and the platform warns of secret exposure while the model refuses to act.**

The trigger scenario is mundane and high-frequency:
- A QA or product teammate files a frontend bug or E2E regression issue and asks a browser-automation agent (e.g., Playwright) to log in to an internal staging site to reproduce it;
- The agent reaches the login form and stops, asking for staging credentials;
- The teammate replies in the comment thread with the staging username and password;
- Two failures occur at once:
  1. **Permanent plaintext persistence**: The raw password enters the comment database, activity feed, and conversation history, leaking repeatedly whenever context is synced to other agents, summarized, or compacted;
  2. **Immediate model refusal**: Even when the user explicitly writes "this is a test account, please proceed," underlying coding models (such as Codex or Claude) refuse to handle plaintext passwords in conversation text—or enter a self-reinforcing refusal loop—stalling the entire automated workflow.

### Production Observation Sample (14-Day Read-Only Audit)

A read-only audit of 14 consecutive days of production issue history confirmed this is a systemic architectural gap rather than an isolated edge case:

- **High refusal frequency**: In just 14 days, **13 distinct issues produced 20 agent refusal replies** (mostly triggered when Codex saw plaintext passwords/credentials in comments, plus several from other models).
- **Post-hoc warning modals neither prevent leaks nor unblock agents**: The platform initially added a submit-time "suspected secret confirmation modal" (returning `409 secret_suspected`). Without a safe alternative channel, users clicked "Send anyway" to keep work moving—leaving plaintext passwords persisted in the database while still triggering model refusals.
- **Hard-blocking credential sharing is not viable**: Blocking credentials outright breaks workflows teams rely on daily and drives users away from the platform.

---

## 2. Why This Must Be a Standalone Reusable Module Instead of a One-Off Patch

We initially considered a quick host-specific patch (such as relaxing prompts or suppressing warnings), but quickly identified two deeper realities:

1. **This is a universal multi-agent system (MAS) problem**:
   Any system where multiple humans and multiple agents collaborate inside shared issues, channels, or threads (coding, QA, ops, or workflow platforms) faces **ad-hoc, short-lived, task- and agent-scoped credential handoffs** that cannot be pre-configured in advance.
2. **The core mechanism decouples cleanly from any host**:
   - Input-side secret detection and handle rewriting rules;
   - Encrypted ephemeral storage, scoped capability tokens, short-TTL / single-use / lifecycle state machine, and immutable audit logging;
   - Consumption-side controlled subprocess injection (`exec`), restricted temporary file delivery (`0600` file), and multi-encoding streaming output redaction.

   These primitives belong in an **independent Go core library + thin CLI / adapter layer**. Host platforms (issue trackers, IM tools, agent orchestrators) can embed the Go module, reuse their existing database and master keys, and add thin UI/scheduler glue; external developers can also use the standalone CLI directly or embed it into their own MAS.

---

## 3. Two Core Litmus Tests for Evaluating Any Design

Before surveying the industry, we established two concrete engineering acceptance tests—far more decisive than "how many secret backends are supported":

### Litmus Test A: Can a human issue a mid-run grant so the running agent continues without restarting?
- In practice, most temporary credentials are not anticipated when creating an issue; the agent discovers what is missing halfway through (hitting a staging login screen, test database, or sandbox API).
- If supplying a credential requires killing the run, changing environment variables, restarting containers, or re-queuing the task, users will inevitably fall back to pasting plaintext into chat.
- Therefore, **"mid-run hot grant + resume without restarting"** must be the #1 V1 end-to-end acceptance test.

### Litmus Test B: If the same issue is reassigned to another person or agent, does the old grant still work?
- Local developer tools share environment variables or vaults across the machine; single-session platforms tie access to one chat session.
- In multi-agent collaboration, an issue is routinely **reassigned to another agent, split into sub-tasks, duplicated, or viewed by multiple participants**.
- If any other agent can simply copy `T1` from the comment thread and retrieve the secret, placeholders degenerate into another form of plaintext leak.
- Therefore, **grants must bind strictly to `(issue/scope, target_agent, run_window)`**: retries within the same run succeed, while reassignment, issue duplication, or another agent presenting `T1` must be denied on the spot.

---

## 4. Three Guiding Product Principles

Three user-centered principles agreed upfront (and later strongly validated by industry research and community feedback):

1. **Meet human intuition instead of lecturing users to pre-configure a vault**: Pasting a staging login into chat is the natural human reflex. The system should intercept **at paste/input time (before draft persistence)** to rewrite into a short handle, while making manual selection/entry a first-class control (covering low-entropy short passwords like `123456`).
2. **Never rewrite silently and never trap the user**: Show a before/after diff preserving semantic labels (e.g., `Password: [secret $T1]`), allow one-click cancel or send-as-is, and on vault-save failure preserve the editor state without ever silently falling back to plaintext submission.
3. **Make authorization boundaries legible at a glance**: Display grants in plain language stating **who gets access, for which task, what it can do, and when it expires** (e.g., "Only Agent X on this run may use this secret; expires automatically in 2 hours").
