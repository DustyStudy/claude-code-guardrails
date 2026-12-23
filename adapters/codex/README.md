# OpenAI Codex CLI adapter

Runs Codex's `PreToolUse` hook through the guardrails engine. Shell calls arrive as `Bash`, MCP calls as `mcp__<server>__<tool>`
(both already the names the mods use), and `apply_patch` is checked as a `Write` of each file the patch adds, updates, deletes
or moves to. Any other tool the adapter does not know is checked as an MCP tool named `mcp__codex__<name>`, so the session counts
as having read untrusted text; use that name in `EGRESS_GUARD_ALLOW` or the policy's `egress.allow`. A deny prints
`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":...}}`.

Docs: https://developers.openai.com/codex/hooks (read December 2026) and `codex-rs/hooks/src/schema.rs` in openai/codex.

## Install

`~/.codex/hooks.json` (user), `.codex/hooks.json` (trusted project), or the system file (`/etc/codex/hooks.json`,
`%ProgramData%\OpenAI\Codex\hooks.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": ".*", "hooks": [{ "type": "command", "command": "node /path/to/claude-code-guardrails/adapters/codex/hook.ts", "timeout": 30 }] }
    ]
  }
}
```

Or inline in `config.toml`:

```toml
[[hooks.PreToolUse]]
matcher = ".*"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "node /path/to/claude-code-guardrails/adapters/codex/hook.ts"
timeout = 30
```

A user or project hook runs only after you trust it with `/hooks`, and again after it changes. A system hook needs no review.
Needs Node 24 or later.

Copy this repository to a folder outside the project that only an administrator can change, and use the system hook file where
you can: config-guard denies the agent changing either, but that check reads commands and can be got around.

## Limits

Codex lets the call run when a hook crashes, times out, or exits non-zero without a reason. The adapter always answers with a
decision (a malformed payload or an engine error is a deny), but a timeout still lets the call through, so a check that takes
20 seconds is ended and denied. Codex's own docs call
tool hooks "a useful guardrail, not a complete enforcement boundary": hosted tools such as web search are not hooked.
