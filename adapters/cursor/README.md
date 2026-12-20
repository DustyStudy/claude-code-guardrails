# Cursor adapter

Runs Cursor's agent hooks through the guardrails engine: `beforeShellExecution` (checked as `Bash`), `beforeMCPExecution`
(checked as `mcp__<server>__<tool>`) and `beforeReadFile` (checked as `Read`). A deny answers
`{"permission":"deny","user_message":...,"agent_message":...}` and exits 2.

Docs: https://cursor.com/docs/hooks (read December 2026).

## Install

`~/.cursor/hooks.json` (user), `<project>/.cursor/hooks.json` (project), or the enterprise file
(`C:\ProgramData\Cursor\hooks.json`, `/etc/cursor/hooks.json`, `/Library/Application Support/Cursor/hooks.json`), which a user
cannot override:

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "node /path/to/claude-code-guardrails/adapters/cursor/hook.ts", "timeout": 30, "failClosed": true }],
    "beforeMCPExecution":   [{ "command": "node /path/to/claude-code-guardrails/adapters/cursor/hook.ts", "timeout": 30, "failClosed": true }],
    "beforeReadFile":       [{ "command": "node /path/to/claude-code-guardrails/adapters/cursor/hook.ts", "timeout": 30, "failClosed": true }]
  }
}
```

Keep `"failClosed": true`: without it Cursor runs the call when the hook crashes or times out. Needs Node 24 or later.

## Not covered

Cursor's file writes and edits have no `before` hook in these three events; config-guard's write rules do not apply. Cursor's
`preToolUse` event covers `Write`, but this adapter does not register for it yet.
