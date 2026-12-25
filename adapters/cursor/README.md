# Cursor adapter

Runs Cursor's agent hooks through the guardrails engine: `beforeShellExecution` (checked as `Bash`), `beforeMCPExecution`
(checked as `mcp__<server>__<tool>`), `beforeReadFile` (checked as `Read`) and `preToolUse` for file changes (checked as `Write` or `Edit`), searches (`Grep`, `Glob`) and
web tools (`WebFetch`, `WebSearch`).
A deny answers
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
    "beforeReadFile":       [{ "command": "node /path/to/claude-code-guardrails/adapters/cursor/hook.ts", "timeout": 30, "failClosed": true }],
    "preToolUse":           [{ "command": "node /path/to/claude-code-guardrails/adapters/cursor/hook.ts", "timeout": 30, "failClosed": true }]
  }
}
```

Give `preToolUse` no matcher: a tool a matcher leaves out, such as a search of a credential file, is not checked. Shell and MCP
calls pass there and are checked by their own events, so install all four.

Keep `"failClosed": true`: without it Cursor runs the call when the hook crashes or times out. Needs Node 24 or later.

Copy this repository to a folder outside the project that only an administrator can change, and use the system hook file where
you can: config-guard denies the agent changing either, but that check reads commands and can be got around.

## Limits

Cursor does not document the fields `preToolUse` sends for a file change. The adapter reads `file_path` or `path`, and
`content`, `contents`, `old_string` with `new_string`, or a list of `edits`; it denies a change with no file or no text it knows. It was not run in Cursor itself. A
tool it does not know is checked as an MCP tool: its paths are read, and it is denied once the session has read untrusted text.
