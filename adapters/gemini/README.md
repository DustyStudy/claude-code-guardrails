# Gemini CLI adapter

Runs Gemini CLI's `BeforeTool` hook through the guardrails engine. `run_shell_command` is checked as `Bash`, `read_file` as
`Read`, `write_file` as `Write`, `replace` as `Edit`, `grep_search` and `glob` as `Grep` and `Glob`, and an MCP tool
`mcp_<server>_<tool>` as `mcp__<server>__<tool>`. `web_fetch` is checked as `WebFetch` for each URL in its prompt,
`google_web_search` as `WebSearch` and `read_many_files` as a `Read` of each file. A tool the adapter does not know is checked as an
MCP server's, so the session counts as having read untrusted content. A deny prints `{"decision":"deny","reason":...}` and exits 0.

Docs: https://geminicli.com/docs/hooks/reference/ (read December 2026).

## Install

`.gemini/settings.json` (project), `~/.gemini/settings.json` (user) or `/etc/gemini-cli/settings.json` (system):

```json
{
  "hooks": {
    "BeforeTool": [
      { "matcher": "*", "hooks": [{ "name": "guardrails", "type": "command", "command": "node /path/to/claude-code-guardrails/adapters/gemini/hook.ts", "timeout": 30000 }] }
    ]
  }
}
```

Needs Node 24 or later.

Copy this repository to a folder outside the project that only an administrator can change, and use the system hook file where
you can: config-guard denies the agent changing either, but that check reads commands and can be got around.

## Limits

Gemini loads a project's `.env` or `.gemini/.env` into the environment its hooks inherit. `EGRESS_GUARD_ALLOW`, `SECRET_READ_ALLOW` and
the log shipping settings are ignored when such a file, up to the repository's root, sets them: set them outside the project. Other
variables from it, `NODE_OPTIONS` among them, reach the hook's own process and cannot be checked by it.

Gemini lets the call run when a hook exits non-zero (other than 2) or prints something that is not JSON. The adapter always
prints a decision (a malformed payload or an engine error is a deny); a timeout is not documented and likely lets the call
through. An MCP server whose name holds an underscore is split correctly only when the payload carries `mcp_context.server_name`.
