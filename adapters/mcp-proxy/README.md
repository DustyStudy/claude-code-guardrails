# mcp-proxy

Puts the guardrails in front of any stdio MCP server, for any MCP client (Claude Code, Cursor, Codex, Gemini CLI, Copilot, an IDE).

```
node adapters/mcp-proxy/proxy.ts [--name <server>] [--session <id>] -- <real server command> [args...]
```

Every `tools/call` is checked as tool `mcp__<server>__<tool>` with its arguments, the name Claude Code gives that tool, so the mods'
MCP rules apply unchanged (for example `mcp__terminal__run_in_terminal` is checked as a shell command). `<server>` defaults to the
command's file name; pass `--name` to match the name your client uses.

- A denied call gets a tool result with `isError: true` and the reason, which the model sees. The server never receives it.
- `resources/read`, `resources/subscribe`, `prompts/get` and any method the proxy does not know are checked as Claude Code's
  `ReadMcpResourceTool`: a `file:` URI of a credential file is denied, and the answer counts as untrusted text.
- All proxies one client process starts are one session, so text read through one server stops a send through another. Restart the
  client for a new session, or name one with `--session <id>` (needed when a wrapper such as `cmd /c` starts each proxy).
- Everything else passes through both ways, one message at a time, in order.
- Fails closed: a line that is not JSON, a batch, a `tools/call` without a tool name or with non-object arguments, or an engine
  that throws, never reaches the server. A malformed line from the server is dropped, not passed to the client.

Needs Node 24 or later (runs `.ts` directly). No dependencies.

## Install

Replace the server's command in your client's MCP config with the proxy. Claude Code (`.mcp.json`):

```json
{
  "mcpServers": {
    "github": {
      "command": "node",
      "args": ["/path/to/claude-code-guardrails/adapters/mcp-proxy/proxy.ts", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
    }
  }
}
```

Cursor (`.cursor/mcp.json`), Gemini CLI (`settings.json` `mcpServers`) and Codex (`config.toml` `[mcp_servers.<name>]` with
`command` and `args`) take the same command and args.

On Windows, the proxy starts the server without a shell, so a `.cmd` launcher such as `npx` needs wrapping:
`"--", "cmd", "/c", "npx", "-y", "..."`.

Only stdio servers are covered; a remote (HTTP) server needs a client-side hook instead (see the agent adapters).
