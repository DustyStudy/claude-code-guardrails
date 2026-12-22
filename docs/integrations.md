# Using the guards outside Claude Code

The same guards run without Claude Code: from a script, in other coding agents, in front of any MCP server, in pre-commit
and in CI. Every path goes through one engine that loads each mod's unchanged hook code. Back to the [README](../README.md).

## The engine

`engine/evaluate.ts` loads every mod's `hooks/register.ts` under plain Node 22.18 or later (no npm install), with a shim of
the mod runtime, and answers one tool call at a time. The first deny wins; a mod that fails to load or throws is a deny.

```ts
import { evaluate } from './engine/evaluate.ts'
// ToolEvent = { tool, input, cwd, sessionId?, env? }   Verdict = { decision: 'deny' | 'allow', reason?, mod?, warnings? }
const verdict = await evaluate({ tool: 'Bash', input: { command }, cwd, sessionId }, { mods: ['terraform-guard'] })
```

- Tool names and inputs are Claude Code's (`Bash`, `PowerShell`, `Write`, `Edit`, `Read`, `mcp__<server>__<tool>`; `command`,
  `file_path`, `content`). An adapter maps its host's names to these.
- Pass a stable `sessionId` per agent session: egress-guard's taint carries across calls with the same id, also when each call
  is a new process. It is kept in `~/.claude/guardrails-state`, one SQLite file per session. Calls in one session are checked
  one at a time, and a record that cannot be opened or saved denies the call, so that folder must be writable. A record unused
  for 30 days is removed: a session resumed after that starts clean. No id is a fresh session per call.
- `GUARDRAILS_LOG` and `GUARDRAILS_LOG_SHIP_URL` work as in Claude Code. The process stays up to 3 seconds longer while a line ships.
  Lines have no `model` field.
- `warnings` is text a mod adds to an allowed call (tf-lint's findings): show it to the agent; it is never a deny.
- `env` defaults to `process.env`. `cwd` should exist.

What runs: every mod's `tool.call` hooks, and those mods' session-start setup once per session. What does not: prompt checks
(prompt-secret-guard), tool results (injection-guard's result scan), config-pin, done-check and the slash commands.

A parity test runs every CASES table of aws-guard, destructive-guard, supply-chain-guard and terraform-guard through Bash and
PowerShell and fails if the engine answers differently from `claude plugin test`.

## The CLI

```sh
echo '{"tool":"Bash","input":{"command":"terraform apply -auto-approve"},"cwd":"/repo"}' | node engine/cli.ts
{"decision":"deny","reason":"terraform-guard: -auto-approve is not allowed on apply. ...","mod":"terraform-guard"}
```

`--mods a,b` limits the mods. Exit code 0 allows, 2 denies, 1 means the engine failed: treat it as a deny (the verdict is
still printed).

## Other agents and MCP servers

`adapters/` runs the engine for other coding agents:

| Agent | Hook | Install |
|---|---|---|
| Cursor | beforeShellExecution, beforeMCPExecution, beforeReadFile, preToolUse | [adapters/cursor](../adapters/cursor/README.md) (set `failClosed: true`) |
| OpenAI Codex CLI | PreToolUse | [adapters/codex](../adapters/codex/README.md) (trust it with `/hooks`) |
| Gemini CLI | BeforeTool | [adapters/gemini](../adapters/gemini/README.md) |
| GitHub Copilot CLI / coding agent | preToolUse | [adapters/copilot](../adapters/copilot/README.md) |
| Aider | none | [adapters/aider](../adapters/aider/README.md) (what to do instead) |
| Any MCP client | stdio proxy | [adapters/mcp-proxy](../adapters/mcp-proxy/README.md) |
| CI (`claude -p`, `codex exec`) | wrapper and composite action | [adapters/ci](../adapters/ci/README.md) |

Every adapter answers in its agent's deny format and fails closed on a payload it cannot read or an engine error. Limits that
come from the agents themselves: Codex and Copilot let a call run when the hook times out, Cursor fails open unless
`failClosed` is set, and Gemini lets a call run on a non-zero exit other than 2. The adapters always answer with a decision,
but cannot stop a timeout.

Install the hook file and this repository where only an administrator can change them, outside the project. config-guard denies
the agent changing Cursor's, Codex's, Gemini CLI's and Copilot's hook files, the session records and the installed engine, but
it reads commands and can be got around. `/egress-release` exists only in Claude Code: elsewhere, start a new session.

The MCP proxy checks every `tools/call` as `mcp__<server>__<tool>` before the real server sees it; a deny returns a tool
error, and malformed frames and batches are never forwarded. It keeps one engine session per run.

## Pre-commit

For Terraform and workflow rules and secrets written into files, with no agent at all, the `guardrails-lint` hook runs
tf-lint's write checks over staged files:

```yaml
- repo: https://github.com/DustyStudy/claude-code-guardrails
  rev: <full commit SHA>
  hooks:
    - id: guardrails-lint
```

## CI

`adapters/ci/guardrails-check.ts` runs `claude -p` or `codex exec` in CI with the engine as its pre-tool hook, or checks one
command (`--command`); `adapters/ci/action.yml` is a composite action for it. See [adapters/ci](../adapters/ci/README.md).

## Red-team corpus

`node redteam/run.ts` replays `redteam/corpus.jsonl` (one `{"tool","command","expect","mod"}` per line) through the engine and
fails on any mismatch; a deny because a guard failed counts as a mismatch. `node redteam/parser-parity.ts` runs command lines
through real bash and pwsh with the program stubbed and fails if the shell ran a call the shared parser did not see.
