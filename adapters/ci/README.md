# CI: guardrails-check

`guardrails-check.ts` runs a headless agent with the guardrails engine as its pre-tool hook, so the same denies apply in CI as
on a laptop, with or without the Claude Code mods installed.

```
node adapters/ci/guardrails-check.ts -- claude -p "<prompt>" [args...]
node adapters/ci/guardrails-check.ts -- codex exec "<prompt>" [args...]
node adapters/ci/guardrails-check.ts --command "<shell command>"
```

- `claude -p`: adds a `PreToolUse` hook for every tool through `--settings` (inline JSON).
- `codex exec`: adds the same hook through `-c hooks.PreToolUse=...` and passes `--dangerously-bypass-hook-trust`, since exec
  mode cannot show the `/hooks` trust review. That flag also lets the checked-out repository's own `.codex/hooks.json` run
  unreviewed: on a job that checks out untrusted code (a fork's pull request), use Claude Code, or set the hook in the system
  file `/etc/codex/hooks.json` instead.
- `--command`: checks one shell command and exits 2 with the reason if it would be denied. Use it before a later step runs a
  command the agent wrote, or around tools with no hook (Aider).

The agent's own exit code is passed through. Needs Node 24 or later.

## GitHub Actions

`action.yml` is a composite action with inputs `agent` (`claude` or `codex`) and `prompt`; `example-workflow.yml` shows a job
that uses it. Pin the action to a full commit SHA.
