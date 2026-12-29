# CI: guardrails-check

`guardrails-check.ts` runs a headless agent with the guardrails engine as its pre-tool hook, so the same denies apply in CI as
on a laptop, with or without the Claude Code mods installed.

```
node adapters/ci/guardrails-check.ts -- claude -p "<prompt>" [args...]
node adapters/ci/guardrails-check.ts -- codex exec "<prompt>" [args...]
node adapters/ci/guardrails-check.ts --command "<shell command>"
```

- `claude -p`: adds a `PreToolUse` hook for every tool through `--settings` (inline JSON), with `onFailure: "block"`, so a hook
  that crashes or times out blocks the call. The checked-out repository's `.claude/settings*.json` and `.mcp.json` are not
  loaded (`--setting-sources user --strict-mcp-config`), since they can turn hooks off or add their own; its `CLAUDE.md`,
  skills and commands are left out with them. `--bare`, `--safe-mode`, `--settings`, `--managed-settings` and
  `--setting-sources` are refused, and so are `--cloud`, `--remote`, `--environment`, `--desktop`, `--bg`, `--background` and
  `--teleport`, which run the agent where the hook is not, and `--sdk-url` and `--attach-serve`, which let another program drive the run.
  `--mcp-config`, `--plugin-dir`, `--plugin-dir-no-mcp`, `--plugin-url` and `--agents` start programs the hook does not see, so they are taken only from
  the workflow, as two words, before `-p` or after its prompt: `--mcp-config <file> -p "<prompt>"`. Needs
  Claude Code 2.1.295 or later; pin the version, since Claude Code plans to make `--bare`, which runs no hooks, the default
  for `-p`.
- `codex exec`: write a setting as two words (`-c key=value`); one glued to its flag (`--config=key=value`) is refused. Adds the
  same hook through `-c hooks.PreToolUse=...` and passes `--dangerously-bypass-hook-trust`, since exec
  mode cannot show the `/hooks` trust review. That flag also lets the checked-out repository's own `.codex/hooks.json` run
  unreviewed, and its `.codex/config.toml` can turn hooks off where the project is trusted: do not use `codex exec` here on a
  job that checks out untrusted code.
- `--command`: checks one shell command and exits 2 with the reason if it would be denied. Use it before a later step runs a
  command the agent wrote, or around tools with no hook (Aider). The command counts as written after reading untrusted text, so
  it may send data only to the repository's own git remotes and to `EGRESS_GUARD_ALLOW`.

**Untrusted code (a fork's pull request).** The wrapper keeps the repository from turning the hook off. It does not make the job
safe: the agent still reads hostile text, and a command that runs the repository's code (`npm test`) runs whatever the
repository put there. Give such a job no secrets beyond the model key, a read-only token and a throwaway runner.

The agent's own exit code is passed through. Needs Node 24 or later.

## GitHub Actions

`action.yml` is a composite action with inputs `agent` (`claude` or `codex`) and `prompt`; `example-workflow.yml` shows a job
that uses it. Pin the action to a full commit SHA.
