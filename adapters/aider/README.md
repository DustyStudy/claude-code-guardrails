# Aider: no adapter

Aider has no hook that runs before a shell command or file read and can refuse it (checked December 2026 against
https://aider.chat/docs/config/options.html, https://aider.chat/docs/usage/commands.html and
https://aider.chat/docs/usage/lint-test.html). `--lint-cmd` and `--test-cmd` run after edits and only feed output back to the
model; they cannot block anything.

What works instead:

1. `--no-suggest-shell-commands` (or `suggest-shell-commands: false` in `.aider.conf.yml`, or `AIDER_SUGGEST_SHELL_COMMANDS=false`)
   stops the model from proposing shell commands. It does not cover `/run`, `!`, `--lint-cmd` or `--test-cmd`, which you type.
2. Do not use `--yes-always` on untrusted input.
3. Put the guardrails around Aider rather than in it: run it in a container or VM with no cloud credentials and limited network,
   and use the MCP proxy (`adapters/mcp-proxy`) for any MCP server it reaches.
4. In CI, check what it changed before anything runs it: `adapters/ci/guardrails-check.ts` can check each command a later step
   will run.
