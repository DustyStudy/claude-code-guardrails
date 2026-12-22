# GitHub Copilot adapter (Copilot CLI and Copilot coding agent)

Runs Copilot's `preToolUse` hook through the guardrails engine. `bash` and `powershell` are checked as `Bash` and `PowerShell`,
`view` as `Read`, `create` as `Write`, `edit` as `Edit`, `apply_patch` as a `Write` of each file in the patch, and an MCP tool written `server/tool` or `server(tool)` as
`mcp__server__tool`. In Claude-compatible mode (`PreToolUse`, `tool_name`/`tool_input`) the names pass straight through. A deny
prints `{"permissionDecision":"deny","permissionDecisionReason":...}` and exits 2.

Docs: https://docs.github.com/en/copilot/reference/hooks-reference and
https://docs.github.com/en/copilot/reference/hooks-configuration (read December 2026).

## Install

`.github/hooks/guardrails.json` in the repository (the coding agent reads this one), `~/.copilot/hooks/guardrails.json` (user),
or the policy folder (`/etc/github-copilot/policy.d/`, `C:\ProgramData\GitHub\Copilot\policy.d\`):

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "type": "command",
        "bash": "node /path/to/claude-code-guardrails/adapters/copilot/hook.ts",
        "powershell": "node C:/path/to/claude-code-guardrails/adapters/copilot/hook.ts",
        "timeoutSec": 30
      }
    ]
  }
}
```

The coding agent runs on Linux and uses only `bash`; its environment needs Node 24 or later and a copy of this repository
(for example a `copilot-setup-steps.yml` step that clones it at a pinned tag). Hooks load when the CLI starts.

Copy this repository to a folder outside the project that only an administrator can change, and use the system hook file where
you can: config-guard denies the agent changing either, but that check reads commands and can be got around.

## Limits

A repository's own settings can turn user-level hooks off (`disableAllHooks` in `.github/copilot/settings.json` or
`.claude/settings.json`): only the policy folder is safe from the repository.

Copilot denies the call when a `preToolUse` hook crashes, but lets it run on a timeout: keep `timeoutSec` well above how long
the engine takes. The MCP tool name format in the hook payload is not documented; check a real payload before relying on the
MCP rules. Which branch the coding agent reads `.github/hooks` from is not documented, so treat the policy folder as the
tamper-proof place where you control the machine.
