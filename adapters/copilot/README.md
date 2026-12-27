# GitHub Copilot adapter (Copilot CLI and Copilot coding agent)

Runs Copilot's `preToolUse` hook through the guardrails engine. `bash` and `powershell` are checked as `Bash` and `PowerShell`,
`view` as `Read`, `create` as `Write`, `edit` as `Edit`, `str_replace_editor` as what its `command` does (an `insert` as the
`Edit` that makes the same change), `apply_patch` as a `Write` of each file in the patch, and an MCP tool written `server/tool` or
`server(tool)` as `mcp__server__tool`. In Claude-compatible mode (`PreToolUse`, `tool_name`/`tool_input`) Claude's tool names are
kept. In both modes the text in `file_text`, `old_str` and `new_str` is checked; a call that also holds Claude's spelling
(`content`, `old_string`, `new_string`) with different text is denied. A deny prints `{"permissionDecision":"deny","permissionDecisionReason":...}` and exits 2.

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

The argument names come from the `@github/copilot` 1.0.60 package, since GitHub's docs do not list them and later releases ship a
binary. If a release renames them, its creates and edits are denied until this adapter is updated. An `insert` into a file over
1 MiB is denied.

An edit whose `old_str` is not in the file word for word, spaces included, is denied, since the check cannot place it: Copilot may
accept some of these as a "fuzzy" match, but which ones is in compiled code. An edit or insert that touches a key already in the
file (such as a line added right after a key that ends the file) is denied as writing that key.

Text `write_bash` and `write_powershell` type must be whole lines that end with `{enter}`: an arrow or `{backspace}` among the text, a
Tab behind a word, a line left open or one that ends in `\` is denied. Other keys on their own are not, but `{up}`, Page Up and the
other keys that can recall an earlier line are, and so is an Escape on its own, since the next call could finish the key. A line the shell
would fill in from its history (`!!`, `!-2`, `!name`, `^a^b`, any `fc` but `fc -l`) is denied, as are `bind`, `bindkey` and `set -o vi`: put any
other `!` in single quotes or before a blank. So is a pipe split over two calls: a line that ends in one or starts with one, or one into
or out of a loop or bracket that the same call does not hold whole, and so is a quote, `<#`, `$(` or `<(` left open: type an answer without its apostrophe (`it is fine`). These tools could also type the
yes a command waits for, so `terraform destroy`, `pulumi up`, `pulumi destroy`, `cdk deploy`, `cdk destroy`, `azd down` and `git checkout -p`
are denied here with or without their approve flag: the user runs them. More than 64 KB in one call is denied. In `write_powershell` a `!!`
inside text (`"Done!!"`) is left alone.

What a call types is read together with what earlier calls typed into the same shell (`shellId`, or `sessionId`; two that differ are a deny): a
variable, function, alias, folder, or open bracket or heredoc they left, or the command that started a shell. A `bash` or `powershell` call that
names a shell counts as typed there. Where it cannot tell whether a `cd` ran, a command is judged in both folders. One that is denied only for
that says so: type the whole command in one call, `cd` to a full path first when it is the folder that cannot be told, or start a new shell. A
shell given more than 64 different `export`s, 128 KB or 1,000 texts that set something takes no more. Not seen: what a sourced file set, a name
the shell got from a program, all but the last 14 or so `cd`s behind a folder that cannot be told, and all but the last 100 commands that
started a shell with a variable or a folder set.

Copilot asks the hook about every call in one response before it runs any of them, so each edit is checked against the file as it
was before the response. Edits of one file in the same response are not checked together, so text that only their sum makes is not
caught. Keep a secret scan on commits as well.

A repository's own settings can turn user-level hooks off (`disableAllHooks` in `.github/copilot/settings.json` or
`.claude/settings.json`): only the policy folder is safe from the repository.

Copilot denies the call when a `preToolUse` hook crashes, but lets it run on a timeout: keep `timeoutSec` well above how long
the engine takes. The MCP tool name format in the hook payload is not documented; check a real payload before relying on the
MCP rules. Which branch the coding agent reads `.github/hooks` from is not documented, so treat the policy folder as the
tamper-proof place where you control the machine.
