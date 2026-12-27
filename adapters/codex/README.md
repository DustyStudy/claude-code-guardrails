# OpenAI Codex CLI adapter

Runs Codex's `PreToolUse` hook through the guardrails engine. Shell calls arrive as `Bash`, MCP calls as `mcp__<server>__<tool>`
(both already the names the mods use), and `apply_patch` is checked as a `Write` of each file the patch adds, updates, deletes
or moves to. Any other tool the adapter does not know is checked as an MCP tool named `mcp__codex__<name>`, so the session counts
as having read untrusted text (text `write_stdin` types into a running shell is also checked as a command); use that name in `EGRESS_GUARD_ALLOW` or the policy's `egress.allow`. A deny prints
`{"hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":...}}`.

Docs: https://developers.openai.com/codex/hooks (read December 2026) and `codex-rs/hooks/src/schema.rs` in openai/codex.

## Install

`~/.codex/hooks.json` (user), `.codex/hooks.json` (trusted project), or the system file (`/etc/codex/hooks.json`,
`%ProgramData%\OpenAI\Codex\hooks.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": ".*", "hooks": [{ "type": "command", "command": "node /path/to/claude-code-guardrails/adapters/codex/hook.ts", "timeout": 30 }] }
    ]
  }
}
```

Or inline in `config.toml`:

```toml
[[hooks.PreToolUse]]
matcher = ".*"
[[hooks.PreToolUse.hooks]]
type = "command"
command = "node /path/to/claude-code-guardrails/adapters/codex/hook.ts"
timeout = 30
```

A user or project hook runs only after you trust it with `/hooks`, and again after it changes. A system hook needs no review.
Needs Node 24 or later.

Copy this repository to a folder outside the project that only an administrator can change, and use the system hook file where
you can: config-guard denies the agent changing either, but that check reads commands and can be got around.

## Limits

Codex lets the call run when a hook crashes, times out, or exits non-zero without a reason. The adapter always answers with a
decision (a malformed payload or an engine error is a deny), but a timeout still lets the call through, so a check that takes
20 seconds is ended and denied. Codex's own docs call
tool hooks "a useful guardrail, not a complete enforcement boundary": hosted tools such as web search are not hooked.

Text `write_stdin` types must be whole lines that end with Enter: editing keys among the text, a Tab behind a word, a line left open
or one that ends in `\` is denied. Other keys on their own are not, but the ones that can recall an earlier line are (arrow up, Page Up,
function keys, Ctrl-P, Ctrl-R, Ctrl-O), and so is an Escape on its own, since the next call could finish the key: send it with the rest
(Escape, `:wq` and Enter). A line the shell would fill in from its history (`!!`, `!-2`, `!name`, `^a^b`, any `fc` but `fc -l`, zsh's `r a=b`) is
denied, as are `bind`, `bindkey` and `set -o vi`, which make a letter do it: put any other `!` in single quotes or before a blank. So is a pipe
split over two calls: a line that ends in one or starts with one (`curl … |`, then `sh`), or one into or out of a loop or bracket that the same call does
not hold whole, and so is a quote, `<#`, `$(` or `<(` left open: type an answer without its apostrophe (`it is fine`). `write_stdin` could also type the yes a command waits for, so `terraform destroy`,
`pulumi up`, `pulumi destroy`, `cdk deploy`, `cdk destroy`, `azd down` and `git checkout -p` are denied here with or without their approve
flag: the user runs them. More than 64 KB in one call is denied.

What a call types is read together with what earlier calls typed into the same shell (`session_id`): a variable, function, alias, folder, or
open bracket or heredoc they left, or the command that started a shell. Where it cannot tell whether a `cd` ran, it is judged in both folders.
One that is denied only for that says so: type the whole command in one call, `cd` to a full path first when it is the folder that cannot be
told, or start a new shell. A shell given more than 64 different `export`s, 128 KB or 1,000 texts that set something takes no more. Not seen:
what a sourced file or `.inputrc` set, a name the shell got from a program, all but the last 14 or so `cd`s behind a folder that cannot be
told, and all but the last 100 commands that started a shell with a variable or a folder set.

`write_stdin` with nothing to type, or only Ctrl-C, reads what the program printed and is checked as `mcp__codex__read_output`, so it runs in
a session that read untrusted text (and marks one that had not). Exempting `mcp__codex__write_stdin` lets such a session go on typing: exempt
it only for a shell you trust.
