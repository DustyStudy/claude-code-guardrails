# Review rules

For Claude Code Review and `/code-review` on this repo. These are public Claude Code mods: guards
that deny risky commands (AWS, Terraform, secret reads, destructive and supply-chain commands,
egress) in people's own sessions, a marketplace that installs them, and a managed-settings example
organizations copy to lock them on. The worst failure here is a guard that quietly stops denying
what it claims to deny, because nobody sees the command it let through.

## Important

Mark a finding **Important** only when it is one of these:

- A guard that stops blocking what it claims to block, or that can be bypassed: a command the
  README or a must-deny test says is denied, reachable through a wrapper the shared parser
  misses (`bash -c`, `env`, `xargs`, subshells, `$(...)`, heredocs, PowerShell script blocks),
  a quoting or flag form, a path spelling, or a shell tool the guard does not list (`Bash`,
  `PowerShell`, `Monitor`, `mcp__terminal__run_in_terminal`, `mcp__workspace__bash`).
- A guard that fails open on error or parse failure: a missing or changed `.catch` that denies at
  the end of an `on(...)`, a parse error or unreadable input that allows instead of denying, a
  guard that returns `ask` (guards deny, they never ask), or a changed `hooks/shell.ts`,
  `secrets.ts` or `decisionlog.ts` that is not copied to every mod that carries it.
  done-check is the one exception: it is a nudge and fails open by design.
- A hook that blocks legitimate work broadly: a deny that matches common read-only commands, a
  whole tool, or ordinary text in a commit message or PR body, without a must-allow test.
- A change that allows a command the old code denied without a must-deny test for each bypass
  found (CLAUDE.md: three attempts to loosen secret-read-guard each let a real secret read
  through), or a test change that lets a guard pass without checking it: a removed must-deny
  entry, a weakened assertion, or a `scripts/test-all.mjs` change that skips a mod, a pass or
  the copy check.
- A marketplace or manifest change that installs or updates something unpinned: a
  `.claude-plugin/marketplace.json` entry that points outside `./mods/`, an
  `examples/managed-settings.json` marketplace source whose `ref` is not a full commit SHA, `strictKnownMarketplaces` that no longer matches
  `extraKnownMarketplaces`, a mod dropped from `prependPlugins`, `sec-default@builtin` removed, a
  change to what a mod ships without a `version` bump in its `plugin.json`, or a
  `package.json` dependency not pinned to an exact version in `package-lock.json`.
- A workflow change that weakens hardening: an action not pinned to a full SHA, wider
  `permissions` than the top-level `contents: read`, `persist-credentials` not false, a
  harden-runner step removed or its egress allowlist widened without reason, untrusted PR input
  in a `run:` line, a rename of the required `Mod tests` job, or any `if:` on it but
  `always()`, a result other than `success` it accepts, or a part of the suite it does not wait for.

What broke before: the Dec 8, Dec 11 and Dec 16 audits closed hundreds of guard bypasses through
wrappers, quoting and missed tools (PRs #97, #102, #103, #118-#141); supply-chain-guard missed
`Monitor` and the terminal tool, and tf-lint missed `Monitor` (#74); a decision-log `reason` kept a
`?token=` value from a denied `gh api` URL (v0.13.0 release review); three attempts to loosen
secret-read-guard each let a real secret read through (#76 kept only the narrow quoted-heredoc
case).

## Evidence

Every finding names the file and line. A bypass finding gives the exact command and the tool
it runs through, and names the must-deny test that should catch it. A Claude Code behavior claim
(hook output, `ask` vs `deny`, settings precedence) links the Claude Code docs. No evidence, no
finding.

## Skip

- Generated files: `package-lock.json` hashes and `.claude-plugin/types/`.
- Anything `scripts/check.sh` or CI already checks: the mod tests, the shared-file copy check,
  `plugin.json` fields, the marketplace listing and managed-settings consistency, Gitleaks,
  Checkov, Trivy, zizmor and Scorecard. This does not cover a change to those checks themselves
  (`scripts/check.sh`, `scripts/test-all.mjs`, a test file, a workflow): review that under Important.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
