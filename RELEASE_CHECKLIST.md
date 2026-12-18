# Release checklist: v0.15.0

Release branch: `release-v0.15.0` (from `origin/main` 5885562, the squash merge of PR #160, then `origin/main` 3975038 merged in to take PR #162), worktree
`C:\repos\claude-code-guardrails\.claude\worktrees\agent-aff521f2115e66244`. The v0.14.0 checklist is in git history
(`git show v0.14.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | 42ae0de (origin/main 5885562 plus the changelog and README edits; the checklist commit after it changes no code), Node 24.22.1, Claude Code 2.1.341: 14 mods, 24,534 tests, all pass, 0 fail; copies match. Per mod (all/timed): aws 3,248/3, commit-secret 591/2, config 1,673/16, config-pin 45/2, destructive 2,722/11, done-check 193/2, egress 967/11, injection 212/14, prompt-secret 94/1, secret-allow 652/46, secret-read 4,506/148, supply-chain 4,526/20, terraform 3,208/30, tf-lint 1,897/52. Changed mods: config-guard 1,340→1,673, config-pin 40→45 |
| C2 | CI "Mod tests" (Linux) passes on the release PR | OPEN | Release PR; branch protection requires it before merge |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | OPEN | Release PR; branch protection requires them before merge |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | Unchanged since v0.13.0 (`package.json`); main CI green on #157 and #160 before merge (required check) |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | #160: three bypass passes (Opus each pass, Codex Daybreak on pass 1), all findings fixed with tests. Release review (Codex Daybreak gpt-6-sol, v0.14.0..5885562): 2 High + 2 Medium, all Codex-only. Reproduced and fixed in #162 (3975038): links inside steering folders (High), an unlistable user-level folder pinned as empty (Medium), plus a refused-stat gap from #162's Codex confirm pass. Not reproduced: `$CLAUDE_CONFIG_DIR` as a variable (already expanded; test added). The `$HOME`-in-another-statement false positive (Medium) was fixed by a per-statement rule, then dropped: an independent Opus review got 7 High writes to `~/.claude` through it (`read H <<< ~` / `printf -v H` with `cp --parents`, `rsync -R`, `pax`, `git --work-tree`); all 7 are must-deny tests and the false positive stays a README limit. #157 is docs only |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.15.0 | PASS | Changed mods above their v0.14.0 version: config-guard 0.13.1→0.14.1, config-pin 0.1.0→0.2.1. No other mod changed in range (`git diff --stat v0.14.0..3975038`). Each version matches its CHANGELOG line; the 0.15.0 heading lists all 14 mods |
| C7 | `shell.ts`, `secrets.ts`, `decisionlog.ts`, `inject.ts` and `pii.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1). No shared copy changed in range; `.catch`/tool coverage: re-check in the C5 release review |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.15.0; "What's new in 0.15.0"; "Residual risk after the Dec 18 review" user-level bullet rewritten with #160's limits and how the user edits their own skills, agents, rules and CLAUDE.md; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 |
| C10 | Merge to `main`, tag `v0.15.0`, GitHub release | OPEN | Owner approved 2026-12-18 releasing v0.15.0 after #160 merges (merged as 5885562) |

## Decisions

- D1 Release as a minor (v0.15.0): config-guard denies more, and config-pin pins more files (every pinned project names
  the user-level files as new once after upgrading).
- D2 config-pin is still not added to `examples/managed-settings.json` (unchanged from v0.14.0).

## Still open

- #160's pass-3 rule (home named in any form plus a `.claude` steering name) had no Codex confirm pass of its own; the
  release review covered it.
- The user-level link walk stops at 4 levels and 64 listings and skips a folder it cannot list (documented).
- The tf-lint workflow-agent rule's last bypass pass still found Highs; it warns only.
- The README's "Residual risk after the Dec 18 review", "after the Dec 17 review", "after the Dec 16 audit" and the
  earlier audit sections list what a text guard cannot close.
