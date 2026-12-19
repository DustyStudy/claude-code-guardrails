# Release checklist: v0.15.0

Release branch: `release-v0.15.0` (from `origin/main` 5885562, the squash merge of PR #160, then `origin/main` 3975038 merged in to take PR #162), worktree
`C:\repos\claude-code-guardrails\.claude\worktrees\agent-aff521f2115e66244`. The v0.14.0 checklist is in git history
(`git show v0.14.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | ba17d61 (origin/main 3975038 plus the release edits), Node 24.22.1, Claude Code 2.1.341: 14 mods, 24,581 tests (config-guard 1,719, config-pin 46, the rest as at 42ae0de). The full parallel run on a loaded machine failed in config-guard, commit-secret-guard and secret-read-guard; each rerun alone with the pinned engine: config-guard 1,719/0 fail, commit-secret-guard 591/0 fail, secret-read-guard 4,505 pass and 1 fail, the `cat big/*a*a*...` speed test at 2.8 s against 2 s, the same test closed as machine load in v0.14.0's C1 (272 ms quiet); secret-read-guard is unchanged since v0.14.0. A rerun with the global Claude Code 2.1.330 fails the decision-log tests (`fs.remove` is not an event): use the pinned engine (`npx claude`) |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #161 at ba17d61: Mod tests pass |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #161 at ba17d61: Gitleaks, Checkov, Trivy, zizmor and CodeQL all pass |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | Unchanged since v0.13.0 (`package.json`); main CI green on #157 and #160 before merge (required check) |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | #160: three bypass passes (Opus each pass, Codex Daybreak on pass 1), all findings fixed with tests. Release review (Codex Daybreak gpt-6-sol, v0.14.0..5885562): 2 High + 2 Medium, all Codex-only. Reproduced and fixed in #162 (3975038): links inside steering folders (High), an unlistable user-level folder pinned as empty (Medium), plus a refused-stat gap from #162's Codex confirm pass. Not reproduced: `$CLAUDE_CONFIG_DIR` as a variable (already expanded; test added). The `$HOME`-in-another-statement false positive (Medium) was fixed by a per-statement rule, then dropped: an independent Opus review got 7 High writes to `~/.claude` through it (`read H <<< ~` / `printf -v H` with `cp --parents`, `rsync -R`, `pax`, `git --work-tree`); all 7 are must-deny tests and the false positive stays a README limit. #157 is docs only |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.15.0 | PASS | Changed mods above their v0.14.0 version: config-guard 0.13.1→0.14.1, config-pin 0.1.0→0.2.1. No other mod changed in range (`git diff --stat v0.14.0..3975038`). Each version matches its CHANGELOG line; the 0.15.0 heading lists all 14 mods |
| C7 | `shell.ts`, `secrets.ts`, `decisionlog.ts`, `inject.ts` and `pii.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1). No shared copy changed in range; `.catch`/tool coverage: re-check in the C5 release review |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.15.0; "What's new in 0.15.0"; "Residual risk after the Dec 18 review" user-level bullet rewritten with #160's limits and how the user edits their own skills, agents, rules and CLAUDE.md; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 |
| C10 | Merge to `main`, tag `v0.15.0`, GitHub release | PASS | Owner approved 2026-12-18 releasing v0.15.0 after the ~/.claude PR merges (#160 as 5885562; its review fixes #162 as 3975038). PR #161 squash-merged as 86aba29cd57b; annotated tag `v0.15.0` (d3c6307987c5) on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.15.0) published 2026-12-18, immutable |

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
