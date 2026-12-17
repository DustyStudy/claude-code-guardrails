# Release checklist: v0.13.0

Release branch: `release-v0.13.0` (from `origin/main` f99706a, the squash merge of PR #141; the name
`release/v0.13.0` was held by a stale local branch), worktree
`C:\repos\claude-code-guardrails\.claude\worktrees\release-v0130-5b2543`. The v0.12.0 checklist is in git history
(`git show v0.12.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | 666442e, Node 24.22.1, Claude Code 2.1.341: 12 mods, 22,422 pass, 0 fail, copies match (second full run; the first had one supply-chain-guard 60 KB timing test at 1,029 ms vs 1 s while other sessions ran tests on the machine; same test green on main CI at f99706a) |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #143 at cb22fe7: Mod tests pass (Claude Code 2.1.341) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #143 at cb22fe7: all pass |
| C4 | Claude Code dev dependency 2.1.341 (#140) passes on Linux CI | PASS | PR #140: Mod tests and all scans pass; merged as 86ec624; main CI green at 1ab7260 |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | Dec 16 audit: five lanes (parser, secrets, cloud, exec, integrity), up to five passes each: Opus bypass hunts with reproduced bypasses, an Opus reviewer that did not write the fix, one Codex Daybreak (gpt-6-sol) review per pass; PRs #118-#139, #141. Release review 2026-12-17: Codex Daybreak (gpt-6-sol) on `v0.12.0..f99706a`, 2 findings. Real (Medium, Codex-only): a decision-log `reason` quoting a denied `gh api ...?token=` URL kept the value; fixed in this PR in the shared `decisionlog.ts` (11 mods, patch bumps) with a test in each mod. Overruled (Low): done-check lets a turn end when its Stop handler throws; a nudge must not trap a turn; documented in the README |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.13.0 | PASS | Every mod above its v0.12.0 version: aws 0.10.0→0.20.1, secret-allow 0.8.0→0.11.1, secret-read 0.8.0→0.18.1, supply-chain 0.7.0→0.16.1, terraform 0.8.0→0.17.1, tf-lint 0.12.0→0.17.1; new: commit-secret 0.10.1, config 0.12.0, destructive 0.9.1, done-check 0.10.1, egress 0.11.1, prompt-secret 0.3.1 (the .1 patches are the release-review fix). Every CHANGELOG line added by a commit in v0.12.0..f99706a is present (scripted check) |
| C7 | `shell.ts`, `secrets.ts` and `decisionlog.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1); Codex release review found no fail-open guard `.catch` (done-check, a Stop nudge, fails open by design) |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.13.0; "What's new in 0.13.0"; "Residual risk after the Dec 16 audit"; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 |
| C10 | Merge to `main`, tag `v0.13.0`, GitHub release | PASS | Owner asked 2026-12-16 ("once this is finished, release and tag") and approved the merge 2026-12-17. PR #143 squash-merged as bc64bd86a361; annotated tag `v0.13.0` (f132f65b1052) on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.13.0) published 2026-12-17, immutable |

## Decisions

- D1 Release as a minor (v0.13.0): six new mods, and every guard denies more.
- D2 Time-limited tests run in their own pass, one mod at a time (#142); limits unchanged.

## Still open

The README's "Residual risk after the Dec 16 audit", "Limits noted in the Dec 16 audit (cloud mods)", "Limits noted
in the Dec 11 audit" and "Still open after the Dec 8 audit" list what a text guard cannot close.

v0.13.0 was released on 2026-12-17 (tag `v0.13.0` at bc64bd86a361). Nothing is left to do; the next release starts a new checklist.
