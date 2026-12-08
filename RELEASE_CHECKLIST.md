# Release checklist: v0.11.0

Release branch: `release/v0.11.0` (from `origin/main` 5787f73, the squash merge of PR #97), worktree
`C:\repos\_wt\ccg-v0110`. The v0.10.2 checklist is in git history (`git show v0.10.2:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | b2c3bef (5787f73 + #95 + release edits), Node 24.22.1, Claude Code 2.1.332: 1,797 / 304 / 2,952 / 1,921 / 1,708 / 1,192 = 9,874 pass, 0 fail, copies match |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #98 at 2d64f07: pass (Claude Code 2.1.332) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #98 at 2d64f07: all pass |
| C4 | Claude Code dev dependency 2.1.332 (#95) passes on Linux CI | PASS | #95 failed Mod tests until PR #97 shortened test names; it then passed every check and merged as 021b3d3, merged into this branch |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | Opus hostile review per fix group; Codex review + confirm pass (12 findings, all fixed); final Opus review (1 regression + 2 older gaps fixed in c57ec59) |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.11.0 | PASS | aws 0.9.0, secret-allow 0.7.0, secret-read 0.7.0, supply-chain 0.6.0, terraform 0.7.0, tf-lint 0.11.0 |
| C7 | `shell.ts` copies byte-identical; fail-closed `.catch` and 4-tool coverage intact | PASS | `npm test` copy check |
| C8 | README updated (install pins, Still open, test results) | PASS | Pins v0.11.0; Still open rewritten; test results for the audit branch |
| C9 | `v*` tags protected and releases immutable | PASS | Owner approved 2026-12-08. Ruleset 29060131 `protect-release-tags` (deletion, update, non-fast-forward on `refs/tags/v*`); immutable releases enabled (`GET /immutable-releases`: enabled) |
| C10 | Merge to `main`, tag `v0.11.0`, GitHub release | PASS | Owner approved 2026-12-08 ("merge and tag it"). PR #98 squash-merged as 0fe7bbdbd205; tag `v0.11.0` on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.11.0) published 2026-12-08, immutable |

## Decisions

- D1 Release as a minor (v0.11.0): every guard denies more.
- D2 The Claude Code pin moves to 2.1.332 (C4). Long commands in test names are cut to 200 characters, which
  shrank the test report from 4 MB to 0.8 MB and fixed the Linux "ended without a report" failures.
- D3 Codex budget for this work is used; the final review was Opus.

## Still open

The README's "Still open after the Dec 8 audit" lists what a text guard cannot close. Four CodeQL review threads
on PR #97 (code fixed in 41abd85) are left for the owner to resolve.

v0.11.0 was released on 2026-12-08 (tag `v0.11.0` at 0fe7bbdbd205). Nothing is left to do; the next release starts a new checklist.
