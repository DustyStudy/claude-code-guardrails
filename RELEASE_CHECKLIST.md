# Release checklist: v0.12.0

Release branch: `release/v0.12.0` (from `origin/main` bd1985a, the squash merge of PR #103), worktree
`C:\repos\_wt\ccg-v0120`. The v0.11.0 checklist is in git history (`git show v0.11.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | bd1985a + release edits, Node 24.22.1, Claude Code 2.1.335: 2,734 / 572 / 3,930 / 2,821 / 2,636 / 1,630 = 14,323 pass, 0 fail, copies match |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #104: pass (Claude Code 2.1.335) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #104: all pass |
| C4 | Claude Code dev dependency 2.1.335 (#101) passes on Linux CI | PASS | PR #103 at 4932982: Mod tests pass on 2.1.335 |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | Dec 11 audit: per-area Opus hunters with reproduced bypasses, Opus verifiers, per-mod fixers; Codex (gpt-6.2-astra) review per round, round 1: 6 findings, round 2: 9 findings, all fixed with tests (PRs #102, #103). Later commits on #103 (parser speed fix e659b10, aws-guard escaping cc628ef): Codex release review 2026-12-12, no verdict change found. Timing-test retries (4932982): owner-approved test change, no guard code |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.12.0 | PASS | aws 0.10.0, secret-allow 0.8.0, secret-read 0.8.0, supply-chain 0.7.0, terraform 0.8.0, tf-lint 0.12.0 (minor each: every guard denies more) |
| C7 | `shell.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check; `mcp__workspace__bash` added to every command guard (#103) |
| C8 | README updated (install pins, known limits, test results) | PASS | Pins v0.12.0; "Limits noted in the Dec 11 audit" (both rounds); test results for this candidate (C1 run, 14,323 tests) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset 29060131 `protect-release-tags` and immutable releases, unchanged since v0.11.0 |
| C10 | Merge to `main`, tag `v0.12.0`, GitHub release | PASS | Owner asked 2026-12-12 ("cut a v0.12.0 release"). PR #104 squash-merged as cc211af976db; tag `v0.12.0` on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.12.0) published 2026-12-12, immutable |

## Decisions

- D1 Release as a minor (v0.12.0): every guard denies more, and command guards check a fifth shell tool.
- D2 The 64 KB timing tests in terraform-guard and supply-chain-guard judge the fastest of up to 3 tries (owner
  approved 2026-12-12): a mod's test files run side by side and compete for CPU on CI. The 1 s limit is unchanged.

## Still open

The README's "Limits noted in the Dec 11 audit" and "Still open after the Dec 8 audit" list what a text guard
cannot close. A third audit round would likely still find respellings: round 2 found as many as round 1.

v0.12.0 was released on 2026-12-12 (tag `v0.12.0` at cc211af976db). Nothing is left to do; the next release starts a new checklist.
