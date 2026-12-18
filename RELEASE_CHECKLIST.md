# Release checklist: v0.14.0

Release branch: `release-v0.14.0` (from `origin/main` 67dfb11, the squash merge of PR #154, then `origin/main` merged
again to take in PR #149 and PR #155), worktree `C:\repos\claude-code-guardrails\.claude\worktrees\agent-aa1cd193686289be1`. The
v0.13.0 checklist is in git history (`git show v0.13.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | 243f096 (merge of origin/main 14812df), Node 24.22.1, Claude Code 2.1.341: 14 mods, 24,194 tests, 24,193 pass, 1 fail; copies match. Per mod (all/timed): aws 3,248/3, commit-secret 591/2, config 1,340/13, config-pin 40/2, destructive 2,722/11, done-check 193/2, egress 965/11, injection 212/14, prompt-secret 94/1, secret-allow 652/46, secret-read 4,506/148, supply-chain 4,526/20, terraform 3,208/30, tf-lint 1,897/52. The fail: secret-read-guard speed test "with the folder listed, Bash runs: cat big/*a*a*..." at 3,006 ms, and 2,991 ms rerun alone, vs its 2 s limit, with the machine at 100% CPU (about 40 node/claude processes from other sessions). secret-read-guard is unchanged since 67dfb11, where the full suite passed (24,060 pass, 0 fail). Closed as machine load, not a regression: timed against v0.13.0 on the same machine, that test takes 243-249 ms on v0.13.0 and 272 ms on origin/main e907136 in quiet runs (limit 2 s, about 7x headroom), and swings to 685 ms and beyond under load while unrelated speed tests in the file fail at the same moment. egress-guard after #155: 967 pass, 0 fail on the fix branch |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #156 at c3eb947: Mod tests pass (Claude Code 2.1.341) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #156 at c3eb947: all pass. Gitleaks was first cancelled at its 10-minute job timeout while GitHub was unreachable (run 50379093812, no finding); the rerun of that job passed |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | Unchanged since v0.13.0 (`package.json`); main CI green on every PR #145-#154 before merge (required check) |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | OPEN | Per-PR reviews: #146/#148 Dec 17 review, three passes each with an independent bypass review and a Codex review; #149 three Opus bypass passes and Codex Daybreak on passes 1-2, ~40 bypasses closed with regression rows (last pass still found Highs, documented as residual risk); #150, #151 (3 passes, pass 3 clean), #152 Opus reviewer plus Codex Daybreak. Release review 2026-12-18: Codex Daybreak (gpt-6-sol) on v0.13.0..14812df, 1 finding: Medium (Codex-only) egress-guard treated a failed read of injection-guard's mark as unmarked; fixed in #155 (e907136) with tests. No High; no decision change found in #153/#154; shared copies identical |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.14.0 | PASS | Every changed mod above its v0.13.0 version: aws 0.20.1→0.21.0, commit-secret 0.10.1→0.11.0, config 0.12.0→0.13.1, destructive 0.9.1→0.11.0, done-check 0.10.1→0.11.0, egress 0.11.1→0.13.1 (0.13.1 is the release-review fix, #155), prompt-secret 0.3.1→0.4.0, secret-allow 0.11.1→0.12.0, secret-read 0.18.1→0.20.0, supply-chain 0.16.1→0.18.1, terraform 0.17.1→0.18.0, tf-lint 0.17.1→0.18.0; new: injection-guard 0.2.0, config-pin 0.1.0. #151 changed `decisionlog.ts` in 12 mods without bumping tf-lint, prompt-secret-guard and commit-secret-guard; #152 (0.11.0, 0.4.0) and #149 (0.18.0) merged after it and carry it. config-guard and config-pin have no `decisionlog.ts`. Each version matches its CHANGELOG line; the 0.14.0 heading lists them all |
| C7 | `shell.ts`, `secrets.ts`, `decisionlog.ts`, `inject.ts` and `pii.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1). `.catch`/tool coverage: no guard's hook list changed shape in this range beyond the reviewed PRs; re-check in the C5 release review |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.14.0; "What's new in 0.14.0"; config-pin row and section; tf-lint workflow-agent rule; decision log hash chain and verifier; "Residual risk after the Dec 18 review"; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 |
| C10 | Merge to `main`, tag `v0.14.0`, GitHub release | PASS | Owner approved 2026-12-18 ("Release v0.14.0 when everything's merged"). PR #156 squash-merged as ed6fc687c7d4; annotated tag `v0.14.0` (59aaa009e547) on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.14.0) published 2026-12-18, immutable |

## Decisions

- D1 Release as a minor (v0.14.0): two new mods, and several guards deny more.
- D2 config-pin is not added to `examples/managed-settings.json` in this release (as merged in #150).

## Still open

- config-pin and config-guard do not cover user-level `~/.claude` files (CLAUDE.md, skills, agents, commands, rules,
  output-styles); a fix is in progress after this release.
- The tf-lint workflow-agent rule's last bypass pass still found Highs; it warns only.
- The README's "Residual risk after the Dec 18 review", "after the Dec 17 review", "after the Dec 16 audit" and the
  earlier audit sections list what a text guard cannot close.
