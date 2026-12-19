# Release checklist: v0.16.0

Release branch: `release-v0.16.0` (from `origin/main` 3e13392, the squash merge of PR #168), worktree
`C:\repos\claude-code-guardrails\.claude\worktrees\agent-a889a26c2e4dd8f1b`. The v0.15.0 checklist is in git history
(`git show v0.15.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | origin/main 3e13392 plus the release edits (CHANGELOG.md, README.md and this file only), Node 24.22.1, Claude Code 2.1.341 (pinned, run by `npm test`): 14 mods, 24,961 tests, 0 fail, copies match; run twice in full on a quiet machine (about 13% CPU), same result, no speed-test failure. Per mod (all/timed): aws 3,248/3, commit-secret 591/2, config 1,719/16, config-pin 46/2, destructive 2,722/11, done-check 193/2, egress 967/11, injection 212/14, prompt-secret 94/1, secret-allow 652/46, secret-read 4,836/154, supply-chain 4,526/20, terraform 3,258/30, tf-lint 1,897/52. Up from v0.15.0 (24,581) by secret-read-guard (+330, #167/#168) and terraform-guard (+50, #166) |
| C2 | CI "Mod tests" (Linux) passes on the release PR | OPEN | Waits on this PR's CI |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | OPEN | Waits on this PR's CI |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | `package.json` and `package-lock.json` unchanged since v0.15.0 (`git diff --stat v0.15.0 3e13392` lists neither); main CI green on #163, #166, #167 and #168 before merge (required check) |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | OPEN | Per-PR reviews (from the PR bodies, not re-checked): #167 one independent Opus bypass pass (26 bypasses and 4 over-denies, all fixed as tests) and one Codex Daybreak pass (3 findings fixed, 1 not reproduced and kept as a test); #168 is the follow-up of #167's review, each new shape a must-deny test. #166 had no Codex review (Codex needed re-authentication); its independent review is UNVERIFIED. No release review of v0.15.0..3e13392 yet. #163 is docs only |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.16.0 | PASS | Mods whose shipped files changed in v0.15.0..3e13392, each above its v0.15.0 version: aws 0.21.0→0.22.0, commit-secret 0.11.0→0.12.0, config 0.14.1→0.15.0, destructive 0.11.0→0.12.0, done-check 0.11.0→0.12.0, egress 0.13.1→0.14.0, secret-read 0.20.0→0.22.1, supply-chain 0.18.1→0.19.0, terraform 0.18.0→0.19.0. Unchanged (no shipped file changed): config-pin 0.2.1, injection-guard 0.2.0, prompt-secret 0.4.0, secret-allow 0.12.0, tf-lint 0.18.0. Each version matches its CHANGELOG line; the 0.16.0 heading lists all 14 mods |
| C7 | `shell.ts`, `secrets.ts`, `decisionlog.ts`, `inject.ts` and `pii.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1); `shell.ts` changed in all nine copies in #166. `.catch`/tool coverage: no hook list changed shape in range; re-check in the C5 release review |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.16.0 (managed-settings `ref` and `/plugin marketplace add`); "What's new in 0.16.0"; #166's limit under Known limits and the #167/#168 bullet in "Residual risk after the Dec 18 review"; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 (not re-checked for this release) |
| C10 | Merge to `main`, tag `v0.16.0`, GitHub release | OPEN | Owner approved 2026-12-19 releasing v0.16.0 |

## Decisions

- D1 Release as a minor (v0.16.0): nine mods deny more through the shared parser, and secret-read-guard denies more
  inline-code shapes.
- D2 config-pin is still not added to `examples/managed-settings.json` (unchanged from v0.14.0).

## Still open

- No release review (Codex Daybreak or an independent bypass pass) of v0.15.0..3e13392; #166 had no Codex review.
- Over-denies from this range (prose starting like a denied command on a line where a child shell runs a variable;
  inline code handed a risky word) are documented in the README, not fixed.
- The user-level link walk stops at 4 levels and 64 listings and skips a folder it cannot list (documented).
- The tf-lint workflow-agent rule's last bypass pass still found Highs; it warns only.
- The README's "Residual risk after the Dec 18 review", "after the Dec 17 review", "after the Dec 16 audit" and the
  earlier audit sections list what a text guard cannot close.
