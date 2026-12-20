# Release checklist: v0.16.0

Release branch: `release-v0.16.0` (from `origin/main` 3e13392, the squash merge of PR #168, then `origin/main` 228b16a merged in to take PR #170), worktree
`C:\repos\claude-code-guardrails\.claude\worktrees\agent-a889a26c2e4dd8f1b`. The v0.15.0 checklist is in git history
(`git show v0.15.0:RELEASE_CHECKLIST.md`).

Released 2026-12-19: `v0.16.0` on af17221.

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | origin/main 228b16a (#170) merged into the release branch plus the release edits (CHANGELOG.md, README.md and this file only), Node 24.22.1, Claude Code 2.1.341 (pinned, run by `npm test`): 14 mods, 24,969 tests, 0 fail, copies match; no speed-test failure. Before #170, 3e13392 plus the release edits ran twice in full with 24,961 tests, 0 fail. Per mod (all/timed): aws 3,248/3, commit-secret 591/2, config 1,719/16, config-pin 46/2, destructive 2,722/11, done-check 193/2, egress 967/11, injection 212/14, prompt-secret 94/1, secret-allow 652/46, secret-read 4,844/162, supply-chain 4,526/20, terraform 3,258/30, tf-lint 1,897/52. Up from v0.15.0 (24,581) by secret-read-guard (+338, #167/#168/#170) and terraform-guard (+50, #166) |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | PR #169 at dafc2d5: Mod tests pass (all 9 checks pass) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | PR #169 at dafc2d5: Gitleaks, Checkov, Trivy, zizmor and CodeQL pass (all 9 checks pass) |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | `package.json` and `package-lock.json` unchanged since v0.15.0 (`git diff --stat v0.15.0 228b16a` lists neither); main CI green on #163, #166, #167, #168 and #170 before merge (required check) |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | Release review 2026-12-19: Codex Daybreak (gpt-6-sol) on 86aba29..3e13392, no regressions and no in-scope bypasses; 1 Medium, a quadratic Lua long-bracket regex in secret-read-guard that could approach the hook timeout, fixed in #170 (228b16a, secret-read-guard 0.22.2) with speed tests. Per-PR: an independent Opus review of each of #167 and #168 found regressions and over-denies, fixed before merge with tests (#167 also had a Codex Daybreak pass). #166 had no Codex review of its own (Codex needed re-authentication); the release review covers it. #163 is docs only |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.16.0 | PASS | Mods whose shipped files changed in v0.15.0..228b16a, each above its v0.15.0 version: aws 0.21.0→0.22.0, commit-secret 0.11.0→0.12.0, config 0.14.1→0.15.0, destructive 0.11.0→0.12.0, done-check 0.11.0→0.12.0, egress 0.13.1→0.14.0, secret-read 0.20.0→0.22.2, supply-chain 0.18.1→0.19.0, terraform 0.18.0→0.19.0. Unchanged (no shipped file changed): config-pin 0.2.1, injection-guard 0.2.0, prompt-secret 0.4.0, secret-allow 0.12.0, tf-lint 0.18.0. Each version matches its CHANGELOG line; the 0.16.0 heading lists all 14 mods |
| C7 | `shell.ts`, `secrets.ts`, `decisionlog.ts`, `inject.ts` and `pii.ts` copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1); `shell.ts` changed in all nine copies in #166. `.catch`/tool coverage: no hook list changed shape in range; re-check in the C5 release review |
| C8 | README updated (install pins, what's new, known limits, test results) | PASS | Pins v0.16.0 (managed-settings `ref` and `/plugin marketplace add`); "What's new in 0.16.0"; #166's limit under Known limits and the #167/#168 bullet in "Residual risk after the Dec 18 review"; test results for this candidate (C1) |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 (not re-checked for this release) |
| C10 | Merge to `main`, tag `v0.16.0`, GitHub release | PASS | Owner approved 2026-12-19 releasing v0.16.0. PR #169 squash-merged as af17221b1875; annotated tag `v0.16.0` (7db1e47) on that commit; [GitHub release](https://github.com/DustyStudy/claude-code-guardrails/releases/tag/v0.16.0) published 2026-12-19, immutable |

### Changes for the next release

The criteria above are v0.16.0's. From the next release on:

- **C7** also covers `policy.ts` and `settings-secrets.ts`, now shared files (`node scripts/sync-shared.mjs`).
- **C8** covers the README and the pages under `docs/` (rules, admin, integrations, known limits, development), with every
  relative link and anchor resolving.
- **C10** Merge to `main`, then push the annotated tag `vX.Y.Z`. The Release workflow (`.github/workflows/release.yml`) builds
  the archive, SBOM and `SHA256SUMS` and creates a **draft** release. Check the draft (assets, the attestation summary on the
  run page), paste the CHANGELOG section into its notes, then publish the draft. Do not create the release by hand first: a
  published release is immutable, and the workflow fails on one.
- **C11** (new) `gh attestation verify` passes on the downloaded archive with `--signer-workflow` and `--source-ref
  refs/tags/vX.Y.Z` (command in [docs/development.md](docs/development.md#versions-and-releases)).

## Decisions

- D1 Release as a minor (v0.16.0): nine mods deny more through the shared parser, and secret-read-guard denies more
  inline-code shapes.
- D2 config-pin is still not added to `examples/managed-settings.json` (unchanged from v0.14.0).

## Still open

- #166 had no Codex review of its own and #170 no separate review pass; the release review covered #166 and found the
  issue #170 fixes.
- Over-denies from this range (prose starting like a denied command on a line where a child shell runs a variable;
  inline code handed a risky word) are documented in the README, not fixed.
- The user-level link walk stops at 4 levels and 64 listings and skips a folder it cannot list (documented).
- The tf-lint workflow-agent rule's last bypass pass still found Highs; it warns only.
- The README's "Residual risk after the Dec 18 review", "after the Dec 17 review", "after the Dec 16 audit" and the
  earlier audit sections list what a text guard cannot close.
