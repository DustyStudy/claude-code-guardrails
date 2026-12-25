# Release checklist: v0.17.0

Release branch: `release-v0.17.0`, from `origin/main` 0f4194e (the squash merge of PR #176). The v0.16.0 checklist is in git history
(`git show v0.16.0:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows on the release candidate | PASS | The code merged in #176, Node 24.22.1, Claude Code 2.1.341 (pinned): 16 mods, 54,578 tests, 0 fail; engine, adapters, console and red-team corpus pass. Per mod: docs/development.md. The release edits touch only documents and one check in `scripts/test-all.mjs`, and the suite passed again with them |
| C2 | CI "Mod tests" (Linux) passes on the release PR | PASS | Green on #179 (376e4e9) |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor, CodeQL | PASS | Green on #179 (376e4e9) |
| C4 | Claude Code dev dependency 2.1.341 passes on Linux CI | PASS | Main CI green on #175 and #176 |
| C5 | Hostile review of every change, confirmed findings fixed with must-deny tests | PASS | Whole-repository review on 2026-12-22, fixes in #176. Independent Claude Opus reviews compared verdicts with main in clean and tainted sessions until no High or Medium was open. One Codex Daybreak review of the merged branch found nothing; it covered the shared files, engine, adapters, console and release workflow, not every guard's rules. The last speed fix and the test runner were reviewed after the merge: no bypass, and one gap in the runner, closed in this PR |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.17.0 | PASS | approve 0.2.0, aws-guard 0.25.0, cloud-guard 0.2.0, commit-secret-guard 0.15.0, config-guard 0.19.0, config-pin 0.4.0, destructive-guard 0.15.0, done-check 0.15.0, egress-guard 0.17.0, injection-guard 0.5.0, prompt-secret-guard 0.7.0, secret-allow-guard 0.15.0, secret-read-guard 0.25.0, supply-chain-guard 0.22.0, terraform-guard 0.22.0, tf-lint 0.21.0 |
| C7 | Every `shared/` file's copies byte-identical; fail-closed `.catch` and 5-tool coverage intact | PASS | `npm test` copy check (C1); C5 for the hooks |
| C8 | README and `docs/` updated (install pins, what's new, known limits, test results), links resolve | PASS | Pins v0.17.0 in README.md and docs/admin.md; "What's new in 0.17.0"; docs/known-limits.md corrected in #176 |
| C9 | `v*` tags protected and releases immutable | PASS | Ruleset `protect-release-tags` and immutable releases, unchanged since v0.11.0 (not re-checked for this release) |
| C10 | Merge to `main`, push the annotated tag `v0.17.0`; the Release workflow drafts the release; check the draft, paste the CHANGELOG section, publish | PASS | Merged as f64bf10, tagged, and published on 2026-12-25 (UTC) from the draft the Release workflow built: archive, SBOM and SHA256SUMS. The archive holds the same bytes as the tag in every file |
| C11 | `gh attestation verify` passes on the downloaded archive with `--signer-workflow` and `--source-ref refs/tags/v0.17.0` | PASS | Provenance of the archive and the SBOM and the SBOM attestation all verify against `refs/tags/v0.17.0` |

## Decisions

- D1 Release as a minor (v0.17.0): new mods, and most guards deny more.
- D2 The CI job's limit is 90 minutes: the suite more than doubled, and a slow runner took 82 before each test file ran on its own (43 since).

## Still open

- Harmless commands that stay denied are listed per mod in docs/known-limits.md, with the form that works.
- The cloud Stop hook runs the whole suite with a 20-minute limit, which the suite now exceeds.
