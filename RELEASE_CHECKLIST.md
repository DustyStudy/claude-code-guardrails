# Release checklist: v0.10.2

Release branch: `release/v0.10.2` (from `origin/main` 0a3f3ce), worktree `C:\repos\ccg-v0102`. Draft PR: _pending_
Goal: take the open Dependabot updates (#91 harden-runner 2.23.0, #92 Claude Code 2.1.328), review the
mods and build surface that had the least review in 0.10.x, and fix every confirmed in-scope bypass or
defect. The v0.10.1 checklist is in git history (`git show v0.10.1:RELEASE_CHECKLIST.md`).

Status: `PASS` (evidence linked), `OPEN`, `BLOCKED` (needs owner input), `N/A`.

## Baseline (2026-12-01)

- `origin/main` 0a3f3ce: CI, Security Scan and CodeQL green; 0 open code-scanning, Dependabot or
  secret-scanning alerts. v0.10.1 is the latest release.
- Open PRs: #91, #92 (Dependabot), both green. No open issues.

## Criteria

| # | Criterion (pass/fail check) | Status | Evidence / blocker |
|---|---|---|---|
| C1 | `npm ci && npm test` passes on Windows from a fresh clone of the release candidate | OPEN | |
| C2 | CI "Mod tests" (Linux) passes on the release PR | OPEN | |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor (and CodeQL) | OPEN | |
| C4 | Dependency updates reviewed: claude-code 2.1.328 from registry.npmjs.org with lockfile integrity; harden-runner SHA = v2.23.0 tag; no new egress host needed | OPEN | |
| C5 | No existing deny relaxed vs 0a3f3ce; any new harmless denies listed in CHANGELOG/README | OPEN | |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.10.2 | OPEN | |
| C7 | `shell.ts` copies byte-identical; fail-closed `.catch` and 4-tool coverage intact | OPEN | |
| C8 | Hostile review of secret-allow-guard, tf-lint (Codex), terraform-guard, supply-chain-guard (Opus); confirmed findings fixed with must-deny tests or accepted by owner | OPEN | |
| C9 | Build/release surface review: workflow permissions and pins, manifests, managed-settings example, test runner cannot report a false pass | OPEN | |
| C10 | README updated (pinned Claude Code version, Still open, test results) | OPEN | |
| C11 | Merge to `main`, tag `v0.10.2`, GitHub release | BLOCKED | Needs owner approval (merge to default branch and publishing a release) |

## Decisions

- D1 Release as a patch (v0.10.2): dependency updates and bypass fixes only.
- D2 Release work runs in worktree `C:\repos\ccg-v0102`. `C:\repos\claude-code-guardrails-live` is the
  checkout the running session loads its mods from; it was only fast-forwarded to `origin/main`.
- D3 Dependabot branches are merged into the release branch rather than merged to `main` one by one, so
  the release PR carries one integrated, tested candidate; #91 and #92 close when it merges.
- D4 Fable is not used (owner's global rule); hostile reviews go to Codex (gpt-6.2-astra, read-only) and
  Opus reviewers.

## Integration log

| Commit | Change | Tests |
|---|---|---|
| 0a3f3ce | Baseline (`origin/main`) | Main CI green |
| a2ae51b, 4e541f3 | Merge #91 (harden-runner 2.23.0), #92 (claude-code 2.1.328) | running |

## Security review log

_pending_

## Resume here

Waiting on: full test run at 4e541f3, Codex review (secret-allow-guard, tf-lint), Opus reviews
(build surface; terraform-guard + supply-chain-guard).
