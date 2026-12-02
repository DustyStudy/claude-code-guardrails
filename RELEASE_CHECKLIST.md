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
- D5 (2026-12-01) Owner: "Lets fix what you recommend" on the left-open supply-chain items. Deny:
  `npm audit fix --force`; `--latest` updates (`pnpm update --latest`/`-L`, `yarn upgrade --latest`,
  `bun update --latest`); `pip download`/`pip wheel` of a named package without hashes;
  `hatch/pdm/pipenv/pixi/poetry run pip install` (via the parser's runner list). Keep allowed and document:
  plain `npm update`, `pnpm update`, `yarn upgrade`, `bun update`, `poetry update`, `composer update`,
  `uv sync --upgrade` (stay inside declared ranges; the change shows in the lockfile diff), `cargo add`
  (cargo not a covered tool), `gem update`, `pipx upgrade-all`.
- D6 (2026-12-01) Owner: "do what you recommend... highest security... but don't slow down our work".
  Deny (round 2): lockfile-off or requirement settings written to `.npmrc`/`pip.conf` by Write/Edit;
  setting `NPM_CONFIG_USERCONFIG`/`GLOBALCONFIG`, `--userconfig`, `PIP_CONFIG_FILE`, `npm_config_force`;
  grouped `-L` flags. Keep the three glued-value relaxations (`-e.`, `-v1.2.3`, `-pfoo@1.2.3`) with
  must-deny tests for VCS/URL/range forms. Leave and document: conda `env create -f` / `--file`
  (normal setup from a reviewed file), names built at run time, `runpy`.

## Integration log

| Commit | Change | Tests |
|---|---|---|
| 0a3f3ce | Baseline (`origin/main`) | Main CI green |
| a2ae51b, 4e541f3 | Merge #91 (harden-runner 2.23.0), #92 (claude-code 2.1.328) | Windows, 2.1.328: 1,350 / 176 / 2,256 / 786 / 918 pass, 0 fail (same as 0.10.1); tf-lint 790 + 2 new G1 tests failing |
| 1d97950 | tf-lint 0.10.1 (G1), CHANGELOG Unreleased | tf-lint 792 pass, 0 fail |

## Security review log

- Codex (gpt-6.2-astra, read-only) on secret-allow-guard + tf-lint at 4e541f3:
  - G1 tf-lint: `|& tee` and `sudo -E -u root tee` not read as file writes, so a key written that way
    passed. CONFIRMED on the engine (2 must-deny tests failed at 4e541f3), fixed in 1d97950 (tf-lint 0.10.1).
  - MultiEdit skips tf-lint's secret check: NOT A BYPASS. Claude Code 2.1.328 has no MultiEdit tool
    (`sdk-tools.d.ts` lists FileEdit, FileWrite, NotebookEdit only).
  - secret-allow-guard warns, does not deny: matches its README contract. Not a defect.
  - PLAUSIBLE, not confirmed: tf-lint JSON lint is quadratic in nesting depth; the deep-JSON fixture passes.
- Opus reviewer, build/release surface at 4e541f3: no defects. Action SHAs match tags (harden-runner
  aebdcf61 = v2.23.0); lockfile hosts all registry.npmjs.org with sha512; claude-code postinstall makes
  no network calls; `test-all.mjs` exits 1 on an inverted test and on a missing test file. Note taken:
  CHANGELOG Unreleased was empty (fixed in 1d97950).
- Opus reviewer, terraform-guard + supply-chain-guard at 4e541f3: no engine run (the machine's own guards
  blocked its shell writes of test text). Code-traced PLAUSIBLE findings handed to two implementers:
  - terraform-guard/parser: destroy fed by `-RedirectStandardInput`, `> >(...)` or `coproc`; split
    `TF_CLI_ARGS` names; runners not followed (`uv run`, `poetry run`, `conda run`, `gsudo`, `ssh`, ...);
    `-EncodedCommand`; inline interpreter code.
  - supply-chain-guard: `python -m pip.__main__`; glued `-wVALUE` in uv/uvx; `package-lock=false` via
    `.npmrc` or a split env name; `PIP_REQUIREMENT`/`PIP_EDITABLE`; missed verbs (pipx runpip/reinstall,
    composer r/create-project, conda env create/update, `--file`, gem `-v` ranges).
  - Owner decision, not changed: updates with no package named (`npm update`, `uv sync --upgrade`,
    `poetry update`, `composer update`, `npm audit fix --force`), `pip download`/`wheel`, `cargo add`,
    `hatch/pdm/pipenv/pixi run pip install`.

## Resume here

Waiting on: two implementer worktrees (terraform-guard + shell.ts; supply-chain-guard). Then merge both
into `release/v0.10.2`, reconcile supply-chain-guard to 0.5.4, CHANGELOG/README, independent review of
`0a3f3ce..HEAD`, fresh-clone `npm test`, draft PR, CI.
