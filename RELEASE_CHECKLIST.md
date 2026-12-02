# Release checklist: v0.10.2

Release branch: `release/v0.10.2` (from `origin/main` 0a3f3ce), worktree `C:\repos\ccg-v0102`. Draft PR: #94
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
| C1 | `npm ci && npm test` passes on Windows from a fresh clone of the release candidate | PASS | Fresh clone at eac9cf5, Node 24.22.1, Claude Code 2.1.328: 1,382 / 176 / 2,256 / 1,165 / 1,052 / 792 = 6,823 pass, 0 fail, copies match; T09/T10 339/211 ms; 3m55s |
| C2 | CI "Mod tests" (Linux) passes on the release PR | OPEN | PR #94: passed at 907daa5 and 6f1b682 (rerun; first run a one-off Linux load flake, see log); pending on final head |
| C3 | Required scans pass on the release PR: Gitleaks, Checkov, Trivy, zizmor (and CodeQL) | PASS | PR #94 at eac9cf5: Gitleaks, Checkov, Trivy, zizmor, CodeQL (actions, js-ts) pass |
| C4 | Dependency updates reviewed: claude-code 2.1.328 from registry.npmjs.org with lockfile integrity; harden-runner SHA = v2.23.0 tag; no new egress host needed | PASS | Opus build-surface review at 4e541f3 (see log); egress needs confirmed by C2 |
| C5 | No existing deny relaxed vs 0a3f3ce; any new harmless denies listed in CHANGELOG/README | PASS | Intended relaxations only, each hostile-reviewed: `pip install -e.`, `gem install x -v1.2.3`, `gem install evil:1.2.3` (exact readings). Codex: 1 deny-to-allow in 2,754 cases (907daa5 vs f68374f) = `gem install evil:1.2.3`; the Opus review of 0a3f3ce..HEAD found the `npx -p` relaxation, reverted in 030a392. Harmless new denies listed in CHANGELOG and README |
| C6 | `plugin.json` bump for each changed mod matches CHANGELOG; Unreleased becomes 0.10.2 | PASS | aws 0.8.4, secret-read 0.6.4, supply-chain 0.5.4, terraform 0.6.4, tf-lint 0.10.1, secret-allow 0.6.1 (unchanged); Unreleased becomes 0.10.2 at tag time (C11) |
| C7 | `shell.ts` copies byte-identical; fail-closed `.catch` and 4-tool coverage intact | PASS | `npm test` copy check at 4e828de; new supply-chain Write/Edit handler has the deny `.catch` |
| C8 | Hostile review of secret-allow-guard, tf-lint (Codex), terraform-guard, supply-chain-guard (Opus); confirmed findings fixed with must-deny tests or accepted by owner | PASS | Codex x3 (secret-allow + tf-lint; parser + terraform; rounds 3-4 + stdin), Opus x2 (terraform + supply-chain; supply-chain diff). Every confirmed finding fixed with a must-deny test seen failing first; residuals accepted by owner (D5-D7) |
| C9 | Build/release surface review: workflow permissions and pins, manifests, managed-settings example, test runner cannot report a false pass | PASS | Opus review at 4e541f3: no defects; test-all.mjs exits 1 on an inverted case and on a missing test file |
| C10 | README updated (pinned Claude Code version, Still open, test results) | PASS | README: 2.1.328 pin, limits, Still open, test results for eac9cf5 |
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
- D7 (2026-12-01) Owner: "Yes, fix them" on the cheap known gaps. Fix: any shell write to
  `.npmrc`/`npmrc`/`pip.conf`/`pip.ini`; an install next to a variable name built at run time; code fed to
  an interpreter on stdin (parser); `source <(...)` (parser); `composer --repository` with a non-local URL;
  pnpm/yarn option abbreviations; inline interpreter code that runs pip or npm installs. Stay open (need
  run-time values or would block normal work): file contents (`source file`, `f < file`, script files),
  program and arguments both filled in by the shell, conda `env create -f`/`--file`,
  `pip install -e .` with `-i`/`-f`.

## Integration log

| Commit | Change | Tests |
|---|---|---|
| 0a3f3ce | Baseline (`origin/main`) | Main CI green |
| a2ae51b, 4e541f3 | Merge #91 (harden-runner 2.23.0), #92 (claude-code 2.1.328) | Windows, 2.1.328: 1,350 / 176 / 2,256 / 786 / 918 pass, 0 fail (same as 0.10.1); tf-lint 790 + 2 new G1 tests failing |
| 1d97950 | tf-lint 0.10.1 (G1), CHANGELOG Unreleased | tf-lint 792 pass, 0 fail |
| 32decdd, 1bce146, 4b39e4d | Merge supply-chain-guard 0.5.4 (rounds 1, 2), terraform-guard 0.6.4 + parser | at 1bce146 all pass |
| d414290 | G2 perf hoist, G3 split base64 | terraform-guard 1,016 / 0 |
| 4e828de | Runner must-deny tests (D5) | Full: 1,366 / 176 / 2,256 / 974 / 1,016 / 792, 0 fail, copies match |
| 6f1b682 | Merge supply-chain round 3 (review findings) | CI Mod tests failed once on Linux ("the file did not load", supply-chain-guard, no report after 29.5 s); rerun on the same commit passed; local Windows 1,066 pass in 44 s. Recorded as a one-off flake |
| 4bc40a9, a630075, f68374f | Merge parser stdin (D7), supply-chain round 4 (D7), stdin install tests | Full: 1,382 / 176 / 2,256 / 1,152 / 1,048 / 792, 0 fail |
| eac9cf5 | G4-G6 (Codex review of f68374f) | 15 must-deny cases failed first; full 1,382 / 176 / 2,256 / 1,165 / 1,052 / 792, 0 fail. Release candidate |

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
  - Sent to the owner, settled by D5 and D6.
- Implementer results (each must-deny test written first and seen failing on the engine):
  - terraform-guard + parser (2fce63e): all 5 candidates CONFIRMED. Fixed: fed destroy (`>(`, `coproc`,
    `-RedirectStandardInput`), hidden/built `TF_CLI_ARGS` names, 13 runners as wrappers (aws-guard only
    missed `gsudo`), `-EncodedCommand` (closes aws-guard's documented gap), inline interpreter code.
    RESIDUAL: code fed to an interpreter on stdin. terraform-guard 926 pass / 44 fail before, 1,012 / 0 after.
  - supply-chain-guard round 1 (cdff8bd, 4f03be6): 16 candidates CONFIRMED and fixed, plus D5 items.
    RESIDUAL by design: conda `env create -f`/`--file`. Relaxed (correct readings): `pip install -e.`,
    `gem install x -v1.2.3`, `npx -pfoo@1.2.3 cmd`.
  - supply-chain-guard round 2 (892165a, D6): `.npmrc`/`pip.conf` writes 7/7 CONFIRMED, config overrides
    10 CONFIRMED, grouped `-L` CONFIRMED; 8 hostile forms of the relaxations already denied, kept as tests.
- Codex (gpt-6.2-astra, read-only) on `1d97950..2fce63e` (parser + terraform-guard): no deny-to-allow
  regression found (old parser already searched every word after a wrapper). Two findings, both fixed in
  d414290:
  - G2 perf: `setsDynamicName` rescanned the command per apply, 64 KB of distinct applies 22 ms -> 1,954 ms.
    Hoisted to once per command.
  - G3 bypass: a base64 `-EncodedCommand` value split by whitespace (PowerShell joins it). CONFIRMED on the
    engine (4 fails), fixed; terraform-guard 1,016 / 0.
  - Codex's own engine runs hit EPERM on temp fixtures; its regression check covered terraform-guard only.
- Opus hostile review of supply-chain-guard `0a3f3ce..HEAD` (relaxations, new denies): one real relaxation,
  `npx -pevil@1.2.3 evil2` (npm does not read a glued `-p`), CONFIRMED on the engine and reverted; 7 bypasses
  of the new denies CONFIRMED (value-only Edit, `sed -i`/`cp`, `::$DATA`, quoted keys, global `npmrc`, npm
  option prefixes, `force`, pip `download`/`wheel` sections) plus gem `name:req`: all fixed in 030a392.
- Owner D7 items fixed with must-deny tests seen failing: parser stdin code (6fec25e, 14 cases), supply-chain
  round 4 (0f40033, 56 cases). `source <(...)` was already denied (kept as tests).
- Codex (gpt-6.2-astra, read-only) on `907daa5..f68374f`: 1 deny-to-allow in 2,754 cases, the intended
  `gem install evil:1.2.3`. Engine fixtures hit EPERM, so its probes ran the hooks directly in Node.
  Three gaps, CONFIRMED on the engine (15 failing cases) and fixed in eac9cf5:
  - G4 a write method call onto a watched config file (`[IO.File]::WriteAllText('.npmrc', ...)`,
    `fs.writeFileSync`, `open('pip.conf', 'w')`).
  - G5 `python /dev/stdin <<EOF`, `node /dev/fd/0` not read as stdin code.
  - G6 an Edit of a watched file that cannot be read was judged on its fragment alone; now denied.
  - Perf: supply-chain callback 19 ms at 64 KB; new write-call regex 0-1 ms on 64 KB adversarial input.

## Resume here

Release candidate: `release/v0.10.2` at eac9cf5 (code); later commits are docs only. Draft PR #94.
Every criterion passes except C2 (Linux CI on the final head, pending) and C11 (merge, tag, release: needs
the owner's approval). After approval: rename `## Unreleased` to `## 0.10.2 (<date>)` in CHANGELOG, mark
PR #94 ready, squash-merge, tag `v0.10.2` on the merge commit, create the GitHub release; #91 and #92 then
close. Cleanup: implementer worktrees under `C:\repos\claude-code-guardrails\.claude\worktrees\` and
`C:\repos\ccg-v0102` can be removed after the merge. No AWS resources were created.
