# Development

For contributors. Back to the [README](../README.md).

## Installing from a clone (for contributors)

Load the mods straight from a checkout while you work on them. Organizations and users should install from the
marketplace instead ([README](../README.md#install), [admin.md](admin.md)): `disableSideloadFlags` in managed
settings refuses to start while `CLAUDE_CODE_PLUGIN_DIRS` names a plugin folder.

Requires `git` and Claude Code at or above the release pinned in
[../package.json](../package.json), which is the release CI tests against; older
releases may lack mod APIs the mods use.

1. Clone the repository:

   ```sh
   git clone https://github.com/DustyStudy/claude-code-guardrails.git
   ```

2. List the mods you want in `CLAUDE_CODE_PLUGIN_DIRS` in the `env` block of
   `~/.claude/settings.json`, separated by `;` on Windows and `:` elsewhere:

   ```json
   {
     "env": {
       "CLAUDE_CODE_PLUGIN_DIRS": "/path/to/claude-code-guardrails/mods/terraform-guard:/path/to/claude-code-guardrails/mods/aws-guard:/path/to/claude-code-guardrails/mods/tf-lint"
     }
   }
   ```

   Add config-guard to the list so Claude cannot edit this setting, the mod
   folders it names or your shell profile to switch the guards off.

   Point it at a checkout that stays on `main`, not the one you develop in:
   mods load from disk, so switching branches there changes the guards every
   session runs. A worktree does it:
   `git worktree add ../claude-code-guardrails-live main`, then
   `git -C ../claude-code-guardrails-live pull` after each merge.

3. Start a new Claude Code session. The mods load at startup.

```sh
npm ci      # installs the pinned Claude Code release (2.1.341)
npm test    # runs every mod's tests, and checks the shared parser copies match
```

Each mod's tests run with `claude plugin test mods/<name>`. To type-check a
mod, open it once in a Claude Code session so the engine writes its
`.claude-plugin/types` folder (ignored by git), then run
`npx -p typescript tsc -p mods/<name>`.

terraform-guard, aws-guard, supply-chain-guard, secret-read-guard, destructive-guard, done-check, commit-secret-guard, egress-guard and config-guard each carry the same
`hooks/shell.ts`, which finds where a command line really runs a program
(through `bash -c`, `env`, `xargs`, subshells, substitutions and PowerShell
script blocks). Mods load folder by folder, so each keeps its own copy; CI
fails if the copies drift apart. `hooks/secrets.ts`, the secret formats a
mod scans a text for, is shared the same way. Every mod also carries the same
`hooks/decisionlog.ts` (the [decision log](admin.md#decision-log)), checked the same
way: call `logDecision($, { tool, rule, decision, reason, input })` at each
deny or warning with a new rule id. config-guard and config-pin carry no
decision log. `hooks/inject.ts` (injection-guard's scanner) is shared by
injection-guard and config-pin, and `hooks/pii.ts` (SSN and card numbers) by
commit-secret-guard and prompt-secret-guard; CI checks those copies too.

## Latest test results (v0.16.0)

The figures below are for v0.16.0 (release candidate origin/main 228b16a plus the release edits, which touch only
CHANGELOG.md, README.md and RELEASE_CHECKLIST.md), Windows 11, Node 24.22.1, Claude Code 2.1.341 (the pinned dev
release), `npm test`: 14 mods, 24,969 tests, all pass; the `shell.ts`, `secrets.ts`,
`decisionlog.ts`, `inject.ts` and `pii.ts` copies match. Linux CI on the release PR is the gate.

| Mod | Tests | Of which timed |
|---|---|---|
| aws-guard | 3,248 | 3 |
| commit-secret-guard | 591 | 2 |
| config-guard | 1,719 | 16 |
| config-pin | 46 | 2 |
| destructive-guard | 2,722 | 11 |
| done-check | 193 | 2 |
| egress-guard | 967 | 11 |
| injection-guard | 212 | 14 |
| prompt-secret-guard | 94 | 1 |
| secret-allow-guard | 652 | 46 |
| secret-read-guard | 4,844 | 162 |
| supply-chain-guard | 4,526 | 20 |
| terraform-guard | 3,258 | 30 |
| tf-lint | 1,897 | 52 |

Earlier releases: v0.15.0 (ba17d61): 14 mods, 24,581 tests. v0.14.0 (243f096): 14 mods, 24,194 tests. v0.13.0 (666442e): 12 mods, 22,422 tests. v0.12.0 (bd1985a, Claude Code 2.1.335): 6 mods, 14,323 tests: aws-guard 2,734, secret-allow-guard
572, secret-read-guard 3,930, supply-chain-guard 2,821, terraform-guard 2,636, tf-lint 1,630.

The tests run each guard through Claude Code's engine with mocked tool
calls and a mocked file listing. secret-read-guard's folder listing was also
checked once in a live session. CI runs the same suite on Ubuntu. The
release checklist ([../RELEASE_CHECKLIST.md](../RELEASE_CHECKLIST.md)) holds the
full evidence.

## Versions and releases

- **Each mod has its own version**, `version` in its
  `.claude-plugin/plugin.json`, following semver. A pull request that
  changes what a mod ships (anything in its folder but tests and README)
  bumps that mod's version: patch for a fix that only lets through what
  was wrongly denied or denies what was wrongly let through, minor for
  anything else, including a new setting or a guard that now denies more.
  While a mod is below 1.0, a change that needs users to act (a renamed
  setting, a removed feature) is also a minor bump, called out in the
  changelog. Claude Code compares this version to decide whether an
  installed plugin needs updating, so a change without a bump does not
  reach marketplace installs.
- **Every pull request adds a line** under "Unreleased" in
  [../CHANGELOG.md](../CHANGELOG.md), starting with the mod's name.
- **The repository is released as a whole** with a `vX.Y.Z` tag: the
  Unreleased section becomes that version's section, minor if any line
  adds a mod or behaviour, patch if all are fixes. Repository and mod
  versions move independently; a tag pins every mod at the version it
  carries.
- `npm test` fails if a mod's `plugin.json` lacks `name` (matching its
  folder), an `x.y.z` `version`, `description`, `author` or `license`.

- **Verifying a release.** Each release has `claude-code-guardrails-vX.Y.Z.tar.gz`, its CycloneDX SBOM (`.cdx.json`) and
  `SHA256SUMS`, built by `.github/workflows/release.yml` from the tag. Check a download with

  ```sh
  gh attestation verify claude-code-guardrails-vX.Y.Z.tar.gz --repo DustyStudy/claude-code-guardrails \
    --signer-workflow DustyStudy/claude-code-guardrails/.github/workflows/release.yml \
    --source-ref refs/tags/vX.Y.Z
  ```

  Add `--predicate-type https://cyclonedx.org/bom` to check the signed SBOM instead of the build provenance.
- **Support and security fixes:** see [SUPPORT.md](../SUPPORT.md) (supported releases, pinning, upgrades, deprecation) and
  [SECURITY.md](../SECURITY.md) (reporting, response targets, disclosure).
