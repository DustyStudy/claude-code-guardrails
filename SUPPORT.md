# Support

claude-code-guardrails is free and MIT-licensed. There is no paid support or
SLA; support is community support on GitHub, given on a best-effort basis by
one maintainer.

## Getting help

- **Questions and how-to:** open a [discussion or issue](https://github.com/DustyStudy/claude-code-guardrails/issues).
  Include the mod, the release tag, the Claude Code version, and the command.
- **A guard denies something it should not (over-deny), or misses a command
  no mod documents:** open an issue with the exact command.
- **A bypass of a documented deny, or a mod leaking data:** do not open an
  issue; follow [SECURITY.md](SECURITY.md).

## Releases

- The repository is released as a whole with a `vX.Y.Z` tag; each mod also
  carries its own version in its `plugin.json`. [docs/development.md](docs/development.md#versions-and-releases)
  explains how they move.
- There is no fixed calendar. A minor release follows when the "Unreleased"
  section of [CHANGELOG.md](CHANGELOG.md) has enough to ship, typically every
  few weeks; a security fix ships as soon as it is ready (see
  [SECURITY.md](SECURITY.md) for targets).
- Each release has a source archive, a CycloneDX SBOM and SHA-256 checksums,
  with build provenance and the SBOM signed by GitHub artifact attestations.
  Verify a download:

  ```
  gh attestation verify claude-code-guardrails-vX.Y.Z.tar.gz \
    --repo DustyStudy/claude-code-guardrails \
    --signer-workflow DustyStudy/claude-code-guardrails/.github/workflows/release.yml \
    --source-ref refs/tags/vX.Y.Z
  ```

## Supported releases (LTS line)

| Release | Gets |
|---|---|
| Latest minor | Bug fixes and security fixes |
| Previous minor | Security fixes only, for 90 days after the latest minor was released |
| Older | Nothing: upgrade |

Fixes for a supported minor ship as a patch on it (`v0.16.1`). While the
project is below 1.0, a minor release may change behaviour; see below.

## Pinning a release

Pin to an exact release, not a branch, so a change reaches you only when you
choose to upgrade. Tags here are protected and releases immutable, but a
commit SHA is the strongest pin: look it up with

```
git ls-remote https://github.com/DustyStudy/claude-code-guardrails refs/tags/vX.Y.Z^{}
```

and use the full 40-character SHA as the managed-settings `ref` in place of
the tag (Claude Code 2.1.324 or later), so the marketplace cannot move off
what you reviewed.
To check a downloaded archive instead, use `gh attestation verify` above.

## Upgrading

- Read the release's section in [CHANGELOG.md](CHANGELOG.md) first. Lines
  that need you to act are called out there.
- Upgrade one minor at a time if you are more than one behind, so each
  deprecation notice is seen before its removal.
- A guard that denies more after an upgrade is the expected direction of
  change, not a regression. If it denies something legitimate, open an issue.
- Run your own allowed commands through the new release (or the engine CLI in [docs/integrations.md](docs/integrations.md#the-cli),
  or the test steps in docs/development.md) before rolling it out to a managed fleet.

## Breaking changes and deprecation

- A breaking change is anything that needs you to act: a renamed or removed
  setting, mod, environment variable or policy field, or a changed file
  location. Denying more is not a breaking change.
- Below 1.0, a breaking change is released as a minor bump and called out in
  the changelog. From 1.0, it needs a major bump.
- Nothing is removed without warning: a setting, mod or field is first marked
  deprecated in the changelog and README for at least one minor release, and
  keeps working during that release. It may be removed in the next minor
  (below 1.0) or the next major (from 1.0).
- Where a deprecated setting is still used, the mod keeps working and the
  changelog names the replacement.
