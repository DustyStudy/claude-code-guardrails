# Security policy

## Supported versions

The repository is released as a whole with `vX.Y.Z` tags. Security fixes go
to the latest minor release and, for 90 days after a new minor is released,
to the minor before it. [SUPPORT.md](SUPPORT.md) has the full support policy.

| Version | Security fixes |
|---|---|
| Latest minor (for example 0.17.x) | Yes |
| Previous minor (for example 0.16.x) | Yes, for 90 days after the latest minor's release |
| Anything older | No: upgrade to a supported minor |

A fix for a supported older minor ships as a patch release on that minor
(for example `v0.16.1`).

## Reporting a vulnerability

Please report security problems through GitHub's private vulnerability
reporting (["Report a vulnerability"](https://github.com/DustyStudy/claude-code-guardrails/security/advisories/new) on the Security tab), not in a public
issue. Include the mod, the release or commit, the exact command or file
text, and what you expected the mod to do.

## What happens next

The project has one maintainer, so these are targets, not guarantees. Days are
calendar days from your report.

| Step | Target |
|---|---|
| Acknowledge the report | 3 days |
| Triage: confirm or decline, and agree a severity with you | 7 days |
| Fix released, Critical (a common command that a guard documents as denied runs, or a mod leaks a secret) | 7 days |
| Fix released, High (a bypass with a plausible agent command) | 30 days |
| Fix released, Medium | 60 days |
| Fix released, Low | Next minor release, at most 90 days |

Severity uses CVSS 3.1 as a guide, read for what an agent mistake could
cause: a bypass that runs a destructive AWS or Terraform command, or shows a
secret, ranks above one that needs a contrived command.

## Coordinated disclosure

- Please keep the report private until a fix is released or 90 days have
  passed since your report, whichever comes first. If a fix needs longer, we
  will say why and agree a date with you.
- The fix ships with a GitHub security advisory that credits you, unless you
  ask not to be named.
- A CVE is requested through GitHub, which is a CVE Numbering Authority, for
  any confirmed vulnerability in a released version. The advisory names the
  affected and fixed versions.
- Each fix adds a must-deny test for the reported command, so the bypass
  cannot come back unnoticed.

## Scope

In scope:

- An ordinary command or edit that a guard documents as denied but lets
  through (a bypass of a documented deny).
- A mod that sends or writes data it should not, for example a mod
  returning a secret value it found.
- A mod that fails open when it errors.
- The release workflow: a release archive, SBOM or attestation that does not
  match the tagged source.

Out of scope:

- The limits listed under "Known limits" and the "Residual risk" sections in
  the README, such as commands assembled at run time from variables or
  scripts. The mods are guardrails against an agent's mistakes, not a
  security boundary against a determined attacker.
- Commands no mod documents as denied (ask for them in a public issue).
- Vulnerabilities in Claude Code itself; report those to Anthropic.
