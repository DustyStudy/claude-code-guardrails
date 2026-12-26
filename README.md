# claude-code-guardrails

[![CI](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/claude-code-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/claude-code-guardrails)

Guardrails for [Claude Code](https://code.claude.com/docs/en/overview) when it works on AWS, other clouds and Terraform.
Free, MIT-licensed mods that stop risky commands before they run, catch secrets before they are written, and flag insecure
Terraform as it is edited. The same guards run in other coding agents, in front of MCP servers, in pre-commit and in CI.

- **Problem:** an AI coding agent works at the speed of its tool calls. One `terraform apply -auto-approve`, one deleted IAM
  role or one access key pasted into a file is enough to do damage.
- **Approach:** hooks on the agent's tool calls. Guards deny the call and tell the model what to do instead, before anything
  runs. Linters add a note the model reads right after the edit.
- **Result:** tens of thousands of tests, run in CI against a pinned Claude Code release, pin both what each guard denies
  and the ordinary commands it must leave alone.

A 110-second film (narrated):

https://github.com/user-attachments/assets/b49dd339-7116-4947-bf17-574087b3aed3

<details>
<summary>Transcript</summary>

Your coding agent writes. It runs. It ships. Then it runs one command. `terraform apply -auto-approve`. Nobody has seen
the plan. Seconds later, production is gone. It wasn't an attack. It was a mistake, made faster than anyone could look.

This is Claude Code Guardrails. Every tool call is checked, before it runs.

Same agent. Same command. Denied. And the agent is told what to do instead. Save a plan. Review it. Then apply that
plan. So it tries again, the right way. You get to read the plan first. And only that plan is applied. Hide the command
inside another shell? The guard reads that too.

And it's not only Terraform. Turning off the audit log. Force-pushing over main. Installing an unpinned package. Reading
your credentials. Committing a secret. Even deleting its own guardrails.

Ordinary work goes straight through. More than 54,000 tests check what gets blocked, and what doesn't. The same guards
work in Cursor, Codex, Gemini, and Copilot. In front of MCP servers, in pre-commit, and in CI. And an organization can
lock them on, for everyone.

One honest note. This catches an agent's mistakes. It is not a security boundary. So keep your real access controls.

Claude Code Guardrails. Free, and open source. Let your agent run. Keep it on the rails.

The commands, denials and guard messages shown were produced by running the v0.17.0 guards; some messages are shortened.
The destroyed infrastructure is an illustration.

</details>

> These are guardrails against an agent's mistakes, not a security boundary.
> They read command lines and file text; a determined person, or a script
> that builds a command at run time, can get past them. Keep IAM
> permissions, SCPs and branch protection as the real controls. The known
> limits of each mod are listed in [docs/known-limits.md](docs/known-limits.md).

## What it stops

Guards deny; they never ask, so a deny holds whether or not anyone is at the prompt. Each mod's full rules and exceptions are
in [docs/rules.md](docs/rules.md).

| Mod | Kind | Stops |
|---|---|---|
| [terraform-guard](docs/rules.md#terraform-guard) | Guard | Terraform, OpenTofu and Terragrunt apply or destroy without a saved, reviewed plan |
| [aws-guard](docs/rules.md#aws-guard) | Guard | AWS calls that turn off logging or detection, change access, open data to the public or destroy resources |
| [cloud-guard](docs/rules.md#cloud-guard) | Guard | The same for Azure, Google Cloud, Kubernetes, Helm, Pulumi and AWS CDK |
| [destructive-guard](docs/rules.md#destructive-guard) | Guard | Irreversible git, file, disk and SQL commands |
| [supply-chain-guard](docs/rules.md#supply-chain-guard) | Guard | Package installs without a lockfile or hash pins |
| [secret-read-guard](docs/rules.md#secret-read-guard) | Guard | Reading, printing or sending credential files |
| [tf-lint](docs/rules.md#tf-lint) | Guard and linter | Writing secrets into files; flags risky Terraform and workflow settings |
| [commit-secret-guard](docs/rules.md#commit-secret-guard) | Guard | A `git commit` whose changes hold a secret, an SSN or a payment card number |
| [prompt-secret-guard](docs/rules.md#prompt-secret-guard) | Guard | A prompt holding a live credential, before the model sees it |
| [config-guard](docs/rules.md#config-guard) | Guard | The agent changing its own guardrails (settings, steering files, hook and mod code, the policy file) or the host's persistence and audit controls; warns of literal secrets in settings |
| [egress-guard](docs/rules.md#egress-guard) | Guard | Sending data out after untrusted content entered the session; cloud metadata requests always |
| [injection-guard](docs/rules.md#injection-guard) | Reminder and mark | Instructions injected into untrusted tool results |
| [config-pin](docs/rules.md#config-pin) | Reminder | Unreviewed changes to the files that steer the agent |
| [approve](docs/rules.md#approve) | Approval | Off by default; needs the managed policy. Lets the user approve one denied shell command once |
| [done-check](docs/rules.md#done-check) | Extra | Work quality, not security: sends a turn back once when it changed code and ran no passing check |
| [secret-allow-guard](docs/rules.md#secret-allow-guard) | Deprecated | Replaced by config-guard's settings scan; still ships for one minor release |

## Install

Requires Claude Code at or above the release pinned in [package.json](package.json), which CI tests against.

**One user:** add the marketplace at a release tag, then enable the mods in `/plugin`:

```text
/plugin marketplace add DustyStudy/claude-code-guardrails#v0.17.0
```

**An organization:** install from the marketplace pinned to a reviewed commit and lock the mods on with
[managed settings](https://code.claude.com/docs/en/managed-settings.md), which no user or project setting can turn off.
[examples/managed-settings.json](examples/managed-settings.json) is a baseline; [docs/admin.md](docs/admin.md) covers
deployment, the organization policy file (scoped exemptions, extra denies, observe mode), one-time approvals, and shipping the
decision log to the console or a SIEM.

Loading the mods from a clone is for contributors: see [docs/development.md](docs/development.md).

## What's new in 0.17.0

- Fixes from a security review of the whole repository. Most guards deny more than before; the lines marked **Action** in
  [CHANGELOG.md](CHANGELOG.md) say what to change before you upgrade.
- New mods: cloud-guard and approve. New around them: an organization policy file, adapters for other coding agents, and a console.
- With the adapters for other agents, a short command could leave a check without an answer. That is fixed.
- secret-allow-guard is deprecated: enable config-guard, which now runs its scan, and remove it.
- Releases carry an SBOM and signed provenance: [how to verify one](docs/development.md#versions-and-releases).
- 54,578 tests across 16 mods pass on this release ([per mod](docs/development.md#latest-test-results-v0170)).

## More

- [docs/rules.md](docs/rules.md): what each mod denies, and its exceptions.
- [docs/admin.md](docs/admin.md): organization deployment, policy, observe-mode rollout, approvals, decision log, console and OCSF export.
- [docs/integrations.md](docs/integrations.md): the engine, CLI, adapters for Cursor, Codex, Gemini and Copilot, the MCP proxy, pre-commit and CI.
- [docs/known-limits.md](docs/known-limits.md): known limits and residual risk.
- [docs/development.md](docs/development.md): tests, versions and releases, verifying a release.
- [CHANGELOG.md](CHANGELOG.md), [SUPPORT.md](SUPPORT.md).

## Security

See [SECURITY.md](SECURITY.md) to report a way past a guard.

## License

[MIT](LICENSE)
