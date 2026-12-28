# claude-code-guardrails

**Stop your coding agent's worst command before it runs.**

An AI coding agent works at the speed of its tool calls. One `terraform apply -auto-approve`, one deleted IAM role or one access
key pasted into a file is enough to do damage. These free mods for
[Claude Code](https://code.claude.com/docs/en/overview) check each call first: they deny the risky ones, tell the model what
to do instead, and flag insecure Terraform as it is edited. They are for anyone who lets an agent work on AWS, other
clouds or Terraform.

[Quick start](#quick-start) · [What it stops](#what-it-stops) · [How it works](#how-it-works) · [Tested](#tested) · [Good to know](#good-to-know) · [Documentation](#documentation)

[![CI](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/claude-code-guardrails/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/claude-code-guardrails/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/claude-code-guardrails)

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

## Quick start

<a name="install"></a>

**Install.** In Claude Code, add the marketplace at a release tag, then enable the mods you want in `/plugin`:

```text
/plugin marketplace add DustyStudy/claude-code-guardrails#v0.17.0
```

Requires Claude Code at or above the release pinned in [package.json](package.json), which CI tests against. For a
starting set, use the 11 mods that [examples/managed-settings.json](examples/managed-settings.json) turns on.

**See a deny without installing anything.** The same guards run from a script. This needs Node 22.18 or later: no `npm install`,
no cloud account, and the command is judged, never run.

```sh
git clone --branch v0.17.0 https://github.com/DustyStudy/claude-code-guardrails.git
cd claude-code-guardrails
echo '{"tool":"Bash","input":{"command":"terraform apply -auto-approve"},"cwd":"/tmp"}' | node engine/cli.ts
```

The command is denied, and `reason` is what the model is told:

```json
{"decision":"deny","reason":"terraform-guard: -auto-approve is not allowed on apply. Run `terraform plan -out=tfplan`, review it, then `terraform apply tfplan`.","mod":"terraform-guard"}
```

Put `terraform plan -out=tfplan` or `terraform apply tfplan` in the same call and the answer is `{"decision":"allow"}`. The
reviewed path stays open.

**Rolling it out to a team?** Lock the mods on with
[managed settings](https://code.claude.com/docs/en/managed-settings.md), which no user or project setting can turn off. Start from
[examples/managed-settings.json](examples/managed-settings.json) and [docs/admin.md](docs/admin.md).

## What it stops

Guards deny; they never ask, so a deny holds whether or not anyone is at the prompt. Each name links to its full rules and
exceptions.

| Protects | Mod | Stops |
|---|---|---|
| **Infrastructure** | [terraform-guard](docs/rules.md#terraform-guard) | Terraform, OpenTofu and Terragrunt apply or destroy without a saved, reviewed plan |
| | [aws-guard](docs/rules.md#aws-guard) | AWS calls that turn off logging or detection, change access, open data to the public or destroy resources |
| | [cloud-guard](docs/rules.md#cloud-guard) | The same for Azure, Google Cloud, Kubernetes, Helm, Pulumi and AWS CDK |
| **Secrets** | [secret-read-guard](docs/rules.md#secret-read-guard) | Reading, printing or sending credential files |
| | [tf-lint](docs/rules.md#tf-lint) | Writing secrets into files; also flags risky Terraform and workflow settings |
| | [commit-secret-guard](docs/rules.md#commit-secret-guard) | A `git commit`, or a pull request, issue, release or gist sent by `gh` or `glab`, that holds a secret; a commit with an SSN or a payment card number |
| | [prompt-secret-guard](docs/rules.md#prompt-secret-guard) | A prompt holding a live credential, before the model sees it |
| **Your machine and code** | [destructive-guard](docs/rules.md#destructive-guard) | Irreversible git, file, disk and SQL commands |
| | [supply-chain-guard](docs/rules.md#supply-chain-guard) | Package installs without a lockfile or hash pins |
| **The agent itself** | [config-guard](docs/rules.md#config-guard) | The agent changing its own guardrails (settings, steering files, hook and mod code, the policy file) or the host's persistence and audit controls; warns of literal secrets in settings |
| | [egress-guard](docs/rules.md#egress-guard) | Sending data out after untrusted content entered the session; cloud metadata requests always |
| | [injection-guard](docs/rules.md#injection-guard) | Reminds the model when an untrusted tool result carries injected instructions, and marks the session |
| | [config-pin](docs/rules.md#config-pin) | Reminds you of unreviewed changes to the files that steer the agent |

Also included:

- [approve](docs/rules.md#approve): the user can approve one denied shell command once. Off by default; needs the managed policy.
- [done-check](docs/rules.md#done-check): work quality, not security. Sends a turn back once when it changed code and ran no passing check.
- [secret-allow-guard](docs/rules.md#secret-allow-guard): deprecated, replaced by config-guard's settings scan.

## How it works

```mermaid
flowchart LR
  A["Agent makes<br/>a tool call"] --> G{"Guards"}
  G -->|deny| M["Model is told why<br/>and what to do instead"]
  M --> A
  G -->|allow| R["Call runs"]
  R -->|after an edit| L["Linter adds a note<br/>the model reads"]
```

The mods are hooks on the agent's tool calls. A guard reads the command line or the file text before anything runs, including
commands wrapped in `bash -c`, `env`, `xargs` or a subshell. A guard that crashes denies the call.

The same guards also run [outside Claude Code](docs/integrations.md): in Cursor, OpenAI Codex CLI, Gemini CLI and GitHub Copilot,
in front of any MCP server, in pre-commit and in CI. Organizations get a [policy file](docs/admin.md#organization-policy) for
exemptions and extra denies, an [observe mode](docs/admin.md#observe-mode-rollout) that logs before it blocks, and a
[console](docs/admin.md#the-console).

## Tested

- **[54,578 tests across 16 mods](docs/development.md#latest-test-results-v0170)** pass on v0.17.0, run through a pinned Claude
  Code release. They pin both what each guard denies and the ordinary commands it must leave alone.
- **A [red-team corpus](docs/integrations.md#red-team-corpus)** of commands with expected verdicts is replayed through the engine;
  any mismatch fails.
- **Releases are signed**, with an SBOM and build provenance: [how to verify one](docs/development.md#versions-and-releases).

New in [0.17.0](CHANGELOG.md#0170-2026-12-24): cloud-guard, approve, the organization policy, adapters for other agents and a
console. Most guards deny more than before, so read the lines marked **Action** before you upgrade.

## Good to know

> These are guardrails against an agent's mistakes, not a security boundary.
> They read command lines and file text; a determined person, or a script
> that builds a command at run time, can get past them. Keep IAM
> permissions, SCPs and branch protection as the real controls. The known
> limits of each mod are listed in [docs/known-limits.md](docs/known-limits.md).

- **Strict on purpose.** Some harmless commands are denied too. supply-chain-guard slows everyday npm and pip work, so
  the managed baseline leaves it out. When a guard is wrong, run the command yourself or
  [open an issue](https://github.com/DustyStudy/claude-code-guardrails/issues).
- **Fewer checks in other agents.** Prompt checks, the injection scan of tool results, config-pin and done-check run only in
  Claude Code. Some agents also let a call run when a hook times out: see
  [the limits per agent](docs/integrations.md#other-agents-and-mcp-servers).
- **Local by default.** The [decision log](docs/admin.md#decision-log) is off until you turn it on, and it goes to a collector only
  if you set one.
- **Cost and support.** Free and MIT-licensed, below version 1.0, with one maintainer and best-effort
  [community support](SUPPORT.md).

## Documentation

- [docs/rules.md](docs/rules.md): what each mod denies, and its exceptions.
- [docs/admin.md](docs/admin.md): deployment, policy, approvals, decision log, console and OCSF export.
- [docs/integrations.md](docs/integrations.md): the engine, CLI, adapters for other agents, the MCP proxy, pre-commit and CI.
- [docs/known-limits.md](docs/known-limits.md): known limits and residual risk.
- [CHANGELOG.md](CHANGELOG.md): every release.

**Contributing:** [docs/development.md](docs/development.md) covers loading the mods from a clone, tests and releases.
**Security:** see [SECURITY.md](SECURITY.md) to report a way past a guard.
**License:** [MIT](LICENSE).
