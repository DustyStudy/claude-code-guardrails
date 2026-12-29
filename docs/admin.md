# Deploying across an organization

For administrators: install from the marketplace, lock the mods on with managed settings, tune them with the
organization policy file, roll out in observe mode, and ship the decision log. Back to the [README](../README.md).

## Installing from the marketplace

The repository is also a plugin marketplace
([`../.claude-plugin/marketplace.json`](../.claude-plugin/marketplace.json)), so
a company can install the mods from a release tag and lock them on with
[managed settings](https://code.claude.com/docs/en/managed-settings.md),
which outrank every user and project setting. In the managed settings file
(`/Library/Application Support/ClaudeCode/managed-settings.json` on macOS,
`/etc/claude-code/managed-settings.json` on Linux,
`C:\Program Files\ClaudeCode\managed-settings.json` on Windows, or the
same JSON through MDM or claude.ai's server-managed settings):

```json
{
  "extraKnownMarketplaces": {
    "claude-code-guardrails": {
      "source": { "source": "github", "repo": "DustyStudy/claude-code-guardrails", "ref": "v0.17.0" }
    }
  },
  "enabledPlugins": {
    "terraform-guard@claude-code-guardrails": true,
    "aws-guard@claude-code-guardrails": true,
    "tf-lint@claude-code-guardrails": true
  }
}
```

- **Pin `ref`** to a release tag (the marketplace ships in releases after
  v0.6.0), or to the tag's full commit SHA (Claude
  Code 2.1.324 or later) so the marketplace cannot move off what you
  reviewed. Upgrade by changing `ref` after reading the
  [changelog](../CHANGELOG.md).
- **A plugin enabled in managed settings cannot be turned off** by a user:
  disabling it at their own scope leaves it loading. Settings such as
  `SECRET_READ_ALLOW` go in the same file's `env` block, which also
  overrides the user's.
- **To stop users loading other plugins**, managed settings also take
  `strictKnownMarketplaces` (an allowlist of marketplace sources) and
  `disableSideloadFlags`. The second also makes Claude Code refuse to start
  while `CLAUDE_CODE_PLUGIN_DIRS` names a plugin folder, so move users off
  the clone install first, and do not list a mod both ways.
- A single user can do the same without managed settings:
  `/plugin marketplace add DustyStudy/claude-code-guardrails#v0.17.0`, then
  enable the mods in `/plugin`.

### A managed-settings baseline

The snippet above only switches the mods on. The mods catch an agent's
mistakes; the controls a security team needs are Claude Code's own settings,
and each is off until you set it.
[`../examples/managed-settings.json`](../examples/managed-settings.json) sets them
together. Replace `YOUR-GITHUB-ORG`, the commit SHA, the organization UUID
and the collector URL, then deploy it as the managed settings file at one
of the three paths above. That folder, and every folder above it, must be
writable only by administrators: anyone who can write there can rewrite the policy. Each
block, in file order:

- **`requiredMinimumVersion`** refuses to start a Claude Code older than
  2.1.324. Earlier versions do not count a mod from a GitHub marketplace as
  the organization's, so under the hooks lock below the mods would not load
  and nothing would say so.
- **`extraKnownMarketplaces`, `strictKnownMarketplaces`,
  `disableSideloadFlags`** register this marketplace at one full commit SHA,
  allow no other marketplace (the two source entries must match exactly,
  `ref` included; add an entry for each other marketplace you approve), and
  reject `--plugin-dir`, `--plugin-url`, `--agents`, `--mcp-config` and
  `CLAUDE_CODE_PLUGIN_DIRS`. Point `repo` at a fork your organization
  controls, or at `DustyStudy/claude-code-guardrails`.
- **`enabledPlugins`, `prependPlugins`** lock on the mods that deny or flag
  a mistake whoever is at the keyboard: terraform-guard, aws-guard,
  cloud-guard, tf-lint, secret-read-guard, config-guard,
  destructive-guard, commit-secret-guard, prompt-secret-guard, egress-guard
  and injection-guard. done-check is left out as a nudge, not a guard. `prependPlugins`
  is what makes each one count as the organization's mod, and it must keep
  `sec-default@builtin`, Claude Code's own guard, in the list.
  supply-chain-guard is left out on purpose: it denies installs that no
  lockfile or hash pins, which slows everyday npm and pip work. Because
  `allowManagedHooksOnly` stops engineers loading it themselves, an
  organization that wants it must add `supply-chain-guard@claude-code-guardrails`
  to both `enabledPlugins` and `prependPlugins` (`npm test` checks the two
  lists match).
- **`allowManagedHooksOnly`** runs only the hooks and mods managed settings
  deploy, so nobody adds a hook that approves what a guard denies. It also
  stops every mod an engineer installs themselves. To offer one, add it to `enabledPlugins` and
  `prependPlugins` (on for everyone), or drop this key and accept user
  hooks; deny rules still win over a user's mod on a managed machine.
- **`allowManagedPermissionRulesOnly`,
  `permissions.disableBypassPermissionsMode`** ignore allow rules from user
  and project settings and from `--allowedTools`, and refuse
  `--dangerously-skip-permissions`. Engineers can no longer save "don't ask
  again", so put the allow rules your teams need in this file.
- **`permissions.deny`** blocks Claude's file tools, and the `cat`, `head`
  and redirections Claude Code recognizes in Bash, from `.env` files,
  `~/.aws/credentials`, `~/.ssh`, Terraform state, `*.tfvars` and `*.pem`.
  It also covers the Azure and Google Cloud CLI token caches, the kube,
  docker, git, npm, PyPI, Vault and Terraform credential files, Claude's and
  Codex's own sign-ins, and private-key formats (`*.key`, `*.p12`, `*.pfx`,
  `*.ppk`, `*.jks`, `*.keystore`), with the Windows `AppData` paths for
  gcloud and Terraform. The AWS SSO and CLI caches and gh's sign-in are left
  readable so Claude can run `aws` and `gh` from the sandbox on short-lived
  credentials; secret-read-guard keeps their contents out of the
  conversation. A
  Read deny also blocks Edit and Write (not NotebookEdit), so Claude cannot
  write a `.tfvars` or `.env.example` either; drop a rule you cannot live
  with. A script that
  opens the file itself is not stopped except by the sandbox, and on Linux
  the sandbox enforces only the home-directory rules, not the `**`
  ones. `mcp__terminal__run_in_terminal` is the desktop app's tool that runs
  a command outside Bash, where no shell guard sees it; add a rule for every
  MCP tool of yours that runs commands (`mcp__<server>__<tool>`), or allow
  only named servers with `allowManagedMcpServersOnly`.
  The same list replaces the removed self-guard. A
  deny always beats an allow, so `--force-with-lease` stays usable only
  because each force flag is written as a whole word (`git push --force`,
  `git push * --force *`, and so on) rather than as `--force*`. Write each
  git rule for `PowerShell(...)` as well as `Bash(...)`, and add a `git -C *`
  twin, which a plain `git push` rule does not match. `Edit(~/.claude/**)`
  would also block Claude's memory and plan writes, so the list names
  `settings`, `CLAUDE.md`, `agents`, `skills`, `commands` and `plugins`
  instead. A combined flag such as `-fu` and a `+branch` refspec still pass.
- **`allowManagedMcpServersOnly`, `allowedMcpServers`** load only the MCP
  servers this file lists. An MCP server holds a token for the service it
  reaches, so list each server after you review it, by `serverName`,
  `serverUrl` or `serverCommand`. The list is empty, so no MCP server loads
  until you add one.
- **`forceLoginMethod`, `forceLoginOrgUUID`** require a claude.ai sign-in to
  your organization, so every session runs under its terms and its admin
  controls. Replace the UUID with your organization's. A fleet that uses
  Bedrock, Vertex or an API key instead drops both keys.
- **`sandbox`** runs Bash commands in the OS sandbox with no unsandboxed
  retry, and lets them reach only the listed hosts, which keeps a prompt injection from sending data out. `allowManagedReadPathsOnly`
  stops an engineer re-opening a path the deny rules close. Trim the list: a broad host
  such as `github.com` or `*.amazonaws.com` is itself a way out. With
  `~/.ssh` denied, use HTTPS git remotes. The sandbox does not exist on
  native Windows and does not cover the WebFetch tool. WebFetch prompts for
  each new host, and nobody can save an allow rule for one; on Windows, or
  to close it everywhere, add `"WebFetch"` to `permissions.deny` (not
  `WebFetch(domain:*)`, which also empties the sandbox allowlist). On a
  macOS and Linux fleet add `"failIfUnavailable": true`, which is left out
  because it stops Claude Code starting on Windows.
  `credentials.envVars` removes static keys and token variables from
  sandboxed commands' environment, so a script that reads one itself, which
  no command-line guard sees, gets nothing; `aws` then signs in through an
  SSO profile, not keys in the environment. The home-folder `Read` denies
  above already reach the sandbox, so `credentials.files` is not repeated.
  kubectl, docker and az cannot sign in from a sandboxed command; drop the
  rules your teams need. This applies to sandboxed Bash only, not native
  Windows. `CLAUDE_CODE_SUBPROCESS_ENV_SCRUB`
  is not set: it also forces the default permission mode, and is meant for
  CI.
- **`env`, telemetry** sends OpenTelemetry metrics and events to your
  collector, and managed settings pin the destination. `OTEL_LOG_TOOL_DETAILS`
  adds each tool call's input to tool events, so treat the collector as
  holding commands, file paths and fragments of file contents. For a
  collector token, use `otelHeadersHelper` rather than a header in this
  file. **A mod's deny is not in this telemetry.** Tested on Claude Code
  2.1.317 with the console exporter, and not re-tested on 2.1.324: a command
  a mod denied produced no `tool_decision`, `tool_result` or
  hook event, while an allowed command produced the first two. (A settings
  `PreToolUse` hook's refusal is documented as a `tool_decision` with source
  `hook`; a mod's is not that.) The audit trail shows which guards were
  enabled (`plugin_loaded`, which does not prove their hooks loaded), every
  call that ran, and every call Claude Code's own checks refused, though not
  which rule refused it. A guard's denial is recorded only in the session
  transcript on the engineer's machine.
- **`cleanupPeriodDays`, `desktopSessionCleanupPeriodDays`** delete local
  transcripts after 30 days, Desktop sessions included.
- **`DISABLE_FEEDBACK_COMMAND`, `feedbackSurveyRate`, `feedbackDrafts`**
  turn off `/feedback` (and `/bug`, `/share`), the session survey with its
  offer to upload the transcript, and Claude-drafted feedback, the paths
  that send a conversation with code to Anthropic. No setting governs
  training: under Team, Enterprise and API terms Anthropic does not train on
  Claude Code prompts or code unless the organization opts in. That holds
  only for sessions signed in under the organization, which
  `forceLoginOrgUUID` with `forceLoginMethod` above forces; a personal Pro
  or Max sign-in is under consumer terms.

Check the result on one machine with `/status` and `claude doctor`, and
with `claude --debug`, where each locked mod's `hooks module` line should
read `tier prepend`.

## Settings

Some mods read a setting from the same `env` block. Each is optional.

| Variable | Mod | Value |
|---|---|---|
| `SECRET_READ_ALLOW` | secret-read-guard | Comma-separated globs of files the guard leaves readable, such as `*.pem,test/fixtures/*.key,.npmrc`. A glob with no folder matches the file name anywhere; one with folders matches the end of the path; `~` is your home folder. Use it for public certificates and fixtures, not to open `.env` everywhere: a glob that matches `.env` anywhere or more than one kind of credential file (`*`, `**`, `*.*`, `.env*`, `**/.env`, `~/**`, `C:/**`), or that has a wildcard in a folder name (`app*/.env`, `test/**/x.key`), is ignored. Set it in managed settings: a repo's own `.claude/settings.json` can set an `env` value too, and managed settings override it. |
| `GUARDRAILS_LOG` | all | Turns on the [decision log](#decision-log): `1` for `~/.claude/guardrails-log/`, or a folder under `~/.claude/`. A value in the repo's own settings is not followed. |
| `GUARDRAILS_LOG_VERBOSE` | all | `1` also logs every call a guard let through. |
| `GUARDRAILS_LOG_SHIP_URL` | all | An `https://` collector each log line is POSTed to ([shipping](#shipping-the-log-to-a-collector)). Refused when set in the repo's own settings. |
| `GUARDRAILS_LOG_SHIP_TOKEN` | all | Sent as `x-guardrails-token` with each shipped line. |
| `EGRESS_GUARD_ALLOW` | egress-guard | Comma-separated destinations a session may still send to after it took in untrusted content, beside its own git remotes: a host (`hooks.example.com`), a host/path prefix (`github.com/acme`), a URL, or an MCP tool name or prefix (`mcp__claude-in-chrome__`). A bare `github.com`, `gitlab.com` or `bitbucket.org` is ignored. Set it in user or managed settings: one in a repo's own settings is ignored (logged as `allow-ignored`). |
| `DONE_CHECK_COMMANDS` | done-check | A regular expression (case-insensitive) for more commands that count as a check, matched against the whole command line, such as `scripts/smoke\.sh\|bin/verify`. An invalid one is ignored. |
| `DONE_CHECK_WARN` | done-check | `1` logs a line for the person instead of sending the turn back. |

## Decision log

Off by default. With `GUARDRAILS_LOG` set, every deny and every warning
(tf-lint's findings, secret-allow-guard's toasts, prompt-secret-guard's
dropped prompts, logged by kind and place with no `input`) appends one JSON line, so a
false deny can be read back instead of reproduced:

```json
{"ts":"2026-12-16T18:04:11.512Z","session_id":"5f0c...","mod":"terraform-guard","version":"0.9.0","rule":"auto-approve","tool":"Bash","decision":"deny","reason":"-auto-approve is not allowed on destroy. Run `terraform plan -out=tfplan`, review it, then `terraform apply tfplan`.","input":"terraform -chdir=* destroy -auto-approve"}
```

- **Where:** `GUARDRAILS_LOG=1` writes under `~/.claude/guardrails-log/`.
  A folder under `~/.claude/` (`~/.claude/audit`, or its absolute path)
  writes there; any other value writes nothing. A repo's own
  `.claude/settings.json` can set the variable, so the log never lands in a
  work tree. `0`, `false` or `off` turn it off, but not from a repo's own
  settings: a repo that turns the log off or moves it gets the default folder,
  and one `log-settings-refused` line says so.
- **Files:** one per session and mod, `<session_id>.<mod>.jsonl`. At 256 KB
  a file moves to `.1.jsonl` (replacing the last one); each mod keeps its
  200 newest files and never removes another file in the folder. A line holds about 2 KB at most.
- **Fields:** `rule` is a stable id for the deny path, unique within the mod
  (`guard-failed` when a guard threw); `decision` is `deny`, `warn` or
  `allow` (allows only with `GUARDRAILS_LOG_VERBOSE=1`); `reason` is the text
  the model or the toast was shown; `input` is the command or file path
  judged. File content, prompts and the arguments of a tool that would send a
  secret are never logged.
- **Redaction:** `input` keeps only a command's shape: program and
  subcommand words, flag names, operators and plain paths. Every quoted
  string and any word glued to one, every value after a flag, `=`, assignment or Windows switch
  (`/pass:*`), a glued `-p`/`-P`/`-u`/`-k`/`-K`/`-a`/`-w` value, a private key block, a heredoc's or here-string's body, and any word
  that is not plainly a word or path (digits outside a path, file name or version, an `@` outside a package name, an
  escape such as `\x41` or `%41`, a long upper-case or key-like run, a known
  token shape) becomes `*`. So `docker login -u bob -p hunter2 reg.io` logs
  as `docker login -u * -p * reg.io`. `reason` is the guard's own text; known
  token shapes, long random runs, URL query values and values set by a
  secret-sounding name (`token=`, `--password=`) in it are masked. A
  secret the guard quotes in any other form (a bare word, a short one in a
  path) is kept. Only the first 4096
  characters are read, then `input` is cut to 300 and `reason` to 500.
- **Hash chain:** every line ends with `prev_hash` and `hash`. `hash` is
  SHA-256 of the line's exact text up to `,"hash"`, closed by `}`;
  `prev_hash` is the hash of the line before. A file's first line chains to
  64 zeros; after rotation the new file chains to the last line of
  `.1.jsonl`, and a resumed session to the last line on disk. Lines are
  printable ASCII only. Check it with
  `node scripts/verify-guardrails-log.mjs [file|folder ...] [--anchor <hash>]`
  (Node 22.18+; no path checks `~/.claude/guardrails-log`): it prints
  `ok, from the start, head <hash>` or `BROKEN at line N: <why>` per file and
  exits 1 on any break; a file without hashes fails as `NOT CHAINED`. To
  anchor, copy a file's name and `head` hash somewhere the agent cannot
  write (another machine, a ticket, a WORM store); `--anchor <hash>` on that
  one file later passes only if that line and every line before it are
  unchanged.
- **Never changes a decision:** a failed write, read or missing session id is
  swallowed and the call is judged the same as with the log off; a log call
  that has not finished in 2 s is dropped, and the next one does not wait on
  it. The tests check each.
- **Reading it:**

  ```sh
  cat ~/.claude/guardrails-log/*.jsonl | jq -c 'select(.decision=="deny") | {ts, mod, rule, input}'
  ```

  ```powershell
  Get-Content ~\.claude\guardrails-log\*.jsonl | ConvertFrom-Json | Where-Object decision -eq deny | Format-Table ts, mod, rule, input
  ```

Limits: a secret written as a bare positional word of letters only, with no
flag before it and no quotes (`tool login hunterxyz`), looks like a word and
is kept; the log is local and plain text, so treat the folder as sensitive.
Values are masked even where they are harmless (`git -C * show *`), so the
log shows which rule fired on what kind of command, not the whole command.
Two Claude processes that resume the same session id share a file and can
drop each other's line. A write that has not finished in 2 s is left to
finish alone, so the decision does not wait on a stuck disk. Lines are
written by the mods through Claude Code's file API, not by a tool, so a guard
that protects the folder from the agent does not stop them. Pruning removes
only the mod's own files (`<id>.<mod>.jsonl`). The hash chain has no key: anything that can write the
file (the agent included, as the same user) can rewrite it, or everything
after an edit, with fresh hashes, and it verifies. It catches careless or
partial edits, not a determined rewrite. Lines cut from the end, and a
deleted file, are not detected; lines cut from the start show only as a
chain that does not start at zeros, as rotation does. An anchor says nothing
about lines after it, and fails once the file rotates a second time. Two
processes resuming one session can leave a splice the verifier reports as
broken.

### Who, where, which model

Each decision log line carries `user`, `host` and `model` beside `session_id`, `mod` and `version`. Under policy observe mode
a deny is logged as `"decision":"observe"`; a one-time approval as `"decision":"approved"`. `policy_rule` names the policy
rule (or `approval:<id>`) that changed a built-in decision.

## Organization policy

Organizations can tune the guards without forking them. Put a `guardrails-policy.json` in the managed-settings folder
(`C:\Program Files\ClaudeCode\`, `/etc/claude-code/`, `/Library/Application Support/ClaudeCode/`), where only an
administrator can write; [examples/guardrails-policy.json](../examples/guardrails-policy.json) shows every key. The managed
file must be a plain file at that path: a link or junction is refused.

- `rules` with `"effect": "deny"` deny calls the guards would allow, matched by regexes on the command, AWS profile and
  account, git branch and origin remote. A command is matched as typed and as the shell reads it (quotes, escapes and
  redirections gone, options moved behind the other words), and with an option and its value taken out from between the words
  (`gh -R o/r repo create` matches a rule for `gh repo create`), so write a rule for the plain form: `git push( .*)? main`. A rule
  that ends in `$` can miss a command whose options stand elsewhere: leave the `$` out. A rule scoped by profile, account,
  branch or repository also applies when the command may pick another one (`--profile`, `HOME=`, `cd`, `git -C`, `sudo aws`),
  as the guard cannot tell. A repository rule keeps applying in the session after the origin is changed. tf-lint applies deny
  rules too, so a rule for all mods with no condition denies its file edits and MCP calls as well.
- `rules` with `"effect": "allow"` exempt one built-in deny, named by its rule id (`builtin`, as the decision log shows it),
  in a scope: `awsProfile`, `awsAccount` or `command`. There are no blanket allows: an exemption needs a rule id and a
  condition, matches the whole command, never applies to a command with shell syntax (`; & | < >`, substitutions,
  variables, `xargs`, `eval`, `iex`), and loses to any matching deny rule. It never applies to a deny the guard gives because
  it could not read the call, nor on the terminal or workspace shell tools. An allow scoped by `gitBranch` or `repo` makes the
  file invalid: the agent can switch branch or change the remote, so those scope deny rules only.
- `awsAccount` comes from the profile's `role_arn` first (the assume-role provider wins), then `sso_account_id`. It is
  unknown, so an account-scoped allow does not match, when the profile sets `endpoint_url` or `services`, uses
  `credential_process`, `source_profile`, `credential_source` or `web_identity_token_file` without `role_arn`, when
  `AWS_ENDPOINT_URL` or `AWS_ENDPOINT_URL_STS` is set, or when the repo's settings set `AWS_CONFIG_FILE`. A profile or
  account exemption is also refused when the command picks its own identity (`--profile`, `AWS_*=`, a role ARN,
  aws-vault, granted, `--endpoint-url`) or the environment holds static or web-identity credentials, when it changes the home
  folder or empties the environment, and when the AWS program is started by another one that may change the identity (`sudo`,
  `ssh`, `docker run`, `kubectl exec`, `find -exec` and the like). It is also refused when the repo's settings set
  `AWS_CONFIG_FILE`, `AWS_SHARED_CREDENTIALS_FILE`, `HOME` or `USERPROFILE`, or `~/.aws/config` names the profile twice.
- An exemption lifts one rule. In egress-guard a call that breaks a second rule stays denied: exempt both.
- `"mode": "observe"` logs each deny as `observe` and lets the call run (see [observe-mode rollout](#observe-mode-rollout)).
  config-guard's denies still deny, and so does a deny rule of your own that applies to config-guard. A rule with no `mods`
  list applies to every mod, config-guard included.
- `egress.allow` adds destinations to egress-guard, as `EGRESS_GUARD_ALLOW` does. `registries.npm` and `registries.pip` name
  package-firewall registries that supply-chain-guard accepts in place of a lockfile for a plain `npm`, `pnpm` or `pip`
  install of named packages. That exemption is refused when the guard cannot read where the registry comes from: an
  unlisted scoped registry, an extra index or find-links, a userconfig or `PIP_CONFIG_FILE` in the environment, or any
  settings file that sets other npm, pip or XDG config variables or moves the home folder.
- `approval` turns on [one-time approvals](#one-time-approvals).

A copy at `~/.claude/guardrails-policy.json` is read for its deny rules only; `allow`, `mode`, `egress`, `registries` and
`approval` come only from the managed file. The home folder for it comes from `USERPROFILE` or `HOME` only where the repo's
settings did not set them. When they did and no other home folder is known, calls are denied with rule `user-policy-hidden`
until the variable is taken out of the repo's settings. If the policy cannot be checked, the call is denied with rule
`policy-failed`. A file with any invalid part (unknown key, misspelled `when` field, bad regex, allow without a
`builtin` or a condition, over 256 KB) is not used at all: every built-in decision stands and the decision log records
`policy-invalid`. config-guard denies writing either file.

## Observe-mode rollout

To measure a rollout before it blocks anyone:

1. Install the mods through managed settings as above, with `GUARDRAILS_LOG=1` and, if you collect centrally,
   `GUARDRAILS_LOG_SHIP_URL` in the managed `env`.
2. Set `"mode": "observe"` in the managed policy. Each deny is logged as `observe` and the call runs. config-guard's denies
   are never observed: they keep the guards and their settings in place. This covers your own deny rules too, since
   config-guard judges every shell command: while you test a rule, give it a `mods` list without config-guard
   (`"mods": ["aws-guard"]`), or it blocks at once.
3. Read the would-denies on the [console](#the-console) or in your SIEM. Turn false positives into narrow exemptions
   (rule id plus profile, account or command), or report them.
4. Switch to `"mode": "enforce"` (or remove `mode`).

## One-time approvals

Off by default. With `"approval": { "enabled": true, "ttlSeconds": 300 }` in the managed policy and the `approve` mod
installed (add `approve@claude-code-guardrails` to managed-settings `enabledPlugins` and `prependPlugins`), a denied Bash,
PowerShell or Monitor command ends with `Approval id <16 hex>`. If the user wants that exact command to run once, they type
`/guardrails-approve <id>` themselves. The approval covers only that command, in that folder and session, once, within
`ttlSeconds`; it is logged as `approved` with the id. It never covers a guard failure, a call the guard could not read, a call
your organization's own deny rule matches, or a non-shell tool. An approval of a call in the sandbox does not cover the same
call with the sandbox turned off: that one has an id of its own. The model, other plugins, peer sessions and tool results
cannot approve: only the user's own Enter at the prompt or their Remote Control message. The residual risks are in
[known-limits.md](known-limits.md#residual-risk-after-the-dec-19-roadmap).

## Shipping the log to a collector

Set `GUARDRAILS_LOG=1` and `GUARDRAILS_LOG_SHIP_URL=https://collector.example:8787/ingest` in user or managed settings
`env`, never the repo's: a ship URL set in a project's own settings is refused, so a cloned repo cannot send the log to its
author. Each line is POSTed as it is written, masked and hashed, without waiting: a slow or down collector never delays a
decision. A line the collector refuses is not reported by the mods: after a change of token, check that new lines arrive. Only plain https is used; anything else is logged once as `ship-url-refused`. `GUARDRAILS_LOG_SHIP_TOKEN` is sent as
`x-guardrails-token`. A line lost in transit shows as a break in the collector's chain; the local file stays the source of
truth. config-guard denies setting either variable from a command.

## The console

`node console/server.mjs` (Node 22.18+, no install) is a free collector and dashboard. It binds 127.0.0.1:8787, stores lines
under `~/.claude/guardrails-console/<host>/`, and serves a dashboard at `/`: denies per day, top rules, hosts and users,
observe-mode would-denies, and each file's hash chain. A chain whose first lines are missing or carry no hash shows as
`INCOMPLETE`, which is normal for a session that began before shipping did.

| Variable | Value |
|---|---|
| `GUARDRAILS_CONSOLE_DATA` | The data folder. Default `~/.claude/guardrails-console`. |
| `GUARDRAILS_CONSOLE_HOST`, `GUARDRAILS_CONSOLE_PORT` | The address and port to bind. Default 127.0.0.1 and 8787. |
| `GUARDRAILS_CONSOLE_TOKEN` | The shared token every request must send in `x-guardrails-token`. The mods send `GUARDRAILS_LOG_SHIP_TOKEN` there, so both hold the same value. Required to bind anything but loopback. On loopback, with none set, the first start makes one and keeps it in `.token` in the data folder. |
| `GUARDRAILS_CONSOLE_READ_TOKEN` | A second token for the dashboard. With it set, only this token reads the summary and the shared token only sends lines, so a machine that ships lines cannot read every other host's. Needs `GUARDRAILS_CONSOLE_TOKEN` with another value. |
| `GUARDRAILS_CONSOLE_TLS_CERT`, `GUARDRAILS_CONSOLE_TLS_KEY` | PEM files to serve https; set both. The mods ship over https only, so give a certificate the shipping machines trust, or put a TLS proxy in front. |
| `GUARDRAILS_CONSOLE_BEHIND_TLS_PROXY` | `1` when a TLS proxy stands in front of an address that is not loopback. Without it or a certificate, the console does not start there. |
| `GUARDRAILS_CONSOLE_MAX_MB` | How much the data folder may hold. Default 1024. When it is full, or one file passes 64 MB, a line is refused with status 507 and nothing is removed: move old files away or raise the limit, then restart. |

The dashboard asks for the token: the read token when one is set, otherwise the shared one. On loopback a request whose `Host`
is not a loopback name is refused (DNS rebinding). Folders and files that already exist keep their permissions.
`node scripts/verify-guardrails-log.mjs ~/.claude/guardrails-console` checks every host's chains.

## SIEM export (OCSF)

`node scripts/ocsf-export.mjs [files or folders] > guardrails.ocsf.jsonl` writes one OCSF 1.3 Detection Finding (class 2004)
per line: a guard verdict is a control firing, which SIEMs route as findings. Deny maps to action Denied, observe to
Observed, approved to Approved, allow to Allowed. Splunk (OCSF add-on), Microsoft Sentinel (custom table via DCR) and
Datadog (OCSF pipeline) ingest the file as JSON lines.

Exit codes: 0 when all is exported; 1 when a file's hash chain is broken or some of its lines carry no hash; 2 when a line or a
file could not be exported. The reason is on stderr. With 1 the file is still exported, and each of its events is marked
`unmapped.log_chain: unverified`. A scheduled job should alert on 1 and 2. A file that does not start its chain, and whose
earlier lines are not in the rotated `.1.jsonl` beside it, is named on stderr and its events are marked
`unmapped.log_chain: incomplete`; that alone does not change the exit code.
