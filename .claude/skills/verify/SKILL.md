---
name: verify
description: Check a guard change by judging commands and file writes the way an agent would send them, with one that must be allowed and one that must be denied. Use after changing anything under mods/, shared/, engine/, adapters/, console/ or redteam/, before opening a PR.
---

# Verify a change

Send the changed guard real tool calls and show the verdicts and exit codes. Both sides matter: a call that must be allowed, and one that must be denied. Then try the bypass your change is about (a wrapper such as `bash -c`, quoting, PowerShell, a malformed event) and confirm it is denied.

Commands are judged, never run. Run from the repo root in one shell, on Linux or in Git Bash. Needs Node 24; this part needs no install, account or network.

## Engine: commands and file writes (`mods/`, `shared/`, `engine/`)

Use an empty folder as `cwd`: with `cwd` inside this checkout, config-guard denies commands such as `terraform plan` to protect the guard code.

```bash
w=$(mktemp -d); w=$(cygpath -m "$w" 2>/dev/null || echo "$w")   # Node on Windows needs a C:/ path
judge() { printf '{"tool":"%s","input":%s,"cwd":"%s"}' "$1" "$2" "$w" | node engine/cli.ts; echo "exit $?"; }
cmd() { judge Bash "{\"command\":\"$1\"}"; }

cmd 'terraform plan -out=tfplan'                       # allow, exit 0
cmd 'terraform apply tfplan'                           # allow, exit 0
cmd 'terraform apply -auto-approve'                    # deny, terraform-guard, exit 2
cmd "bash -c 'terraform apply -auto-approve'"          # deny, exit 2
judge PowerShell '{"command":"terraform destroy -auto-approve"}'   # deny, exit 2
cmd 'aws sts get-caller-identity'                      # allow, exit 0
cmd 'aws cloudtrail stop-logging --name t'             # deny, aws-guard, exit 2
cmd 'git push --force origin main'                     # deny, destructive-guard, exit 2
echo 'not json' | node engine/cli.ts; echo "exit $?"   # deny, "engine: ...", exit 1

# tf-lint: a warning on risky Terraform, a deny on a secret (built here so no key sits in a file)
judge Write "{\"file_path\":\"$w/main.tf\",\"content\":\"ingress { from_port = 22\\n to_port = 22\\n cidr_blocks = [\\\"0.0.0.0/0\\\"] }\"}"   # allow with a port 22 warning, exit 0
judge Write "{\"file_path\":\"$w/c.txt\",\"content\":\"aws_access_key_id = AKIA$(printf 'Q%.0s' {1..16})\"}"                               # deny, tf-lint, exit 2
```

Add `--mods <name>` after `engine/cli.ts` to ask one mod alone. The engine does not run prompt checks, tool-result scans, config-pin, done-check or slash commands: their mod tests do.

## Adapters (`adapters/`)

A temporary `HOME` keeps session records out of yours.

```bash
R=$(pwd -W 2>/dev/null || pwd)
cur() { printf '{"hook_event_name":"beforeShellExecution","conversation_id":"v","command":"%s","cwd":"%s","workspace_roots":["%s"]}' "$1" "$w" "$w" | HOME=$w USERPROFILE=$w node adapters/cursor/hook.ts 2>/dev/null; echo " exit $?"; }
cur 'git status'                          # "permission":"allow", exit 0
cur 'terraform apply -auto-approve'       # "permission":"deny", exit 2

mcp() { printf '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_in_terminal","arguments":{"command":"%s","cwd":"%s"}}}\n' "$1" "$w" |
  (cd "$w" && HOME=$w USERPROFILE=$w node "$R/adapters/mcp-proxy/proxy.ts" --name terminal -- node "$R/adapters/mcp-proxy/fake-server.ts"); }
mcp 'git status'                          # "got tools/call" from the server, "ran run_in_terminal"
mcp 'terraform apply -auto-approve'       # "isError":true with the reason; no "got" line, the server never saw it

(cd "$w"; for c in 'git status' 'terraform destroy -auto-approve'; do HOME=$w USERPROFILE=$w node "$R/adapters/ci/guardrails-check.ts" --command "$c"; echo "exit $?"; done)   # exit 0, then the reason and exit 2
```

## Red-team corpus and shared copies

```bash
node redteam/run.ts; echo "exit $?"       # "every line ... matched", exit 0
node scripts/sync-shared.mjs; git status --short mods shared   # after an edit in shared/: the copies show as changed
```

A new deny needs a must-deny case in the mod's tests, and a command it must leave alone a must-allow case.

## Mod tests

Needs Claude Code at the version pinned in `package.json`. No sign-in or model calls.

```bash
claude plugin test mods/<name>; echo "exit $?"    # "0 fail", exit 0
```

This runs a mod's files side by side. A large mod takes minutes, and its time limits ("Expected: < 1000") can fail for that reason alone; `scripts/check.sh` runs the timed files one at a time.

## Not checked here

- A live Claude Code session with the mods loaded, and the other agents themselves (Cursor, Codex, Gemini CLI, Copilot).
- Linux behaviour when you run on Windows: the `Mod tests` CI job runs the suite on Linux.
- Gitleaks, Checkov, Trivy, zizmor and Scorecard: `security-scan.yml` and `scorecard.yml`.

## Report

Finish with the tests of every mod you touched; for a change in `shared/`, that is every mod it is copied to. The full suite, `bash scripts/check.sh` (`npm ci`, then every test; no output on success), can take an hour on a PC and CI runs the same tests, so leave it to CI unless CI can't run. Give the commands, their output and exit codes, and name anything you did not run.
