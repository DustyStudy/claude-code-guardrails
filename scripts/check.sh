#!/usr/bin/env bash
# The fast checks that define done: what the required `Mod tests` CI job runs, and what the
# Claude Code Stop hook (.claude/hooks/on-stop.sh) runs in cloud sessions.
#   bash scripts/check.sh
# Needs Node 24 (CI's version) with npm on PATH, and the npm registry reachable for `npm ci`.
# No sign-in and no model calls: the mod tests run offline through the pinned Claude Code.
# CI only: Gitleaks, Checkov, Trivy, zizmor (security-scan.yml) and Scorecard.
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
  fi
}

# The Claude Code release pinned in package-lock.json, checked against its lockfile hash.
run "npm ci" npm ci --no-audit --no-fund
# Every mod's tests, the shared-file copies, plugin.json, marketplace.json and the
# managed-settings example (scripts/test-all.mjs). Skipped if the install failed.
if [[ ${#failed[@]} -eq 0 ]]; then
  run "npm test" env CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 npm test
fi

if [[ ${#failed[@]} -gt 0 ]]; then
  printf 'Failed: %s\n' "${failed[*]}"
  exit 1
fi
