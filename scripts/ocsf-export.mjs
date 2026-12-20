// Converts decision log files (GUARDRAILS_LOG, or the collector's per-host folders) to OCSF 1.3 JSON lines on stdout, for
// Splunk, Microsoft Sentinel, Datadog or any SIEM that reads OCSF.
//   node scripts/ocsf-export.mjs [file.jsonl | folder ...] > guardrails.ocsf.jsonl
// With no path it reads ~/.claude/guardrails-log. A folder's subfolders are read too, one level down. Each line becomes one
// Detection Finding (class 2004): a guard's verdict on an agent's action is a security control firing, which SIEMs route to
// findings and alerts, while API Activity would file it beside ordinary cloud API calls. A file whose hash chain is broken is
// still exported, and named on stderr, so the SIEM holds the evidence and the operator knows it is suspect.
// Needs Node 22.18 or later, which loads the TypeScript decision log as is.
import { readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { verifyLog } from '../mods/aws-guard/hooks/decisionlog.ts'

const LOG = /^[\w-]{1,64}\.[a-z][a-z0-9-]*(\.1)?\.jsonl$/
// OCSF action_id: 1 Allowed, 2 Denied, 3 Observed, 99 Other. severity_id: 1 Informational, 2 Low, 3 Medium.
const ACTION = { allow: [1, 'Allowed', 1], deny: [2, 'Denied', 3], observe: [3, 'Observed', 2], warn: [99, 'Warned', 2], approved: [1, 'Approved', 3] }

/** One decision log line (parsed) as an OCSF 1.3 Detection Finding. Exported for the tests. */
export function toOcsf(entry) {
  const [action_id, action, severity_id] = ACTION[entry.decision] ?? [99, String(entry.decision ?? 'unknown'), 1]
  const time = Date.parse(entry.ts)

  return {
    category_uid: 2,
    category_name: 'Findings',
    class_uid: 2004,
    class_name: 'Detection Finding',
    activity_id: 1,
    activity_name: 'Create',
    type_uid: 200401,
    type_name: 'Detection Finding: Create',
    time: Number.isNaN(time) ? 0 : time,
    severity_id,
    status_id: 1,
    action_id,
    action,
    message: entry.reason ?? '',
    metadata: {
      version: '1.3.0',
      product: { name: 'claude-code-guardrails', vendor_name: 'claude-code-guardrails', version: entry.version ?? '', feature: { name: entry.mod ?? '' } },
      log_name: 'guardrails-log',
      uid: entry.hash ?? '',
      original_time: entry.ts ?? '',
    },
    finding_info: {
      uid: entry.hash ?? '',
      title: `${entry.mod ?? 'guard'}: ${entry.rule ?? ''}`,
      desc: entry.reason ?? '',
      types: [entry.mod ?? ''],
      analytic: { name: entry.rule ?? '', type_id: 1, type: 'Rule', ...(entry.policy_rule ? { uid: entry.policy_rule } : {}) },
    },
    actor: {
      user: { name: entry.user ?? '' },
      session: { uid: entry.session_id ?? '' },
      app_name: 'Claude Code',
    },
    device: { hostname: entry.host ?? '', type_id: 0 },
    unmapped: {
      tool: entry.tool ?? '',
      input: entry.input ?? '',
      model: entry.model ?? '',
      policy_rule: entry.policy_rule ?? '',
      prev_hash: entry.prev_hash ?? '',
    },
  }
}

/** The log files under the paths given: files as named, a folder's log files and its subfolders' (one level). */
export function logFiles(paths) {
  return paths.flatMap(path => {
    if (!statSync(path).isDirectory()) return [path]

    return [path, ...readdirSync(path, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => join(path, entry.name))].flatMap(dir =>
      readdirSync(dir)
        .filter(name => LOG.test(name))
        .sort()
        .map(name => join(dir, name)),
    )
  })
}

async function main() {
  const args = process.argv.slice(2)
  const files = logFiles(args.length > 0 ? args : [join(homedir(), '.claude', 'guardrails-log')])
  let broken = 0

  for (const file of files) {
    const text = readFileSync(file, 'utf8')
    const verdict = await verifyLog(text)

    if (!verdict.ok) {
      broken++
      console.error(`${file}: chain BROKEN at line ${verdict.line}: ${verdict.problem} (exported anyway)`)
    }

    for (const line of text.split('\n')) {
      let entry

      try {
        entry = JSON.parse(line)
      } catch {
        continue
      }

      if (entry && typeof entry === 'object') process.stdout.write(`${JSON.stringify(toOcsf(entry))}\n`)
    }
  }

  process.exitCode = broken > 0 ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main()
}
