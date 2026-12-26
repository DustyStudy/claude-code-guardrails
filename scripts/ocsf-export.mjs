// Converts decision log files (GUARDRAILS_LOG, or the collector's per-host folders) to OCSF 1.3 JSON lines on stdout, for
// Splunk, Microsoft Sentinel, Datadog or any SIEM that reads OCSF.
//   node scripts/ocsf-export.mjs [file.jsonl | folder ...] > guardrails.ocsf.jsonl
// With no path it reads ~/.claude/guardrails-log. A folder's subfolders are read too, one level down. Each line becomes one
// Detection Finding (class 2004): a guard's verdict on an agent's action is a security control firing, which SIEMs route to
// findings and alerts, while API Activity would file it beside ordinary cloud API calls. A file whose hash chain is broken, or
// that has lines with no hash, is still exported, named on stderr and marked in each event (unmapped.log_chain: unverified), so the
// SIEM holds the evidence and the operator knows it is suspect.
// A file whose first lines are gone (rotated away twice, or removed) is named on stderr and marked log_chain: incomplete.
// Exit 0 when all is exported, 1 when a file is suspect, 2 when a line or file could not be exported (named on stderr).
// Needs Node 22.18 or later, which loads the TypeScript decision log as is.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

import { verifyLog } from '../mods/aws-guard/hooks/decisionlog.ts'

const GENESIS = '0'.repeat(64)
const LOG = /^[\w-]{1,64}\.[a-z][a-z0-9-]*(\.1)?\.jsonl$/
// OCSF action_id: 1 Allowed, 2 Denied, 3 Observed, 99 Other. severity_id: 1 Informational, 2 Low, 3 Medium.
const ACTION = { allow: [1, 'Allowed', 1], deny: [2, 'Denied', 3], observe: [3, 'Observed', 2], warn: [99, 'Warned', 2], approved: [1, 'Approved', 3] }

// A field as text: a line comes from any machine that can reach the collector, so a field can hold anything JSON can.
const text = value => (typeof value === 'string' ? value : value === undefined || value === null ? '' : JSON.stringify(value))

/** One decision log line (parsed) as an OCSF 1.3 Detection Finding, with what is wrong with its file's hash chain, if anything. Exported for the tests. */
export function toOcsf(entry, chain = '') {
  const [action_id, action, severity_id] = Object.hasOwn(ACTION, text(entry.decision)) ? ACTION[entry.decision] : [99, text(entry.decision) || 'unknown', 1]
  const time = Date.parse(text(entry.ts))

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
    message: text(entry.reason),
    metadata: {
      version: '1.3.0',
      product: { name: 'claude-code-guardrails', vendor_name: 'claude-code-guardrails', version: text(entry.version), feature: { name: text(entry.mod) } },
      log_name: 'guardrails-log',
      uid: text(entry.hash),
      original_time: text(entry.ts),
    },
    finding_info: {
      uid: text(entry.hash),
      title: `${text(entry.mod) || 'guard'}: ${text(entry.rule)}`,
      desc: text(entry.reason),
      types: [text(entry.mod)],
      analytic: { name: text(entry.rule), type_id: 1, type: 'Rule', ...(entry.policy_rule ? { uid: text(entry.policy_rule) } : {}) },
    },
    actor: {
      user: { name: text(entry.user) },
      session: { uid: text(entry.session_id) },
      app_name: 'Claude Code',
    },
    device: { hostname: text(entry.host), type_id: 0 },
    unmapped: {
      tool: text(entry.tool),
      input: text(entry.input),
      model: text(entry.model),
      policy_rule: text(entry.policy_rule),
      prev_hash: text(entry.prev_hash),
      ...(chain ? { log_chain: chain } : {}),
    },
  }
}

/** The log files under the paths given: files as named, a folder's log files and its subfolders' (one level). */
export function logFiles(paths) {
  return paths.flatMap(path => {
    if (!statSync(path).isDirectory()) return [path]

    return [path, ...readdirSync(path, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => join(path, entry.name))].flatMap(dir =>
      readdirSync(dir, { withFileTypes: true })
        // A folder can have a log file's name: the collector names one after each host.
        .filter(entry => entry.isFile() && LOG.test(entry.name))
        .map(entry => entry.name)
        .sort()
        .map(name => join(dir, name)),
    )
  })
}

// The last hash of the file a log rotated into (its .1.jsonl), or undefined when there is none.
const headBefore = async file => {
  const before = file.replace(/(?<!\.1)\.jsonl$/, '.1.jsonl')

  return before !== file && existsSync(before) ? (await verifyLog(readFileSync(before, 'utf8'))).head : undefined
}

async function main() {
  const args = process.argv.slice(2)
  const files = logFiles(args.length > 0 ? args : [join(homedir(), '.claude', 'guardrails-log')])
  let broken = 0
  let missed = 0

  for (const file of files) {
    let text

    try {
      text = readFileSync(file, 'utf8')
    } catch (error) {
      missed++
      console.error(`${file}: NOT EXPORTED: ${error.message}`)
      continue
    }

    const verdict = await verifyLog(text)
    let chain = ''

    // What stood before the first line: the file this one continues, when it is still there.
    if (verdict.ok && verdict.legacy === 0 && verdict.start !== GENESIS && verdict.start !== (await headBefore(file))) {
      chain = 'incomplete'
      console.error(`${file}: INCOMPLETE: the lines before its first one were rotated away or removed (exported)`)
    }

    if (!verdict.ok || verdict.legacy > 0) chain = 'unverified'

    if (!verdict.ok) {
      broken++
      console.error(`${file}: chain BROKEN at line ${verdict.line}: ${verdict.problem} (exported anyway)`)
    } else if (verdict.legacy > 0) {
      broken++
      console.error(`${file}: NOT CHAINED: the first ${verdict.legacy} lines carry no hash (written before the chain, or stripped; exported anyway)`)
    }

    for (const [i, line] of text.split('\n').entries()) {
      let entry

      try {
        entry = JSON.parse(line)
      } catch {
        continue
      }

      if (!entry || typeof entry !== 'object') continue

      try {
        process.stdout.write(`${JSON.stringify(toOcsf(entry, chain))}\n`)
      } catch (error) {
        missed++
        console.error(`${file}: line ${i + 1} NOT EXPORTED: ${error.message}`)
      }
    }
  }

  process.exitCode = missed > 0 ? 2 : broken > 0 ? 1 : 0
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main()
}
