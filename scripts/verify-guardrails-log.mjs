// Checks the hash chain of the decision log (GUARDRAILS_LOG) and reports the first broken line of each file.
//   node scripts/verify-guardrails-log.mjs [file.jsonl | folder ...] [--anchor <hash>]
// With no path it checks ~/.claude/guardrails-log. A file's .1.jsonl, when there, is checked first and must chain into it.
// A folder's subfolders are checked too, one level down: the collector (console/server.mjs) keeps one folder per host.
// Lines with the identity fields (user, host, model, policy_rule) chain exactly as older lines do: the hash is over the text.
// --anchor names a line hash you copied earlier, with its file's name, to a place the agent cannot write; give that one file. It
// passes only if the file's chain (with its .1.jsonl) still holds that line and starts at GENESIS, which proves that line and every
// line before it were neither rewritten nor removed. Once the file has rotated twice its start is gone, and so is the proof: anchor
// a newer head. A file whose chain began after lines with no hash (written before the chain) loses them unnoticed if they are
// stripped. Exit 0 when every file passes, 1 otherwise.
// Needs Node 22.18 or later, which loads the TypeScript decision log as is.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import { verifyLog } from '../mods/aws-guard/hooks/decisionlog.ts'

const GENESIS = '0'.repeat(64)
const args = process.argv.slice(2)
const at = args.indexOf('--anchor')
const anchor = at === -1 ? undefined : String(args.splice(at, 2)[1])

if (anchor !== undefined && !/^[0-9a-f]{64}$/.test(anchor)) {
  console.error('--anchor takes a 64-character hex hash')
  process.exit(1)
}

// An anchor belongs to one file: in a folder, a copy of the file kept under another name would hold it after the file was rewritten.
if (anchor !== undefined && (args.length !== 1 || statSync(args[0]).isDirectory())) {
  console.error('--anchor checks one log file: name the file the hash was copied from')
  process.exit(1)
}

// The log's own files: <session>.<mod>.jsonl and its .1.jsonl, never a transcript (<uuid>.jsonl). A .1.jsonl is checked with its
// newer file, or alone when that file is gone.
const LOG = /^[\w-]{1,64}\.[a-z][a-z0-9-]*(\.1)?\.jsonl$/
const newer = path => path.replace(/\.1\.jsonl$/, '.jsonl')
const files = (args.length > 0 ? args : [join(homedir(), '.claude', 'guardrails-log')]).flatMap(path => {
  if (!statSync(path).isDirectory()) return [path]
  return [path, ...readdirSync(path, { withFileTypes: true }).filter(entry => entry.isDirectory()).map(entry => join(path, entry.name))].flatMap(dir => {
    const names = readdirSync(dir, { withFileTypes: true }).filter(entry => entry.isFile() && LOG.test(entry.name)).map(entry => entry.name)

    return names.filter(name => !name.endsWith('.1.jsonl') || !names.includes(newer(name))).map(name => join(dir, name))
  })
})
let failed = false
let anchored = false

if (files.length === 0) {
  console.log('No log files found.')
}

for (const file of files) {
  const before = file.replace(/(?<!\.1)\.jsonl$/, '.1.jsonl')
  const texts = [...(before !== file && existsSync(before) ? [[before, readFileSync(before, 'utf8')]] : []), [file, readFileSync(file, 'utf8')]]
  let prev
  let start
  let broken = ''

  for (const [path, text] of texts) {
    const verdict = await verifyLog(text, prev)

    // Lines with no hash pass verifyLog only at a file's start; here they fail, since stripping the hashes hides any edit.
    broken = !verdict.ok
      ? `${path}: BROKEN at line ${verdict.line}: ${verdict.problem}`
      : verdict.legacy > 0
        ? `${path}: NOT CHAINED: the first ${verdict.legacy} lines carry no hash (written before the chain, or stripped)`
        : ''
    if (broken) break

    start ??= verdict.start
    prev = verdict.head
  }

  if (broken) {
    console.log(broken)
    failed = true
    continue
  }

  const note = start === GENESIS ? 'from the start' : `from ${start} (lines before it were rotated away or removed)`

  // Only a line's own hash counts: a first prev_hash, or the text anywhere else in a line, can be written by anyone.
  if (anchor !== undefined && texts.some(([, text]) => text.split('\n').some(line => line.endsWith(`,"hash":"${anchor}"}`)))) {
    anchored = true

    if (start !== GENESIS) {
      console.log(`${file}: BROKEN: holds the anchor, but the lines before it are gone (rotated away or removed)`)
      failed = true
      continue
    }
  }

  console.log(`${file}: ok, ${note}, head ${prev}`)
}

if (anchor !== undefined && !anchored && !failed) {
  console.log(`BROKEN: no file holds the anchor ${anchor} (its file was removed, renamed or rewritten)`)
  failed = true
}

process.exit(failed ? 1 : 0)
