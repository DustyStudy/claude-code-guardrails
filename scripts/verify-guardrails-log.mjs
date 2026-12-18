// Checks the hash chain of the decision log (GUARDRAILS_LOG) and reports the first broken line of each file.
//   node scripts/verify-guardrails-log.mjs [file.jsonl | folder ...] [--anchor <hash>]
// With no path it checks ~/.claude/guardrails-log. A file's .1.jsonl, when there, is checked first and must chain into it.
// --anchor names a hash you copied earlier to a place the agent cannot write: a file passes only if its chain still holds it,
// which proves the lines up to it were neither rewritten nor removed. Exit 0 when every file passes, 1 otherwise.
// Needs Node 22.18 or later, which loads the TypeScript decision log as is.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'

import { verifyLog } from '../mods/aws-guard/hooks/decisionlog.ts'

const args = process.argv.slice(2)
const at = args.indexOf('--anchor')
const anchor = at === -1 ? undefined : args.splice(at, 2)[1]

if (anchor !== undefined && !/^[0-9a-f]{64}$/.test(anchor)) {
  console.error('--anchor takes a 64-character hex hash')
  process.exit(1)
}

// The log's own files: <session>.<mod>.jsonl, never a transcript (<uuid>.jsonl).
const LOG = /^[\w-]{1,64}\.[a-z][a-z0-9-]*\.jsonl$/
const files = (args.length > 0 ? args : [join(homedir(), '.claude', 'guardrails-log')]).flatMap(path =>
  statSync(path).isDirectory() ? readdirSync(path).filter(name => LOG.test(name) && !name.endsWith('.1.jsonl')).map(name => join(path, name)) : [path],
)
let failed = false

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

  const note = start === '0'.repeat(64) ? 'from the start' : `from ${start} (lines before it were rotated away or removed)`

  // Only a line's own hash counts: a first prev_hash, or the text anywhere else in a line, can be written by anyone. An anchor
  // whose line has rotated out of both files fails too: anchor a newer head.
  if (anchor !== undefined && !texts.some(([, text]) => text.split('\n').some(line => line.endsWith(`,"hash":"${anchor}"}`)))) {
    console.log(`${file}: BROKEN: the anchor ${anchor} is no longer in the chain`)
    failed = true
    continue
  }

  console.log(`${file}: ok, ${note}, head ${prev}`)
}

process.exit(failed ? 1 : 0)
