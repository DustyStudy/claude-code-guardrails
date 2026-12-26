// node --test scripts/ocsf-export.test.mjs
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { toOcsf } from './ocsf-export.mjs'

const SCRIPT = fileURLToPath(new URL('./ocsf-export.mjs', import.meta.url))
const line = (fields, prev = '0'.repeat(64)) => {
  const body = JSON.stringify({ ts: '2026-12-19T10:00:00.000Z', session_id: 's1', mod: 'aws-guard', version: '0.24.0', user: 'dana', host: 'build-7', model: 'claude-opus-5-5', rule: 'iam-delete', tool: 'Bash', decision: 'deny', reason: 'no', input: 'aws iam delete-role --role-name *', ...fields, prev_hash: prev })
  const hash = createHash('sha256').update(body).digest('hex')
  return { text: `${body.slice(0, -1)},"hash":"${hash}"}`, hash }
}

test('a deny is an OCSF Detection Finding with the actor, device, rule and a Denied action', () => {
  const { text, hash } = line({})
  const event = toOcsf(JSON.parse(text))

  assert.equal(event.class_uid, 2004)
  assert.equal(event.type_uid, 200401)
  assert.equal(event.category_uid, 2)
  assert.equal(event.time, Date.parse('2026-12-19T10:00:00.000Z'))
  assert.equal(event.action_id, 2)
  assert.equal(event.actor.user.name, 'dana')
  assert.equal(event.actor.session.uid, 's1')
  assert.equal(event.device.hostname, 'build-7')
  assert.equal(event.finding_info.analytic.name, 'iam-delete')
  assert.equal(event.finding_info.uid, hash)
  assert.equal(event.metadata.product.feature.name, 'aws-guard')
  assert.equal(event.unmapped.model, 'claude-opus-5-5')
})

test('observe, allow and warn map to their own actions, and a policy rule is kept', () => {
  assert.equal(toOcsf({ decision: 'observe', policy_rule: 'p1' }).action_id, 3)
  assert.equal(toOcsf({ decision: 'observe', policy_rule: 'p1' }).finding_info.analytic.uid, 'p1')
  assert.equal(toOcsf({ decision: 'allow' }).action_id, 1)
  assert.equal(toOcsf({ decision: 'warn' }).action_id, 99)
  assert.equal(toOcsf({ decision: 'approved', policy_rule: 'approval:0123456789abcdef' }).action, 'Approved')
  assert.equal(toOcsf({ decision: 'constructor' }).action, 'constructor')
  // An old line with no identity fields still converts.
  assert.equal(toOcsf({ decision: 'deny', ts: 'bad' }).time, 0)
})

test('the CLI reads a folder and its host subfolders, and names a broken chain on stderr', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-ocsf-'))
  try {
    const first = line({})
    const second = line({ decision: 'observe' }, first.hash)
    writeFileSync(join(dir, 's1.aws-guard.jsonl'), `${first.text}\n${second.text}\n`)
    mkdirSync(join(dir, 'build-7'))
    // A line whose prev_hash names nothing before it in a fresh chain is fine; one edited after hashing is not.
    writeFileSync(join(dir, 'build-7', 's2.tf-lint.jsonl'), `${first.text.replace('"reason":"no"', '"reason":"ok"')}\n`)

    const run = spawnSync(process.execPath, [SCRIPT, dir], { encoding: 'utf8' })
    const events = run.stdout.trim().split('\n').map(one => JSON.parse(one))

    assert.equal(events.length, 3)
    assert.deepEqual(events.map(e => e.action_id).sort(), [2, 2, 3])
    assert.match(run.stderr, /s2\.tf-lint\.jsonl: chain BROKEN/)
    assert.equal(run.status, 1)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('hostile: a log whose hashes were stripped is named on stderr and its events are marked, as a broken one is', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-ocsf-'))
  try {
    const bare = line({ decision: 'allow' }).text.replace(/,"hash":"[0-9a-f]{64}"\}$/, '}')
    writeFileSync(join(dir, 's1.aws-guard.jsonl'), `${bare}\n`)
    writeFileSync(join(dir, 's2.aws-guard.jsonl'), `${line({}).text.replace('"reason":"no"', '"reason":"ok"')}\n`)
    writeFileSync(join(dir, 's3.aws-guard.jsonl'), `${line({ session_id: 's3' }).text}\n`)

    const run = spawnSync(process.execPath, [SCRIPT, dir], { encoding: 'utf8' })
    assert.match(run.stderr, /s1\.aws-guard\.jsonl: NOT CHAINED: the first 1 lines carry no hash/)
    assert.doesNotMatch(run.stderr, /s3/)
    assert.equal(run.status, 1)
    assert.deepEqual(run.stdout.trim().split('\n').map(one => JSON.parse(one).unmapped.log_chain), ['unverified', 'unverified', undefined])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('hostile: a log whose first lines were removed is named on stderr and its events are marked; a rotated one is not', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-ocsf-'))
  try {
    const first = line({})
    const second = line({ decision: 'observe' }, first.hash)
    writeFileSync(join(dir, 's1.aws-guard.jsonl'), `${second.text}\n`)
    writeFileSync(join(dir, 's2.aws-guard.1.jsonl'), `${first.text}\n`)
    writeFileSync(join(dir, 's2.aws-guard.jsonl'), `${second.text}\n`)

    const run = spawnSync(process.execPath, [SCRIPT, dir], { encoding: 'utf8' })
    assert.match(run.stderr, /s1\.aws-guard\.jsonl: INCOMPLETE/)
    assert.doesNotMatch(run.stderr, /s2/)
    assert.deepEqual(run.stdout.trim().split('\n').map(one => JSON.parse(one).unmapped.log_chain), ['incomplete', undefined, undefined])
    assert.equal(run.status, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('hostile: a first prev_hash that is no hashfails the check and never reaches the terminal', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-ocsf-'))
  try {
    const file = join(dir, 's1.aws-guard.jsonl')
    const verify = (...args) => spawnSync(process.execPath, [fileURLToPath(new URL('./verify-guardrails-log.mjs', import.meta.url)), file, ...args], { encoding: 'utf8' })

    for (const prev of ['\u001b[8m', `${'0'.repeat(64)}\u001b[2K`, 'x', '', 7]) {
      writeFileSync(file, `${line({}, prev).text}\n`)
      const run = verify('--anchor', 'a'.repeat(64))
      assert.equal(run.status, 1)
      assert.match(run.stdout, /BROKEN at line 1: prev_hash is not a hash/)
      assert.ok(!run.stdout.includes('\u001b'))
    }

    // A file whose first lines were rotated away starts at another hash, and still passes.
    writeFileSync(file, `${line({}, 'b'.repeat(64)).text}\n`)
    assert.equal(verify().status, 0)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('a line of another shape, or a host folder named like a log file, never ends the export or the check of the logs', () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-ocsf-'))
  try {
    const odd = { toString: 1, valueOf: 1 }
    const lines = [{ ts: odd }, { rule: odd, mod: odd, reason: odd, policy_rule: odd }, { decision: odd }, { decision: 'toString' }, { decision: '__proto__' }, {}]
    let prev
    const text = lines.map(fields => {
      const one = line(fields, prev)
      prev = one.hash
      return `${one.text}\n`
    }).join('')
    mkdirSync(join(dir, '0.a.jsonl'))
    writeFileSync(join(dir, '0.a.jsonl', 's1.aws-guard.jsonl'), text)
    mkdirSync(join(dir, 'build-7'))
    writeFileSync(join(dir, 'build-7', 's2.aws-guard.jsonl'), `${line({}).text}\n`)

    const run = spawnSync(process.execPath, [SCRIPT, dir], { encoding: 'utf8' })
    assert.equal(run.stdout.trim().split('\n').length, lines.length + 1, run.stderr)
    assert.equal(run.status, 0)

    const check = spawnSync(process.execPath, [fileURLToPath(new URL('./verify-guardrails-log.mjs', import.meta.url)), dir], { encoding: 'utf8' })
    assert.equal(check.status, 0, check.stderr)
    assert.equal(check.stdout.trim().split('\n').length, 2)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
