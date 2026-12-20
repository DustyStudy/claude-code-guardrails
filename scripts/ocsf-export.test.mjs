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
