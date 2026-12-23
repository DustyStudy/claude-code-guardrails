import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { evaluate } from './evaluate.ts'

test("the user's own deny rules hold in the engine, and a long command is matched against them in linear time", async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const rules = [{ id: 'no-ssm', effect: 'deny', when: { command: '\\bssm send-command\\b', gitBranch: 'x', awsProfile: 'prod' }, reason: 'not here' }]
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules }))
    const call = (command: string) => evaluate({ tool: 'Bash', input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })

    assert.match((await call('cd x && aws ssm --profile prod send-command')).reason ?? '', /policy rule no-ssm/)
    assert.equal((await call('aws ssm list-commands')).decision, 'allow')

    for (const piece of ['"', "'", '\\', '\\"', '"\\', '" ', '-a ', '--a b ', 'a', ' ', '\n', ';', '"a b" ', '`', '^\n', "$'", "$'\\", 'AWS_', ' -a-', '{', '>', '1', '1>', '$(', '(', ')', '$(a)', '--a $(b)', '--a=', 'env ', 'env -a ', 'start ', 'start "', 'start /a ', 'HOME ', '-u ', '{a', '`a` ', '`a']) {
      const started = performance.now()
      await call(`aws ssm ${piece.repeat(Math.ceil(1_000_000 / piece.length))} send-command`)
      const took = performance.now() - started
      assert.ok(took < 5_000, `${JSON.stringify(piece)}: ${Math.round(took)} ms`)
    }
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})
