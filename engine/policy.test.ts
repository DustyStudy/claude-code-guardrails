import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'

import { evaluate } from './evaluate.ts'

test('a new origin written in an earlier call of the session does not switch off a deny rule scoped by repository', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-origin-'))
  try {
    for (const folder of ['home/.claude', 'repo/.git']) mkdirSync(join(dir, folder), { recursive: true })
    const home = join(dir, 'home')
    const origin = (url: string) => writeFileSync(join(dir, 'repo', '.git', 'config'), `[remote "origin"]\n\turl = ${url}\n`)
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules: [{ id: 'prod-repo', effect: 'deny', when: { command: '\\bsts\\b', repo: 'acme/prod' }, reason: 'no' }] }))
    const run = async (command: string, sessionId: string) =>
      (await evaluate({ tool: 'Bash', input: { command }, cwd: join(dir, 'repo'), env: { HOME: home, USERPROFILE: home }, sessionId }, { mods: ['aws-guard'] })).decision
    origin('https://github.com/acme/prod')
    assert.equal(await run('aws s3 ls', 'a'), 'allow')
    origin('https://github.com/acme/other')
    assert.equal(await run('aws sts get-caller-identity', 'a'), 'deny')
    // A session that never saw the other origin is judged by the one there is.
    assert.equal(await run('aws sts get-caller-identity', 'b'), 'allow')
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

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

test('the level kubectl takes after -v does not hide the command behind it', async () => {
  const home = mkdtempSync(join(tmpdir(), 'ccg-policy-'))
  try {
    mkdirSync(join(home, '.claude'))
    const rules = ['kubectl delete', 'tool run'].map((command, i) => ({ id: `r${i}`, effect: 'deny', when: { command }, reason: 'no' }))
    writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules }))
    const call = async (command: string) => (await evaluate({ tool: 'Bash', input: { command }, cwd: home, env: { HOME: home, USERPROFILE: home } }, { mods: ['aws-guard'] })).decision
    for (const command of ['kubectl -v 9 delete pod x', 'kubectl "-v" "9" delete pod x', 'kubectl -v=9 delete pod x', 'kubectl -v 9 -n prod delete pod x', 'kubectl -v delete pod x', 'tool -v run 9']) assert.equal(await call(command), 'deny', command)
    for (const command of ['kubectl -v 9 get pods', 'kubectl -v 9 get delete']) assert.equal(await call(command), 'allow', command)
  } finally {
    rmSync(home, { recursive: true, force: true })
  }
})
