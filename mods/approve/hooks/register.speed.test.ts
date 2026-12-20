import { expect, mock, test } from 'claude-code/testing'

// Recording an approval reads the policy and writes one value: well inside the engine's budget.
test('recording an approval is quick', async ($, on) => {
  const text = JSON.stringify({ version: 1, approval: { enabled: true, ttlSeconds: 300 } })

  mock.store(on)
  on('clock.now', () => ({ value: 1 }))
  on('env.get', () => ({ value: undefined }))
  on('fs.stat', (_, e) => ({ value: { kind: 'file', size: text.length, mtimeMs: 0, isLink: false, realPath: e.path } }))
  on('fs.read', () => ({ value: text }))
  on('fs.list', () => ({ value: [] }))
  on('fs.write', () => ({ value: undefined }))

  const started = Date.now()

  await $.command.run({ command: 'guardrails-approve', args: '0123456789abcdef', origin: { kind: 'composer' } } as never)
  expect(Date.now() - started).toBeLessThan(2000)
})
