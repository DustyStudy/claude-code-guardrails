import { expect, mock, test } from 'claude-code/testing'

// A one-time approval (shared/policy.ts) on a guard that judges more than the command: what is staged. aws-guard's
// approval.test.ts covers the rest.
const NOW = 5_000_000
const COMMAND = 'git commit -m wip'
// Built at run time, so no scanner reads a fixture as a real key.
const KEY = `AKIA${Array.from({ length: 16 }, (_, i) => 'Q7MZ2PL9XR4TB8VK'[(i * 7) % 16]).join('')}`
const added = (file: string) => `diff --git a/${file} b/${file}\nindex 1111111..2222222 100644\n--- a/${file}\n+++ b/${file}\n@@ -0,0 +1,1 @@\n+key = '${KEY}'\n`
const isManaged = (path: string) => /(claudecode|claude-code)\/guardrails-policy\.json$/i.test(path.replace(/\\/g, '/'))

test('an approval of what a commit held does not cover the same command once other files are staged', async ($, on) => {
  const policy = JSON.stringify({ version: 1, approval: { enabled: true, ttlSeconds: 300 } })
  let staged = added('test/fixture.ts')
  let approvals: { id: string; at: number }[] = []

  mock.store(on)
  mock.env(on, { USERPROFILE: '/home/me' })
  on('state.get', () => ({ value: { value: approvals, version: 1 } }))
  on('clock.now', () => ({ value: NOW }))
  on('session.cwd', () => ({ value: '/repo' }))
  on('session.id', () => ({ value: 'commit-approval' }))
  on('fs.stat', (_, e) => {
    if (!isManaged(e.path)) throw new Error('ENOENT')
    return { value: { kind: 'file', size: policy.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_, e) => {
    if (!isManaged(e.path)) throw new Error('ENOENT')
    return { value: policy }
  })
  on('process.run', (_, e) => {
    const [stdout, exitCode] = e.argv.includes('config')
      ? ['', 1]
      : e.argv.includes('rev-parse')
        ? [e.argv.includes('--show-toplevel') ? '/repo\n' : '/repo/.git\n', 0]
        : [e.argv.includes('--cached') ? staged : '', 0]

    return { value: { stdout, exitCode, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
  })
  on('tool.call', { tool: 'Bash' }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  const deny = async (more: object = {}) => ((await $.tool.call({ tool: 'Bash', command: COMMAND, ...more } as never)) as { deny?: string }).deny
  const id = /Approval id ([0-9a-f]{16})/.exec((await deny()) ?? '')?.[1] ?? ''
  approvals = [{ id, at: NOW }]

  staged = added('src/deploy.ts')
  const other = await deny()
  expect(id).not.toBe('')
  expect(other).toContain('src/deploy.ts')
  expect(other).not.toContain(id)

  // Unspent: the commit the user approved still has its one run, in the sandbox only.
  staged = added('test/fixture.ts')
  const outside = await deny({ dangerouslyDisableSandbox: true })
  expect(outside).toContain('outside the sandbox')
  expect(outside).not.toContain(id)
  expect(await deny()).toBeUndefined()
  expect(await deny()).toContain(id)
})
