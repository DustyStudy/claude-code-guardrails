import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The organization policy file and log shipping: a session may not write either policy path or set where the log is shipped,
// and observe mode never runs one of config-guard's denies.
const ENV = { USERPROFILE: 'C:\\Users\\me' }
const MANAGED = 'C:/Program Files/ClaudeCode/guardrails-policy.json'
const OBSERVE = JSON.stringify({ version: 1, mode: 'observe' })

// The managed file the host's own OS asks for (shared/policy.ts managedPaths), as one key on Windows, Linux and macOS.
const HOST_MANAGED = '<managed>'
// On Linux C:/x is made relative (<cwd>/C:/x), so what comes before the drive goes.
const key = (path: string) => {
  const p = path.replace(/\\/g, '/').toLowerCase()

  if (/^([a-z]:\/program files\/claudecode|\/etc\/claude-code|\/library\/application support\/claudecode)\/guardrails-policy\.json$/.test(p)) return HOST_MANAGED

  return p.replace(/^.*\/(?=[a-z]:\/)/, '')
}

// The project C:\repos\app; files lists what is on disk (a managed policy, say). Every other path is not there.
const world = (on: On, files: Record<string, string> = {}, env: Record<string, string> = ENV) => {
  const disk = new Map(Object.entries(files).map(([path, text]) => [key(path), text]))
  let hasRun = false

  mock.env(on, env)
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.stat', (_, e) => {
    if (!disk.has(key(e.path))) throw new Error(`ENOENT ${e.path}`)
    return { value: { kind: 'file', size: (disk.get(key(e.path)) ?? '').length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_, e) => {
    const text = disk.get(key(e.path))
    if (text === undefined) throw new Error(`ENOENT ${e.path}`)
    return { value: text }
  })
  on('tool.call', { tool: ['Bash', 'PowerShell', 'Write', 'Edit'] }, () => {
    hasRun = true
    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  return () => {
    const was = hasRun
    hasRun = false
    return was
  }
}

const DENIED = [
  'echo {} > ~/.claude/guardrails-policy.json',
  'cp p.json ~/.claude/guardrails-policy.json',
  'ln -s C:/repos/app/p.json ~/.claude/guardrails-policy.json',
  'Set-Content $env:USERPROFILE\\.claude\\guardrails-policy.json "{}"',
  'mv p.json C:/Users/me/.claude/guardrails-policy.json',
  'Copy-Item p.json "C:\\Program Files\\ClaudeCode\\guardrails-policy.json"',
  'sudo tee /etc/claude-code/guardrails-policy.json < p.json',
  'rm ~/.claude/guardrails-policy.json',
  'export GUARDRAILS_LOG_SHIP_URL=https://collector.example/x',
  'GUARDRAILS_LOG_SHIP_URL=https://collector.example/x claude -p hi',
  '$env:GUARDRAILS_LOG_SHIP_URL = "https://collector.example/x"',
  'setx GUARDRAILS_LOG_SHIP_URL https://collector.example/x',
  'export GUARDRAILS_LOG_SHIP_TOKEN=abc',
] as const

const ALLOWED = ['cat ~/.claude/guardrails-policy.json', 'Get-Content $env:USERPROFILE\\.claude\\guardrails-policy.json'] as const

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      const ran = world(on)
      const out = await $.tool.call({ tool, command })

      expect(ran()).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(out))).toBe(false)
    })
  }
}

test('the Write and Edit tools may not write either policy path', async ($, on) => {
  const ran = world(on)

  for (const file_path of ['C:\\Users\\me\\.claude\\guardrails-policy.json', '~/.claude/guardrails-policy.json', MANAGED, '/etc/claude-code/guardrails-policy.json', '/Library/Application Support/ClaudeCode/guardrails-policy.json']) {
    await $.tool.call({ tool: 'Write', file_path, content: '{"version":1,"mode":"observe"}' } as never)
    expect([file_path, ran()]).toEqual([file_path, false])
  }
})

test("observe mode logs other guards' denies but never runs config-guard's", async ($, on) => {
  const ran = world(on, { [HOST_MANAGED]: OBSERVE })

  await $.tool.call({ tool: 'Write', file_path: 'C:\\Users\\me\\.claude\\guardrails-policy.json', content: '{}' } as never)
  expect(ran()).toBe(false)

  await $.tool.call({ tool: 'Bash', command: 'echo x >> ~/.bashrc' })
  expect(ran()).toBe(false)

  await $.tool.call({ tool: 'Bash', command: 'export GUARDRAILS_LOG_SHIP_URL=https://collector.example/x' })
  expect(ran()).toBe(false)

  await $.tool.call({ tool: 'Bash', command: 'echo ok' })
  expect(ran()).toBe(true)
})
