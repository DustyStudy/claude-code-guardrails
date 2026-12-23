import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The session's folder and the user's home, both with settings files from `files`; git answers each subcommand with `git`'s exit code.
// `git` 'missing' makes every git run reject, as when git is not installed.
const start = async (
  $: EngineInterface,
  on: On,
  files: Record<string, string>,
  git: Record<string, number> | 'missing' = {},
  env: Record<string, string> = {},
  toasts: string[] = [],
) => {
  mock.env(on, { USERPROFILE: '/home/me', ...env })
  // The host resolves a path its own way on each platform, so a file is matched by its ending.
  const find = (path: string) => Object.keys(files).find(one => path.replace(/\\/g, '/').endsWith(one))
  on('fs.read', (_, e) => {
    const name = find(e.path)
    if (name === undefined) {
      throw new Error('ENOENT')
    }

    return { value: files[name] }
  })
  on('fs.exists', (_, e) => ({ value: find(e.path) !== undefined }))
  const codes = git === 'missing' ? undefined : git
  on('process.run', (_, e) => {
    if (codes === undefined) {
      throw new Error('spawn git ENOENT')
    }

    return { value: { exitCode: codes[e.argv.find(one => one in codes) ?? ''] ?? 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
  })
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  on('classic.ConfigChange', () => ({}))
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })

  return toasts.join('\n')
}

const LOCAL = '/repo/.claude/settings.local.json'
const IGNORED = { 'ls-files': 1, 'check-ignore': 0 }

const MCP = '/repo/.mcp.json'

// Each took seconds, or never ended, while a run before a later literal was unbounded.
for (const fragment of ['docker login ', 'a', '-', 'sshpass ', 'mysql ', 'redis-cli ', 'eyJ-', 'token_a', 'token_1', ' -token', '"password"', 'gh secret set ', 'mongosh ', 'sqlcmd ', 'ConvertTo-SecureString ', 'Authorization: $', "$'", 'http -a ', 'curl -b a=b; ', 'Cookie: a=b; ', '://a1', '_auth ', '${A:-', '${A-aaaaaa', 'http -a a1']) {
  test(`reads 100 KB of ${JSON.stringify(fragment)} without holding session start`, async ($, on) => {
    const big = fragment.repeat(Math.ceil(100_000 / fragment.length))
    const began = Date.now()
    expect(await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big, env: { A: big } } } }), [LOCAL]: big }, IGNORED)).toBe('')
    expect(Date.now() - began < 3_000).toBe(true)
  })
}
