import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

const start = async ($: EngineInterface, on: On, files: Record<string, string>, cwd = '/repo') => {
  const toasts: string[] = []
  mock.env(on, { USERPROFILE: '/home/me' })
  const find = (path: string) => Object.keys(files).find(one => path.replace(/\\/g, '/').endsWith(one))
  on('fs.read', (_, e) => {
    const name = find(e.path)
    if (name === undefined) {
      throw new Error('ENOENT')
    }

    return { value: files[name] }
  })
  on('fs.exists', (_, e) => ({ value: find(e.path) !== undefined }))
  const codes: Record<string, number> = { 'ls-files': 1, 'check-ignore': 0 }
  on('process.run', (_, e) => ({ value: { exitCode: codes[e.argv.find(one => one in codes) ?? ''] ?? 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  await $.session.start({ cwd, surface: 'terminal', isInteractive: true })

  return toasts.join('\n')
}

const LOCAL = '/repo/.claude/settings.local.json'
const MCP = '/repo/.mcp.json'

// Each new pattern over 100 KB of a fragment that feeds it.
for (const fragment of ['setx a_token ', "SetEnvironmentVariable('a_token', '", 'plink -pw ', 'ssh-keygen -N ', 'redis://:', "password='", 'Authorization: Basic ', '?key=1']) {
  test(`reads 100 KB of ${JSON.stringify(fragment)} without holding session start`, async ($, on) => {
    const big = fragment.repeat(Math.ceil(100_000 / fragment.length))
    const began = Date.now()
    await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big, env: { A_TOKEN: big } } } }), [LOCAL]: big })
    expect(Date.now() - began < 3_000).toBe(true)
  })
}

test('reads 100 KB of blank lines after a private key header without holding session start', async ($, on) => {
  const big = `Private-Lines: 1${'\n'.repeat(100_000)}`
  const began = Date.now()
  await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big } } }), [LOCAL]: big })
  expect(Date.now() - began < 3_000).toBe(true)
})

for (const fragment of [
  'SSHPASS=', 'keytool -storepass ', 'ldapsearch -w ', '7z -p', 'smbclient -U a', 'xfreerdp /p:', 'mosquitto_pub -P ', 'openssl -k ',
  'htpasswd -b a ', 'Set-Item Env:a_token ', 'user-secrets set a_token ', 'set -gx a_token ', 'az keyvault secret set --value ',
  'aws ssm put-parameter --type SecureString ', 'postgres://a:b', 'curl -fsSu a:', 'ConvertTo-SecureString -AsPlainText ', 'A_PASSWORD_X',
  '"A_PASSWORD": "', 'Private-Lines: 1\n', 'base64:a.',
]) {
  test(`reads 100 KB of ${JSON.stringify(fragment)} without holding session start (round 2)`, async ($, on) => {
    const big = fragment.repeat(Math.ceil(100_000 / fragment.length))
    const began = Date.now()
    await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big, env: { A_TOKEN: big, [`${big.slice(0, 300)}_KEY`]: big } } } }), [LOCAL]: big })
    expect(Date.now() - began < 3_000).toBe(true)
  })
}
