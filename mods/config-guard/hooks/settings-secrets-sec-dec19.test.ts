import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Fake values built at run time, so no fixture reads as a real key to a scanner.
const AWS = `AKIA${'X'.repeat(16)}`
const GITHUB = `ghp_${'a1'.repeat(18)}`
const OPENAI = `sk-${'z9'.repeat(12)}`
const AUTH = ['Author', 'ization: Bearer'].join('')
const SLACK_APP = ['xapp', '1', 'A0'.repeat(8)].join('-')
const SLACK_HOOK = `${['hooks', 'slack', 'com'].join('.')}/services/T${'A1'.repeat(4)}/B${'C2'.repeat(4)}/${'d3'.repeat(12)}`
const AZURE = `Account${'Key'}=${'Ab1+'.repeat(21)}Ab==`
const PGP = `-----BEGIN ${'PGP PRIVATE'} KEY BLOCK-----`
const API_KEY_RULE = ['abcdef', '123456'].join('')

const settings = (...allow: string[]) => JSON.stringify({ permissions: { allow } })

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
  // config-guard's own hooks ask where the session runs.
  on('session.cwd', () => ({ value: '/repo' }))
  on('classic.ConfigChange', () => ({}))
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })

  return toasts.join('\n')
}

const LOCAL = '/repo/.claude/settings.local.json'
const IGNORED = { 'ls-files': 1, 'check-ignore': 0 }
const R = (s: string, n: number) => s.repeat(n)
const KEY = `k9${R('Zx7', 8)}`
const HEX40 = R('0a1b2c3d', 5)
const PW = ['hunter', '2pw'].join('')
const ENV = (name: string, value: string) => JSON.stringify({ env: { [name]: value } })
const MCPS = (server: unknown) => JSON.stringify({ mcpServers: { a: server } })
const CASES: readonly (readonly [string, string])[] = [
  ['httpie -a user:pass', `Bash(http -a admin:${PW} https://api.example.com)`],
  ['xh -a user:pass', `Bash(xh -a admin:${PW} https://api.example.com)`],
  ['url user-only token', `Bash(git clone https://${HEX40}@github.com/o/r.git)`],
  ['mcp url user-only token', MCPS({ url: `https://${HEX40}@mcp.example.com/sse` })],
  ['curl -H Cookie', `Bash(curl -H "Cookie: session=${KEY}" https://x)`],
  ['curl -H Cookie second', `Bash(curl -H "Cookie: theme=dark; session=${KEY}" https://x)`],
  ['curl -b cookie', `Bash(curl -b "session=${KEY}" https://x)`],
  ['curl -sb cookie', `Bash(curl -sb session=${KEY} https://x)`],
  ['curl --cookie', `Bash(curl --cookie session=${KEY} https://x)`],
  ['tailscale --authkey=', `Bash(tailscale up --authkey=${KEY})`],
  ['tailscale --authkey', `Bash(tailscale up --authkey ${KEY})`],
  ['npm _auth', `Bash(npm config set _auth=${KEY}==)`],
  ['npm _auth space', `Bash(npm config set _auth ${KEY})`],
  ['--api-secret', `Bash(cld config --api-secret ${KEY})`],
  ['--webhook-secret', `Bash(tool --webhook-secret ${KEY})`],
  ['bcp -P', `Bash(bcp t out f -S srv -U sa -P ${PW})`],
  ['osql -P', `Bash(osql -S srv -U sa -P ${PW})`],
  ['claude.json allowedTools', JSON.stringify({ projects: { '/repo': { allowedTools: [`Bash(PGPASSWORD=${PW} psql)`] } } })],
  ['gcpAuthRefresh', JSON.stringify({ gcpAuthRefresh: `tool login --password ${PW}` })],
  ['other top-level command', JSON.stringify({ subagentStatusLine: { type: 'command', command: `tool --password ${PW}` } })],
  ['env default', MCPS({ command: 'npx', env: { DB_PASSWORD: `\${DB_PASSWORD:-${PW}}` } })],
  ['header default', MCPS({ url: 'https://x', headers: { 'X-API-Key': `\${KEY:-${KEY}}` } })],
  ['rule default', `Bash(curl -u admin:\${PW:-${PW}} https://x)`],
  ['https -a', `Bash(https -a admin:${PW} api.example.com)`],
  ['http -a after url', `Bash(http GET https://api.example.com -a admin:${PW})`],
  ['http bearer -a', `Bash(http -A bearer -a ${KEY} https://x)`],
  ['url token, empty password', `Bash(git clone https://${HEX40}:@github.com/o/r.git)`],
  ['url token pip', `Bash(pip install git+https://${HEX40}@github.com/o/r.git)`],
  ['cookie wget header', `Bash(wget --header "Cookie: sid=${KEY}" https://x)`],
  ['cookie glued', `Bash(curl -bsid=${KEY} https://x)`],
  ['cookie mcp header', MCPS({ url: 'https://x', headers: { Cookie: `sid=${KEY}` } })],
  ['-AuthKey', `Bash(Connect-Thing -AuthKey ${KEY})`],
  ['--consumer_secret=', `Bash(tool --consumer_secret=${KEY})`],
  ['mcp args authkey', MCPS({ command: 'tailscale', args: ['up', '--authkey', KEY] })],
  ['_authToken space', `Bash(npm config set _authToken ${KEY})`],
  ['registry _auth', `Bash(npm config set //reg.example.com/:_auth=${KEY}==)`],
  ['bcp -P glued', `Bash(bcp t out f -S srv -U sa -P${PW})`],
  ['fooHelper', JSON.stringify({ fooHelper: `tool --password ${PW}` })],
  ['default in args', MCPS({ command: 'npx', args: ['srv', '--api-key', `\${K:-${KEY}}`] })],
  ['default bearer', MCPS({ url: 'https://x', headers: { Authorization: `Bearer \${T:-${KEY}}` } })],
  ['default, no colon', `Bash(curl -u admin:\${PW-${PW}} https://x)`],
  ['default, assigned', `Bash(curl -u admin:\${PW:=${PW}} https://x)`],
  ['default in a default', `Bash(curl -u admin:\${A:-\${B:-${PW}}} https://x)`],
  ['project nested oauth', JSON.stringify({ projects: { '/r': { mcpServers: { a: { url: 'https://x', oauth: { clientSecret: PW } } } } } })],
  ['nested oauth clientSecret', MCPS({ url: 'https://x', oauth: { clientId: 'abc', clientSecret: PW } })],
]
const ALLOW: readonly (readonly [string, string])[] = [
  ['httpie no auth', 'Bash(http GET https://api.example.com/a:b -v)'],
  ['httpie -a var', 'Bash(http -a admin:$PW https://api.example.com)'],
  ['url -a text', 'Bash(curl http://x/y -a k:v)'],
  ['url user', 'Bash(git clone https://deploy-bot-2@git.example.com/o/r.git)'],
  ['ssh url', 'Bash(git clone ssh://git@github.com/o/r.git)'],
  ['sentry dsn', JSON.stringify({ env: { SENTRY_DSN: `https://${R('0a1b2c3d', 4)}@o1.ingest.sentry.io/2` } })],
  ['curl -b file', 'Bash(curl -b cookies2024backup.txt https://x)'],
  ['curl -b prefs', 'Bash(curl -b "theme=dark; lang=en-US; v=2" https://x)'],
  ['curl -b var', 'Bash(curl -b "session=$SESSION_COOKIE_2" https://x)'],
  ['curl --data-binary', 'Bash(curl --data-binary name=build2024output.tar.gz https://x)'],
  ['authkey var', 'Bash(tailscale up --authkey $TS_AUTHKEY_2)'],
  ['authkey file', 'Bash(tailscale up --authkey=file:/etc/ts/key)'.replace('--authkey=file:', '--auth-key-file ')],
  ['npm _auth var', 'Bash(npm config set _auth=$NPM_AUTH_2)'],
  ['_auth prose', 'Bash(git commit -m "rename _auth middleware")'],
  ['--api-secret var', 'Bash(cld config --api-secret $CLD_SECRET_2)'],
  ['pull secret name', 'Bash(oc create sa x --image-pull-secret regcred-2024)'],
  ['bcp -S', 'Bash(bcp t out f -S srv2024 -T)'],
  ['claude.json allowedTools plain', JSON.stringify({ projects: { '/repo': { allowedTools: ['Bash(psql -h db2.example.com)', 'Read'] } } })],
  ['gcpAuthRefresh plain', JSON.stringify({ gcpAuthRefresh: 'gcloud auth login --update-adc', model: 'opus', outputStyle: 'Explanatory' })],
  ['top-level command plain', JSON.stringify({ subagentStatusLine: { type: 'command', command: '~/.claude/status2.sh' } })],
  ['env default short', MCPS({ command: 'npx', env: { SLACK_TOKEN: '${SLACK_TOKEN:-x}', PORT: '${PORT:-8080123}' } })],
  ['rsync -a', 'Bash(rsync -a src/ host2:/var/www)'],
  ['docker -a', 'Bash(docker run -e PROTO=http -a stdout img:v2)'],
  ['http -a asks', 'Bash(http -a admin https://x/api2)'],
  ['http -a user, var', 'Bash(http -a deploy-user-2024:$PW https://x)'],
  ['http fields', 'Bash(http POST https://x/api X-Ver:2 name=build2 -v)'],
  ['url with @ in path', 'Bash(curl https://example.com/users/a1b2c3d4-e5f6-7890-abcd-ef1234567890@v2)'],
  ['curl -d', 'Bash(curl -X POST https://x -d "build=release2024candidate")'],
  ['curl -c and -b files', 'Bash(curl -c jar2024session.txt -b jar2024session.txt https://x)'],
  ['curl --cookie-jar', 'Bash(curl --cookie-jar name=jar2024session https://x)'],
  ['cookie braces var', 'Bash(curl -b "session=${SESSION_COOKIE_2}" https://x)'],
  ['--api-secret-name', 'Bash(tool --api-secret-name prod-secret-2024)'],
  ['docker --secret', 'Bash(docker build --secret id=npm2024,src=.npmrc .)'],
  ['_auth in code', 'Bash(grep -rn "_auth = " src/)'],
  ['default url and path', MCPS({ command: '${NODE_BIN:-/usr/local/bin/node18}', env: { API_URL: '${API_URL:-https://api2.example.com/v1}', LOG: '${LOG_LEVEL:-warning}' } })],
  ['default in a rule', 'Bash(echo ${BUILD_DIR:-build/out2024})'],
  ['settings objects', JSON.stringify({ permissions: { allow: ['Read'], defaultMode: 'acceptEdits' }, statusLine: { type: 'command', command: 'bash ~/.claude/statusline-v2.sh' }, sandbox: { enabled: true }, apiKeyHelper: '/usr/local/bin/get-key-v2.sh' })],
  ['nested oauth ids', MCPS({ url: 'https://x', oauth: { clientId: 'abc123def456', callbackPort: 8080, scopes: 'read2 write2' } })],
]
for (const [name, body, flagged] of [...CASES.map(c => [...c, true] as const), ...ALLOW.map(c => [...c, false] as const)]) {
  test(`dec19 ${name}`, async ($, on) => {
    const text = body.startsWith('{') ? body : JSON.stringify({ permissions: { allow: [body] } })
    const toast = await start($, on, { [name.startsWith('claude.json') ? '/home/me/.claude.json' : LOCAL]: text }, IGNORED)
    expect(/literal secret/.test(toast)).toBe(flagged)
  })
}
test('dec19 scans HOME when USERPROFILE is set too', async ($, on) => {
  const toast = await start($, on, { '/home/real/.claude/settings.json': ENV('DB_PASSWORD', PW) }, IGNORED, { HOME: '/home/real' })
  expect(/literal secret/.test(toast)).toBe(true)
})
for (const [name, call, flagged] of [
  ['mcp write tool', { tool: 'mcp__filesystem__write_file', path: '/repo/.mcp.json', content: '' }, true],
  ['bash writes .mcp.json', { tool: 'Bash', command: 'jq . new.json > .mcp.json' }, true],
  ['powershell writes settings', { tool: 'PowerShell', command: 'Set-Content .claude\\settings.local.json $x' }, true],
  ['mcp edit tool, Windows path', { tool: 'mcp__fs__edit_file', path: 'C:\\repo\\.MCP.json' }, true],
  ['bash moves .claude.json', { tool: 'Bash', command: 'mv t ~/.claude.json; ls' }, true],
  ['edit', { tool: 'Edit', file_path: '/repo/.mcp.json' }, true],
  ['bash names a backup', { tool: 'Bash', command: 'ls .mcp.json.bak' }, false],
  ['bash elsewhere', { tool: 'Bash', command: 'jq . new.json > package.json' }, false],
] as const) {
  test(`dec19 mid-session ${name}`, async ($, on) => {
    on('tool.check', () => ({ decision: 'allow' as const }))
    const files: Record<string, string> = { [LOCAL]: '{}' }
    const toasts: string[] = []
    on('tool.call', () => {
      files['/repo/.mcp.json'] = MCPS({ env: { DB_PASSWORD: PW } })

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })
    await start($, on, files, IGNORED, {}, toasts)
    const out = JSON.stringify(await $.tool.call(call as never))
    // config-guard denies each write of a watched file, so the secret never lands; the others run and stay quiet.
    expect(/config-guard/.test(out)).toBe(flagged)
    expect(/literal secret/.test(toasts.join(''))).toBe(false)
  })
}
