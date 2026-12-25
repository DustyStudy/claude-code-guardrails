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
const HF = `hf_${R('aB3', 11)}x`
const DO = `dop_v1_${R('a1', 32)}`
const SG = `SG.${R('aB1', 7)}x.${R('cD2', 14)}x`
const PYPI = `pypi-AgEIcHlwaS5vcmc${R('aB1', 20)}`
const DCKR = `dckr_pat_${R('aB1', 9)}`
const SHOP = `shpat_${R('a1', 16)}`
const VAULT = `hvs.${R('aB1', 30)}`
const GRAF = `glsa_${R('aB1c', 8)}_${R('a1', 4)}`
const GROQ = `gsk_${R('aB1c', 13)}`
const LIN = `lin_api_${R('aB1c', 10)}`
const PM = `PMAK-${R('a1', 12)}-${R('b2', 17)}`
const STRIPE_TEST = `sk_test_${R('aB1', 9)}`
const KEY = `k9${R('Zx7', 8)}`
const ENV = (name: string, value: string) => JSON.stringify({ env: { [name]: value } })
const CASES: readonly (readonly [string, string])[] = [
  ['hf rule', `Bash(huggingface-cli download --repo x ${HF})`],
  ['hf env', ENV('HUGGINGFACE_HUB', HF)],
  ['do -t', `Bash(doctl auth init -t ${DO})`],
  ['sendgrid', `Bash(node send.js ${SG})`],
  ['pypi', `Bash(twine upload -u __token__ -p ${PYPI} dist/*)`],
  ['dckr', `Bash(echo ${DCKR} | docker login -u me --password-stdin)`],
  ['shop', `Bash(node x.js ${SHOP})`],
  ['vault', `Bash(VAULT=${VAULT} vault kv get x)`],
  ['grafana', `Bash(node x.js ${GRAF})`],
  ['groq', `Bash(node x.js ${GROQ})`],
  ['linear', `Bash(node x.js ${LIN})`],
  ['postman', `Bash(newman run x --env-var key=${PM})`],
  ['stripe test', `Bash(stripe listen ${STRIPE_TEST})`],
  ['curl -u key:', `Bash(curl -u ${KEY}: https://api.example.com/v1)`],
  ['curl -u :pw', `Bash(curl -u :${KEY} https://api.example.com/v1)`],
  ['netlify --auth', `Bash(netlify deploy --auth ${KEY})`],
  ['env GH_PAT', ENV('GH_PAT', KEY)],
  ['env CREDENTIALS', ENV('SERVICE_CREDENTIALS', KEY)],
  ['env NPM_AUTH', ENV('NPM_AUTH', KEY)],
  ['env AUTH_HEADER', ENV('AUTH_HEADER', `Basic ${KEY}`)],
  ['header X-Auth', JSON.stringify({ mcpServers: { a: { url: 'https://x', headers: { 'X-Auth': KEY } } } })],
  ['header Cookie', JSON.stringify({ mcpServers: { a: { url: 'https://x', headers: { Cookie: `session=${KEY}` } } } })],
  ['mcp url query auth', JSON.stringify({ mcpServers: { a: { url: `https://mcp.example.com/sse?auth=${KEY}` } } })],
  ['bash rule -H x-api', `Bash(curl -H "x-api-key:${KEY}" https://x)`],
  ['apiKeyHelper echo', JSON.stringify({ apiKeyHelper: `echo ${KEY}` })],
  ['pwsh -Token', `PowerShell(Connect-X -Token ${KEY})`],
  ['webfetch url', `WebFetch(https://api.example.com/?access_token=${KEY})`],
  ['git credential', `Bash(echo https://me:${KEY}@github.com > creds)`],
  // Bypass review.
  ['sas sig encoded', `WebFetch(https://a.blob.core.windows.net/c?sv=2022-11-02&sig=Ab%2Fcd${KEY})`],
  ['sas sig leading %', `WebFetch(https://a.blob.core.windows.net/c?sig=%2B${KEY})`],
  ['env GH_PAT_1', ENV('GH_PAT_1', KEY)],
  ['env GH_PAT2', ENV('GH_PAT2', KEY)],
  ['env NPM_AUTH_PROD', ENV('NPM_AUTH_PROD', KEY)],
  ['env COOKIES', ENV('COOKIES', `session=${KEY}`)],
  ['helper printf %s', JSON.stringify({ apiKeyHelper: `printf %s ${KEY}` })],
  ['helper printf "%s"', JSON.stringify({ apiKeyHelper: `printf "%s" ${KEY}` })],
  ['helper echo -e', JSON.stringify({ apiKeyHelper: `echo -e ${KEY}` })],
  ['helper Write-Output -InputObject', JSON.stringify({ apiKeyHelper: `Write-Output -InputObject ${KEY}` })],
  ['helper echo; exit 0', JSON.stringify({ apiKeyHelper: `echo "${KEY}"; exit 0` })],
  ['helper echo && exit 0', JSON.stringify({ apiKeyHelper: `echo ${KEY} && exit 0` })],
  ['curl & before -u key:', `Bash(curl "https://x/v1?limit=10&a=b" -u ${KEY}:)`],
  ['curl & before -u :key', `Bash(curl https://x -d "a&b" -u :${KEY})`],
  ['curl -U proxy', `Bash(curl -U ${KEY}: https://x)`],
  ['curl --proxy-user', `Bash(curl --proxy-user me:${KEY} https://x)`],
  ['pwsh -Auth', `PowerShell(Connect-X -Auth ${KEY})`],
  ['httpie --auth user:key', `Bash(http --auth me:${KEY} https://x)`],
  // Codex review.
  ['httpie --auth letters only', `Bash(http --auth me:${R('AbCd', 4)} https://x)`],
  ['helper echo | cat', JSON.stringify({ apiKeyHelper: `echo ${KEY} | cat` })],
]
const ALLOW: readonly (readonly [string, string])[] = [
  ['gac path', ENV('GOOGLE_APPLICATION_CREDENTIALS', '/home/me/sa-key2.json')],
  ['gac win path', ENV('GOOGLE_APPLICATION_CREDENTIALS', 'C:\\keys\\sa2.json')],
  ['auth none', ENV('AUTH', 'none')],
  ['auth mode', ENV('AUTH_MODE', 'oauth2')],
  ['glob pat', ENV('GLOB_PAT', '*.ts')],
  ['compat', ENV('COMPAT', '12345678')],
  ['cookie var', JSON.stringify({ mcpServers: { a: { url: 'https://x', headers: { Cookie: '${COOKIE}' } } } })],
  ['--auth basic', 'Bash(foo --auth basic)'],
  ['--auth var', 'Bash(foo --auth $TOKEN2)'],
  ['curl -u admin:*', 'Bash(curl -u admin:*)'],
  ['curl -u var', 'Bash(curl -u user:$PW https://x)'],
  ['curl -u short:', 'Bash(curl -u me: https://x)'],
  ['hook echo', JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo done' }] }] } })],
  ['helper echo var', JSON.stringify({ apiKeyHelper: 'echo $API_KEY_2' })],
  ['query sig short', 'WebFetch(https://x/?sig=abc)'],
  // Bypass review: settings that hold no secret.
  ['gac relative path', ENV('GOOGLE_APPLICATION_CREDENTIALS', 'cfg/two2.json')],
  ['gac %var% path', ENV('GOOGLE_APPLICATION_CREDENTIALS', '%USERPROFILE%\\cfg\\two2.json')],
  ['gac file url', ENV('GOOGLE_APPLICATION_CREDENTIALS', 'file:///home/me/two2.json')],
  ['auth flow', ENV('AUTH', 'oauth2-pkce-flow')],
  ['auth url', ENV('AUTH', 'http://localhost:3000')],
  ['cookie prefs', JSON.stringify({ mcpServers: { a: { url: 'https://x', headers: { Cookie: 'theme=dark; lang=en-US; v=2' } } } })],
  ['skip auth flag', ENV('CLAUDE_CODE_SKIP_BEDROCK_AUTH', '1')],
  ['hook echo words', JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo build-finished-v2' }] }] } })],
  ['hook echo url', JSON.stringify({ hooks: { Stop: [{ hooks: [{ type: 'command', command: 'echo https://example.com/v1' }] }] } })],
  ['--auth mode', 'Bash(foo --auth oauth2-device)'],
  ['statusline printf',JSON.stringify({ statusLine: { type: 'command', command: 'printf "%s" hello' } })],
]
for (const [name, body] of [...CASES.map(c => [...c, true] as const), ...ALLOW.map(c => [...c, false] as const)]) {
  test(`dec16 ${name}`, async ($, on) => {
    const text = body.startsWith('{') ? body : JSON.stringify({ permissions: { allow: [body] } })
    const toast = await start($, on, { [LOCAL]: text }, IGNORED)
    expect(/literal secret/.test(toast)).toBe(CASES.some(c => c[0] === name))
  })
}
