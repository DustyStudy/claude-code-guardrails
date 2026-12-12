import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Found by the Dec 11 security review (SAG-1 to SAG-11). Fake values built at run time, so no fixture reads as a real key.
const AWS = `AKIA${'X'.repeat(16)}`
const GITHUB = `ghp_${'a1'.repeat(18)}`
const OPENAI = `sk-${'z9'.repeat(12)}`
const PW = ['hunter2', 'pw'].join('')
const B64 = ['dXNlcjpw', 'YXNz'].join('')

const settings = (...allow: string[]) => JSON.stringify({ permissions: { allow } })

const start = async ($: EngineInterface, on: On, files: Record<string, string>) => {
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
  on('process.run', (_, e) => ({ value: { exitCode: codes[e.argv[3]] ?? 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  await $.session.start({ cwd: '/repo', surface: 'terminal', isInteractive: true })

  return toasts.join('\n')
}

const LOCAL = '/repo/.claude/settings.local.json'
const SHARED = '/repo/.claude/settings.json'
const MCP = '/repo/.mcp.json'

// rule, then whether it reads as a literal secret
const RULES: readonly (readonly [string, boolean])[] = [
  // SAG-3: a user:pass URL with an empty user.
  [`Bash(redis-cli -u redis://:${PW}@redis.example.com:6379 ping)`, true],
  [`Bash(curl https://:${PW}@api.example.com/v1)`, true],
  ['Bash(redis-cli -u redis://redis.example.com:6379 ping)', false],
  ['Bash(curl https://api.example.com:8443/v1)', false],
  ['Bash(redis-cli -u redis://:$REDIS_PASS@redis.example.com:6379 ping)', false],
  // SAG-4: a quoted value with , or ) early.
  [`Bash(export DB_PASSWORD='ab,cd${PW}')`, true],
  [`Bash(DB_PASSWORD='a)b${PW}' ./migrate)`, true],
  [`Bash(DB_PASSWORD="ab;cd${PW}" ./migrate)`, true],
  ['Bash(export DB_PASSWORD="$PW")', false],
  ["Bash(git commit -m 'password: fix, refactor')", false],
  ['Bash(git commit -m "token: fix a, b and c")', false],
  // SAG-5: a suffix glued on without _, or two underscores.
  [`Bash(curl -d '{"secretKey":"${PW}XYZ"}' https://api.example.com)`, true],
  [`Bash(JWT_SECRETKEY=${PW}XYZ ./run)`, true],
  [`Bash(Jwt__SecretKey=${PW}XYZ dotnet run)`, true],
  ['Bash(curl -d \'{"secretKey":"$KEY"}\' https://api.example.com)', false],
  ['Bash(kubectl get secret db -o jsonpath={.data.secretKeyRef})', false],
  // SAG-6: a name then a positional value.
  [`Bash(setx API_TOKEN ${PW}XYZ)`, true],
  [`PowerShell(setx /M DB_PASSWORD "${PW}")`, true],
  [`PowerShell([Environment]::SetEnvironmentVariable('DB_PASSWORD', '${PW}', 'User'))`, true],
  [`Bash(python -c "import os; os.environ['DB_PASSWORD'] = '${PW}'")`, true],
  [`Bash(aws configure set aws_session_token IQoJb3JpZ2luX2Vj${'Ab1x'.repeat(10)})`, true],
  ['Bash(setx API_TOKEN %API_TOKEN%)', false],
  ['Bash(setx PATH "%PATH%;C:\\tools")', false],
  ['Bash(setx TOKEN_LIMIT 1000)', false],
  ["PowerShell([Environment]::SetEnvironmentVariable('DB_PASSWORD', $null, 'User'))", false],
  ["PowerShell([Environment]::SetEnvironmentVariable('DB_PASSWORD', \"$env:PW\", 'User'))", false],
  ["PowerShell([Environment]::SetEnvironmentVariable('PATH', 'C:\\tools', 'User'))", false],
  ['Bash(python -c "import os; print(os.environ[\'DB_PASSWORD\'])")', false],
  ['Bash(python -c "import os; assert os.environ[\'API_TOKEN\'] == \'expected\'")', false],
  ['Bash(aws configure set aws_session_token $AWS_SESSION_TOKEN)', false],
  ['Bash(aws configure get aws_session_token)', false],
  // SAG-7: login -p for more tools.
  [`Bash(az login --service-principal -u 0000-app -p ${PW}XYZ --tenant t)`, true],
  [`Bash(oc login https://api.example.com:6443 -u admin -p ${PW})`, true],
  [`Bash(skopeo login -u me -p ${PW} quay.io)`, true],
  [`Bash(buildah login -u me -p ${PW} quay.io)`, true],
  [`Bash(cf login -a https://api.example.com -u me -p ${PW})`, true],
  [`Bash(crane auth login quay.io -u me -p ${PW})`, true],
  ['Bash(az login)', false],
  ['Bash(az login --service-principal -u app --tenant t --use-device-code)', false],
  ['Bash(az acr login --name myreg)', false],
  ['Bash(oc login -u admin -p $OC_PASS https://api.example.com:6443)', false],
  ['Bash(cf login -a https://api.example.com --sso)', false],
  ['Bash(git commit -m "fix login -p flag")', false],
  // SAG-8: more password flags.
  [`Bash(redis-cli --user app --pass ${PW} ping)`, true],
  [`Bash(plink -ssh admin@203.0.113.7 -pw ${PW})`, true],
  [`PowerShell(pscp.exe -pw ${PW} file admin@203.0.113.7:/tmp)`, true],
  [`Bash(ssh-keygen -t ed25519 -N ${PW} -f k)`, true],
  [`Bash(unzip -P ${PW} secrets.zip)`, true],
  [`Bash(zip -P ${PW} -r out.zip dir)`, true],
  ['Bash(redis-cli --pass $REDIS_PASS ping)', false],
  ['Bash(redis-cli --askpass ping)', false],
  ['Bash(plink -ssh admin@203.0.113.7 -pw $PW)', false],
  ['Bash(plink -ssh -i key.ppk admin@203.0.113.7)', false],
  ['Bash(ssh-keygen -t ed25519 -N "" -f k)', false],
  ["Bash(ssh-keygen -t ed25519 -N '' -f k)", false],
  ['Bash(ssh-keygen -t ed25519 -f k -q -N "")', false],
  ['Bash(ssh-keygen -lf k.pub)', false],
  ['Bash(unzip -P $ZIP_PW secrets.zip)', false],
  ['Bash(unzip -o build.zip -d out)', false],
  // SAG-9: a key= query parameter.
  [`Bash(curl "https://api.example.com/v1?key=${PW}XYZ123")`, true],
  ['Bash(curl "https://api.example.com/v1?key=value")', false],
  ['Bash(curl "https://api.example.com/v1?key=$API_KEY")', false],
  ['Bash(curl "https://s3.example.com/b?key=uploads/2024/a.png")', false],
  // SAG-10: Basic with an all-letter credential.
  [`Bash(curl -H "Authorization: Basic ${B64}" https://api.example.com)`, true],
  ['Bash(curl -H "Authorization: Basic $CREDS" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Bearer" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Negotiate" https://api.example.com)', false],
]

for (const [rule, isSecret] of RULES) {
  test(`${isSecret ? 'flags' : 'passes'} ${rule}`, async ($, on) => {
    const toast = await start($, on, { [LOCAL]: settings('Bash(ls)', rule) })
    expect(/literal secret/.test(toast)).toBe(isSecret)
  })
}

// settings env, then whether it holds a literal secret
const ENV: readonly (readonly [Record<string, string>, boolean])[] = [
  // SAG-4: the value is the whole string, so any literal under a name that ends in a secret word counts.
  [{ DB_PASSWORD: `ab,cd${PW}` }, true],
  [{ DB_PASSWORD: `p;s${PW}!X9` }, true],
  [{ DB_PASSWORD: `Xq9 ${PW}L5sN` }, true],
  [{ DB_PASSWORD: `x'9${PW}` }, true],
  [{ DB_PASSWORD: `a)b${PW}` }, true],
  [{ DB_PASSWORD: `$!Qx9${PW}` }, true],
  [{ DB_PASSWORD: `$3cr3t${PW}` }, true],
  [{ POSTGRES_PASSWORD: 'admin' }, true],
  [{ DB_PASSWORD: '' }, false],
  [{ DB_PASSWORD: '$DB_PASSWORD' }, false],
  [{ DB_PASSWORD: '${DB_PASSWORD:-}' }, false],
  [{ PWD: '/home/me/project' }, false],
  [{ TOKEN_LIMIT: '1000' }, false],
  [{ ENABLE_TOKEN_REFRESH: 'true' }, false],
  [{ MAX_THINKING_TOKENS: '8000' }, false],
  [{ API_KEY_TIMEOUT: '1200000' }, false],
  // SAG-5
  [{ Jwt__SecretKey: `${PW}XYZ123` }, true],
  [{ Database__Password__Prod: `${PW}XYZ` }, true],
  [{ Db__Password__File: '/run/secrets/db' }, false],
  // SAG-9: a name ending KEY with a key-shaped value.
  [{ AZURE_OPENAI_KEY: '01234567' + '89abcdef' + '0123456789abcdef' }, true],
  [{ ENCRYPTION_KEY: 'Zm9vYmFyYmF6cXV4' + 'Zm9vYmFyYmF6cXV4Zm9vYmFyYmE=' }, true],
  [{ SSH_KEY: '~/.ssh/id_ed25519' }, false],
  [{ PUBLIC_KEY: 'MCowBQYDK2VwAyEA0123456789abcdefghij' }, false],
  [{ STRIPE_PUBLISHABLE_KEY: 'pk_test_' + '0123456789abcdefghij' }, false],
  [{ KMS_KEY: 'alias/app-key-2024-primary' }, false],
  [{ AWS_KMS_KEY: '1234abcd-12ab-' + '34cd-56ef-1234567890ab' }, false],
  [{ PRIMARY_KEY: 'user_id' }, false],
  [{ SORT_KEY: 'created_at_and_updated_at' }, false],
  // SAG-3
  [{ REDIS_URL: `redis://:${PW}@redis.example.com:6379/0` }, true],
  [{ REDIS_URL: 'redis://redis.example.com:6379/0' }, false],
]

for (const [env, isSecret] of ENV) {
  test(`${isSecret ? 'flags' : 'passes'} env ${JSON.stringify(env)}`, async ($, on) => {
    const toast = await start($, on, { [SHARED]: JSON.stringify({ env }), [MCP]: JSON.stringify({ mcpServers: { a: { command: 'npx', env } } }) })
    expect(toast.includes(`${SHARED}: 1 entry looks`)).toBe(isSecret)
    expect(toast.includes(`${MCP}: 1 entry looks`)).toBe(isSecret)
    expect(isSecret || toast === '').toBe(true)
  })
}

const http = (extra: Record<string, unknown>) => JSON.stringify({ mcpServers: { a: { type: 'http', url: 'https://mcp.example.com/mcp', ...extra } } })

// a file, its text, then whether it is flagged
const FILES: readonly (readonly [string, string, string, boolean])[] = [
  // SAG-1: headersHelper is a shell command like apiKeyHelper.
  ['an MCP headersHelper with a key', MCP, http({ headersHelper: `echo "X-API-Key: ${OPENAI}"` }), true],
  ['an MCP headersHelper with a password', MCP, http({ headersHelper: `PGPASSWORD=${PW} ./headers.sh` }), true],
  ['an MCP headersHelper in ~/.claude.json', '/home/me/.claude.json', JSON.stringify({ projects: { '/repo': JSON.parse(http({ headersHelper: `echo "X-API-Key: ${OPENAI}"` })) } }), true],
  ['an ordinary MCP headersHelper', MCP, http({ headersHelper: '~/bin/mcp-headers.sh' }), false],
  // SAG-9 and SAG-10 in MCP headers.
  ['an Ocp-Apim-Subscription-Key header', MCP, http({ headers: { 'Ocp-Apim-Subscription-Key': '01234567' + '89abcdef' + '0123456789abcdef' } }), true],
  ['a Basic all-letter header', MCP, http({ headers: { Authorization: `Basic ${B64}` } }), true],
  ['a header that references a variable', MCP, http({ headers: { 'X-Auth-Token': '${TOKEN}', 'Ocp-Apim-Subscription-Key': '${APIM_KEY}' } }), false],
  // SAG-2: a key format outside the fields read, or in a key JSON.parse drops.
  ['a token in a marketplace git url', SHARED, JSON.stringify({ extraKnownMarketplaces: { corp: { source: { source: 'git', url: `https://x-access-token:${GITHUB}@github.com/o/r.git` } } } }), true],
  ['a token in an earlier duplicate env key', SHARED, `{"env":{"GITHUB_TOKEN":"${GITHUB}"},"env":{"AWS_REGION":"us-east-1"}}`, true],
  ['a key in an earlier duplicate permissions key', LOCAL, `{"permissions":{"allow":["Bash(echo ${AWS})"]},"permissions":{"allow":["Bash(ls)"]}}`, true],
  ['a password in the fileSuggestion command', SHARED, JSON.stringify({ fileSuggestion: { type: 'command', command: `PGPASSWORD=${PW} ./suggest.sh` } }), true],
  ['an ordinary marketplace and fileSuggestion', SHARED, JSON.stringify({ extraKnownMarketplaces: { corp: { source: { source: 'git', url: 'https://github.com/o/r.git' } } }, fileSuggestion: { type: 'command', command: '~/bin/suggest.sh' } }), false],
  // SAG-11: JSON escapes in a file strict JSON rejects.
  ['a unicode-escaped key in a broken file', SHARED, `{ // c\n "env": {"K": "\\u0041KIA${'X'.repeat(16)}"} }`, true],
  ['escaped slashes in a url in a broken file', SHARED, `{ // c\n "env": {"DB_URL": "postgres:\\/\\/app:${PW}@db.example.com\\/prod"} }`, true],
  ['an escaped Slack hook in a broken file', SHARED, `{ // c\n "env": {"HOOK": "https:\\/\\/hooks.slack.com\\/services\\/T${'A1'.repeat(4)}\\/B${'C2'.repeat(4)}\\/${'d3'.repeat(12)}"} }`, true],
  ['escaped slashes in an ordinary url in a broken file', SHARED, '{ // c\n "env": {"URL": "https:\\/\\/example.com\\/x", "K": "\\u0041BC"} }', false],
]

for (const [name, path, text, isSecret] of FILES) {
  test(`${isSecret ? 'flags' : 'passes'} ${name}`, async ($, on) => {
    const toast = await start($, on, { [path]: text })
    expect(toast.includes(`${path}: 1 entry looks`)).toBe(isSecret)
    expect(isSecret || toast === '').toBe(true)
    expect(toast.includes(PW) || toast.includes(GITHUB) || toast.includes(AWS) || toast.includes(OPENAI)).toBe(false)
  })
}

test('counts a key the listed fields read once, beside one they miss', async ($, on) => {
  const toast = await start($, on, {
    [SHARED]: JSON.stringify({ env: { GITHUB_TOKEN: GITHUB }, extraKnownMarketplaces: { corp: { source: { source: 'git', url: `https://x-access-token:${OPENAI}@github.com/o/r.git` } } } }),
  })
  expect(toast.includes(`${SHARED}: 2 entries look`)).toBe(true)
})

// Each new pattern over 100 KB of a fragment that feeds it.
for (const fragment of ['setx a_token ', "SetEnvironmentVariable('a_token', '", 'plink -pw ', 'ssh-keygen -N ', 'redis://:', "password='", 'Authorization: Basic ', '?key=1']) {
  test(`reads 100 KB of ${JSON.stringify(fragment)} without holding session start`, async ($, on) => {
    const big = fragment.repeat(Math.ceil(100_000 / fragment.length))
    const began = Date.now()
    await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big, env: { A_TOKEN: big } } } }), [LOCAL]: big })
    expect(Date.now() - began < 3_000).toBe(true)
  })
}
