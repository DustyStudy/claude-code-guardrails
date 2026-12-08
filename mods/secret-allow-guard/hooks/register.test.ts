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

    return { value: { exitCode: codes[e.argv[3]] ?? 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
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

// rule, then whether it reads as a literal secret
const RULES: readonly (readonly [string, boolean])[] = [
  ['Bash(docker login registry.example.com -u deploy -p 49152:32768)', true],
  ['Bash(podman login registry.example.com -u deploy -p 49152:32768)', true],
  ['Bash(nerdctl login registry.example.com -u deploy -p 49152:32768)', true],
  ['Bash(helm registry login registry.example.com -u deploy --password 49152:32768)', true],
  ['Bash(docker run --name login-proxy -p 8080:80)', false],
  ['Bash(PGPASSWORD=hunter2pw psql -h db.example.com -U app)', true],
  ['Bash(sshpass -p rootpass ssh root@203.0.113.7)', true],
  ['Bash(mysql -u root -pS3cretpw -h db.example.com)', true],
  [`Bash(curl -H "${AUTH} ${'ab'.repeat(10)}" https://api.example.com)`, true],
  [`Bash(aws configure set aws_access_key_id ${AWS})`, true],
  [`Bash(git clone https://${GITHUB}@github.com/o/r)`, true],
  [`Bash(OPENAI_API_KEY=${OPENAI} node run.js)`, true],
  ['Bash(psql postgresql://app:Pa55word@db.example.com/prod)', true],
  ['Bash(./deploy --api-key=abcdef123456)', true],
  ['Bash(sshpass -v -p hunter2 ssh user@203.0.113.7)', true],
  [`Bash(curl -H "${AUTH} ${'s1'.repeat(4)}" https://api.example.com)`, true],
  [`Bash(SUPABASE_SECRET_KEY=sb_secret_${'q'.repeat(24)} node app.js)`, true],
  // Found in red-team review.
  [`Bash(curl -u admin:${'hunter'}2 https://api.example.com)`, true],
  [`Bash(curl -H "${AUTH.replace('Bearer', 'Basic')} ${'dXNlcjpw'.repeat(2)}==" https://api.example.com)`, true],
  ['Bash(docker login -u me -p hunter2 registry.example.com)', true],
  // Found in the v0.10.0 review: a quoted Basic value, a real one in <>, and a quoted login.
  [`Bash(curl -H '${AUTH.replace('Bearer', 'Basic')} "${'dXNlcjpw'.repeat(2)}=="' https://api.example.com)`, true],
  [`Bash(curl -H "${AUTH.replace('Bearer', 'Basic')} <${'dXNlcjpw'.repeat(2)}==>" https://api.example.com)`, true],
  [`Bash(curl -H "${AUTH.replace('Bearer', 'Basic')} <${'dXNlcjpw'.repeat(2)}>" https://api.example.com)`, true],
  ['Bash(docker "login" -u me -p hunter2 registry.example.com)', true],
  ["Bash(podman 'login' -u me -p hunter2 registry.example.com)", true],
  ['Bash(redis-cli -a hunter2 ping)', true],
  ['Bash(mysqladmin -u root -pS3cretpw status)', true],
  [`Bash(aws configure set aws_secret_access_key ${'wJalrXUtnF'.repeat(4)})`, true],
  ['Bash(./deploy --api-key abcdef123456)', true],
  ['Bash(./deploy --token abcdef123456)', true],
  ['Bash(DB_PASS=hunter2pw ./migrate)', true],
  ['Bash(DB_PASSWORD=pa$$word1 ./migrate)', true],
  [`Bash(curl -H "X-Session: ${'eyJ'}${'hbGciOiJIUzI1NiJ9'}.${'eyJ'}${'zdWIiOiIxIn0abc'}.${'c2ln'.repeat(6)}" https://api.example.com)`, true],
  [`Bash(echo ${'sk_live'}_${'aB3d'.repeat(6)})`, true],
  // The formats tf-lint also knows.
  [`Bash(echo ${SLACK_APP})`, true],
  [`Bash(curl -d hi https://${SLACK_HOOK})`, true],
  [`Bash(az storage blob list --connection-string "AccountName=a;${AZURE}")`, true],
  [`Bash(echo "${PGP}")`, true],
  // A secret after a long run of arguments, inside the bounded window.
  [`Bash(docker --config ${'/a'.repeat(60)} login -u me -p hunter2 registry.example.com)`, true],
  [`Bash(curl ${'-H "X-A: b" '.repeat(20)}-u admin:${'hunter'}2 https://api.example.com)`, true],
  ['Bash(DB_PASS_WORD_FOR_THE_APP=hunter2pw ./migrate)', true],
  // Known key formats, each with no name or flag beside it.
  [`Bash(echo ${['sk', 'ant', 'api03'].join('-')}-${'Qw3_'.repeat(8)})`, true],
  [`Bash(echo ${['sk', 'proj'].join('-')}-${'Rt5y'.repeat(8)})`, true],
  [`Bash(echo ${'github'}_pat_${'11AB'.repeat(9)})`, true],
  [`Bash(echo ${'glpat'}-${'Zx8c'.repeat(5)})`, true],
  [`Bash(echo ${'AI'}za${'Sy0_'.repeat(8)}abc)`, true],
  [`Bash(echo ${'rk'}_live_${'aB3d'.repeat(6)})`, true],
  [`Bash(echo ${'xo'}xb-${'1234'.repeat(3)}-${'aB3d'.repeat(4)})`, true],
  [`Bash(echo ${'xo'}xp-${'1234'.repeat(3)}-${'aB3d'.repeat(4)})`, true],
  [`Bash(echo ${'sb'}p_${'0a'.repeat(20)})`, true],
  [`Bash(echo ${'np'}m_${'Kq7w'.repeat(9)})`, true],
  [`Bash(echo ${'AS'}IA${'Y'.repeat(16)})`, true],
  [`Bash(aws configure set aws_secret_access_key ${'Ab1/Cd2x'.repeat(5)})`, true],
  [`Bash(az storage account keys list --query "[0].value" --account-name ${'sk'}-store)`, false],
  ['Bash(curl https://hooks.slack.com/services)', false],
  ['Bash(echo AccountKey=$STORAGE_KEY)', false],
  ['Bash(echo "-----BEGIN PGP PUBLIC KEY BLOCK-----")', false],
  ['Bash(./xapp-1-up)', false],
  ['Bash(curl -u $API_USER:$API_PASS https://api.example.com)', false],
  ['Bash(curl -u admin https://api.example.com)', false],
  ['Bash(curl -u admin:*)', false],
  ['Bash(docker login -u me -p $REGISTRY_PASS)', false],
  ['Bash(docker login --password-stdin registry.example.com)', false],
  ['Bash(docker run -p 8080:80 nginx)', false],
  ['Bash(redis-cli -a $REDIS_PASS ping)', false],
  ['Bash(./deploy --token $DEPLOY_TOKEN)', false],
  ['Bash(gh auth login --with-token)', false],
  ['Bash(aws sts get-session-token --serial-number arn:aws:iam::123456789012:mfa/me)', false],
  ['Bash(PGPASSFILE=/home/me/.pgpass psql -h db.example.com)', false],
  ['Bash(./run --bypass=enabled)', false],
  ['Bash(PGPASSWORD=$DB_PASS psql -h db.example.com)', false],
  ['Bash(mysql -p)', false],
  ['Bash(mysql -p:*)', false],
  ['Bash(docker login --password-stdin)', false],
  ['Bash(psql "$DATABASE_URL")', false],
  ['Bash(curl -H "Authorization: Bearer $TOKEN" https://api.example.com)', false],
  ['Bash(npm run:*)', false],
  ['Bash(mysql -u root -p -h db.example.com)', false],
  ['Bash(mysql -e "select 1" && mkdir -p build)', false],
  ['Bash(terraform plan:*)', false],
  ['Bash(gh pr view --json title)', false],
  ['Bash(curl -H "Authorization: Bearer <your-token>" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Basic <base64-credentials>" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Basic <YOUR_TOKEN>" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Basic <token>" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: Basic \'$CREDS\'" https://api.example.com)', false],
  ['Bash(docker "login" --password-stdin registry.example.com)', false],
  ['Bash(curl https://api.example.com/login?token_type=bearer)', false],
  ['Bash(TOKEN_FILE=/run/secrets/token ./deploy)', false],
  [`Bash(TOKEN_FILE=${'hunter2'}pw ./deploy)`, true],
  // Found by the prod-ready audit (Dec 8). A quoted name in a JSON body, a hashtable or a dict.
  [`Bash(curl -X POST -d '{"username":"admin","password":"${'hunter2'}pw"}' https://api.example.com/login)`, true],
  [`PowerShell(Invoke-RestMethod -Uri https://api.example.com -Headers @{'X-API-Key'='${API_KEY_RULE}'})`, true],
  [`PowerShell(Invoke-RestMethod -Uri https://api.example.com -Headers @{ "X-API-Key" = "${API_KEY_RULE}" })`, true],
  [`Bash(python -c "requests.post(u, json={'api_key': '${API_KEY_RULE}'})")`, true],
  ['Bash(curl -d \'{"max_tokens":1024}\' https://api.example.com)', false],
  ['Bash(curl -d \'{"password_file": "/run/secrets/x"}\' https://api.example.com)', false],
  ['Bash(curl -d \'{"token_type":"bearer"}\' https://api.example.com)', false],
  ['Bash(curl -d \'{"password":"$PW"}\' https://api.example.com)', false],
  ['Bash(python -c "requests.post(u, headers={\'token\': access_token})")', false],
  // A prefixed secret flag and a value after a space.
  ["Bash(az vm create -n vm1 -g rg --image Ubuntu2204 --admin-username azureuser --admin-password 'Xq9!mR2vL5sN')", true],
  [`Bash(./migrate --db-password ${'hunter2'}pw)`, true],
  [`Bash(./oauth-setup --client-id abc --client-secret GOCSPX${API_KEY_RULE})`, true],
  [`Bash(aws secretsmanager put-secret-value --secret-id prod/db --secret-string '${'hunter2'}pw')`, true],
  ['Bash(ansible-playbook --ask-vault-password site.yml)', false],
  ['Bash(ansible-playbook --ask-become-pass site.yml)', false],
  ['Bash(mysql --skip-password mydatabase)', false],
  ['Bash(aws ecr get-login-password --region us-east-1)', false],
  ['Bash(aws sts get-session-token --duration-seconds 3600)', false],
  ['Bash(gcloud auth print-access-token --quiet)', false],
  ['Bash(docker build --secret id=npmrc,src=.npmrc .)', false],
  ['Bash(./migrate --db-password $DB_PASSWORD)', false],
  ['Bash(./migrate --db-password-file /run/secrets/db)', false],
  // PowerShell's one-dash parameters and ConvertTo-SecureString -AsPlainText.
  [`PowerShell(New-LocalUser -Name svc -Password (ConvertTo-SecureString '${'Hunter2'}pw!' -AsPlainText -Force))`, true],
  [`PowerShell($p = ConvertTo-SecureString -String "${'Hunter2'}pw!" -AsPlainText -Force)`, true],
  [`PowerShell(Publish-Module -Path ./M -NuGetApiKey oy2${'a1b2'.repeat(11)})`, true],
  [`PowerShell(Connect-Thing -Token ${API_KEY_RULE})`, true],
  ['PowerShell(New-LocalUser -Name svc -Password (Read-Host -AsSecureString))', false],
  ['PowerShell(Connect-X -Token (Get-Secret -Name t -AsPlainText))', false],
  ['PowerShell(Connect-X -Token $env:API_TOKEN)', false],
  ['PowerShell(ConvertTo-SecureString $pw -AsPlainText -Force)', false],
  ['PowerShell(ConvertTo-SecureString -String $env:PW -AsPlainText -Force)', false],
  ['PowerShell(ConvertTo-SecureString "$env:PW" -AsPlainText -Force)', false],
  ['PowerShell(Get-Process -Name svc-token-refresher)', false],
  ['Bash(npm run get-token production)', false],
  ['Bash(gh auth token -h github.com)', false],
  // gh secret set's body.
  [`Bash(gh secret set DEPLOY_KEY --body ${'hunter2'}pwXYZ)`, true],
  [`Bash(gh secret set DEPLOY_KEY -b ${'hunter2'}pwXYZ)`, true],
  [`Bash(gh secret set DEPLOY_KEY --body="${'hunter2'}pwXYZ")`, true],
  ['Bash(gh secret set DEPLOY_KEY --body "$KEY")', false],
  ['Bash(gh secret set DEPLOY_KEY --body-file key.txt)', false],
  ['Bash(gh secret set DEPLOY_KEY < key.txt)', false],
  ['Bash(gh secret set:*)', false],
  ['Bash(gh secret list)', false],
  // sqlcmd -P and mongo's -p.
  [`Bash(sqlcmd -S db.example.com -U sa -P '${'Hunter2'}pw!' -Q "select 1")`, true],
  [`Bash(mongosh mongodb.example.com -u admin -p ${'hunter2'}pw)`, true],
  [`Bash(mongodump -u admin -p ${'hunter2'}pw --db app)`, true],
  ['Bash(sqlcmd -S db -E -p)', false],
  ['Bash(sqlcmd -S db -U sa -P $SQLPW)', false],
  ['Bash(mongosh -u admin -p)', false],
  ['Bash(mongosh -u admin -p:*)', false],
  ['Bash(mongosh -u admin -p $MPW)', false],
  ['Bash(mongosh --port 27017 -u admin)', false],
  ['Bash(mongodump -u admin -p)', false],
  // A digit at the end of the name.
  [`Bash(OPENAI_API_KEY_2=${API_KEY_RULE} node run.js)`, true],
  [`Bash(DB_PASSWORD2=${'hunter2'}pw ./migrate)`, true],
  ['Bash(MAX_MCP_OUTPUT_TOKENS=100000 claude)', false],
  [`Bash(OAUTH2_CLIENT_ID_V2=${'abcdef'}123456 ./run)`, false],
  // A bash $'...' literal.
  [`Bash(PGPASSWORD=$'${'hunter2'}pw' psql -h db.example.com)`, true],
  [`Bash(DB_PASSWORD=$'${'hunter2'}pw' ./migrate)`, true],
  [`Bash(./deploy --token $'${API_KEY_RULE}')`, true],
  [`Bash(sshpass -p $'${'hunter2'}' ssh root@203.0.113.7)`, true],
  ['Bash(PGPASSWORD=$PW psql -h db.example.com)', false],
  ['Bash(DB_PASSWORD=${PW} ./migrate)', false],
  ['Bash(curl -u admin:$PW https://api.example.com)', false],
  // An Authorization header with a raw key and no scheme.
  [`Bash(curl -H "Authorization: lin_api_${'Ab3d'.repeat(10)}" https://api.linear.app/graphql)`, true],
  ['Bash(curl -H "Authorization: Negotiate $TICKET" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: SCRAM-SHA-256 $CREDS" https://api.example.com)', false],
  ['Bash(curl -H "Authorization: $LINEAR_KEY" https://api.linear.app/graphql)', false],
  ['Bash(curl -H "Authorization: <your-api-key>" https://api.linear.app/graphql)', false],
  ['Bash(curl -H "Authorization: token $(gh auth token)" https://api.github.com)', false],
  // Found by the hostile review of the Dec 8 fixes. A JSON body inside a double-quoted string, bash and PowerShell escapes.
  [`Bash(curl -X POST -d "{\\"username\\":\\"admin\\",\\"password\\":\\"${'hunter2'}pw\\"}" https://api.example.com/login)`, true],
  [`PowerShell(Invoke-RestMethod -Uri https://api.example.com -Method Post -Body "{\`"password\`":\`"${'hunter2'}pw\`"}")`, true],
  ['Bash(curl -d "{\\"password\\":\\"$PW\\"}" https://api.example.com)', false],
  // A secret flag with =, --account-key and -StorageAccountKey, and Set-Secret -Secret.
  [`Bash(aws secretsmanager put-secret-value --secret-id prod/db --secret-string=${'hunter2'}pw)`, true],
  [`Bash(az storage blob list --account-name acct --container-name c --account-key ${'Ab1+'.repeat(21)}Ab==)`, true],
  [`PowerShell(New-AzStorageContext -StorageAccountName acct -StorageAccountKey '${'Ab1+'.repeat(21)}Ab==')`, true],
  [`PowerShell(Set-Secret -Name DbPw -Secret '${'Hunter2'}pw!')`, true],
  ['Bash(az storage blob list --account-name acct --account-key $STORAGE_KEY)', false],
  ['PowerShell(Set-Secret -Name DbPw -Secret $pw)', false],
  ['PowerShell(Set-Secret -Name DbPw -Secret (Read-Host -AsSecureString))', false],
  ['Bash(claude --max-tokens=100000)', false],
  // A raw Authorization value in a hashtable, and unquoted before a flag.
  [`PowerShell(Invoke-RestMethod -Uri https://api.linear.app/graphql -Headers @{Authorization='lin_api_${'Ab3d'.repeat(10)}'})`, true],
  [`Bash(curl -H Authorization:lin_api_${'Ab3d'.repeat(10)} -X POST https://api.linear.app/graphql)`, true],
  ['PowerShell(Invoke-RestMethod -Uri https://api.example.com -Headers @{Authorization="Bearer $token"})', false],
  ['PowerShell(Invoke-RestMethod -Uri https://api.example.com -Headers @{Authorization=$auth})', false],
  ['PowerShell(Invoke-RestMethod -Uri https://api.github.com -Headers @{Authorization="token $(gh auth token)"})', false],
  // ConvertTo-SecureString: ) ; | inside the literal, the -AsPlain prefix, and -String:'...'.
  [`PowerShell(New-LocalUser -Name svc -Password (ConvertTo-SecureString 'Hu)n;t|er2pw!' -AsPlainText -Force))`, true],
  [`PowerShell(New-LocalUser -Name svc -Password (ConvertTo-SecureString '${'Hunter2'}pw!' -AsPlain -Force))`, true],
  [`PowerShell(ConvertTo-SecureString -String:'${'Hunter2'}pw!' -AsPlainText -Force)`, true],
  ["PowerShell(ConvertTo-SecureString $enc -Key $k | Out-Null; Get-Secret 'mysecretname' -AsPlainText)", false],
  // gh secret set -bVALUE and gh.exe.
  [`Bash(gh secret set DEPLOY_KEY -b${'hunter2'}pwXYZ)`, true],
  [`PowerShell(gh.exe secret set DEPLOY_KEY --body ${'hunter2'}pwXYZ)`, true],
  ['Bash(gh secret set DEPLOY_KEY -b"$KEY")', false],
  // bash $"..." and curl -u user:$'...'.
  [`Bash(PGPASSWORD=$"${'hunter2'}pw" psql -h db.example.com)`, true],
  [`Bash(curl -u admin:$'${'hunter2'}pw' https://api.example.com)`, true],
  ['Bash(PGPASSWORD="$PW" psql -h db.example.com)', false],
  // A container or image named mongo with docker's -p port mapping.
  ['Bash(docker run --name mongo -d -p 27017:27017 mongo:7)', false],
  ['Bash(docker run --name mongo-dev -p 27017:27017 -d mongo:7)', false],
  ['Bash(docker run --network mongo -p 127.0.0.1:27017:27017 mongo:7)', false],
  [`Bash(docker exec -it db mongosh -u admin -p ${'hunter2'}pw)`, true],
  [`Bash(mongosh.exe -u admin -p ${'hunter2'}pw)`, true],
  // A quoted name that names a secret, and prose after one dash.
  ['Bash(aws stepfunctions start-execution --state-machine-arn arn:aws:states:us-east-1:123456789012:stateMachine:rot --input \'{"secret_id":"prod/db"}\')', false],
  ['Bash(curl -d \'{"token_endpoint_auth_method":"client_secret_post"}\' https://auth.example.com/register)', false],
  ['Bash(curl -d \'{"password_policy":"strict"}\' https://api.example.com)', false],
  [`Bash(curl -d '{"client_secret":"${API_KEY_RULE}"}' https://auth.example.com/token)`, true],
  ['Bash(git commit -m "add -password option to cli")', false],
  ['Bash(git commit -m "support -token refresh in the client")', false],
  [`Bash(./tool -password=${'hunter2'}pw)`, true],
]

for (const [rule, isSecret] of RULES) {
  test(`${isSecret ? 'flags' : 'passes'} ${rule}`, async ($, on) => {
    const toast = await start($, on, { [LOCAL]: settings('Bash(ls)', rule) }, IGNORED)
    expect(/literal secret/.test(toast)).toBe(isSecret)
  })
}

test('never shows the secret itself', async ($, on) => {
  const toast = await start($, on, { [LOCAL]: settings('Bash(sshpass -p rootpass ssh root@203.0.113.7)') }, IGNORED)
  expect(toast.includes('rootpass')).toBe(false)
  expect(toast.includes('1 entry looks like')).toBe(true)
})

test('scans the shared and user settings too', async ($, on) => {
  const toast = await start($, on, {
    '/repo/.claude/settings.json': settings(`Bash(echo ${AWS})`),
    '/home/me/.claude/settings.json': settings(`Bash(echo ${GITHUB})`, `Bash(echo ${OPENAI})`),
  })
  expect(toast.includes('/repo/.claude/settings.json: 1 entry looks')).toBe(true)
  expect(toast.includes('/home/me/.claude/settings.json: 2 entries look')).toBe(true)
})

test('scans the user settings in CLAUDE_CONFIG_DIR', async ($, on) => {
  const toast = await start($, on, { '/cfg/settings.json': settings(`Bash(echo ${AWS})`) }, {}, { CLAUDE_CONFIG_DIR: '/cfg' })
  expect(toast.includes('/cfg/settings.json: 1 entry looks')).toBe(true)
})

const API_KEY = ['abcdef', '123456'].join('')
const BEARER = `Bearer ${'ab'.repeat(10)}`

test('flags a literal secret in settings env', async ($, on) => {
  const toast = await start($, on, {
    '/repo/.claude/settings.json': JSON.stringify({ env: { GITHUB_TOKEN: GITHUB, AWS_REGION: 'us-gov-west-1' } }),
  })
  expect(toast.includes("/repo/.claude/settings.json: 1 entry looks like a literal secret (permission rules, env, hooks, the status line or helper commands, or an MCP server's env, headers, args, url or command)")).toBe(true)
})

test('flags a literal secret in settings MCP env and headers, and counts both', async ($, on) => {
  const toast = await start($, on, {
    '/home/me/.claude/settings.json': JSON.stringify({
      permissions: { allow: [`Bash(echo ${AWS})`] },
      mcpServers: { api: { command: 'npx', env: { API_KEY }, headers: { Authorization: BEARER } } },
    }),
  })
  expect(toast.includes('/home/me/.claude/settings.json: 3 entries look')).toBe(true)
})

test('flags MCP secrets in ~/.claude.json, top level and per project', async ($, on) => {
  const toast = await start($, on, {
    '/home/me/.claude.json': JSON.stringify({
      mcpServers: { a: { command: 'npx', env: { OPENAI_API_KEY: OPENAI } } },
      projects: { '/repo': { mcpServers: { b: { type: 'http', url: 'https://mcp.example.com', headers: { 'X-API-Key': API_KEY } } } } },
    }),
  })
  expect(toast.includes('/home/me/.claude.json: 2 entries look')).toBe(true)
})

test('scans .claude.json in CLAUDE_CONFIG_DIR', async ($, on) => {
  const toast = await start($, on, { '/cfg/.claude.json': JSON.stringify({ mcpServers: { a: { env: { GITHUB_TOKEN: GITHUB } } } }) }, {}, { CLAUDE_CONFIG_DIR: '/cfg' })
  expect(toast.includes('/cfg/.claude.json: 1 entry looks')).toBe(true)
})

test('flags MCP secrets in the project .mcp.json', async ($, on) => {
  const toast = await start($, on, {
    '/repo/.mcp.json': JSON.stringify({ mcpServers: { a: { command: 'npx', env: { DB_URL: 'postgresql://app:Pa55word@db.example.com/prod' } } } }),
  })
  expect(toast.includes('/repo/.mcp.json: 1 entry looks')).toBe(true)
})

test('never shows an env or header secret itself', async ($, on) => {
  const toast = await start($, on, {
    '/repo/.mcp.json': JSON.stringify({ mcpServers: { a: { env: { GITHUB_TOKEN: GITHUB }, headers: { 'X-API-Key': API_KEY, Authorization: BEARER } } } }),
  })
  expect(toast.includes('3 entries look')).toBe(true)
  for (const secret of [GITHUB, API_KEY, BEARER, 'ab'.repeat(10)]) {
    expect(toast.includes(secret)).toBe(false)
  }
})

test('passes env and header values that reference a variable', async ($, on) => {
  const server = {
    command: 'npx',
    env: { GITHUB_TOKEN: '${GITHUB_TOKEN}', DB_PASSWORD: '$DB_PASSWORD', API_KEY: '${API_KEY:-}', SLACK_TOKEN: '${SLACK_TOKEN:-x}' },
    headers: { Authorization: 'Bearer ${TOKEN}', 'X-API-Key': '${KEY}' },
  }
  expect(
    await start($, on, {
      '/repo/.claude/settings.json': JSON.stringify({ env: server.env, mcpServers: { a: server } }),
      '/repo/.mcp.json': JSON.stringify({ mcpServers: { a: server } }),
      '/home/me/.claude.json': JSON.stringify({ mcpServers: { a: server }, projects: { '/repo': { mcpServers: { a: server } } } }),
    }),
  ).toBe('')
})

test('passes ordinary env, non-string values and a plain MCP server', async ($, on) => {
  const plain = { mcpServers: { fs: { command: 'npx', args: ['-y', '@modelcontextprotocol/server-filesystem', '/repo'] } } }
  expect(
    await start($, on, {
      '/repo/.claude/settings.json': JSON.stringify({
        env: { AWS_REGION: 'us-gov-west-1', CLAUDE_CODE_MAX_OUTPUT_TOKENS: '32000', MAX_THINKING_TOKENS: '8000', SOME_TOKEN: 12345678, API_KEY: true },
        ...plain,
      }),
      '/repo/.mcp.json': JSON.stringify(plain),
      '/home/me/.claude.json': JSON.stringify({ ...plain, projects: { '/repo': plain } }),
    }),
  ).toBe('')
})

// Found by the prod-ready audit (Dec 8): hook, status line and helper commands were not read.
const hook = (command: string) => ({ matcher: '', hooks: [{ type: 'command', command }] })

for (const [name, config] of [
  ['a Slack webhook in a Notification hook', { hooks: { Notification: [hook(`curl -s -d '{"text":"done"}' https://${SLACK_HOOK}`)] } }],
  ['a bearer token in a Stop hook', { hooks: { Stop: [hook(`curl -H "${BEARER}" https://api.example.com/done`)] } }],
  ['a key in an http hook header', { hooks: { Stop: [{ matcher: '', hooks: [{ type: 'http', url: 'https://hooks.example.com', headers: { 'X-API-Key': API_KEY } }] }] } }],
  ['a key in apiKeyHelper', { apiKeyHelper: `echo ${OPENAI}` }],
  ['a password in statusLine', { statusLine: { type: 'command', command: `PGPASSWORD=${'hunter2'}pw psql -c "select 1"` } }],
  ['a key in otelHeadersHelper', { otelHeadersHelper: `echo X-API-Key=${API_KEY}` }],
  ['a key in awsCredentialExport', { awsCredentialExport: `echo ${AWS}` }],
] as const) {
  test(`flags settings with ${name}`, async ($, on) => {
    const toast = await start($, on, { '/repo/.claude/settings.json': JSON.stringify(config) })
    expect(toast.includes('/repo/.claude/settings.json: 1 entry looks')).toBe(true)
  })
}

test('passes ordinary hooks, status line and helpers, and timing settings', async ($, on) => {
  expect(
    await start($, on, {
      '/repo/.claude/settings.json': JSON.stringify({
        hooks: {
          PreToolUse: [hook('"$CLAUDE_PROJECT_DIR"/.claude/hooks/check-token.sh'), hook('grep -q "token=" ./log.txt || true'), { matcher: 'Bash' }],
          Stop: [hook('curl -H "Authorization: Bearer $SLACK_TOKEN" https://slack.com/api/chat.postMessage'), 'x'],
          Notification: 'bad',
        },
        statusLine: { type: 'command', command: '~/.claude/statusline.sh' },
        apiKeyHelper: '~/bin/get-api-key.sh',
        awsAuthRefresh: 'aws sso login --profile dev',
        env: { CLAUDE_CODE_API_KEY_HELPER_TTL_MS: '3600000', API_KEY_TIMEOUT: '1200000' },
      }),
    }),
  ).toBe('')
})

test('scans a file that does not parse, whole', async ($, on) => {
  const toast = await start($, on, { [LOCAL]: `{ "permissions": { "allow": ["Bash(echo ${AWS})", ] } }` }, IGNORED)
  expect(/literal secret/.test(toast)).toBe(true)
})

const PASSWORD = ['hunter2', 'hunter2'].join('')
const MCP = '/repo/.mcp.json'

// a file strict JSON rejects, or a name-based secret in one; then whether it is flagged
const BROKEN: readonly (readonly [string, string, boolean])[] = [
  ['a slash-prefixed PWD inside a connection string', '{"env":{"DB_CONNECTION":"Server=db;UID=app;PWD=/7Xq9mR2vL5sN8pK4;"}}', true],
  ['a signed TOKEN_ENDPOINT', '{"env":{"TOKEN_ENDPOINT":"https://vault.example.com/access?sig=V3yG7mQ2kL9pN4sR8zX6"}}', true],
  ['bearer as DB_PASSWORD', '{"env":{"DB_PASSWORD":"bearer"}}', true],
  ['a BOM', `﻿{"env":{"DB_PASSWORD":"${PASSWORD}"}}`, true],
  ['a trailing comma', `{"env":{"DB_PASSWORD":"${PASSWORD}",}}`, true],
  ['a BOM and a trailing comma', `﻿{"env":{"MYSQL_PWD":"${PASSWORD}"},}`, true],
  ['a trailing comma and a header', `{"mcpServers":{"a":{"headers":{"X-API-Key":"${API_KEY}"},}}}`, true],
  ['a comment and an env password', `{ // local\n "env": { "DB_PASSWORD": "${PASSWORD}" } }`, true],
  ['a comment and MYSQL_PWD', `{ // local\n "env": {"MYSQL_PWD":"${PASSWORD}"} }`, true],
  ['a cut-off file and a header', `{"mcpServers":{"a":{"headers":{"X-API-Key":"${API_KEY}"`, true],
  ['a BOM and no secret', '﻿{"env":{"AWS_REGION":"us-gov-west-1","DB_PASSWORD":"$DB_PASSWORD"}}', false],
  ['a trailing comma and no secret', '{"env":{"MAX_THINKING_TOKENS":"8000","API_KEY":"${API_KEY}",}}', false],
  ['a comment and no secret', '{ // local\n "env": {"AWS_REGION":"us-gov-west-1","DB_PASSWORD":"$DB_PASSWORD","MAX_THINKING_TOKENS":"8000"} }', false],
  // Found by the 0.8 audit: a flag and its value are two strings in args, which the whole-file scan read apart.
  ['a comment and a key after a flag in args', `{ // local\n "mcpServers": {"a":{"command":"npx","args":["-y","server","--api-key","${API_KEY}7890"]}} }`, true],
  ['a comment and a key on the line after its flag', `{ // local\n "mcpServers": {"a":{"args":["--token",\n  "${API_KEY}7890"]}} }`, true],
  ['a comment and a password after sshpass -p in args', `{ // local\n "mcpServers": {"a":{"command":"sshpass","args":["-p","${PASSWORD}","ssh","host"]}} }`, true],
  ['a comment and ordinary args', '{ // local\n "mcpServers": {"a":{"command":"docker","args":["run","-p","8080:80","server","--token","$TOKEN","--port","8080"]}} }', false],
]

for (const [name, text, isSecret] of BROKEN) {
  test(`${isSecret ? 'flags' : 'passes'} a file with ${name}`, async ($, on) => {
    const toast = await start($, on, { [MCP]: text })
    expect(toast.includes('/repo/.mcp.json: 1 entry looks')).toBe(isSecret)
    expect(toast.includes(PASSWORD) || toast.includes(API_KEY)).toBe(false)
  })
}

// an MCP server, then how many of its entries read as a literal secret
const SERVERS: readonly (readonly [string, Record<string, unknown>, number])[] = [
  ['a key after a flag in args', { command: 'npx', args: ['-y', 'server', '--api-key', `${API_KEY}7890`] }, 1],
  ['a token in args', { command: 'npx', args: ['server', GITHUB] }, 1],
  ['NAME=value in args', { command: 'docker', args: ['run', '-e', `DB_PASSWORD=${PASSWORD}`, 'image'] }, 1],
  ['a password in the url', { type: 'http', url: `https://user:${PASSWORD}@mcp.example.com/mcp` }, 1],
  ['a key in the url query', { type: 'http', url: `https://mcp.example.com/mcp?api_key=${API_KEY}` }, 1],
  ['a secret in the command', { command: `PGPASSWORD=${PASSWORD} psql-mcp` }, 1],
  ['secrets in args, url, env and headers', { command: 'npx', args: [OPENAI], url: `https://${SLACK_HOOK}`, env: { API_KEY }, headers: { Authorization: BEARER } }, 4],
  ['variables in args and url', { command: 'npx', args: ['--api-key', '${API_KEY}', '--token', '$TOKEN'], url: 'https://${USER}:${PASS}@mcp.example.com/mcp?api_key=${KEY}' }, 0],
  ['ordinary args and url', { command: 'docker', args: ['run', '-p', '8080:80', '--rm', 'mcp/server', '--port', '8080', 12, null], url: 'https://mcp.example.com/mcp?mode=read' }, 0],
  ['args, url and command of the wrong type', { command: 7, args: 'npx', url: ['x'] }, 0],
  // False positives found by the 0.8 audit, each with the real secrets that must still be flagged beside it.
  ['a port mapping after the word login', { command: 'docker', args: ['run', '--name', 'login-proxy', '-p', '8080:80', '-p', '127.0.0.1:9090:90/tcp', 'mcp/server'] }, 0],
  ['a docker login password that starts like a port mapping', { command: 'docker', args: ['login', '-u', 'me', '-p', '8080:80x', 'registry.example.com'] }, 1],
  ['a docker login password after a port mapping', { command: 'docker', args: ['run', '-p', '8080:80', 'img', 'login', '-p', 'hunter2'] }, 1],
  ['a numeric docker login password', { command: 'docker', args: ['login', '-u', 'me', '-p', '80808080'] }, 1],
  ['token_type=bearer in the url', { type: 'http', url: 'https://mcp.example.com/mcp?token_type=bearer' }, 0],
  ['token_type=bearer then a mode in the url', { type: 'http', url: 'https://mcp.example.com/mcp?token_type=Bearer&mode=read' }, 0],
  ['token_type=bearer then a token in the url', { type: 'http', url: `https://mcp.example.com/mcp?token_type=bearer&token=${API_KEY}` }, 1],
  ['a token that starts with bearer', { type: 'http', url: `https://mcp.example.com/mcp?token=bearer-${API_KEY}` }, 1],
  ['a token that starts with bearer and no dash', { type: 'http', url: `https://mcp.example.com/mcp?access_token=bearer${API_KEY}` }, 1],
  ['file and folder names', { command: 'npx', env: { TOKEN_FILE: '/run/secrets/token', PASSWORD_FILE: 'C:\\secrets\\pw.txt', API_TOKEN_FILE: '~/.config/token', PWD: '/home/me/project' } }, 0],
  ['a secret under TOKEN_FILE', { command: 'npx', env: { TOKEN_FILE: PASSWORD } }, 1],
  ['a secret under PASSWORD_FILE', { command: 'npx', env: { PASSWORD_FILE: API_KEY } }, 1],
  ['an ordinary TOKEN_ENDPOINT url', { command: 'npx', env: { TOKEN_ENDPOINT: 'https://auth.example.com/oauth/token' } }, 1],
  ['a secret under TOKEN_ENDPOINT', { command: 'npx', env: { TOKEN_ENDPOINT: PASSWORD } }, 1],
  ['a password in a TOKEN_ENDPOINT url', { command: 'npx', env: { TOKEN_ENDPOINT: `https://user:${PASSWORD}@auth.example.com/token` } }, 1],
  ['a key in a TOKEN_ENDPOINT url', { command: 'npx', env: { TOKEN_ENDPOINT: `https://auth.example.com/token?api_key=${API_KEY}` } }, 1],
  ['a secret under PWD', { command: 'npx', env: { PWD: PASSWORD } }, 1],
  ['secrets that start with a slash under DB_PWD and API_TOKEN', { command: 'npx', env: { DB_PWD: `/${PASSWORD}`, API_TOKEN: `/${API_KEY}` } }, 2],
  ['a key format under TOKEN_FILE', { command: 'npx', env: { TOKEN_FILE: GITHUB } }, 1],
  ['a placeholder bearer token', { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: 'Bearer <your-token>' } }, 0],
  ['a bearer token that only starts like a placeholder', { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: `Bearer <${API_KEY}` } }, 1],
  ['a bearer token after a placeholder', { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: `Bearer <x>${API_KEY}` } }, 1],
  // Found by the prod-ready audit (Dec 8): a raw key as the whole Authorization value.
  ['a raw key as Authorization', { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: `lin_api_${'Ab3d'.repeat(10)}` } }, 1],
  ['a raw key in ANTHROPIC_CUSTOM_HEADERS', { command: 'npx', env: { ANTHROPIC_CUSTOM_HEADERS: `Authorization: ${'Ab3d'.repeat(10)}` } }, 1],
  ['a variable, a placeholder and a lone scheme as Authorization', { type: 'http', url: 'https://mcp.example.com/mcp', headers: { Authorization: '${LINEAR_KEY}', 'X-A': 'Authorization: <your-token>', 'X-B': 'Authorization: Bearer', 'X-C': 'Authorization: Negotiate ${TICKET}' } }, 0],
  // Kept: nothing tells a word from a passphrase.
  ['a word after --token', { command: 'npx', args: ['server', '--token', 'enabled-mode'] }, 1],
]

for (const [name, server, count] of SERVERS) {
  test(`${count > 0 ? 'flags' : 'passes'} an MCP server with ${name}`, async ($, on) => {
    const toast = await start($, on, {
      [MCP]: JSON.stringify({ mcpServers: { a: server } }),
      '/home/me/.claude.json': JSON.stringify({ projects: { '/repo': { mcpServers: { a: server } } } }),
    })
    const expected = `${count} ${count === 1 ? 'entry looks' : 'entries look'}`
    expect(toast.includes(`/repo/.mcp.json: ${expected}`)).toBe(count > 0)
    expect(toast.includes(`/home/me/.claude.json: ${expected}`)).toBe(count > 0)
    expect(count > 0 || toast === '').toBe(true)
  })
}

test('never shows a secret from any place it reads, well-formed or not', async ($, on) => {
  const secrets = [AWS, GITHUB, OPENAI, API_KEY, PASSWORD, SLACK_APP, SLACK_HOOK, AZURE, 'ab'.repeat(10)]
  const server = {
    command: `PGPASSWORD=${PASSWORD} npx`,
    args: ['--api-key', API_KEY, GITHUB, SLACK_APP],
    url: `https://user:${PASSWORD}@mcp.example.com/mcp?api_key=${API_KEY}`,
    env: { OPENAI_API_KEY: OPENAI, STORAGE: AZURE },
    headers: { Authorization: BEARER },
  }
  const whole = JSON.stringify({ permissions: { allow: [`Bash(echo ${AWS})`, `Bash(curl https://${SLACK_HOOK})`] }, env: server.env, mcpServers: { a: server } })
  const toast = await start(
    $,
    on,
    {
      [LOCAL]: whole,
      [MCP]: `﻿${whole.slice(0, -1)},}`,
      '/home/me/.claude.json': `// broken\n${whole}`,
      '/home/me/.claude/settings.json': whole.slice(0, -3),
    },
    { 'ls-files': 0 },
  )
  expect(toast.includes('/repo/.claude/settings.local.json: 9 entries look')).toBe(true)
  expect(toast.includes('/repo/.mcp.json: 9 entries look')).toBe(true)
  expect(toast.includes('/home/me/.claude.json: 1 entry looks')).toBe(true)
  expect(toast.includes('/home/me/.claude/settings.json: 1 entry looks')).toBe(true)
  for (const secret of secrets) {
    expect(toast.includes(secret)).toBe(false)
  }
})

// Each took seconds, or never ended, while a run before a later literal was unbounded.
for (const fragment of ['docker login ', 'a', '-', 'sshpass ', 'mysql ', 'redis-cli ', 'eyJ-', 'token_a', 'token_1', ' -token', '"password"', 'gh secret set ', 'mongosh ', 'sqlcmd ', 'ConvertTo-SecureString ', 'Authorization: $', "$'"]) {
  test(`reads 100 KB of ${JSON.stringify(fragment)} without holding session start`, async ($, on) => {
    const big = fragment.repeat(Math.ceil(100_000 / fragment.length))
    const began = Date.now()
    expect(await start($, on, { [MCP]: JSON.stringify({ mcpServers: { a: { command: big, env: { A: big } } } }), [LOCAL]: big }, IGNORED)).toBe('')
    expect(Date.now() - began < 3_000).toBe(true)
  })
}

test('flags a local settings file tracked by git', async ($, on) => {
  const toast = await start($, on, { [LOCAL]: settings('Bash(ls)') }, { 'ls-files': 0 })
  expect(/tracked by git/.test(toast)).toBe(true)
})

test('flags a local settings file git would commit', async ($, on) => {
  const toast = await start($, on, { [LOCAL]: settings('Bash(ls)') }, { 'ls-files': 1, 'check-ignore': 1 })
  expect(/not git-ignored/.test(toast)).toBe(true)
})

test('stays quiet on a clean, ignored file', async ($, on) => {
  expect(await start($, on, { [LOCAL]: settings('Bash(ls)') }, IGNORED)).toBe('')
})

test('still warns of a secret when git cannot start', async ($, on) => {
  const toast = await start($, on, { [LOCAL]: settings(`Bash(echo ${AWS})`) }, 'missing')
  expect(/literal secret/.test(toast)).toBe(true)
})

test('stays quiet outside a git repo', async ($, on) => {
  expect(await start($, on, { [LOCAL]: settings('Bash(ls)') })).toBe('')
})

// A session that starts clean, then gets `change` written to `path` by a tool call or by hand.
// Returns the toasts raised after session start.
const midSession = async (
  $: EngineInterface,
  on: On,
  path: string,
  change: string,
  trigger: (files: Record<string, string>) => Promise<unknown>,
  before: Record<string, string> = { [LOCAL]: settings('Bash(ls)') },
) => {
  const files = { ...before }
  const toasts: string[] = []
  on('tool.call', () => {
    files[path] = change

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })
  expect(await start($, on, files, IGNORED, {}, toasts)).toBe('')
  await trigger(files)

  return toasts.join('\n')
}

const ASKED = (on: On) => {
  on('tool.check', () => ({ decision: 'ask' as const }))
  on('classic.PermissionRequest', () => ({ decision: { behavior: 'allow' as const } }))
}

test('flags a rule with a secret saved by an asked call during the session', async ($, on) => {
  ASKED(on)
  const toast = await midSession($, on, LOCAL, settings('Bash(ls)', `Bash(echo ${AWS})`), () =>
    $.tool.call({ tool: 'Bash', command: `echo ${AWS}` } as never),
  )
  expect(toast.includes('/repo/.claude/settings.local.json: 1 entry looks like a literal secret')).toBe(true)
  expect(toast.includes(AWS)).toBe(false)
})

test('does not rescan after a call no rule allowed or asked about', async ($, on) => {
  on('tool.check', () => ({ decision: 'allow' as const }))
  expect(await midSession($, on, LOCAL, settings(`Bash(echo ${AWS})`), () => $.tool.call({ tool: 'Bash', command: 'ls' } as never))).toBe('')
})

for (const [tool, path] of [
  ['Edit', '/repo/.claude/settings.json'],
  ['Write', MCP],
  ['MultiEdit', '/home/me/.claude.json'],
  ['Write', '/home/me/.claude/settings.json'],
] as const) {
  test(`flags a secret a ${tool} call writes to ${path}`, async ($, on) => {
    on('tool.check', () => ({ decision: 'allow' as const }))
    const text = JSON.stringify({ mcpServers: { a: { env: { GITHUB_TOKEN: GITHUB } } }, permissions: { allow: [] } })
    const toast = await midSession($, on, path, text, () => $.tool.call({ tool, file_path: path.replace(/\//g, '\\'), content: '' } as never))
    expect(toast.includes(`${path}: 1 entry looks`)).toBe(true)
  })
}

test('flags a settings file changed by hand during the session', async ($, on) => {
  const toast = await midSession($, on, '/home/me/.claude/settings.json', settings(`Bash(echo ${OPENAI})`), async files => {
    files['/home/me/.claude/settings.json'] = settings(`Bash(echo ${OPENAI})`)
    await $.classic.ConfigChange({ source: 'user_settings', file_path: '/home/me/.claude/settings.json' })
  })
  expect(toast.includes('/home/me/.claude/settings.json: 1 entry looks')).toBe(true)
})

test('does not repeat a warning session start already gave', async ($, on) => {
  const files: Record<string, string> = { [LOCAL]: settings(`Bash(echo ${AWS})`) }
  const toasts: string[] = []
  expect(/literal secret/.test(await start($, on, files, IGNORED, {}, toasts))).toBe(true)
  toasts.length = 0
  await $.classic.ConfigChange({ source: 'local_settings', file_path: LOCAL })
  expect(toasts.join('')).toBe('')
  files[LOCAL] = settings(`Bash(echo ${AWS})`, `Bash(echo ${GITHUB})`)
  await $.classic.ConfigChange({ source: 'local_settings', file_path: LOCAL })
  expect(toasts.join('').includes('/repo/.claude/settings.local.json: 2 entries look')).toBe(true)
})

// The count stays the same; the secret does not.
for (const [name, after] of [
  ['a secret replaced by another', JSON.stringify({ env: { API_TOKEN: `new${'secret'}456` } })],
  ['a different entry swapped in', JSON.stringify({ env: { DB_PASSWORD: `${'hunter'}2pw` } })],
] as const) {
  test(`warns of ${name} at the same count`, async ($, on) => {
    const files: Record<string, string> = { '/repo/.claude/settings.json': JSON.stringify({ env: { API_TOKEN: `old${'secret'}123` } }) }
    const toasts: string[] = []
    expect(/literal secret/.test(await start($, on, files, IGNORED, {}, toasts))).toBe(true)
    toasts.length = 0
    files['/repo/.claude/settings.json'] = after
    await $.classic.ConfigChange({ source: 'project_settings', file_path: '/repo/.claude/settings.json' })
    const toast = toasts.join('')
    expect(toast.includes('/repo/.claude/settings.json: 1 entry looks')).toBe(true)
    expect(/secret456|hunter2pw|secret123/.test(toast)).toBe(false)
  })
}
