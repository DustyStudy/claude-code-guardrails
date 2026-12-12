import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Found by the Dec 11 security review (SAG-1 to SAG-11). Fake values built at run time, so no fixture reads as a real key.
const AWS = `AKIA${'X'.repeat(16)}`
const GITHUB = `ghp_${'a1'.repeat(18)}`
const OPENAI = `sk-${'z9'.repeat(12)}`
const PW = ['hunter2', 'pw'].join('')
const B64 = ['dXNlcjpw', 'YXNz'].join('')

const settings = (...allow: string[]) => JSON.stringify({ permissions: { allow } })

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
  on('process.run', (_, e) => ({ value: { exitCode: codes[e.argv[3]] ?? 128, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
  on('ui.toast', (_, e) => {
    toasts.push(e.text)

    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  await $.session.start({ cwd, surface: 'terminal', isInteractive: true })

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

// Round 2 (SAG-R2-1 to SAG-R2-12).
const AGE = `${['AGE', 'SECRET', 'KEY', '1'].join('-')}${'Q7'.repeat(29)}`
const PPK = [`${['PuTTY', 'User', 'Key', 'File', '3:'].join('-')} ssh-ed25519`, 'Encryption: none', 'Public-Lines: 1', `AAAAC3Nz${'aC1l'.repeat(6)}`, 'Private-Lines: 1', `AAAAIBd2${'x9'.repeat(16)}`, `Private-MAC: ${'ab12'.repeat(16)}`].join('\n')
const SSH2 = [['----', 'BEGIN', 'SSH2', 'ENCRYPTED', 'PRIVATE', 'KEY', '----'].join(' '), `P2/56wAAAi4AAAA3${'aWYt'.repeat(12)}`, ['----', 'END', 'SSH2', 'ENCRYPTED', 'PRIVATE', 'KEY', '----'].join(' ')].join('\n')
const SENDGRID = ['SG', 'a1B2c3D4'.repeat(3), 'Zx9Yw8Vu'.repeat(5)].join('.')

const RULES2: readonly (readonly [string, boolean])[] = [
  // SAG-R2-3: PASS glued after letters.
  [`Bash(SSHPASS=${PW} sshpass -e ssh root@203.0.113.7)`, true],
  [`Bash(DBPASS=${PW} ./migrate)`, true],
  ['Bash(sshpass -e ssh root@203.0.113.7)', false],
  ['Bash(SSHPASS=$PW sshpass -e ssh root@203.0.113.7)', false],
  ['Bash(BYPASS=1 ./run)', false],
  // SAG-R2-4: more password flags.
  [`Bash(keytool -importkeystore -srckeystore a.p12 -srcstorepass ${PW} -deststorepass ${PW} -destkeystore b.jks)`, true],
  [`Bash(ldapsearch -x -D cn=admin -w ${PW} -b dc=example)`, true],
  [`Bash(7z x -p${PW} secrets.7z)`, true],
  [`Bash(rar a -p${PW} a.rar f)`, true],
  [`Bash(smbclient //fs/share -U admin%${PW})`, true],
  [`Bash(xfreerdp /v:203.0.113.7 /u:admin /p:${PW})`, true],
  // R3: the password flag as the first option.
  [`Bash(xfreerdp /p:${PW} /v:lab.invalid)`, true],
  [`Bash(ldapsearch -w ${PW} -x)`, true],
  [`Bash(ldapsearch -x -w ${PW})`, true],
  [`Bash(7z -p${PW} x secrets.7z)`, true],
  [`Bash(mosquitto_pub -P ${PW} -h broker -t t -m x)`, true],
  [`Bash(mosquitto_pub -h broker -u admin -P ${PW} -t t -m x)`, true],
  [`Bash(openssl enc -d -aes-256-cbc -k ${PW} -in f)`, true],
  [`Bash(openssl pkcs12 -in a.p12 -passin pass:${PW} -nokeys)`, true],
  [`Bash(htpasswd -b .htpasswd admin ${PW})`, true],
  [`Bash(htpasswd -nbB admin ${PW})`, true],
  ['Bash(keytool -list -keystore b.jks)', false],
  ['Bash(keytool -list -keystore b.jks -storepass:env STORE_PW)', false],
  ['Bash(keytool -list -keystore b.jks -storepass $STORE_PW)', false],
  ['Bash(ldapsearch -x -D cn=admin -W -b dc=example)', false],
  ['Bash(ldapsearch -x -D cn=admin -w $LDAP_PW -b dc=example)', false],
  ['Bash(7z x secrets.7z -oout)', false],
  ['Bash(7z x -p secrets.7z)', false],
  ['Bash(7z a -p$ZIP_PW a.7z f)', false],
  ['Bash(unrar x -p- a.rar)', false],
  ['Bash(smbclient //fs/share -U admin)', false],
  ['Bash(smbclient //fs/share -U admin%$SMB_PW)', false],
  ['Bash(smbclient //fs/share -A creds.txt)', false],
  ['Bash(xfreerdp /v:203.0.113.7 /u:admin)', false],
  ['Bash(xfreerdp /v:203.0.113.7 /u:admin /p:$RDP_PW)', false],
  ['Bash(mosquitto_sub -h broker -p 8883 -t t)', false],
  ['Bash(openssl enc -d -aes-256-cbc -pass env:ENC_PW -in f)', false],
  ['Bash(openssl pkcs12 -in a.p12 -passin file:pw.txt)', false],
  ['Bash(openssl req -new -key k.pem -out r.csr)', false],
  ['Bash(htpasswd -c .htpasswd admin)', false],
  ['Bash(htpasswd -b .htpasswd admin $PW)', false],
  ['Bash(htpasswd -D .htpasswd admin)', false],
  ["Bash(curl https://ldap.example.com/api -w '%{http_code}')", false],
  ['Bash(cp backup.rar /mnt/b -pv)', false],
  ['Bash(curl --cacert /etc/ssl/openssl.pem -k https://api.example.com)', false],
  // SAG-R2-5: other setters with a positional value.
  [`PowerShell(Set-Item Env:API_TOKEN 'Xyz123${PW}')`, true],
  [`PowerShell(New-Item -Path Env:DB_PASSWORD -Value '${PW}')`, true],
  [`Bash(dotnet user-secrets set "Db:Password" "${PW}")`, true],
  [`Bash(launchctl setenv DB_PASSWORD ${PW})`, true],
  [`Bash(fish -c "set -gx API_TOKEN Xyz123${PW}")`, true],
  ['PowerShell(Set-Item Env:API_TOKEN $token)', false],
  ['PowerShell(Remove-Item Env:API_TOKEN)', false],
  ["PowerShell(Set-Item Env:PATH 'C:\\tools')", false],
  ['PowerShell(New-Item -Path Env:DB_PASSWORD -Value $pw)', false],
  ['Bash(dotnet user-secrets list)', false],
  ['Bash(dotnet user-secrets remove "Db:Password")', false],
  ['Bash(dotnet user-secrets set "Db:Password" "$DB_PW")', false],
  ['Bash(launchctl getenv DB_PASSWORD)', false],
  ['Bash(launchctl setenv PATH /usr/local/bin)', false],
  ['Bash(fish -c "set -gx PATH /opt/bin $PATH")', false],
  ['Bash(fish -c "set -e API_TOKEN")', false],
  ['Bash(fish -c "set -gx API_TOKEN $TOKEN")', false],
  // SAG-R2-6: secret stores set with --value.
  [`Bash(az keyvault secret set --vault-name v --name db-password --value ${PW})`, true],
  [`Bash(aws ssm put-parameter --name /prod/db/password --type SecureString --value ${PW})`, true],
  ['Bash(az keyvault secret set --vault-name v --name db-password --file secret.txt)', false],
  ['Bash(az keyvault secret set --vault-name v --name db-password --value $SECRET)', false],
  ['Bash(az keyvault secret show --vault-name v --name db-password)', false],
  ['Bash(aws ssm put-parameter --name /app/max-workers --type String --value 42)', false],
  ['Bash(aws ssm put-parameter --name /prod/db/password --type SecureString --value file://pw.txt)', false],
  // SAG-R2-7: ' or / in a URL password.
  [`Bash(psql "postgres://app:it's9${PW}@db.example.com/prod")`, true],
  ['Bash(curl https://registry.example.com:8443/@scope/pkg)', false],
  ['Bash(curl https://api.example.com/users/@me)', false],
  // SAG-R2-8: age identity.
  [`Bash(age -d -i <(echo ${AGE}) f.age)`, true],
  ['Bash(age -d -i key.txt f.age)', false],
  // SAG-R2-10: the flag at the end of a short-option cluster.
  [`Bash(curl -su admin:${PW} https://api.example.com)`, true],
  [`Bash(curl -fsSu admin:${PW} https://api.example.com)`, true],
  [`Bash(unzip -qP ${PW} a.zip)`, true],
  [`Bash(ssh-keygen -t ed25519 -qN ${PW} -f k)`, true],
  ['Bash(curl -fsSL https://example.com/install.sh)', false],
  ['Bash(curl -su admin https://api.example.com)', false],
  ['Bash(curl -fsSu $API_USER:$API_PASS https://api.example.com)', false],
  ['Bash(unzip -qo a.zip -d out)', false],
  ['Bash(ssh-keygen -t ed25519 -qN "" -f k)', false],
  ['PowerShell(curl -Uri https://example.com/a.zip -OutFile C:\\tmp\\a.zip)', false],
  // SAG-R2-11: an unquoted ConvertTo-SecureString literal.
  [`PowerShell($p = ConvertTo-SecureString ${PW}X9 -AsPlainText -Force)`, true],
  [`PowerShell(ConvertTo-SecureString -String ${PW}X9 -AsPlainText -Force)`, true],
  ['PowerShell($p = ConvertTo-SecureString $pw -AsPlainText -Force)', false],
  ['PowerShell(Get-Content pw.txt | ConvertTo-SecureString -AsPlainText -Force)', false],
  ['PowerShell(ConvertTo-SecureString (Get-Content pw.txt) -AsPlainText -Force)', false],
  ['PowerShell($s = ConvertTo-SecureString $enc)', false],
]

for (const [rule, isSecret] of RULES2) {
  test(`${isSecret ? 'flags' : 'passes'} ${rule}`, async ($, on) => {
    const toast = await start($, on, { [LOCAL]: settings('Bash(ls)', rule) })
    expect(/literal secret/.test(toast)).toBe(isSecret)
  })
}

const ENV2: readonly (readonly [Record<string, string>, boolean])[] = [
  // SAG-R2-2: a suffix after the secret word.
  [{ SMTP_PASSWORD_GMAIL: 'abcd efgh ijkl mnop' }, true],
  [{ DB_PASSWORD_PROD: 'admin' }, true],
  [{ DB_PASSWORD_RO: `p,w ${PW}` }, true],
  [{ PASSWORD_MIN_LENGTH: '12' }, false],
  [{ TOKEN_REFRESH_ENABLED: 'true' }, false],
  [{ API_TOKEN_EXPIRY: '1h' }, false],
  [{ DB_PASSWORD_FILE: '/run/secrets/db' }, false],
  [{ DB_PASSWORD_PROD: '$DB_PW' }, false],
  [{ GITHUB_TOKEN_NAME: 'ci' }, false],
  // SAG-R2-3
  [{ SSHPASS: PW }, true],
  [{ DBPASS: PW }, true],
  [{ SMTPPASS: 'pw' }, true],
  [{ PROXY_BYPASS: 'localhost' }, false],
  [{ SSHPASS: '' }, false],
  // SAG-R2-7
  [{ DATABASE_URL: `postgres://app:it's9${PW}@db.example.com/prod` }, true],
  [{ DATABASE_URL: `postgres://app:ab/cd+Ef12${PW}==@db.example.com/prod` }, true],
  [{ REGISTRY: 'https://registry.example.com:8443/@scope/pkg' }, false],
  // SAG-R2-8
  [{ DEPLOY_KEY: PPK }, true],
  [{ DEPLOY_SSH_KEY: SSH2 }, true],
  // SAG-R2-9
  [{ SENDGRID_KEY: SENDGRID }, true],
  [{ APP_KEY: `base64:${'Zm9vYmFy'.repeat(4)}MTIz` }, true],
  [{ S3_KEY: 'uploads/2024/report.csv' }, false],
  [{ CACHE_KEY: 'v1' }, false],
]

for (const [env, isSecret] of ENV2) {
  test(`${isSecret ? 'flags' : 'passes'} env ${JSON.stringify(env).slice(0, 80)}`, async ($, on) => {
    const toast = await start($, on, { [SHARED]: JSON.stringify({ env }), [MCP]: JSON.stringify({ mcpServers: { a: { command: 'npx', env } } }) })
    expect(toast.includes(`${SHARED}: 1 entry looks`)).toBe(isSecret)
    expect(toast.includes(`${MCP}: 1 entry looks`)).toBe(isSecret)
    expect(isSecret || toast === '').toBe(true)
  })
}

// a file, its text, then whether it is flagged, and the session's folder
const FILES2: readonly (readonly [string, string, string, boolean, string?])[] = [
  // SAG-R2-1: Claude Code also loads the .mcp.json of every folder above the session's.
  ['a parent .mcp.json', '/work/.mcp.json', JSON.stringify({ mcpServers: { gh: { command: 'npx', env: { GITHUB_TOKEN: GITHUB } } } }), true, '/work/repo'],
  ['a .mcp.json three folders up', '/work/.mcp.json', JSON.stringify({ mcpServers: { db: { command: 'npx', env: { DB_PASSWORD: PW } } } }), true, '/work/repo/packages/api'],
  ['a Windows parent .mcp.json', 'C:/work/.mcp.json', JSON.stringify({ mcpServers: { gh: { command: 'npx', env: { GITHUB_TOKEN: GITHUB } } } }), true, 'C:\\work\\repo'],
  ['an ordinary parent .mcp.json', '/work/.mcp.json', JSON.stringify({ mcpServers: { gh: { command: 'npx', env: { GITHUB_TOKEN: '${GITHUB_TOKEN}' } } } }), false, '/work/repo'],
  // SAG-R2-8
  ['an age identity in MCP args', MCP, JSON.stringify({ mcpServers: { a: { command: 'sops-mcp', args: ['--age-identity', AGE] } } }), true],
  ['a PuTTY key in MCP args', MCP, JSON.stringify({ mcpServers: { a: { command: 'ssh-mcp', args: ['--key', PPK] } } }), true],
  ['an age recipient in MCP args', MCP, JSON.stringify({ mcpServers: { a: { command: 'sops-mcp', args: ['--age', `age1${'q7'.repeat(29)}`] } } }), false],
  // SAG-R2-12: the pair matchers in a file strict JSON rejects.
  ['a short password in a broken file', SHARED, '{ // c\n "env": {"DB_PASSWORD": "admin"} }', true],
  ['a spaced password in a broken file', SHARED, '{ // c\n "env": {"SMTP_PASSWORD": "abcd efgh ijkl mnop"} }', true],
  ['a NAME_KEY value in a broken file', SHARED, `{ // c\n "env": {"AZURE_OPENAI_KEY": "${'0123456789abcdef'.repeat(2)}"} }`, true],
  ['a long password in a broken file', SHARED, `{ // c\n "env": {"DB_PASSWORD": "${PW}"} }`, true],
  ['an ordinary broken file', SHARED, '{ // c\n "env": {"DB_HOST": "db", "PASSWORD_MIN_LENGTH": "12"} }', false],
]

for (const [name, path, text, isSecret, cwd] of FILES2) {
  test(`${isSecret ? 'flags' : 'passes'} ${name}`, async ($, on) => {
    const toast = await start($, on, { [path]: text }, cwd)
    expect(toast.replace(/\\/g, '/').includes(`${path}: 1 entry looks`)).toBe(isSecret)
    expect(isSecret || toast === '').toBe(true)
    expect(toast.includes(PW) || toast.includes(GITHUB) || toast.includes(AGE)).toBe(false)
  })
}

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
