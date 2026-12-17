import { expect, mock, test } from 'claude-code/testing'

// Dec 16 security review, secrets lane: bypasses found and closed.
type On = Parameters<Parameters<typeof test>[1]>[1]

const world = (on: On, lists: Record<string, string[]> = {}) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.list', (_, e) => {
    const path = String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').toLowerCase()

    return { value: (lists[path] ?? []).map(name => ({ name, kind: name.includes('.') ? 'file' : 'dir' })) as never }
  })
}

const denied = async ($: Parameters<Parameters<typeof test>[1]>[0], call: Record<string, unknown>) => {
  const result = JSON.stringify(await $.tool.call(call as never))

  expect(result).toContain('secret-read-guard: ')
  expect(result).not.toContain('guard failed')
}

const ranOnce = async ($: Parameters<Parameters<typeof test>[1]>[0], on: On, call: Record<string, unknown>) => {
  const ran: unknown[] = []

  on('tool.call', (_, e) => {
    ran.push(e)

    return { result: {} as never }
  })
  await $.tool.call(call as never)
  expect(ran.length).toBe(1)
}

const HOME = 'c:/users/me'
// Folders whose own listing holds no credential, though a folder inside them does.
const NESTED: Record<string, string[]> = {
  [`${HOME}/.aws/cli`]: ['cache'],
  [`${HOME}/.config/gcloud/legacy_credentials`]: ['me@example.com'],
  [`${HOME}/appdata/roaming/gcloud/legacy_credentials`]: ['me@example.com'],
  [`${HOME}/.gnupg`]: ['pubring.kbx', 'trustdb.gpg', 'private-keys-v1.d'],
  [`${HOME}/appdata/roaming/gnupg`]: ['pubring.kbx', 'private-keys-v1.d'],
}

const SHELL_DENIED = [
  // Pass 5: other tools' credential files.
  'cat ~/.config/sops/age/keys.txt',
  'Get-Content $env:APPDATA\\sops\\age\\keys.txt',
  'cat ~/.config/containers/auth.json',
  'cat ~/.config/helm/registry/config.json',
  'cat AuthKey_ABC123.p8',
  'cat client_secret_1234.apps.googleusercontent.com.json',
  'cat ~/.config/github-copilot/apps.json',
  'cat ~/.gemini/oauth_creds.json',
  'cat ~/.config/configstore/firebase-tools.json',
  'type %APPDATA%\\NuGet\\NuGet.Config',
  'cat ~/.config/pip/pip.conf',
  'cat ~/.composer/auth.json',
  'cat ~/.fly/config.yml',
  'cat ~/.config/stripe/config.toml',
  // A credential folder below one the guard knows, searched or copied whole.
  'grep -r SecretAccessKey ~/.aws/cli',
  'cp -r ~/.aws/cli /tmp/c',
  'grep -r refresh_token ~/.config/gcloud/legacy_credentials',
  'cp -r ~/.config/gcloud/legacy_credentials /tmp/g',
  'tar -czf - ~/.config/gcloud/legacy_credentials',
  'grep -r PRIVATE ~/.gnupg',
  'cp -r ~/.gnupg /tmp/g',
  'cat ~/.gnupg/secring.gpg',
  // CLIs that print a stored or decrypted secret.
  'dotenv list',
  'dotenv -f .env.prod list',
  'dotenv get API_KEY',
  'dotenvx get',
  'dotenvx get -f .env.production',
  'pulumi stack output --show-secrets',
  'pulumi config --show-secrets',
  'pulumi stack export --show-secrets',
  'ansible-vault view group_vars/all/vault.yml',
  'ansible-vault decrypt vault.yml --output -',
  'terraform output db_password',
  'terraform output -no-color api_token',
  'infisical export',
  // Bypass review: other spellings of the same reads.
  'pulumi config get myproj:dbPassword',
  'pulumi env open org/prod',
  'esc env open org/prod',
  'esc open org/prod',
  'python -m dotenv list',
  'python3 -m dotenv get API_KEY',
  `node -e "const d = require('dotenv'); console.log(d.config())"`,
  `node -e "const { parsed } = require('dotenv').config(); console.log(parsed)"`,
  `node -e "process.stdout.write(JSON.stringify(require('dotenv').config()))"`,
  `node -p "require('dotenv').config()"`,
  '(Get-AWSCredential -ProfileName default).GetCredentials().SecretKey',
  `node -e "const c = new (require('aws-sdk').SharedIniFileCredentials)(); console.log(c.secretAccessKey)"`,
  `python -c "import botocore.credentials as c; print(c.SharedCredentialProvider().load().secret_key)"`,
  `ruby -e "p Aws::SharedCredentials.new.credentials.secret_access_key"`,
  `ipython -c "import boto3; print(boto3.Session().get_credentials().secret_key)"`,
  'cat ~/AppData/Roaming/gnupg/private-keys-v1.d/ABC.key',
  'grep -r PRIVATE ~/AppData/Roaming/gnupg',
  'terraform output private_key_pem',
  'terraform output kube_config_raw',
  'rage -di key.txt s.age',
  'infisical export --output-file /dev/stdout',
  'infisical export --output-file=/dev/fd/1',
  // Codex review: an option before the verb.
  'dotenvx -f .env.production get',
  'ansible-vault --vault-id dev@prompt view vault.yml',
  'infisical --env prod export',
  'infisical --env=prod secrets',
  'infisical secrets',
  'age -d secrets.age',
  'age --decrypt -i key.txt secrets.age',
  // Code that loads and prints a credential file.
  `python -c "from dotenv import dotenv_values; print(dotenv_values())"`,
  `python -c "import dotenv; print(dotenv.dotenv_values('.env.prod'))"`,
  `node -e "console.log(require('dotenv').config())"`,
  `node -e "console.log(require('dotenv').config().parsed)"`,
  `python -c "import configparser; p = configparser.ConfigParser(); p.read('/c/Users/me/.aws/credentials'); print(dict(p['default']))"`,
  `python -c "import boto3; print(boto3.Session().get_credentials().secret_key)"`,
  `python -c "import boto3; c = boto3.Session().get_credentials().get_frozen_credentials(); print(c)"`,
  // Pass 2: other stores' and platforms' CLIs that print a stored secret.
  'chamber read prod db_password',
  'chamber -r 3 export prod',
  'teller export env',
  // Codex review.
  'teller sh',
  'lpass export',
  'railway vars list --kv',
  'railway var',
  'gopass show web/github',
  'gopass web/github',
  'passage show email',
  'lpass show --password github',
  'keyring get github me',
  'secret-tool lookup service github',
  'netlify env:get API_KEY',
  'ntl env:list --plain',
  'railway variables',
  'railway variables --kv',
  'npm config get //registry.npmjs.org/:_authToken',
  'pnpm config get _auth',
  'glab auth status -t',
  'glab config get token',
  'firebase functions:config:get',
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of SHELL_DENIED) {
    test(`${tool} denies: ${command}`, async ($, on) => {
      world(on, NESTED)
      on('tool.call', () => ({ result: {} as never }))
      await denied($, { tool, command })
    })
  }
}

const TOOLS_DENIED: Record<string, unknown>[] = [
  { tool: 'Grep', pattern: 'SecretAccessKey', path: 'C:\\Users\\me\\.aws\\cli' },
  { tool: 'Grep', pattern: 'refresh_token', path: 'C:\\Users\\me\\.config\\gcloud\\legacy_credentials' },
  { tool: 'Grep', pattern: 'PRIVATE', path: 'C:\\Users\\me\\.gnupg' },
  { tool: 'Read', file_path: 'C:\\Users\\me\\.gnupg\\secring.gpg' },
]

for (const call of TOOLS_DENIED) {
  test(`${String(call.tool)} denies: ${JSON.stringify(call)}`, async ($, on) => {
    world(on, NESTED)
    on('tool.call', () => ({ result: {} as never }))
    await denied($, call)
  })
}

const SHELL_ALLOWED = [
  // Pass 5: project files beside the new names.
  'cat composer.json',
  'cat requirements.txt',
  'cat helm/values.yaml',
  'cat src/auth.json.ts',
  'ls ~/.aws',
  'dotenv --help',
  'dotenv run -- npm test',
  'dotenvx run -- npm test',
  'pulumi stack output',
  'pulumi config',
  'terraform output',
  'terraform output vpc_id',
  'ansible-vault encrypt vault.yml',
  'ansible-vault decrypt vault.yml',
  'age -e -r age1abc -o secrets.age secrets.txt',
  'age -d -o secrets.txt secrets.age',
  `node -e "require('dotenv').config(); console.log('ok')"`,
  `python -c "import boto3; print(boto3.Session().region_name)"`,
  'grep -r TODO src',
  'cp -r docs /tmp/docs',
  'infisical export --output-file prod.json',
  'pulumi config get myproj:region',
  'terraform output cluster_endpoint',
  // Bypass review: code that mentions .read( or .load( is no read of a word that merely looks like a credential name.
  "cat > test.ts <<'EOF'\nmock.env(on, {})\nconst x = json.load(f)\nEOF",
  'echo "x = data.load(f)" && ls mock.env.d',
  // Pass 2: the same CLIs' commands that print no secret.
  'chamber list prod',
  'chamber write prod key -',
  'teller scan',
  'teller show',
  'lpass show -c --password github',
  'gopass ls',
  'gopass sync',
  'gopass show -c web/github',
  'lpass ls',
  'keyring set github me',
  'secret-tool store --label x service github',
  'netlify env:set API_KEY x',
  'netlify deploy',
  'railway up',
  'railway variables --set KEY=x',
  'npm config get registry',
  'glab auth status',
  'firebase deploy',
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of SHELL_ALLOWED) {
    test(`${tool} runs: ${command}`, async ($, on) => {
      world(on, NESTED)
      await ranOnce($, on, { tool, command })
    })
  }
}

// Pass 4: the terminal tool's cwd and a reused tab (tab_id), whose folder the guard cannot see.
const TERMINAL = 'mcp__terminal__run_in_terminal'
const TERMINAL_DENIED: Record<string, unknown>[] = [
  { tool: TERMINAL, command: 'type credentials', cwd: 'C:\\Users\\me\\.aws' },
  { tool: TERMINAL, command: 'Get-Content credentials', cwd: '~/.aws' },
  { tool: TERMINAL, command: 'cat id_ed25519', cwd: 'C:\\Users\\me\\.ssh' },
  { tool: TERMINAL, command: 'type credentials', tab_id: '3' },
  { tool: TERMINAL, command: 'Get-Content id_rsa', tab_id: '3' },
  { tool: TERMINAL, command: 'type credentials', cwd: 'C:\\Users\\me\\$x' },
  // A tab an earlier call moved into a guarded folder (cd ~/.ssh): any name there.
  { tool: TERMINAL, command: 'type deploy_key', tab_id: '3' },
  { tool: TERMINAL, command: 'type 0123abcd.json', tab_id: '3' },
  { tool: TERMINAL, command: 'cat prod-cluster', tab_id: '3' },
  { tool: TERMINAL, command: 'grep -r token .', tab_id: '3' },
  { tool: TERMINAL, command: 'type deploy_key', cwd: 'C:\\Users\\me\\.ssh' },
]
for (const call of TERMINAL_DENIED) {
  test(`denies the terminal's ${JSON.stringify(call)}`, async ($, on) => {
    world(on, NESTED)
    await denied($, call)
  })
}
const TERMINAL_ALLOWED: Record<string, unknown>[] = [
  { tool: TERMINAL, command: 'type README.md', cwd: 'C:\\repos\\app' },
  { tool: TERMINAL, command: 'npm test', cwd: 'C:\\repos\\app' },
  { tool: TERMINAL, command: 'git status', tab_id: '3' },
  { tool: TERMINAL, command: 'ls', tab_id: '3' },
]
for (const call of TERMINAL_ALLOWED) {
  test(`runs the terminal's ${JSON.stringify(call)}`, async ($, on) => {
    world(on, NESTED)
    await ranOnce($, on, call)
  })
}

// The built-in browser's preview_start runs the command its .claude/launch.json configuration names.
const PREVIEWS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
const launch = (configuration: Record<string, unknown>) => JSON.stringify({ version: '0.0.1', configurations: [{ name: 'dev', ...configuration }] })
const PREVIEW_DENIED: readonly (readonly [Record<string, unknown>, string | undefined])[] = [
  [{ name: 'dev' }, launch({ runtimeExecutable: 'cat', runtimeArgs: ['~/.aws/credentials'] })],
  [{ name: 'dev' }, launch({ runtimeExecutable: 'sh', runtimeArgs: ['-c', 'cat ~/.ssh/id_ed25519'] })],
  [{ name: 'dev' }, launch({ runtimeExecutable: 'cat', runtimeArgs: ['credentials'], cwd: '~/.aws' })],
  [{ name: 'dev' }, undefined],
  [{ name: 'dev' }, 'not json'],
  [{ name: 'other' }, launch({ runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] })],
]
for (const PREVIEW of PREVIEWS) for (const [input, text] of PREVIEW_DENIED) {
  test(`denies ${PREVIEW} ${JSON.stringify(input)} with ${text ?? 'no launch.json'}`, async ($, on) => {
    world(on, NESTED)
    on('fs.read', (_, e) => {
      if (text !== undefined && String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').endsWith('/.claude/launch.json')) {
        return { value: text }
      }

      throw new Error('ENOENT')
    })
    const result = JSON.stringify(await $.tool.call({ tool: PREVIEW, ...input } as never))
    expect(result).toContain('secret-read-guard: ')
  })
}
const PREVIEW_ALLOWED: readonly (readonly [Record<string, unknown>, string | undefined])[] = [
  [{ name: 'dev' }, launch({ runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'], port: 3000 })],
  [{ url: 'http://localhost:3000' }, undefined],
  [{ name: 'dev' }, launch({ url: 'http://localhost:3000' })],
]
for (const PREVIEW of PREVIEWS) for (const [input, text] of PREVIEW_ALLOWED) {
  test(`runs ${PREVIEW} ${JSON.stringify(input)}`, async ($, on) => {
    world(on, NESTED)
    on('fs.read', (_, e) => {
      if (text !== undefined && String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').endsWith('/.claude/launch.json')) {
        return { value: text }
      }

      throw new Error('ENOENT')
    })
    await ranOnce($, on, { tool: PREVIEW, ...input })
  })
}
