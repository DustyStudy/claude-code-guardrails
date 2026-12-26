import { expect, mock, test } from 'claude-code/testing'

// Dec 25 review. Each deny here ran before it, and the harmless command beside it still runs.
type Handler = Parameters<Parameters<typeof test>[1]>
const world = ([$, on]: Handler) => {
  let ran = 0

  mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.list', () => ({ value: [{ name: 'README.md', kind: 'file', isLink: false }] as never }))
  on('tool.call', () => {
    ran++

    return { result: {} as never }
  })

  return async (call: Record<string, unknown>) => {
    ran = 0
    const result = JSON.stringify(await $.tool.call(call as never))

    expect(result).not.toContain('guard failed')
    if (ran === 0) {
      expect(result).toContain('secret-read-guard: ')
    }

    return ran === 0
  }
}

const both = (commands: readonly string[]) => [...commands.map(command => ['Bash', command] as const), ...commands.map(command => ['PowerShell', command] as const)]
const bash = (commands: readonly string[]) => commands.map(command => ['Bash', command] as const)
const powershell = (commands: readonly string[]) => commands.map(command => ['PowerShell', command] as const)

const DENIED: readonly (readonly [string, readonly (readonly [string, string])[]])[] = [
  // Inside PowerShell's parentheses, the path's backslashes were dropped and its folders with them.
  [
    'a path in parentheses',
    [
      ...powershell([
        String.raw`Write-Host (gc C:\Users\me\.npmrc)`,
        String.raw`[string](gc C:\Users\me\.aws\credentials)`,
        String.raw`$x = [string](Get-Content -Raw C:\Users\me\.docker\config.json); $x`,
        String.raw`[string](gc $env:USERPROFILE\.aws\credentials)`,
        String.raw`Write-Output (cat .\sub\id_rsa)`,
      ]),
      ...bash([String.raw`powershell -c "Write-Host (gc C:\Users\me\.npmrc)"`, String.raw`pwsh -Command 'Write-Host (gc C:\Users\me\.aws\credentials)'`]),
    ],
  ],
  [
    'a variable read by name',
    [
      ...bash([
        'n=GITHUB_TOKEN; echo ${!n}',
        'for n in HOME GITHUB_TOKEN; do echo "$n=${!n}"; done',
        'n=GITHUB_TOKEN; printf "%s" "${!n:0:8}"',
        'compgen -e | while read n; do echo "$n=${!n}"; done',
        'for n in $(compgen -A export); do echo "$n=${!n}"; done',
        'n=GITHUB_TOKEN; printenv "$n"',
        'n=GITHUB_TOKEN; eval "echo \\$$n"',
        'n=GITHUB_TOKEN; echo ${(P)n}',
        'declare -n r=GITHUB_TOKEN; echo $r',
      ]),
      ...powershell([
        "$n='GITHUB_TOKEN'; Get-Item env:$n",
        "$n='GITHUB_TOKEN'; (gi env:$n).Value",
        "$n='GITHUB_TOKEN'; gc \"env:$n\"",
        "$n='GITHUB_TOKEN'; [Environment]::GetEnvironmentVariable($n)",
        "'GITHUB_TOKEN' | % { gc env:$_ }",
        'gci env: | select -exp Name | % { [Environment]::GetEnvironmentVariable($_) }',
      ]),
    ],
  ],
  ['a session key by its own name', [...bash(['echo $SSHPASS', 'echo $BW_SESSION', 'echo $OP_SESSION_my', 'echo $DOCKER_AUTH_CONFIG']), ...powershell(['$env:BW_SESSION', 'Write-Host $env:DOCKER_AUTH_CONFIG'])]],
  [
    'the environment behind a package runner',
    [
      ...both(['npx dotenv -e .env -- env', 'npx -y dotenv-cli -e .env env', 'npx env-cmd -f .env env', 'npx dotenvx run -- env', 'docker-compose exec app env']),
      ...both(["Rscript -e 'print(Sys.getenv())'"]),
    ],
  ],
  [
    'a credential file by its name',
    [
      ...both([
        'cat .dev.vars',
        'cat .dev.vars.production',
        'cat .secrets',
        'cat .streamlit/secrets.toml',
        'cat kubeconfig',
        'cat prod.kubeconfig',
        'cat out/kubeconfig.yaml',
        'cat /run/secrets/db_password',
        'cat /var/run/secrets/kubernetes.io/serviceaccount/token',
        'cat ~/.kaggle/kaggle.json',
        'cat ~/.local/share/com.vercel.cli/auth.json',
        'cat ~/.config/netlify/config.json',
        'cat ~/.railway/config.json',
        'cat ~/.supabase/access-token',
        'cat ~/.sentryclirc',
        'cat ~/.circleci/cli.yml',
        'cat ~/.config/doctl/config.yaml',
        'cat ~/.config/hcloud/cli.toml',
        'cat ~/.doppler/.doppler.yaml',
        'cat ~/.config/ngrok/ngrok.yml',
        'cat ~/.ngrok2/ngrok.yml',
        'cat ~/.snowflake/connections.toml',
        'cat ~/.dbt/profiles.yml',
        'cat ~/.cf/config.json',
        'cat ~/.clasprc.json',
        'cat ~/.local/share/opencode/auth.json',
        'cat ~/.passwd-s3fs',
        'cat ~/.local/share/keyrings/login.keyring',
        'cat ~/.config/solana/id.json',
        'cat ~/.ethereum/keystore/key1',
        'cat ~/.kag*/*.json',
        'cp -r ~/.kaggle out',
      ]),
      ...powershell([String.raw`gc C:\Users\me\AppData\Roaming\com.vercel.cli\Data\auth.json`, String.raw`gc C:\Users\me\AppData\Local\ngrok\ngrok.yml`]),
    ],
  ],
  ['a viewer that prints it', both(['hexyl .env', 'gron .env', 'glow .env', 'pygmentize .env', 'highlight .env', 'delta /dev/null .env', 'mlr cat .env', 'dasel -f .env', 'dc -f .env', 'm4 .env', 'pandoc .env'])],
  [
    'git',
    both(['git reflog -p -- .env', 'git log --binary -- .env', 'git log -L1,5:.env', 'git difftool -y -x cat HEAD -- .env', 'git config -f ~/.my.cnf --list', 'git config --blob HEAD:.my.cnf -l', 'git config --get-regexp extraheader', 'git config --get http.https://github.com/.extraheader']),
  ],
  [
    'read by the shell itself',
    [
      ...powershell(['switch -File .env { default { $_ } }', "switch -Regex -File '.env' { '.' { $_ } }", 'cmd /c "for /f %i in (.env) do @echo %i"', "'.env' | Get-Item | gc"]),
      ...bash(['cmd //c "for /f %i in (.env) do @echo %i"']),
    ],
  ],
  [
    'a command that prints a stored credential',
    both([
      'bao kv get secret/app',
      'bao read database/creds/app',
      'bws secret get 1234',
      'bws secret list',
      'rbw get github',
      'keepassxc-cli show -s db.kdbx GitHub',
      'keepassxc-cli show -a Password db.kdbx GitHub',
      'eb printenv',
      'netsh wlan show profile name=x key=clear',
      'nmcli -s connection show home',
      'wg showconf wg0',
      'argocd admin initial-password',
      'kind get kubeconfig',
      'k3d kubeconfig get dev',
      'doctl kubernetes cluster kubeconfig show dev',
      'kubeadm token create',
      'oci secrets secret-bundle get --secret-id x',
      'wrangler auth token',
      'npx wrangler auth token',
      'supabase projects api-keys --project-ref x',
      'snyk config get api',
      'direnv export json',
      'npm token create',
      'fly tokens create deploy',
      'gcloud iam service-accounts keys create /dev/stdout --iam-account x',
      'gcloud iam service-accounts keys create - --iam-account x',
      'az aks get-credentials -n x --file /dev/stdout',
      'az keyvault secret download --vault-name x -n y --file /dev/stdout',
      'az keyvault key decrypt --name x --algorithm RSA-OAEP --value y',
      'kubectl set env deploy/x --list --resolve',
      'aws emr get-cluster-session-credentials --cluster-id x --execution-role-arn y',
      'aws mwaa create-cli-token --name x',
      'aws lakeformation get-temporary-glue-table-credentials --table-arn x',
      'aws connect get-federation-token --instance-id x',
      'aws --region us-east-1 ivs create-stream-key --channel-arn x',
      'aws appsync list-api-keys --api-id x',
      'aws grafana create-workspace-service-account-token --name x',
      'aws acm export-certificate --certificate-arn x --passphrase fileb://p',
    ]),
  ],
]

const ALLOWED: readonly (readonly [string, readonly (readonly [string, string])[]])[] = [
  [
    'a path in parentheses',
    [
      ...powershell([String.raw`Write-Host (gc C:\repos\app\README.md)`, String.raw`[xml](gc C:\repos\app\pom.xml)`, String.raw`Write-Host (Test-Path C:\Users\me\.npmrc)`, String.raw`(Get-Content .\src\a.ts) -replace '\.ts', 'x'`, String.raw`Write-Host (Join-Path C:\repos 'app')`]),
      ...bash([String.raw`powershell -c "Write-Host (gc C:\repos\app\README.md)"`]),
    ],
  ],
  [
    'a variable read by name',
    [
      ...bash([
        'for v in HOME PATH; do echo "$v=${!v}"; done',
        'for v in GITHUB_TOKEN NPM_TOKEN; do [ -n "${!v}" ] && echo "$v is set"; done',
        'for v in GITHUB_TOKEN; do if [ -z "${!v}" ]; then echo "missing $v"; fi; done',
        'for v in GITHUB_TOKEN; do echo "$v ${!v:+is set}"; done',
        'compgen -e',
        'echo ${!GITHUB_*}',
        'for k in "${!map[@]}"; do echo "$k"; done',
        'declare -n r=HOME; echo $r',
        'n=HOME; printenv $n',
        'n=HOME; echo "token count ${!n}"',
      ]),
      ...powershell(["$n='PATH'; (gi env:$n).Value", "foreach ($n in 'GITHUB_TOKEN','NPM_TOKEN') { Test-Path env:$n }", 'gci env: | select Name', '[Environment]::GetEnvironmentVariable("PATH")']),
    ],
  ],
  ['a session key by its own name', bash(['sshpass -e ssh host uptime', 'bw list folders --session $BW_SESSION', 'echo $SESSION_ID'])],
  ['the environment behind a package runner', [...both(['npx tsc --noEmit', 'npx dotenv -e .env -- node server.js', 'npx env-cmd -f .env npm start', 'npx cross-env NODE_ENV=test jest', 'docker-compose exec app ls', 'uvx ruff check .']), ...both(["Rscript -e 'Sys.getenv(\"HOME\")'"])]],
  [
    'a file with a name like one',
    both([
      'cat .dev.vars.example',
      'cat src/kubeconfig.go',
      'cat docs/kubeconfig.md',
      'cat .secrets.baseline',
      'cat config.json',
      'cat src/profiles.yml',
      'cat src/auth.json',
      'cat docs/run/secrets/README.md',
      'ls ~/.kaggle',
      'cat netlify.toml',
      'cat wrangler.toml',
    ]),
  ],
  ['a viewer', both(['glow README.md', 'hexyl a.bin', 'pandoc README.md -o out.html', 'delta a.txt b.txt', 'mlr --icsv cat data.csv'])],
  ['git', both(['git reflog', 'git reflog -p -- README.md', 'git log -L1,5:README.md', 'git difftool -y HEAD -- src', 'git config --list', 'git config -f .gitmodules --list', 'git config --get user.email', 'git config --unset-all http.https://github.com/.extraheader'])],
  ['read by the shell itself', [...powershell(['switch -File a.txt { default { $_ } }', 'cmd /c "for /f %i in (a.txt) do @echo %i"', "'a.txt' | Get-Item | gc"])]],
  [
    'a command that prints none',
    both([
      'bao status',
      'bws project list',
      'keepassxc-cli ls db.kdbx',
      'eb status',
      'netsh wlan show profiles',
      'nmcli connection show',
      'argocd app list',
      'kind get clusters',
      'k3d cluster list',
      'doctl kubernetes cluster list',
      'oci secrets --help',
      'wrangler deploy',
      'npx wrangler dev',
      'supabase projects list',
      'direnv allow',
      'npm token list',
      'fly status',
      'gcloud iam service-accounts keys list --iam-account x',
      'gcloud iam service-accounts keys create key.json --iam-account x',
      'az aks get-credentials -n x',
      'kubectl set env deploy/x --list',
      'kubectl set env deploy/x A=b',
      'aws iam get-credential-report',
      'aws apigateway get-api-keys',
      'aws s3api get-object-tagging --bucket b --key k',
      'aws secretsmanager list-secrets',
      'aws ec2 describe-instances --next-token x',
      'aws bedrock-agentcore-control list-api-key-credential-providers',
      'aws appsync get-graphql-api --api-id x',
    ]),
  ],
]

for (const [isDenied, groups] of [
  [true, DENIED],
  [false, ALLOWED],
] as const) {
  for (const [name, calls] of groups) {
    for (const [tool, command] of calls) {
      test(`${isDenied ? 'denies' : 'allows'} ${name}: ${tool} ${command}`, async (...args) => {
        expect(await world(args)({ tool, command })).toBe(isDenied)
      })
    }
  }
}

test('Read is judged by the same names', async (...args) => {
  const run = world(args)

  expect(await run({ tool: 'Read', file_path: 'C:\\repos\\app\\.dev.vars' })).toBe(true)
  expect(await run({ tool: 'Read', file_path: 'C:\\repos\\app\\.dev.vars.example' })).toBe(false)
  expect(await run({ tool: 'Read', file_path: 'C:\\Users\\me\\.kaggle\\kaggle.json' })).toBe(true)
})
