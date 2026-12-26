import { expect, mock, test } from 'claude-code/testing'

// Dec 25 review, second round: ways around the first round's checks, and everyday commands those checks refused.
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

type Call = readonly [string, string]
const bash = (commands: readonly string[]) => commands.map((command): Call => ['Bash', command])
const powershell = (commands: readonly string[]) => commands.map((command): Call => ['PowerShell', command])
const both = (commands: readonly string[]) => [...bash(commands), ...powershell(commands)]
const decoys = Array.from({ length: 8 }, (_, i) => `declare -n a${i}=A${i}_TOKEN`).join('; ')

const DENIED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a variable read by name',
    [
      ...bash([
        'env | cut -d= -f1 | while read n; do echo "$n=${!n}"; done',
        'for n in $(env | cut -d= -f1); do echo "$n=${!n}"; done',
        'env | cut -d= -f1 | while read n; do printenv "$n"; done',
        'for n in ${!GITHUB_*}; do echo "$n=${!n}"; done',
        'set -- GITHUB_TOKEN; echo ${!1}',
        'a=(GITHUB_TOKEN); echo ${!a[0]}',
        'n=GITHUB_TOKEN; echo "echo \\$$n" | bash',
        'set -- GITHUB_TOKEN; echo "${!@}"',
        'n=GITHUB_TOKEN; eval "echo \\${$n}"',
        "n=GITHUB_TOKEN; eval echo '$'$n",
        "n=GITHUB_TOKEN; eval 'echo $'$n",
        'n=GITHUB_TOKEN; eval echo \\$$n',
        'n=GITHUB_TOKEN; eval "echo \\${${n}}"',
        'n=GITHUB_TOKEN; bash -c "echo \\$$n"',
        'n=GITHUB_TOKEN; printenv PATH $n',
        'n=GITHUB_TOKEN; "printenv" $n',
        'n=GITHUB_TOKEN; /usr/bin/printenv "${n}"',
        'printenv $(echo GITHUB_TOKEN)',
        'n=GITHUB_TOKEN; printenv $n >/dev/null >/dev/tty',
        'n=GITHUB_TOKEN; declare -p $n',
        'n=GITHUB_TOKEN; typeset -p "$n"',
        'declare -n r; r=GITHUB_TOKEN; echo $r',
        'declare -g -n r=GITHUB_TOKEN; echo $r',
        'declare -n a=X r=GITHUB_TOKEN; echo $r',
        'declare -n r=HOME; for r in GITHUB_TOKEN; do echo "$r"; done',
        `${decoys}; declare -n r=GITHUB_TOKEN; echo $r`,
        'n=GITHUB_TOKEN; echo ${(Pq)n}',
        'n=GITHUB_TOKEN; echo "${(eP)n}"',
        "jq -n --arg n GITHUB_TOKEN '$ENV[$n]'",
        "jq -n --arg n GITHUB_TOKEN 'env[$n]'",
        `Rscript -e 'Sys.getenv("GITHUB_TOKEN")'`,
      ]),
      ...powershell([
        `$n='GITHUB_TOKEN'; (Get-Item ("env:" + $n)).Value`,
        `$n='GITHUB_TOKEN'; gc ('env:{0}' -f $n)`,
        `$n='GITHUB_TOKEN'; gc (Join-Path env: $n)`,
        `$n='GITHUB_TOKEN'; gc (Join-Path -Path 'env:' -ChildPath $n)`,
        `$n='GITHUB_TOKEN'; [Environment]::GetEnvironmentVariable([string]$n)`,
        `$n='GITHUB_TOKEN'; [Environment]::'GetEnvironmentVariable'($n)`,
        `$n='GITHUB_TOKEN'; [Environment]::GetEnvironmentVariable(($n))`,
        `$n='GITHUB_TOKEN'; [Environment]::GetEnvironmentVariable("$($n)")`,
        `$n='GITHUB_TOKEN'; iex "\`$env:$n"`,
        `iex '$env:GITHUB_TOKEN'`,
        `$n='GITHUB_TOKEN'; cmd /c "echo %$n%"`,
        'gci env: | select -exp Name | % { (gi ("env:" + $_)).Value }',
        `if ($true) { (gi env:$('GITHUB_TOKEN')).Value }`,
        `foreach ($v in 'GITHUB_TOKEN') { if (gi env:$v) { (gi env:$v).Value } }`,
      ]),
    ],
  ],
  [
    'git',
    [
      ...both([
        'git log -pw -- .env',
        'git log -wp -- .env',
        'git log -pU0 -- .env',
        'git log -pm -- .env',
        'git log -pb -- .env',
        'git config http.https://github.com/.extraheader',
        'git config --local http.https://github.com/.extraheader',
        "git config --get-regexp 'http.*'",
        'git config get --regexp http',
        'git config --get-urlmatch http https://github.com',
        'git config --list | grep -i extraheader',
        'git config -l --local | rg AUTHORIZATION',
        'git config --get-regexp . | grep AUTHORIZATION',
        'git config --list --show-origin | grep -i header',
        'git diff x/.kube/kubeconfig',
        'git diff --no-index /dev/null out/kubeconfig',
        'cat .git/config | grep extraheader',
        'grep -n extraheader .git/config',
        'git config -lf ~/.my.cnf',
        'git config -f.my.cnf --list',
        'git config --fil ~/.my.cnf --list',
        'git -c include.path=~/.my.cnf config --list',
        'git show HEAD:kubeconfig',
        'git diff HEAD -- out/kubeconfig',
        'git diff HEAD ./kubeconfig',
        'git blame out/kubeconfig',
      ]),
      ...bash(['GIT_CONFIG_GLOBAL=~/.my.cnf git config -l', 'export GIT_CONFIG_SYSTEM="$HOME/.my.cnf"; git config --list']),
      ...powershell(["$env:GIT_CONFIG_GLOBAL='C:\\Users\\me\\.my.cnf'; git config -l", 'git config --list | sls extraheader']),
    ],
  ],
  [
    'kubectl behind a wrapper',
    both([
      'k3s kubectl get secret x -o yaml',
      'microk8s kubectl get secret x -o yaml',
      'microk8s.kubectl get secret x -o yaml',
      'minikube kubectl -- get secret x -o yaml',
      'minikube -p dev kubectl -- get secret x -o yaml',
      'sudo k3s kubectl config view --raw',
      'kubecolor get secret x -o yaml',
      'microk8s config',
      'talosctl kubeconfig -',
    ]),
  ],
  [
    'a credential file by its name',
    both([
      'cat ./kubeconfig',
      'cat x.kubeconfig',
      'cat prod-kubeconfig.yaml',
      'cat kubeconfig-prod',
      'cat ~/.kube/pkg/kubeconfig',
      'cat /etc/rancher/k3s/k3s.yaml',
      'cat /etc/kubernetes/admin.conf',
      'cat /etc/wireguard/wg0.conf',
      'cat ~/.vercel/auth.json',
      'cat ~/.config/netlify/config.json',
      'cat ~/.netlify/config.json',
      'cat ~/.local/share/opencode/auth.json',
      'cat ~/.config/snowflake/config.toml',
    ]),
  ],
  [
    'a command that prints a stored credential',
    both([
      'aws --region us-east-1 --profile p mwaa create-cli-token --name x',
      'aws --debug mwaa create-cli-token --name help',
      'aws mwaa create-cli-token --name x --no-paginate',
      'aws bedrock-agentcore get-resource-api-key --resource-credential-provider-name x',
      'aws gamelift get-instance-access --instance-id x --fleet-id y',
      'aws cognito-identity get-open-id-token-for-developer-identity --identity-id x',
      'aws cognito-idp get-tokens-from-refresh-token --refresh-token x',
      'direnv dump',
      'direnv export bash',
      'echo x; eval "$(direnv export bash)"; direnv export bash',
      'nmcli -s c s x',
      'bws run -- env',
      'keepassxc-cli show --attributes=Password db.kdbx x',
      'pnpm wrangler auth token',
      'yarn wrangler auth token',
      'openbao kv get secret/x',
      'npm token create',
      'npm --registry https://r.example.com token create',
    ]),
  ],
  [
    'the environment behind a runner',
    both([
      'yarn dlx dotenv -e .env -- env',
      'pnpm dlx dotenv -e .env -- env',
      'npx dotenv-cli@latest -e .env env',
      'uvx --from python-dotenv dotenv run env',
      'npx cross-env A=1 env',
      'docker-compose exec app env',
      'docker-compose exec -T app env',
      'docker-compose exec -e A=b -u root app printenv',
      'docker-compose -f x.yml run --rm app sh -c env',
      'docker-compose exec app -- env',
    ]),
  ],
  [
    'read by the shell itself',
    powershell([
      'switch -File:.env { default { $_ } }',
      'switch -File (".env") { default { $_ } }',
      "'.env' | Resolve-Path | gc",
      "cmd /c 'for %f in (.env) do @type %f'",
      `cmd /c 'for /f "eol=( tokens=*" %i in (.env) do @echo %i'`,
    ]),
  ],
]

const ALLOWED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a branch, a package or a script named kubeconfig',
    both([
      'git show feature/update-kubeconfig',
      'git show feature/kubeconfig:README.md',
      'git diff main...feature/update-kubeconfig',
      'git diff main...feature/kubeconfig',
      'git diff main feature/kubeconfig',
      'git log -p feature/kubeconfig',
      'git log -p --grep kubeconfig',
      'git log -p -S kubeconfig -- src',
      'git rev-parse feature/kubeconfig',
      'git archive feature/kubeconfig -o x.zip',
      'cat bin/update-kubeconfig',
      'cat scripts/get-kubeconfig',
      'grep -rn foo pkg/kubeconfig',
      'grep -n foo src/kubeconfig',
      'grep -rn foo internal/k8s/kubeconfig internal/api',
    ]),
  ],
  [
    'a function or role named for a token',
    both([
      'aws lambda invoke --function-name get-token out.json',
      'aws iam get-role --role-name create-token',
      'aws logs filter-log-events --log-group-name x --filter-pattern get-token',
      'aws lambda get-function-configuration --function-name get-token',
      'aws --region us-east-1 lambda update-function-code --function-name get-token --zip-file fileb://f.zip',
      'aws cloudformation describe-stacks --stack-name create-token',
      'aws acm export-certificate help',
      'aws cognito-idp get-tokens-from-refresh-token --help',
    ]),
  ],
  [
    'a file with a name like one',
    both([
      'cat /usr/share/keyrings/x.asc',
      'head -c 20 /usr/share/keyrings/x.gpg',
      'cat src/netlify/config.json',
      'cat apps/netlify/config.json',
      'cat docs/opencode/auth.json',
      'cat src/snowflake/config.toml',
    ]),
  ],
  [
    'a runner given a word of its own',
    both([
      'direnv exec . npm run dump',
      'direnv exec . alembic dump',
      'direnv exec . make dump',
      'npm run token create',
      'docker-compose exec app php artisan env',
      'docker-compose exec app python manage.py export',
      'docker-compose exec db pg_dump --clean set',
      'docker-compose exec -e A=b app ls',
      'yarn dlx create-app x',
      'pnpm wrangler dev',
      'npx cross-env NODE_ENV=test jest',
    ]),
  ],
  [
    'the environment loaded by direnv',
    [
      ...bash(['eval "$(direnv export bash)"', 'cd app && eval "$(direnv export bash)" && npm test', 'eval "$(direnv hook bash)"']),
      ...powershell(['direnv export pwsh | Out-String | Invoke-Expression']),
    ],
  ],
  [
    'a variable tested by name',
    [
      ...bash([
        'v=GITHUB_TOKEN; if printenv $v > /dev/null; then echo set; fi',
        'v=GITHUB_TOKEN; printenv $v >/dev/null && echo set',
        'v=GITHUB_TOKEN; printenv "$v" >/dev/null 2>&1 || echo missing',
        'for v in HOME PATH; do printenv "$v"; done',
        "jq -n --arg n HOME '$ENV[$n]'",
        'declare -n r; r=HOME; echo $r',
        'GITHUB_TOKEN=x ./run.sh; declare -n r=HOME; echo $r',
        'echo "it costs \\$$price"',
        `Rscript -e 'Sys.getenv("HOME")'`,
        'env | cut -d= -f1',
        "sed -n 's/(powershell) \\.env//p' README.md",
        "rg '(pwsh|powershell).*\\.env' src",
        'git commit -m "fix(powershell): read \\.env"',
      ]),
      ...powershell([
        `foreach ($v in 'GITHUB_TOKEN','NPM_TOKEN') { if (-not (gi env:$v -ErrorAction SilentlyContinue)) { Write-Error "$v missing" } }`,
        `foreach ($v in 'GITHUB_TOKEN') { if (-not [Environment]::GetEnvironmentVariable($v)) { Write-Error "$v missing" } }`,
        `$n='PATH'; (gi ("env:" + $n)).Value`,
        `$n='PATH'; [Environment]::GetEnvironmentVariable([string]$n)`,
        `iex 'npm test'`,
      ]),
    ],
  ],
  [
    'git',
    both([
      'git log -pw -- README.md',
      'git config --list',
      "git config --get-regexp '^remote'",
      "git config --get-regexp 'http.proxy'",
      "git config --get-regexp 'alias.*'",
      'git config --get-urlmatch http.proxy https://github.com',
      'git config --name-only --get-regexp extraheader',
      'git config --list --name-only | grep extraheader',
      'git config --list | grep user',
      'git config --list | grep -c extraheader',
      'git config http.https://github.com/.extraheader "AUTHORIZATION: basic x"',
      'git config --unset-all http.https://github.com/.extraheader',
      'git config unset http.https://github.com/.extraheader',
      'git config -f.gitmodules --list',
      'grep -rn extraheader .github',
    ]),
  ],
  [
    'kubectl behind a wrapper',
    both(['k3s kubectl get pods', 'minikube kubectl -- get secret', 'microk8s status', 'talosctl kubeconfig ./out', 'minikube start']),
  ],
  ['read by the shell itself', powershell(["cmd /c 'for %f in (.env) do @echo %f'", "'a.txt' | Resolve-Path | gc"])],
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

const TOOLS: readonly (readonly [Record<string, unknown>, boolean])[] = [
  [{ tool: 'Grep', pattern: 'x', path: 'C:\\repos\\app\\pkg\\kubeconfig' }, false],
  [{ tool: 'Read', file_path: 'C:\\repos\\app\\bin\\update-kubeconfig' }, false],
  [{ tool: 'Read', file_path: '/usr/share/keyrings/x.asc' }, false],
  [{ tool: 'Read', file_path: 'C:\\repos\\app\\kubeconfig' }, true],
  [{ tool: 'Read', file_path: 'C:\\Users\\me\\.local\\share\\keyrings\\login.keyring' }, true],
]

for (const [call, isDenied] of TOOLS) {
  test(`${isDenied ? 'denies' : 'allows'} ${JSON.stringify(call)}`, async (...args) => {
    expect(await world(args)(call)).toBe(isDenied)
  })
}
