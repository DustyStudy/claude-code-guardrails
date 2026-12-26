import { expect, mock, test } from 'claude-code/testing'

// Dec 26 review: a credential copied to another variable, credential files, environment dumps and printers no list named.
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

const DENIED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a credential copied to another variable',
    [
      ...bash([
        'x=$GITHUB_TOKEN; echo $x',
        'x="$GITHUB_TOKEN" && echo "$x"',
        'x="a$GITHUB_TOKEN"; y=$x; echo ${y}',
        'export x=${GITHUB_TOKEN}; echo "t: ${x:0:9}"',
        'x=${GITHUB_TOKEN:-none}; printf "%s\\n" "$x"',
        'read x <<< $GITHUB_TOKEN; echo $x',
        'IFS= read -r a b <<< "$GITHUB_TOKEN"; echo "$b"',
        'for c in $GITHUB_TOKEN; do echo $c; done',
        'x=$GITHUB_TOKEN; x=$x; echo $x',
        'x=1; x=$GITHUB_TOKEN; X=1; env x=1 true; echo $x',
        'x=$GITHUB_TOKEN; x=$(echo $x | rev); echo $x',
        `bash -c 'x=$GITHUB_TOKEN; echo $x'`,
        'u="https://x:$GITHUB_TOKEN@github.com/a/b"; echo "cloning $u"',
        'x+=$GITHUB_TOKEN; echo $x',
        'a=($GITHUB_TOKEN); echo ${a[0]}',
        'mapfile -t x <<< "$GITHUB_TOKEN"; echo "${x[@]}"',
        'x=$GITHUB_TOKEN; cat <<EOF\n$x\nEOF',
        `pwsh -c '$x = $env:GITHUB_TOKEN; $x'`,
      ]),
      ...powershell([
        '$x=$env:GITHUB_TOKEN; $x',
        '$x = "$env:GITHUB_TOKEN"; Write-Host $x',
        '$x = "a" + $env:GITHUB_TOKEN; $y = $X; Write-Output $y',
        '[string]$x = $env:GITHUB_TOKEN.Trim(); echo $x',
        `$x = [Environment]::GetEnvironmentVariable('GITHUB_TOKEN'); $x`,
        'foreach ($c in $env:GITHUB_TOKEN.ToCharArray()) { $c }',
        'Set-Variable -Name x -Value $env:GITHUB_TOKEN; $x',
        'sv x $env:GITHUB_TOKEN; $x',
        '$x = $env:GITHUB_TOKEN -replace "a","b"; $x',
        '$x = -join $env:GITHUB_TOKEN; $x',
        '$script:x = $env:GITHUB_TOKEN; $script:x',
        '$x = gc env:GITHUB_TOKEN; $x',
        '$x = ${env:GITHUB_TOKEN}; $x',
      ]),
    ],
  ],
  [
    'a credential file by its name',
    both([
      'cat /etc/shadow',
      'cat /etc/gshadow-',
      'cat /etc/ssh/ssh_host_ed25519_key',
      'cat /etc/wpa_supplicant/wpa_supplicant.conf',
      'cat /etc/NetworkManager/system-connections/home.nmconnection',
      'cat /var/lib/rancher/k3s/server/node-token',
      'cat ~/.mylogin.cnf',
      'cat ~/.pg_service.conf',
      'cat ~/.modal.toml',
      'cat ~/.qwen/oauth_creds.json',
      'cat ~/.cursor/auth.json',
      'cat ~/.config/cursor/auth.json',
      'cat ~/.factory/auth.json',
      'cat ~/.config/goose/secrets.yaml',
      'cat ~/.config/turso/settings.json',
      'cat ~/.config/planetscale/access-token',
      'cat ~/.subversion/auth/svn.simple/0a1b',
      'cat ~/.mc/config.json',
      'cat ~/.config/filezilla/sitemanager.xml',
      'strings ~/.local/share/atuin/history.db',
      'cat ~/.local/state/python_history',
    ]),
  ],
  [
    'every environment variable',
    [
      ...both([
        'php -i',
        `php -r 'phpinfo();'`,
        `bun -e 'console.log(Bun.env)'`,
        `bun -e 'console.log(import.meta.env)'`,
        `node -p 'process.report.getReport()'`,
        `julia -e 'println(ENV)'`,
        `elixir -e 'IO.inspect System.get_env'`,
        `elixir -e 'IO.inspect(System.get_env())'`,
      ]),
      ...bash(['make -p', 'ps -E', 'ps -axE']),
    ],
  ],
  [
    'one variable in code',
    both([
      `lua -e 'print(os.getenv("GITHUB_TOKEN"))'`,
      `julia -e 'println(ENV["GITHUB_TOKEN"])'`,
      `elixir -e 'IO.puts System.get_env("GITHUB_TOKEN")'`,
      `osascript -e 'system attribute "GITHUB_TOKEN"'`,
    ]),
  ],
  [
    'a file read another way',
    [
      ...both(['php .env', 'php -f .env', `julia -e 'print(read(".env", String))'`]),
      ...powershell([`(New-Object Net.WebClient).DownloadString('.env')`, `[Net.WebClient]::new().DownloadString("C:\\repos\\app\\.env")`]),
    ],
  ],
  [
    'a stored credential',
    both([
      'getent shadow',
      'sudo getent shadow root',
      'my_print_defaults -s client',
      'my_print_defaults --show client',
      'databricks auth token --host https://x.cloud.databricks.com',
      'databricks auth env',
      'databricks secrets get-secret scope key',
      'uv auth token pypi.org',
      'hf auth token',
      'turso auth token',
      'turso db tokens create mydb',
      'buildkite-agent secret get x',
      'composer config --global github-oauth.github.com',
      'stripe config --list',
      'saml2aws script',
      'systemd-creds cat x',
      'systemd-creds decrypt x.cred',
      'systemd-creds decrypt x.cred -',
      'podman secret inspect --showsecret x',
      'neonctl connection-string',
      'neon connection-string main',
      'k0s kubeconfig admin',
      'civo apikey show',
      'linode-cli lke kubeconfig-view 1',
      'doctl databases connection 1',
      'kubectl view-secret x',
      'kubectl view-secret x -a',
      'eas env:list --include-sensitive',
      'railway run env',
      'netlify dev:exec env',
    ]),
  ],
]

const ALLOWED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a credential copied and used',
    [
      ...bash([
        'x=$GITHUB_TOKEN; curl -H "Authorization: Bearer $x" https://api.github.com/user',
        'x=$GITHUB_TOKEN; [ -n "$x" ] && echo set',
        'x=$GITHUB_TOKEN; echo "${x:+set}"',
        'x=$GITHUB_TOKEN; echo "${#x}"',
        'x=$GITHUB_TOKEN; echo $x | docker login ghcr.io -u me --password-stdin',
        `x='$GITHUB_TOKEN'; echo "$x"`,
        'x=$GITHUB_TOKEN; X=1; echo $X',
        't=$GITHUB_TOKEN; r=$(curl -s -H "Authorization: Bearer $t" https://api.github.com/user); echo "$r"',
        't=$GITHUB_TOKEN; r="$(curl -s -H Authorization:$t https://api.github.com/user)"; echo "$r"',
        'db=${DATABASE_URL##*/}; echo "using $db"',
        'f=$TOKEN_FILE; echo $f',
        'n=$MAX_TOKENS; echo $n',
        'u=$TOKEN_URL; echo $u',
        'url="https://x:$GITHUB_TOKEN@github.com/a/b"; git clone "$url"; echo done',
        'xy=1; x=$GITHUB_TOKEN; echo $xy',
        'for t in $TESTS; do echo $t; done',
      ]),
      ...powershell([
        '$x = $env:GITHUB_TOKEN; Invoke-RestMethod https://api.github.com/user -Headers @{ Authorization = "Bearer $x" }',
        '$x = $env:GITHUB_TOKEN; if ($x) { Write-Host 1 }',
        '$x = $env:GITHUB_TOKEN.Length; $x',
        '$x = [bool]$env:GITHUB_TOKEN; "set: $x"',
        '$x = $env:GITHUB_TOKEN; $x.Length',
        '$ok = $env:GITHUB_TOKEN -ne $null; $ok',
        '$r = Invoke-RestMethod https://api.github.com/user -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN" }; $r',
        '$h = @{ Authorization = "Bearer $env:GITHUB_TOKEN" }; $r = irm https://api.github.com/user -Headers $h; $r.login',
      ]),
    ],
  ],
  [
    'a file with a name like one',
    both([
      'cat /etc/passwd',
      'cat /etc/ssh/ssh_host_ed25519_key.pub',
      'cat /etc/ssh/sshd_config',
      'cat src/cursor/auth.json',
      'cat src/goose/secrets.yaml',
      'cat docs/shadow',
      'cat src/filezilla/readme.xml',
      'cat ~/.config/goose/config.yaml',
      'cat ~/.subversion/config',
    ]),
  ],
  [
    'no dump',
    both([
      'php -v',
      'php -i | grep memory_limit',
      'php --ini',
      `php -r 'echo PHP_VERSION;'`,
      'php artisan migrate --env=testing',
      'php vendor/bin/phpunit tests',
      `bun -e 'console.log(Bun.env.HOME)'`,
      `bun -e 'console.log(Bun.env["HOME"])'`,
      `bun -e 'console.log(import.meta.env.MODE)'`,
      `rg 'import.meta.env' src`,
      `julia -e 'println(get(ENV, "HOME", ""))'`,
      `julia -e 'println(ENV["HOME"])'`,
      `julia --project=. -e 'using Pkg; Pkg.test()'`,
      `elixir -e 'IO.puts System.get_env("HOME")'`,
      `lua -e 'print(os.getenv("HOME"))'`,
      `osascript -e 'display notification "done"'`,
      'make -j8 -p2 test',
      "make -qp | awk -F: '/^[a-z]/ {print $1}'",
      'make print',
      'ps -ef',
      'ps aux',
    ]),
  ],
  ['no dump', powershell(['ps -ErrorAction SilentlyContinue', 'ps -EA 0', `(New-Object Net.WebClient).DownloadString('https://example.com/ca/cacert.pem')`])],
  [
    'nothing stored',
    both([
      'getent passwd root',
      'getent hosts example.com',
      'databricks auth profiles',
      'databricks secrets list-secrets scope',
      'uv sync',
      'hf auth whoami',
      'turso db list',
      'composer config --global process-timeout 600',
      'composer config repositories.x vcs https://github.com/a/b',
      'composer config --global github-oauth.github.com "$GITHUB_TOKEN"',
      'stripe config --set color off',
      'saml2aws login',
      'systemd-creds list',
      'systemd-creds decrypt x.cred /run/x',
      'podman secret inspect x',
      'neonctl branches list',
      'k0s status',
      'civo kubernetes list',
      'linode-cli linodes list',
      'doctl databases list',
      'kubectl get pods',
      'eas env:list',
      'railway run npm test',
      'netlify dev:exec npm test',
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

const TOOLS: readonly (readonly [Record<string, unknown>, boolean])[] = [
  [{ tool: 'Read', file_path: '/etc/shadow' }, true],
  [{ tool: 'Read', file_path: 'C:\\Users\\me\\.qwen\\oauth_creds.json' }, true],
  [{ tool: 'Read', file_path: 'C:\\repos\\app\\docs\\shadow' }, false],
]

for (const [call, isDenied] of TOOLS) {
  test(`${isDenied ? 'denies' : 'allows'} ${JSON.stringify(call)}`, async (...args) => {
    expect(await world(args)(call)).toBe(isDenied)
  })
}
