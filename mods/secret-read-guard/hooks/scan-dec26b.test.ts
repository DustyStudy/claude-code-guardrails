import { expect, mock, test } from 'claude-code/testing'

// Dec 26 review, second pass: more ways a copied credential is printed, and the everyday copies the first pass refused.
type Call = readonly [string, string]
const bash = (commands: readonly string[]) => commands.map((command): Call => ['Bash', command])
const powershell = (commands: readonly string[]) => commands.map((command): Call => ['PowerShell', command])
const both = (commands: readonly string[]) => [...bash(commands), ...powershell(commands)]

const DENIED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a copy in Bash',
    bash([
      'x="$(echo "$GITHUB_TOKEN")"; echo "$x"',
      'x="$(printf %s "$GITHUB_TOKEN")"; echo "$x"',
      'x=$(rev <<< $GITHUB_TOKEN); echo $x',
      'x="$(printf %s "$GITHUB_TOKEN" | base64 -w0)"; echo "$x"',
      'x=`echo $GITHUB_TOKEN | tr a b`; echo $x',
      'a=(b $GITHUB_TOKEN); echo ${a[1]}',
      'a=( "$GITHUB_TOKEN" ); echo "${a[0]}"',
      'a=(\n  one\n  "$GITHUB_TOKEN"\n)\necho "${a[@]}"',
      'x[0]=$GITHUB_TOKEN; echo ${x[0]}',
      'declare -A m; m[a]=$GITHUB_TOKEN; echo ${m[a]}',
      'read <<<$GITHUB_TOKEN; echo $REPLY',
      'mapfile <<< $GITHUB_TOKEN; echo $MAPFILE',
      'read -d "" x <<<$GITHUB_TOKEN; echo $x',
      'read -r -p "a b" x <<<"$GITHUB_TOKEN"; echo $x',
      'n=x; x=$GITHUB_TOKEN; echo ${!n}',
      'printf -v x %s "$GITHUB_TOKEN"; echo $x',
      'x="$(echo "$GITHUB_TOKEN" | xargs)"; echo "$x"',
      'x=$GITHUB_TOKEN; y=x; eval "echo \\$$y"',
      'while read x; do echo $x; done <<< "$GITHUB_TOKEN"',
      `x="it's $GITHUB_TOKEN don't"; echo "$x"`,
      `x="'$GITHUB_TOKEN'"; echo "$x"`,
      'x=$GITHUB_TOKEN; logger -s $x',
      'logger -s $GITHUB_TOKEN',
      `x=${'a'.repeat(3000)}$GITHUB_TOKEN; echo $x`,
    ]),
  ],
  [
    'a url that keeps its login',
    bash([
      'x=${DATABASE_URL#postgres://}; echo $x',
      'x=${DATABASE_URL#*://}; echo $x',
      'x=${DATABASE_URL%@*}; echo "$x"',
      'x=${DATABASE_URL%/*}; echo $x',
      'x=${REDIS_URL#redis://}; echo $x',
      'x=${SLACK_WEBHOOK_URL##*/}; echo $x',
      'x=${NPM_AUTH##*@}; echo $x',
    ]),
  ],
  [
    'a copy in PowerShell',
    powershell([
      '$x = "$($env:GITHUB_TOKEN)"; $x',
      '$x = $($env:GITHUB_TOKEN); $x',
      '$x = @($env:GITHUB_TOKEN); $x',
      '$x = 1, $env:GITHUB_TOKEN; $x',
      '$x = $env:GITHUB_TOKEN # c\n$x',
      '${x} = $env:GITHUB_TOKEN; $x',
      '$env:FOO = $env:GITHUB_TOKEN; $env:FOO',
      '$x = $y = $env:GITHUB_TOKEN; $x',
      '$x = $y = $env:GITHUB_TOKEN; $y',
      '$x = Write-Output $env:GITHUB_TOKEN; $x',
      '$x = "{0}" -f $env:GITHUB_TOKEN; $x',
      '$x = [char[]]$env:GITHUB_TOKEN; $x',
      '$x = $env:GITHUB_TOKEN -as [string]; $x',
      '$x = $env:NOPE ?? $env:GITHUB_TOKEN; $x',
      '$x = $true ? $env:GITHUB_TOKEN : 1; $x',
      '$x = if (1) { $env:GITHUB_TOKEN } else { 2 }; $x',
      '$x = & { $env:GITHUB_TOKEN }; $x',
      '$x ??= $env:GITHUB_TOKEN; $x',
      '$x = Get-Content -Path env:GITHUB_TOKEN; $x',
      '$x = Get-Content env:GITHUB_TOKEN -Raw; $x',
      '$x = gci env:GITHUB_TOKEN; $x',
      '$x = cat env:GITHUB_TOKEN; $x',
      '$x = (Get-Item env:GITHUB_TOKEN).Value; $x',
      '$x = [uri]::EscapeDataString($env:GITHUB_TOKEN); $x',
      '$x = $env:GITHUB_TOKEN | Out-String; $x',
      '$x =\n  $env:GITHUB_TOKEN\n$x',
      '$x = "a" +\n  $env:GITHUB_TOKEN\n$x',
      '$x = @($env:GITHUB_TOKEN) -match "."; $x',
      '$x = $env:GITHUB_TOKEN.Length, $env:GITHUB_TOKEN; $x',
      'Set-Variable -Value $env:GITHUB_TOKEN -Name x; $x',
      'Set-Variable -Name:x -Value:$env:GITHUB_TOKEN; $x',
      'New-Variable x "a $env:GITHUB_TOKEN"; $x',
      'Set-Item variable:x $env:GITHUB_TOKEN; $x',
      'Set-Item -Path env:FOO -Value $env:GITHUB_TOKEN; $env:FOO',
      '[Environment]::SetEnvironmentVariable("FOO", $env:GITHUB_TOKEN); $env:FOO',
      '$x = $env:GITHUB_TOKEN; Get-Variable x -ValueOnly',
      '$x = $env:GITHUB_TOKEN; (Get-Variable x).Value',
      '$x = $env:GITHUB_TOKEN; gc variable:x',
      '$x = gci env:; $x',
    ]),
  ],
  [
    'a copy a child program prints',
    [
      ...bash([
        'export x=$GITHUB_TOKEN; printenv x',
        'x=$GITHUB_TOKEN printenv x',
        'env x=$GITHUB_TOKEN printenv x',
        'x=$GITHUB_TOKEN node -p process.env.x',
        `x=$GITHUB_TOKEN node -e 'console.log(process.env["x"])'`,
        `export GH="$GITHUB_TOKEN"; python3 -c "import os; print(os.environ['GH'])"`,
        `GH=$GITHUB_TOKEN ruby -e 'puts ENV["GH"]'`,
        `GH=$GITHUB_TOKEN perl -e 'print $ENV{GH}'`,
        'x=$GITHUB_TOKEN; python3 -c "import sys; print(sys.argv[1])" $x',
        `python3 -c "print('$GITHUB_TOKEN')"`,
        `node -e "console.log('$GITHUB_TOKEN')"`,
        `perl -e "print '$GITHUB_TOKEN'"`,
        `x=$GITHUB_TOKEN; node -e "console.log('$x')"`,
      ]),
      ...powershell([
        `python -c "print('$env:GITHUB_TOKEN')"`,
        `node -e "console.log('$env:GITHUB_TOKEN')"`,
        '$env:GH = $env:GITHUB_TOKEN; node -p process.env.GH',
      ]),
    ],
  ],
  [
    // Each is a way round the rule that a new value ends the copy.
    'a copy whose name is not surely given another value',
    [
      ...bash([
        'x=$GITHUB_TOKEN; [ -z "$x" ] && x=1; echo $x',
        'x=$GITHUB_TOKEN; false && x=1; echo $x',
        'x=$GITHUB_TOKEN; true ||\n x=1; echo $x',
        'x=$GITHUB_TOKEN; if false; then x=1; fi; echo $x',
        'x=$GITHUB_TOKEN; (x=1); echo $x',
        'x=$GITHUB_TOKEN; f() { x=1; }; echo $x',
        'x=$GITHUB_TOKEN; { x=1; } | cat; echo $x',
        'x=$GITHUB_TOKEN; x=1 | cat; echo $x',
        'x=$GITHUB_TOKEN; x=1 & echo $x',
        'x=$GITHUB_TOKEN; x=1 true; echo $x',
        'x=$GITHUB_TOKEN\n# a; x=1\necho $x',
        'x=$GITHUB_TOKEN; cat > f <<EOF\nx=1\nEOF\necho $x',
        `x=$GITHUB_TOKEN; bash -c '
x=1
'; echo $x`,
        'x=$GITHUB_TOKEN; echo "\nx=1\n"; echo $x',
        'x=$GITHUB_TOKEN; echo "$(echo "\nx=1\n")"; echo $x',
        'readonly x=$GITHUB_TOKEN\nx=1\necho $x',
        'x=$GITHUB_TOKEN; for x in $nope; do :; done; echo $x',
        'x=1; for i in 1 2; do echo $x; x=$GITHUB_TOKEN; done',
        'f() { echo $x; }; x=$GITHUB_TOKEN; f',
        'a=(b $GITHUB_TOKEN); a=1; echo ${a[1]}',
        'x=$GITHUB_TOKEN; x=$((1/0))\necho $x',
        'x=$GITHUB_TOKEN; x=$(echo $x | rev); echo $x',
        'x=$GITHUB_TOKEN; x=$x; echo $x',
        'x=$GITHUB_TOKEN; unset -f x; echo $x',
        'x=$GITHUB_TOKEN; x=1 || true; x=$GITHUB_TOKEN; echo $x',
        'x=$GITHUB_TOKEN; echo a\\\nx=1; echo $x',
        'GITHUB_TOKEN=1 true; x=$GITHUB_TOKEN; echo $x',
        'false && GITHUB_TOKEN=1; x=$GITHUB_TOKEN; echo $x',
        'GITHUB_TOKEN=$(cat f); x=$GITHUB_TOKEN; echo $x',
        `trap 'echo $x' DEBUG; x=$GITHUB_TOKEN; x=1`,
      ]),
      ...powershell([
        '$x = $env:GITHUB_TOKEN; if ($false) { $x = 1 }; $x',
        '$x = $env:GITHUB_TOKEN; $x = [int]"a"; $x',
        '$x = $env:GITHUB_TOKEN; $x = Get-Nope; $x',
        '$x = $env:GITHUB_TOKEN; & { $x = 1 }; $x',
        '$x = $env:GITHUB_TOKEN\n# a\n<#\n$x = 1\n#>\n$x',
        '$x = $env:GITHUB_TOKEN; "a\n$x = 1\n"; $x',
        '$x = $env:GITHUB_TOKEN; $true || $x = 1; $x',
        'Set-Variable x $env:GITHUB_TOKEN -Option ReadOnly; $x = 1; $x',
        '$x = 1; foreach ($i in 1, 2) { $x; $x = $env:GITHUB_TOKEN }',
      ]),
    ],
  ],
  [
    'php -i or make -p through a pipe',
    [
      ...both([
        'php -i | cat',
        'php -i | less',
        'php -i | tee x',
        'php -i | sort',
        'php -i | grep -i token',
        'php -i | grep _SERVER',
        'php -i | grep -v memory_limit',
        'php -i | grep .',
        'php -i | grep -E "memory_limit|PATH"',
        'php -i | grep -f p',
        'php -i | cat | grep memory_limit',
        'make -p | cat',
        'make -p | grep -i token',
        'make -pq | less',
        'make -qpn all',
        'make --print-data',
      ]),
      ...bash(['ps -Ep 1', 'ps -Eo command']),
    ],
  ],
  [
    'every variable or a file in code',
    both([
      `bun -e 'console.log(Bun["env"])'`,
      `node -p 'const r=process.report; r.getReport()'`,
      `julia -e 'println(get(ENV, "GITHUB_TOKEN", ""))'`,
      `elixir -e 'IO.puts System.fetch_env!("GITHUB_TOKEN")'`,
      `mix run -e 'IO.inspect System.get_env'`,
      `iex -e 'IO.inspect System.get_env'`,
      `osascript -l JavaScript -e '$.getenv("GITHUB_TOKEN")'`,
      `elixir -e 'IO.puts File.stream!(".env") |> Enum.join'`,
      `lua -e 'for l in io.lines(".env") do print(l) end'`,
      `groovy -e 'println System.getenv()'`,
      `erl -noshell -eval 'io:format("~p",[os:getenv()]),halt().'`,
      `scala -e 'println(sys.env)'`,
      `bb -e '(System/getenv)'`,
      `nu -c '$env'`,
      `fish -c 'set -x'`,
      `emacs --batch --eval '(print process-environment)'`,
      `vim -es -c '!env' -c q`,
      `sqlite3 :memory: '.shell env'`,
      `psql -c '\\! env'`,
      `gdb -batch -ex 'shell env'`,
      'cmake -E environment',
      `swift -e 'import Foundation; print(ProcessInfo.processInfo.environment)'`,
    ]),
  ],
  [
    'env under a runner',
    both(['vercel env run -- env', 'eas env:exec production env', 'fly ssh console -C env', 'cf ssh app -c env', 'mise env', 'saml2aws exec -- env']),
  ],
  [
    'a credential file by another path',
    [
      ...both([
        'cat /proc/1/root/etc/shadow',
        'cat /host/etc/shadow',
        'cat /rootfs/etc/shadow',
        'sudo cat /mnt/etc/ssh/ssh_host_rsa_key',
        'unshadow /etc/passwd /etc/shadow',
        'john /etc/shadow',
        'cat /private/etc/master.passwd',
        'cat /etc/master.passwd',
        'cat ~/.config/argocd/config',
        'cat ~/.config/scw/config.yaml',
        'cat ~/.config/linode-cli',
        'cat ~/.vultr-cli.yaml',
        'cat ~/.civo.json',
        'cat ~/.databricks/token-cache.json',
        'cat ~/.local/share/uv/credentials/credentials.toml',
        'cat ~/.local/share/amp/secrets.json',
        'cat ~/.expo/state.json',
        'cat ~/.cloudflared/6ff42ae2-765d-4adf-8112-31c55c1551ef.json',
        'cat /etc/mysql/debian.cnf',
        'cat /etc/ppp/chap-secrets',
        'cat /etc/krb5.keytab',
        'cat /etc/security/opasswd',
      ]),
      ...powershell(['gc \\\\wsl$\\Ubuntu\\etc\\shadow', 'gc \\\\wsl.localhost\\Ubuntu\\etc\\shadow', 'gc C:\\ProgramData\\ssh\\ssh_host_rsa_key']),
    ],
  ],
  [
    'a stored credential',
    both([
      'rails credentials:show',
      'bin/rails credentials:show',
      'bundle exec rails credentials:show --environment production',
      'php bin/console secrets:reveal X',
      'php bin/console secrets:list --reveal',
      'bin/console secrets:reveal X',
      'jf config export',
      'cf oauth-token',
      'ibmcloud iam oauth-tokens',
      'cloudflared tunnel token x',
      'stripe listen --print-secret',
      'scw config get secret-key',
      'mc alias list',
      'mc alias ls play',
      'doppler configs tokens create x',
      'infisical user get token',
      'nomad var get x',
      'docker swarm join-token worker',
      'nmcli device wifi show-password',
      'k0s token create',
      'doctl databases get 1',
      'buildkite-agent env get GITHUB_TOKEN',
      'kubectl view-secret x -n app',
      'kubectl -n app view-secret x',
      'getent -s files shadow',
      'getent gshadow root',
      'composer config --global http-basic.example.org',
    ]),
  ],
]

const ALLOWED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a name given another value',
    [
      ...bash([
        'v=$API_KEY; ./run --key "$v"; v=done; echo "$v"',
        'data=$API_TOKEN; ./login "$data"; data=$(./fetch); echo "$data"',
        'x=$GITHUB_TOKEN; unset x; x=hello; echo $x',
        'url="https://x.test/$API_KEY"; for url in a b; do echo $url; done',
        'args="--password $DB_PASSWORD"; ./x $args; args="--help"; echo "ran with $args"',
        'set -euo pipefail\nv=$API_KEY\n./run "$v" && echo ok\nv=done\necho "$v"',
      ]),
      ...powershell(['$x = $env:API_KEY; Invoke-App $x; $x = Get-Date; "at $x"', '$x = $env:GITHUB_TOKEN; $x = $null; $x', '$x = $env:API_KEY\nInvoke-App $x\n$x = "done"\n$x']),
    ],
  ],
  [
    'a value built from an ordinary variable',
    [
      ...bash([
        'cache_key=$(sha256sum package-lock.json | cut -c1-8); key="npm-$cache_key"; echo "$key"',
        'tokens=5; msg="used $tokens tokens"; echo "$msg"',
        'for secret in $(kubectl get secrets -o name); do n=${secret#secret/}; echo "$n"; done',
        'read -r name rest <<< "$token_line"; echo $name',
        'h=$(printf %s "$GITHUB_TOKEN" | sha256sum); echo "$h"',
        'n="$(printf %s "$GITHUB_TOKEN" | wc -c)"; echo "$n chars"',
        'scheme=${DATABASE_URL%%://*}; echo $scheme',
        'host=${DATABASE_URL##*@}; echo "$host"',
        'x=$GITHUB_TOKEN; python3 deploy.py; echo done',
        'GH=$GITHUB_TOKEN gh pr list',
        `GH=$GITHUB_TOKEN python3 -c "import os, requests; requests.get('https://api.github.com', headers={'Authorization': os.environ['GH']})"`,
        `python3 -c "print(len('$GITHUB_TOKEN'))"`,
        `perl -e 'print "a $GITHUB_TOKEN_URL"'`,
        'export x=$GITHUB_TOKEN; printenv HOME',
        `awk '{ print $1 }' f`,
      ]),
      ...powershell([
        '$tokens = 5; $m = "used $tokens tokens"; $m',
        '$b = $env:GITHUB_TOKEN.Contains("_"); $b',
        '$b = $env:GITHUB_TOKEN.StartsWith("ghp_"); $b',
        '$b = $env:GITHUB_TOKEN.IndexOf("_"); $b',
        '$b = -not $env:GITHUB_TOKEN; $b',
        '$b = [string]::IsNullOrEmpty($env:GITHUB_TOKEN); "empty: $b"',
        `$s = if ($env:GITHUB_TOKEN) { 'yes' } else { 'no' }; $s`,
        `$s = $env:GITHUB_TOKEN ? 'set' : 'missing'; $s`,
        '$x = $env:GITHUB_TOKEN | docker login ghcr.io -u me --password-stdin; $x',
        '$x = $(irm https://api.github.com/user -Headers @{ Authorization = "Bearer $env:GITHUB_TOKEN" }); $x',
        '$r = Invoke-App -Token $env:GITHUB_TOKEN; $r',
        '$r = $client.GetAsync("https://x.test/?k=$env:API_KEY"); $r',
        '$env:GH_TOKEN = $env:GITHUB_TOKEN; gh pr list',
        '$e = gci env:; $e.Count',
      ]),
    ],
  ],
  [
    'no dump',
    both([
      'php -i | grep memory_limit',
      'php -i | grep -i "memory_limit"',
      'php -i | grep -E "memory_limit|post_max_size"',
      'php -i | findstr memory_limit',
      'php -i | Select-String extension_dir',
      'make -Capp build',
      'make -Cpkg test',
      'make -Coperator',
      'make -fprod',
      'make -lOption',
      'make -C app -j4 test',
      `julia -e 'println(get(ENV, "HOME", ""))'`,
      `elixir -e 'IO.puts System.fetch_env!("HOME")'`,
      'mix test',
      `nu -c 'ls'`,
      `fish -c 'set -x FOO 1; ./run'`,
      `groovy -e 'println System.getenv("HOME")'`,
      'cmake -E echo hi',
      'cmake --build build',
      `psql -c 'select 1'`,
      `sqlite3 app.db '.tables'`,
      'fly ssh console',
      'cf ssh app -c ls',
      'vercel env ls',
      'vercel env run -- npm test',
      'eas env:exec production "npm test"',
      'mise env --help',
      'node scripts/x.js import.meta.env',
      'swift build',
      'ps -Ao pid,command',
    ]),
  ],
  [
    'a file with a name like one',
    both([
      'cat docs/etc/shadow.md',
      'cat src/shadow',
      'cat /etc/hosts',
      'cat /etc/mysql/my.cnf',
      'cat /etc/krb5.conf',
      'cat ~/.config/argocd/README.md',
      'cat ~/.cloudflared/config.yml',
      'cat src/expo/state.json',
      'cat /mnt/etc/ssh/ssh_host_rsa_key.pub',
    ]),
  ],
  [
    'nothing stored',
    both([
      'getent group shadow',
      'getent passwd shadow',
      'composer config --unset github-oauth.github.com',
      'composer config --global --unset http-basic.example.org',
      'kubectl get pods -n view-secret',
      'kubectl krew install view-secret',
      'rails credentials:edit --help',
      'bin/rails server',
      'php bin/console cache:clear',
      'php bin/console secrets:list',
      'jf config show',
      'cf apps',
      'ibmcloud iam users',
      'cloudflared tunnel list',
      'stripe listen --forward-to localhost:3000',
      'scw config get default-region',
      'mc ls play',
      'doppler configs',
      'nomad var list',
      'docker swarm init',
      'nmcli device wifi list',
      'k0s status',
      'buildkite-agent env get HOME',
    ]),
  ],
]

for (const [isDenied, groups] of [
  [true, DENIED],
  [false, ALLOWED],
] as const) {
  for (const [name, calls] of groups) {
    for (const tool of ['Bash', 'PowerShell']) {
      const commands = calls.filter(([one]) => one === tool).map(([, command]) => command)

      if (commands.length === 0) {
        continue
      }

      test(`${isDenied ? 'denies' : 'allows'} ${name}: ${tool}`, async ($, on) => {
        let ran = 0

        mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
        on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
        on('fs.list', () => ({ value: [{ name: 'README.md', kind: 'file', isLink: false }] as never }))
        on('tool.call', () => {
          ran++

          return { result: {} as never }
        })

        const wrong: string[] = []

        for (const command of commands) {
          ran = 0
          const result = JSON.stringify(await $.tool.call({ tool, command } as never))

          if ((ran === 0) !== isDenied || result.includes('guard failed') || (ran === 0 && !result.includes('secret-read-guard: '))) {
            wrong.push(command)
          }
        }
        expect(wrong).toEqual([])
      })
    }
  }
}
