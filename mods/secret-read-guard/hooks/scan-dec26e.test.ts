import { expect, mock, test } from 'claude-code/testing'

// Dec 26 review, fourth pass: a credential handed on as an argument, kept in a table, or named in an error; more programs that print one;
// a token kept in git's config; and three everyday calls that were denied for a word they hold.
const USE = '-H "Authorization: Bearer'
const API = 'https://api.github.com/user'
const LOGIN = ['https://me', 'pw12345@github.com/a/b.git'].join(':')
const KEYED = '[http "https://github.com/"]\n\textraheader = AUTHORIZATION: basic eHh4\n'
const WITH_URL = `[remote "origin"]\n\turl = ${LOGIN}\n`
const PLAIN = '[user]\n\tname = x\n[remote "origin"]\n\turl = https://github.com/a/b.git\n'

type Group = readonly [name: string, tools: readonly string[], isDenied: boolean, commands: readonly string[], files?: Record<string, string>]
const B = ['Bash']
const P = ['PowerShell']
const BOTH = ['Bash', 'PowerShell']
const LISTS = ['git config --list', 'git config -l', 'git config list', 'git config --local --list --show-origin', 'git -C . config -l', 'cat .git/config', 'git config --list | cat', 'echo --list | xargs git config']
const URLS = ['git remote -v', 'git remote get-url origin', 'git remote show origin', 'git config --get remote.origin.url', 'git config remote.origin.url', 'cd src && git remote -v']
const GROUPS: readonly Group[] = [
  [
    'an argument that is printed',
    B,
    true,
    [
      'set -- "$GITHUB_TOKEN"; echo "$1"',
      'set "$GITHUB_TOKEN"; echo $1',
      'set -- a $GITHUB_TOKEN; echo $2',
      'set -- $GITHUB_TOKEN; echo "$@"',
      'set -- "$GITHUB_TOKEN"; for a; do echo $a; done',
      'x=$GITHUB_TOKEN; set -- "$x"; y=$1; echo $y',
      'f() { echo "$1"; }; f "$GITHUB_TOKEN"',
      'function f { echo $1; }; f $GITHUB_TOKEN',
      'f() ( echo "$1" ); f "$GITHUB_TOKEN"',
      'f() { local t="$1"; echo "$t"; }; f "$GITHUB_TOKEN"',
      'f() { shift; echo "it is ${1:0:4}"; }; f a "$GITHUB_TOKEN"',
      'f() { for a in "$@"; do echo "$a"; done; }; f "$GITHUB_TOKEN"',
      'f() { eval "echo \\$1"; }; f "$GITHUB_TOKEN"',
      'f() { cat <<EOF\n$1\nEOF\n}\nf "$GITHUB_TOKEN"',
      'g() { echo "$1"; }; f() { g "$1"; }; f "$GITHUB_TOKEN"',
      'f() { echo "$1"; }; x=$(f "$GITHUB_TOKEN"); echo "$x"',
      'f() { echo "$1"; }; if f "$GITHUB_TOKEN"; then :; fi',
      'retry() { shift; "$@"; }; retry 3 echo "$GITHUB_TOKEN"',
    ],
  ],
  [
    'an argument that is used',
    B,
    false,
    [
      `retry() { "$@"; }; retry curl -s ${USE} $GITHUB_TOKEN" ${API}`,
      `retry() { local max=$1; shift; for i in $(seq 1 $max); do "$@" && return 0; done; }\nretry 3 curl -s ${USE} $GITHUB_TOKEN" ${API}`,
      `api() {\n  local token="$1" path="$2"\n  curl -s ${USE} $token" "https://api.github.com/$path"\n}\napi "$GITHUB_TOKEN" user | jq .login`,
      `log() { echo "$1"; }; call() { curl -s ${USE} $1" ${API}; }; call "$GITHUB_TOKEN"; log done`,
      'login() { echo "$1" | docker login -u me --password-stdin ghcr.io; }; login "$GITHUB_TOKEN"',
      'require() { [ -n "$1" ] || { echo "missing $2"; exit 1; }; }; require "$GITHUB_TOKEN" GITHUB_TOKEN; npm publish',
      `f() { awk '{print $1}' x.txt; }; f "$GITHUB_TOKEN"`,
      'f() { echo "$2"; }; f "$GITHUB_TOKEN" b',
      'f() { echo ${#1}; }; f "$GITHUB_TOKEN"',
      'set -- "$GITHUB_TOKEN" b; echo $2',
      'set -e; echo $1',
    ],
  ],
  [
    'a table or a parameter that is printed',
    P,
    true,
    [
      '$h = @{ t = $env:GITHUB_TOKEN }; $h',
      '$h = @{ a = 1; t = "Bearer $env:GITHUB_TOKEN" }; $h | ConvertTo-Json',
      `$h = @{ 't' = $env:GITHUB_TOKEN }; $h['t']`,
      '$h = @{ t = $env:GITHUB_TOKEN }; $k = "t"; $h[$k]',
      '$h = @{ t = $env:GITHUB_TOKEN }; $h.Values',
      '$h = @{ a = @{ t = $env:GITHUB_TOKEN } }; $h.a.t',
      '$h = [pscustomobject]@{\n  name = "x"\n  token = $env:GITHUB_TOKEN\n}\n$h | Format-Table',
      '$h = @{}; $h.t = $env:GITHUB_TOKEN; Write-Host $h.t',
      `$h = @{}; $h['t'] = $env:GITHUB_TOKEN; $h`,
      `$h = @{}; $h.Add('t', $env:GITHUB_TOKEN); $h`,
      '$h = @{ t = $env:GITHUB_TOKEN }; if ($false) { $h = @{} }; $h',
      'function f($t) { $t }; f $env:GITHUB_TOKEN',
      'function f { param([string]$t) Write-Output $t }; f -t $env:GITHUB_TOKEN',
      'function f { param($Value) Write-Host $Value }; f -Val $env:GITHUB_TOKEN',
      'function f { $args[0] }; f $env:GITHUB_TOKEN',
      'function f($t) { $t }; $x = f $env:GITHUB_TOKEN; $x',
    ],
  ],
  [
    'a table or a parameter that is used',
    P,
    false,
    [
      `$h = @{ Authorization = "Bearer $env:GITHUB_TOKEN" }; $r = Invoke-RestMethod -Uri ${API} -Headers $h; $r`,
      `$p = @{ Uri = "${API}"; Headers = @{ Authorization = "Bearer $env:GITHUB_TOKEN" } }; Write-Host "Calling $($p.Uri)"; Invoke-RestMethod @p`,
      '$h = @{ name = "x"; t = $env:GITHUB_TOKEN }; $h.name; $h.Count; $h.Keys',
      '$h = @{ t = $env:GITHUB_TOKEN }; $h = @{ a = 1 }; $h',
      `function Get-User { param($Token) Invoke-RestMethod ${API} -Headers @{ Authorization = "Bearer $Token" } }; Get-User -Token $env:GITHUB_TOKEN`,
      'function f($a, $b) { echo $a }; f 1 $env:GITHUB_TOKEN',
    ],
  ],
  [
    'a value named in an error or a format',
    B,
    true,
    [
      'ls "$GITHUB_TOKEN"',
      'ls -la "${GITHUB_TOKEN}"',
      'cat $GITHUB_TOKEN',
      'cd "$GITHUB_TOKEN"',
      'stat $API_KEY',
      'ls x "$DB_PASSWORD"',
      'basename "$GITHUB_TOKEN"',
      'expr "$GITHUB_TOKEN"',
      'expr $GITHUB_TOKEN : "\\(.*\\)"',
      'date "+$GITHUB_TOKEN"',
      'seq -f "$GITHUB_TOKEN" 1',
      ': ${X:?$GITHUB_TOKEN}',
      ': "${X?is $GITHUB_TOKEN}"',
      ': "$GITHUB_TOKEN"; echo $_',
      'true $GITHUB_TOKEN && echo "${_}"',
      'x=$GITHUB_TOKEN; declare -p "x"',
      'x=$GITHUB_TOKEN; declare -x -p x',
      'gh auth `echo token`',
      'cat $(echo .env)',
    ],
  ],
  [
    'a command that code in a heredoc runs',
    B,
    true,
    [
      `python3 - <<'EOF'\nimport os\nos.system('cat .env')\nEOF`,
      `python3 <<EOF\nimport subprocess\nsubprocess.run(["cat", ".env"])\nEOF`,
      `python3 - <<'EOF'\nimport subprocess\nprint(subprocess.check_output("printenv", shell=True))\nEOF`,
      `node - <<'EOF'\nconst out = require('child_process').execSync('cat .env')\nconsole.log(String(out))\nEOF`,
      `ruby <<'EOF'\nsystem("cat .env")\nEOF`,
    ],
  ],
  [
    'code in a heredoc that reads no credential',
    B,
    false,
    [
      `python3 - <<'EOF'\nimport os\nos.system('git status')\nEOF`,
      `python3 - <<'EOF'\nimport subprocess\nout = subprocess.run(["npm", "test"], capture_output=True)\nprint(out.returncode)\nEOF`,
      `python3 - <<'EOF'\nimport json\nd = json.load(open("package.json"))\nfor name in d:\n    print(f"{name} runs in the system's folder \\\\ 'x'")\nEOF`,
      `node - <<'EOF'\nconst m = /a(b)/.exec('ab')\nconsole.log(m)\nEOF`,
    ],
  ],
  ['a value named in an error', P, true, ['Get-Content $env:GITHUB_TOKEN', 'ls $env:GITHUB_TOKEN', 'cd "$env:GITHUB_TOKEN"', 'Get-Item $env:API_KEY']],
  [
    'a path, a test and a required variable',
    B,
    false,
    [
      ': ${GITHUB_TOKEN:?must be set}',
      'ls "$SSH_KEY"',
      'rm -f "$TOKEN_FILE"',
      'cat "$SECRETS_DIR/readme.md"',
      'cd "$PWD"',
      'ls "$GITHUB_TOKEN" 2>/dev/null',
      'expr length "$GITHUB_TOKEN"',
      'date -u +%FT%TZ; seq 1 3',
      'test -n "$GITHUB_TOKEN"; echo $?',
      'cd src; echo "$_"',
      `echo hi; ls; curl -s ${USE} $GITHUB_TOKEN" ${API}`,
    ],
  ],
  [
    'more programs that print a stored credential',
    BOTH,
    true,
    [
      'step ca token host.internal',
      'tailscale debug prefs',
      'claude setup-token',
      'npx @anthropic-ai/claude-code setup-token',
      'npx firebase-tools login:ci',
      'pscale service-token create --org x',
      'gh auth $(echo token)',
      'parallel gh auth ::: token',
      'parallel gh auth {} ::: token',
      'parallel -j2 cat {} ::: src/a.ts .env',
      `vim -es '+r .env' '+%p' '+q!'`,
      `vim -c ':r .env' -c 'w! /dev/stdout' -c q`,
      `nvim --headless -c 'read .env' -c '%print' -c q`,
      `vim -es -c '1|e .env' -c '%p' -c q`,
    ],
  ],
  [
    'their other commands, and names that are no file or program',
    BOTH,
    false,
    [
      'step version',
      'tailscale status',
      'claude mcp list',
      'npx firebase-tools deploy',
      'pscale service-token list',
      // Every local stack prints the same default keys.
      'supabase status',
      'parallel echo ::: a b',
      `vim -es '+r src/a.ts' '+%p' '+q!'`,
      'echo $(echo hi)',
      'az group show -n rg',
      'az group delete --name rg --no-wait',
      `psql -c '\\! az group show -n rg'`,
      'echo .env | xargs git check-ignore',
      'echo .env .env.local | xargs git check-ignore -v && echo ignored',
      'node -e "const x={lane:{key:1}}; console.log(x.lane.key)"',
      'node -e "console.log(Object.keys(r).map(x => x.lane.key))"',
    ],
  ],
  [
    'the same words where they read a file',
    BOTH,
    true,
    [
      'cat .env | xargs git check-ignore -vn',
      'echo .env | xargs git check-ignore | xargs cat',
      '{ echo .env | xargs git check-ignore; } | xargs cat',
      'echo .env | xargs git diff --no-index /dev/null',
      'az group show -n rg; rg password ~',
      'az group show -n rg && cat .env',
      `psql -c '\\! rg password ~'`,
      `node -e "console.log(require('fs').readFileSync('x.lane.key','utf8'))"`,
    ],
  ],
  ['the same words where they read a file, in bash', B, true, ['az() { shift; "$@"; }; az -n rg pass ~', `alias az='env --'; az -n rg pass ~`, 'x=$(echo .env | xargs git check-ignore); cat $x']],
  [`git's config with no secret`, BOTH, false, [...LISTS, ...URLS], { '.git/config': PLAIN }],
  [`git's config with a header`, BOTH, true, LISTS, { '.git/config': KEYED }],
  [`git's config with a login in a url`, BOTH, true, [...LISTS, ...URLS], { '.git/config': WITH_URL }],
  ['a worktree whose repository keeps a header', BOTH, true, LISTS.slice(0, 5), { '.git': 'gitdir: C:/repos/app/main/.git/worktrees/w\n', 'main/.git/worktrees/w/../../config': KEYED, 'main/.git/config': KEYED }],
  ['plain keys and names of a config with a secret', BOTH, false, ['git config --list --name-only', 'git config user.name', 'git status', 'git log -3', 'git push'], { '.git/config': KEYED }],
]
const relative = (path: string) => path.replaceAll('\\', '/').replace(/\/\.(?=\/)/g, '').replace(/^.*?c:\/repos\/app\/?/i, '') // on Linux the engine puts its own folder before C:

for (const [name, tools, isDenied, commands, files = {}] of GROUPS) {
  for (const tool of tools) {
    test(`${isDenied ? 'denies' : 'allows'} ${name}: ${tool}`, async ($, on) => {
      let ran = 0

      mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('fs.list', () => ({ value: [{ name: 'README.md', kind: 'file', isLink: false }] as never }))
      on('fs.read', (_, e) => {
        const text = files[relative(e.path)]

        if (text === undefined) {
          throw new Error('ENOENT')
        }

        return { value: text }
      })
      on('tool.call', () => {
        ran++

        return { result: {} as never }
      })

      const wrong: string[] = []

      for (const command of commands) {
        ran = 0
        const result = JSON.stringify(await $.tool.call({ tool, command } as never))

        if ((ran === 0) !== isDenied || result.includes('guard failed') || (ran === 0 && !result.includes('secret-read-guard: '))) {
          wrong.push(`${command} ${result.slice(0, 200)}`)
        }
      }
      expect(wrong).toEqual([])
    })
  }
}

for (const [text, isDenied] of [
  [KEYED, true],
  [WITH_URL, true],
  [PLAIN, false],
] as const) {
  test(`${isDenied ? 'denies' : 'allows'} Read and Grep of a git config: ${text.slice(0, 12)}`, async ($, on) => {
    let ran = 0

    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    on('fs.read', () => ({ value: text }))
    on('tool.call', () => {
      ran++

      return { result: {} as never }
    })

    for (const call of [
      { tool: 'Read', file_path: 'C:\\repos\\app\\.git\\config' },
      { tool: 'Read', file_path: 'C:\\my repos\\app\\.git\\config' },
      { tool: 'Read', file_path: 'C:\\Users\\me\\.gitconfig' },
      { tool: 'Grep', pattern: 'url', path: '.git/config', output_mode: 'content' },
    ]) {
      ran = 0
      await $.tool.call(call as never)
      expect([call, ran === 0]).toEqual([call, isDenied])
    }
  })
}
