import { expect, mock, test } from 'claude-code/testing'

// Dec 26 review, third pass: a command xargs makes of words the line prints, a string piped to a block, and a copy declare -p prints.
type Call = readonly [string, string]
const bash = (commands: readonly string[]) => commands.map((command): Call => ['Bash', command])
const powershell = (commands: readonly string[]) => commands.map((command): Call => ['PowerShell', command])
const both = (commands: readonly string[]) => [...bash(commands), ...powershell(commands)]

const DENIED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'a command xargs makes',
    both([
      'echo get-secret-value | xargs -I{} aws secretsmanager {} --secret-id x',
      'echo get-secret-value --secret-id x | xargs aws secretsmanager',
      'echo token | xargs gh auth',
      'echo token | xargs -n1 gh auth',
      'echo token | xargs -I% gh auth %',
      'echo auth token | xargs gh',
      'echo print-access-token | xargs gcloud auth',
      'echo show x | xargs pass',
      'echo | xargs echo .env | xargs cat',
      'echo a | xargs echo .env | xargs -n1 cat',
      'echo .env | xargs echo | xargs echo | xargs cat',
      'echo .aws/credentials | xargs -I{} cat ~/{}',
      'find . -name .env | xargs cat',
      'find . -name .env | xargs -I% cat %',
      'ls .env | xargs cat',
      'ls .env | xargs -n1 head',
      `echo token | xargs -I{} sh -c 'gh auth {}'`,
      `sh -c 'echo token | xargs gh auth'`,
    ]),
  ],
  [
    'a string piped to a block',
    powershell([
      `'.env' | % { gc $_ }`,
      `'.env' | ForEach-Object { Get-Content $_ }`,
      `'README.md', '.env' | % { gc $_ }`,
      `@('.env', '.env.local') | foreach { Get-Content -Raw $_ }`,
      `".env" | % { gc "$_" }`,
      `'.env' | % { gc "./$_" }`,
      `'.env' | % { gc $PSItem }`,
      `'.env' | % { [IO.File]::ReadAllText($_) }`,
      `'env' | % { gc ".$_" }`,
      `'.ssh/id_rsa' | % { gc ~/$_ }`,
      // Braces inside the block, a filter before it, a line's end after the pipe or a comma, and -Parallel.
      `'.env','.env.local' | % { if (Test-Path $_) { gc $_ } }`,
      `'.env' | % { try { gc $_ } catch {} }`,
      `@('.env', '.env.local') | Where-Object { Test-Path $_ } | ForEach-Object { Get-Content $_ }`,
      `'.env' | ? { Test-Path $_ } | % { if ($_) { gc $_ } }`,
      `'.env' | ? { Test-Path $_ } | gc`,
      `'.env' | ? { Test-Path $_ } | Get-Content -Raw`,
      `@('.env', '.env.local') |\n  ForEach-Object { Get-Content $_ }`,
      `@(\n  '.env',\n  '.env.local'\n) | ForEach-Object {\n  Get-Content $_\n}`,
      `'.env' | ForEach-Object -Parallel { gc $_ }`,
      `'.env' | ForEach-Object -Begin { 1 } -Process { gc $_ }`,
      `'a' | % { '.env' | % { if (1) { gc $_ } } }`,
      `'.env' | % { 'a' | % { echo $_ }; if (1) { gc $_ } }`,
      `cd src; '.env' | % { if (Test-Path $_) { gc $_ } }; ls`,
    ]),
  ],
  [
    'a copy declare -p prints',
    bash(['x=$GITHUB_TOKEN; declare -p x', 'x=$GITHUB_TOKEN; typeset -p x', 'export x=$GITHUB_TOKEN; declare -px x', 'x="$GITHUB_TOKEN"; declare -p y x']),
  ],
  ['env in a codespace', both(['gh codespace ssh -- env', 'gh cs ssh -c my-space -- printenv', 'gh codespace ssh -c my-space env'])],
  ['a stored credential', both(['firebase login:ci', 'pscale password create db main name'])],
]

const ALLOWED: readonly (readonly [string, readonly Call[]])[] = [
  [
    'xargs at work',
    both([
      'echo a b | xargs -n1 echo',
      'echo status | xargs gh auth',
      'echo list-secrets | xargs aws secretsmanager',
      'echo src/a.ts src/b.ts | xargs cat',
      'echo README.md | xargs -I{} cp {} docs/{}',
      'git ls-files | xargs grep -n foo',
      'git diff --name-only | xargs npx prettier --check',
      'docker ps -q | xargs docker stop',
      'echo .env | xargs rm -f',
      'ls src | xargs wc -l',
    ]),
  ],
  [
    'a block that reads no credential',
    powershell([
      `'.env' | % { Test-Path $_ }`,
      `'a.txt', 'b.txt' | % { gc $_ }`,
      `'src', 'docs' | ForEach-Object { New-Item -ItemType Directory $_ }`,
      `'.env' | % { Write-Host "$_ is not read" }`,
      `1..3 | % { $_ * 2 }`,
      `'.env', '.env.local' | % { if (Test-Path $_) { "$_ is there" } }`,
      `'.env', '.env.local' | ? { Test-Path $_ } | % { Write-Host $_ }`,
      `@('src', 'docs') |\n  ForEach-Object { if (Test-Path $_) { Get-ChildItem $_ } }`,
      `'a.txt', 'b.txt' | ? { Test-Path $_ } | % { gc $_ }`,
      `'npm', 'git' | % { if (Get-Command $_ -ErrorAction SilentlyContinue) { & $_ --version } }`,
      `'a.txt' | ForEach-Object -Parallel { gc $_ }`,
      `'.env' | % { if (Test-Path $_) { Remove-Item $_ } }; gc README.md`,
    ]),
  ],
  ['declare -p of another name', bash(['x=$GITHUB_TOKEN; ./run "$x"; declare -p PATH', 'x=1; declare -p x', 'declare -x x=1; echo $x'])],
  ['a codespace', both(['gh codespace ssh', 'gh codespace ssh -c my-space -- ls', 'gh codespace list', 'gh pr view 1'])],
  ['nothing stored', both(['firebase deploy', 'pscale password list db main'])],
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
            wrong.push(`${command} ${result.slice(0, 200)}`)
          }
        }
        expect(wrong).toEqual([])
      })
    }
  }
}
