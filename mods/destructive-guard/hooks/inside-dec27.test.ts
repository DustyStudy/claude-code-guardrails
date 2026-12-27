import { expect, test } from 'claude-code/testing'

// A command inside a construct (a quoted script, ( ), { }, if, for, a function) is read as it is on its own. true: it must run.
const CASES: readonly (readonly [command: string, isAllowed: boolean, tool: 'Bash' | 'PowerShell'])[] = [
  ...[
    `(echo 'DROP TABLE users;' | psql)`, `{ echo 'DROP TABLE users;' | psql; }`, `X=$(echo 'DROP TABLE users;' | psql)`, `f() { echo 'DROP TABLE users;' | psql; }; f`, `bash -c "echo 'DROP TABLE users;' | psql"`,
    `bash -c 'echo "DROP TABLE users;" | psql'`, `eval 'echo "DROP TABLE users;" | psql'`, `cd db && (echo 'DROP TABLE users;' | psql)`, `if true; then bash -c "echo 'DROP TABLE users;' | psql"; fi`,
    'if true; then git ls-files -m | xargs git checkout --; fi', 'for i in 1; do git diff --name-only | xargs git restore; done', `bash -c 'ls ~ | xargs /bin/rm -rf'`, 'for d in ~ dist; do echo x; rm -rf "$d"; done',
    'f() { set -- ~; rm -rf "$1"; }; f', `bash -c 'echo "DROP TABLE users;" | psql'; echo done`, `cd db && bash -c 'echo "DROP TABLE users;" | psql' && echo ok`,
  ].map(command => [command, false, 'Bash'] as const),
  ...[
    `if ($true) { echo 'DROP TABLE users;' | psql }`, `& { 'DROP TABLE users;' | psql }`, `pwsh -Command "'DROP TABLE users;' | psql"`, `try { 'DROP TABLE users;' | psql } catch { }`, `Invoke-Expression "'DROP TABLE users;' | psql"`,
    `foreach ($i in 1..2) { 'DROP TABLE users;' | psql }`, `function f { 'DROP TABLE users;' | psql }; f`, 'pwsh -Command "Get-ChildItem $HOME | ForEach-Object { Remove-Item $_.FullName -Recurse -Force }"',
  ].map(command => [command, false, 'PowerShell'] as const),
  ...[
    'd=build; if [ -d "$d" ]; then rm -rf "$d"; fi', 'for f in dist build; do rm -rf "$f"; done', 'for f in *.tmp; do rm "$f"; done', 'while read -r f; do rm "$f"; done < list.txt', `bash -c 'rm -rf "$1"' _ dist`,
    '(cd web && rm -rf dist)', 'clean() { rm -rf "$1"; }; clean dist', `(echo 'select 1' | psql)`, `bash -c 'cd web && npm test'`, 'if ! git diff --quiet; then git add -A; git commit -m wip; fi',
  ].map(command => [command, true, 'Bash'] as const),
  ...[
    'if (Test-Path dist) { Remove-Item dist -Recurse -Force }', `foreach ($f in 'dist','build') { Remove-Item $f -Recurse -Force }`, 'function Clean { param($d) Remove-Item $d -Recurse }; Clean dist', 'try { npm ci } catch { Write-Host $_ }',
  ].map(command => [command, true, 'PowerShell'] as const),
]

for (const [command, isAllowed, tool] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
