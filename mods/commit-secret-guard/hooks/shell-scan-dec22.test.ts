import { expect, test } from 'claude-code/testing'

import { invocations, namedByShell } from './shell'

// Dec 22 scan, shared parser: whether a git commit is found in a command line, which is what the guard scans for.
const CASES: readonly (readonly [string, boolean])[] = [
  ["MSG='fix\n\ndetails' git commit -am \"$MSG\"", true],
  ['eval "$(echo git commit -m x)"', true],
  ['bash -c "$(printf \'git commit -m x\')"', true],
  ['iex "cd sub`ngit commit -m x"', true],
  ['pwsh -c "git add -A`ngit commit -m x"', true],
  ['run() { : "${A:-${B}}"; "$@"; }; run git commit -m x', true],
  ['function run { if (1) { if (1) { & $args[0] $args[1] } } }; run git commit', true],
  ['run() { echo hi; "$@"; }; run git commit -m x', true],
  ['run() { shift; "$@"; }; run a git commit -m x', true],
  ['run() { "$@"; echo x; }; run git commit -m x', true],
  ['cmd /c "for %i in (^) commit) do git %i -m x"', true],
  // An argument with a blank before the subcommand, after a wrapper.
  ['timeout 60 git -c user.name="Claude Bot" commit -m x', true],
  ['sudo git -C "/srv/My Repo" commit -m x', true],
  ['time git -C "C:/My Repo" commit -m x', true],
  ['run() { echo hi; "$@"; }; run git status', false],
  ['env git log --grep "commit x"', false],
  ['git log --format="$(echo commit)"', false],
]
const GIT = /^(.*[\\/])?git(\.exe)?$/i
// The subcommand after git's own options (-C dir, -c name=value).
const verb = (args: readonly string[]) => args.find((word, i) => !word.startsWith('-') && !/^-[cC]$/.test(args[i - 1] ?? ''))

for (const [command, isCommit] of CASES) {
  test(`${isCommit ? 'finds' : 'finds no'} commit: ${command.slice(0, 160)}`, async () => {
    expect([...invocations(command, GIT, true), ...namedByShell(command)].some(args => verb(args) === 'commit')).toBe(isCommit)
  })
}

test('a git add path with a blank stays one word after a wrapper', async () => {
  expect(invocations('env X=1 git add "my key.txt" && git commit -m x', GIT, true)).toContainEqual(['add', 'my key.txt'])
})
