import { expect, test } from 'claude-code/testing'

import { commandOf, invocations } from './shell'

// Dec 22 scan, second round, shared parser: a commit written so that a shell runs it and the parser did not see it. true: it is a commit.
const LINES: readonly (readonly [string, boolean])[] = [
  ["$a='commit -m x'; [Diagnostics.Process]::Start('git',$a)", true],
  ["$i=New-Object Diagnostics.ProcessStartInfo; $i.FileName='git'; $i.ArgumentList.Add('commit'); [Diagnostics.Process]::Start($i)", true],
  ["$a='commit -m x'; (New-Object -ComObject Shell.Application).ShellExecute('git',$a)", true],
  ['cmd /c "if exist .git git commit -m x"', true],
  ['cmd /c "@git commit -m x"', true],
  ["cmd /c \"echo it's done & git commit -m it's\"", true],
  [commandOf({ cwd: 'C:\\repos\\it\u2019s', command: "gi`t commit -m 'x'" }), true],
  ["[Diagnostics.Process]::Start('git','status')", false],
  ['cmd /c "if exist .git git status"', false],
]

for (const [line, isCommit] of LINES) {
  test(`${isCommit ? 'finds' : 'finds no'} commit: ${line}`, async () => {
    expect(invocations(line, /^git$/).some(args => args.some(word => /^(commit|\$a|\0)$/.test(word)))).toBe(isCommit)
  })
}
