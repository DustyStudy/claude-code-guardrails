import { expect, test } from 'claude-code/testing'

// Issue #158: a grep pattern holding whitespace was read as a command line, and its bare set or env stage as an environment dump.
// A plain '...' argument of grep, egrep, fgrep or rg that starts the call is a pattern or a file name now; anywhere else it is
// still read.
const CASES: readonly (readonly [string, boolean])[] = [
  ["grep -E '(a|set b)'", true],
  ["grep 'x; set'", true],
  ["grep -nE 'clonedPaths\\.(add|set)|deepest =' f.ts", true],
  ["git show FETCH_HEAD:mods/x.ts | grep -nE 'clonedPaths\\.(add|set)|deepest ='", true],
  ["egrep '(a|printenv x)' log", true],
  ["fgrep -e 'a; env' log", true],
  ["grep -E '(a|set b)' f | sort | uniq -c", true],
  ["grep 'x; set' f; grep 'y; env' g", true],
  [
    "cd /c/repos/app && git fetch -q origin fix/a && git show FETCH_HEAD:mods/x.ts | grep -nE 'clonedPaths\\.(add|set)|deepest =' ; git show FETCH_HEAD:mods/x.ts | grep -n 'clonedPaths' | head; gh pr view 154 --json mergeStateStatus,headRefOid -q '.mergeStateStatus+\" \"+.headRefOid[0:7]'; gh pr checks 154 | awk -F'\\t' '{print $2}' | sort | uniq -c",
    true,
  ],
  // Still denied: the same string where a shell or another program runs it.
  ["ssh host 'x; set'", false],
  ["ssh host grep 'x; set'", false],
  ["sudo grep 'x; set'", false],
  ["sh -c grep 'x; set'", false],
  ["bash -c 'grep x; set'", false],
  ["cmd /c grep 'x & set'", false],
  ["pwsh -c grep 'x; set'", false],
  ["xargs grep 'x; set'", false],
  ["watch grep 'x; set'", false],
  ["grep x f; ssh host 'x; set'", false],
  ["grep 'x; set' f; ssh host 'x; set'", false],
  ["grep \"x; set\" f; ssh host 'x; set'", false],
  ["grep -h 'x; set' <<< 'x; set' | sh", false],
  ["grep \"$(env)\" f", false],
  ["grep \"x; $(set)\" f", false],
  ["grep x <(env)", false],
  ["grep 'x' f; env", false],
  ["grep 'x' f | env", false],
  ["echo 'x; set' | sh", false],
  // Found in review: a line the quote scan reads out of step with the shell, or that makes grep's argument code.
  ["eval true \\; grep 'x; set'", false],
  ["eval echo \\| grep 'x; set'", false],
  ["eval true \\; grep 'x; printenv'", false],
  ["eval true \\; grep 'x; export -p'", false],
  ["eval true \\; grep 'x; echo $AWS_SECRET_ACCESS_KEY'", false],
  ["ssh host \\; grep 'x; set'", false],
  ["grep x $'\\' ' ; set ; echo #'", false],
  ["grep() { eval \"$1\"; }; grep 'x; set'", false],
  ["Set-Alias grep iex; grep 'gci env:'", false],
  ["Set-Alias grep iex; grep 'Get-ChildItem env:'", false],
  ["grep \"a`\" '\" ; gci env: #'", false],
  ["function grep { iex \"$args\" }; grep 'x; gci env:'", false],
  ["grep x \\' ; set ; echo #'", false],
  ["grep x #'\nset\n'", false],
  ["alias grep=eval; grep 'x; set'", false],
  ["PATH=.:$PATH grep 'x; set'", false],
  ["New-Item alias:grep -Value iex; grep 'gci env:'", false],
  // Found in the second review: a grep pattern that blanks to the same text as a string run elsewhere.
  ["script -qc 'x; set' /dev/null; grep 'x> set' f", false],
  ["script -qc 'x; printenv' /dev/null; grep 'x> printenv' f", false],
  ["script -qc 'x; export -p' /dev/null; grep 'x> export -p' f", false],
  ["script -qc 'x; declare -p' /dev/null; grep 'x> declare -p' f", false],
  ["script -qc 'x; echo $AWS_SECRET_ACCESS_KEY' /dev/null; grep 'x> echo $AWS_SECRET_ACCESS_KEY' f", false],
  ["script -qc 'x; set' /dev/null | grep 'x> set'", false],
  ["flock /tmp/l -c 'x; set'; grep 'x> set' f", false],
  ["git -c 'alias.q=!x; env' q; grep 'alias.q=!x> env' f", false],
  ["perl -e 'system(q{x; printenv})'; grep 'system<q<x> printenv>>' f", false],
  ["tmux new-session -d 'x; set > o'; grep 'x> set > o' f", false],
  ["$ExecutionContext.InvokeCommand.InvokeScript('1; gci env:'); grep '1> gci env:' f", false],
  ["grep 'x; set' f; script -qc 'x; set' /dev/null", false],
  // Found in the third review: a redirection that takes a quote with it, and a program copied to a path named grep.
  ["grep >'a 'true  set' 'z f; ./r -c 'true; set'", false],
  ["grep >'a 'true  printenv' 'z f; ./r -c 'true; printenv'", false],
  ["grep >'a 'true  declare -p' 'z f; ./r -c 'true; declare -p'", false],
  ["grep >'a 'true  echo $AWS_SECRET_ACCESS_KEY' 'z f; ./r -c 'true; echo $AWS_SECRET_ACCESS_KEY'", false],
  ["grep >>'a 'true  set' 'z f; ./r -c 'true; set'", false],
  ["grep 2>'a 'true  set' 'z f; ./r -c 'true; set'", false],
  ["grep <'a 'true  set' 'z f; ./r -c 'true; set'", false],
  ["/tmp/g/grep -c 'true; set'", false],
  ["/tmp/g/grep -c 'true; declare -p'", false],
  ["/tmp/g/grep -c 'true; echo $AWS_SECRET_ACCESS_KEY'", false],
  ["./grep -c 'true; export -p'", false],
  ["C:/t/grep.exe -c 'true; set'", false],
  ["grep.exe -c 'true; set'", false],
  ["grep\u00a0'x; set' f; ./r -c 'x; set'", false],
]

// rg searches a folder this test world cannot list, so it is denied for that; its pattern is no environment dump.
const DUMP = /every environment variable/
const RG: readonly (readonly [string, boolean])[] = [
  ["rg 'foo|env x' f.ts", false],
  ["rg --pre 'sh -c env' x f.ts", true],
  ["rg --pre='sh -c env' x f.ts", true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isDump] of RG) {
    test(`${tool} ${isDump ? 'dumps' : 'dumps nothing'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      on('tool.call', { tool: [tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

      expect(DUMP.test(JSON.stringify(await $.tool.call({ tool, command })))).toBe(isDump)
    })
  }

  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
