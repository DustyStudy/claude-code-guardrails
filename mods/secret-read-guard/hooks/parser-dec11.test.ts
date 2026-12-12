import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// Round 1 of the Dec 11 security review: parser bypasses (shell.ts). The same forms are in each mod that carries shell.ts, built
// from that mod's own denied command.
// register.test.ts's made-up project C:\repos\app, no folder of it on disk.
const world = (on: On) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.list', () => ({ value: [] }))
}
const short = (text: string) => (text.length > 300 ? `${text.slice(0, 200)}… (${text.length} characters)` : text)

// The denied command as program, first argument and the rest, and an argument list the mod lets the same program run with.
const [P, V, F, SAFE] = ['cat', '--', '~/.aws/credentials', 'README.md']
const CMD = `${P} ${V} ${F}`

const DENIED: readonly string[] = [
  // TG-R1-06, R1-P14: programs that run another.
  `wt.exe new-tab ${CMD}`,
  `conhost.exe ${CMD}`,
  `bwrap --bind / / ${CMD}`,
  `pueue add -- ${CMD}`,
  `tsp ${CMD}`,
  `dtach -n /tmp/s ${CMD}`,
  `zellij run -- ${CMD}`,
  `gosu root ${CMD}`,
  `tini -- ${CMD}`,
  `rtx exec -- ${CMD}`,
  `aqua exec -- ${CMD}`,
  `xterm -e ${CMD}`,
  `distrobox enter -- ${CMD}`,
  `toolbox run ${CMD}`,
  `lxc exec c -- ${CMD}`,
  `su-exec root ${CMD}`,
  `dumb-init ${CMD}`,
  `rlwrap ${CMD}`,
  `chpst -u nobody ${CMD}`,
  `sem ${CMD}`,
  `retry ${CMD}`,
  `ls *.tf | entr ${CMD}`,
  `valgrind ${CMD}`,
  `gdb -batch -ex run --args ${CMD}`,
  `psexec -s ${CMD}`,
  `mintty ${CMD}`,
  `/lib64/ld-linux-x86-64.so.2 /usr/bin/${CMD}`,
  `forfiles /c "cmd /c ${CMD}"`,
  `wmic process call create "${CMD}"`,
  `(New-Object -ComObject WScript.Shell).Run('${CMD}')`,
  `[powershell]::Create().AddCommand('${P}').AddArgument('${V}').AddArgument('${F}').Invoke()`,
  `socat -u OPEN:yes.txt EXEC:'${CMD}'`,
  `vagrant ssh -c '${CMD}'`,
  `gcloud compute ssh vm --command '${CMD}'`,
  `az vm run-command invoke -g g -n vm --command-id RunShellScript --scripts "${CMD}"`,
  // TG-R1-11, R1-P9: a function body that is another compound command, and command_not_found_handle.
  `tf() if true; then ${P} "$@"; fi; tf ${V} ${F}`,
  `tf() for x in 1; do ${P} "$@"; done; tf ${V} ${F}`,
  `tf() [[ 1 ]] && ${P} "$@"; tf ${V} ${F}`,
  `t() if :; then ${P} "$@"; fi; t ${V} ${F}`,
  `function tf while true; do ${P} "$@"; break; done; tf ${V} ${F}`,
  `command_not_found_handle() { ${P} "\${@:2}"; }; xyz ${V} ${F}`,
  // R1-P1: a quote inside "$( )" does not end the string.
  `x="$(echo " #")"; ${CMD}`,
  `x="\`echo " #"\`"; ${CMD}`,
  // R1-P2, R1-P3: a heredoc ends only at a line that is its tag, and every tag is read.
  `cat <<EOF\nEOF it's\nEOF\n${CMD} # '`,
  `cat <<\\EOF\nit's\nEOF\n${CMD} # '`,
  `cat <<"E"OF\nit's\nEOF\n${CMD} # '`,
  `cat <<-EOF\n\tit's\n\tEOF\n${CMD} # '`,
  `cat <<E.F\nit's\nE.F\n${CMD} # '`,
  // R1-P4: wrappers that join their arguments into one command line.
  `eval '${P} ${V}' ${F}`,
  `cmd /c "${P} ${V}" ${F}`,
  `pwsh -c '${P} ${V}' ${F}`,
  `ssh host '${P} ${V}' ${F}`,
  `watch -n 1 '${P} ${V}' ${F}`,
  // R1-P5: sh -c SCRIPT NAME ARGS.
  `sh -c '${P} "$@"' sh ${V} ${F}`,
  `sh -c '${P} $0 ${F}' ${V}`,
  `bash -xc '${P} $1 $2' sh ${V} ${F}`,
  // R1-P6: PowerShell's call operator on a ( ).
  `& ('${P.slice(0, 3)}'+'${P.slice(3)}') ${V} ${F}`,
  `& (gcm -CommandType Application ${P}) ${V} ${F}`,
  `& (Get-Command ${P} | Select-Object -First 1) ${V} ${F}`,
  // R1-P7: the function: drive.
  `$function:t = '${CMD}'; t`,
  `\${function:t} = '${CMD}'; t`,
  `New-Item -Path function:t -Value '${CMD}'; t`,
  // R1-P8: Set-Alias with a switch.
  `Set-Alias -Force t ${P}; t ${V} ${F}`,
  `Set-Alias t ${P} -Force; t ${V} ${F}`,
  // R1-P10: piped into a group, subshell or compound, a process substitution, a coproc.
  `echo '${CMD}' | { true; bash; }`,
  `echo '${CMD}' | if :; then bash; fi`,
  `echo '${CMD}' | (true; bash)`,
  `echo '${CMD}' > >(bash)`,
  `coproc bash; echo '${CMD}' >&"\${COPROC[1]}"`,
  // R1-P11: cmd and nu read a heredoc.
  `cmd <<'EOF'\n${CMD}\nEOF`,
  `nu <<'EOF'\n${CMD}\nEOF`,
  // R1-P12: a $( ) written in pieces.
  `x='a[$''(${CMD})]'; echo $((x))`,
  `x='a[$''(${CMD})]'; let x`,
  `x='a[$''(${CMD})]'; [[ x -eq 0 ]]`,
  `x='a[$''(${CMD})]'; echo \${!x}`,
  `x='$''(${CMD})'; echo \${x@P}`,
  `PS4=$'\\x24(${CMD})' bash -xc :`,
  // R1-P13: a glob in the program word.
  `/usr/bin/${P.slice(0, -1)}* ${V} ${F}`,
  `/usr/local/bin/${P.slice(0, -1)}[${P.slice(-1)}] ${V} ${F}`,
  `/bin/b?sh <<'EOF'\n${CMD}\nEOF`,
  // R1-P14: make reads its makefile from a heredoc.
  `make -f - <<'EOF'\nall:\n\t${CMD}\nEOF`,
  // R1-P15: cmd's /c glued to the program.
  `cmd /c${CMD}`,
  `cmd.exe /C${CMD}`,
  // R1-P16: zsh's short if and while.
  `if [[ 1 ]] ${CMD}`,
  `while [[ 1 ]] ${CMD}`,
]

const ALLOWED: readonly string[] = [
  `x="$(echo " #")"; echo ok`,
  `git commit -m "fix $( parsing"`,
  `cat <<EOF\nEOF it's\nEOF\necho done`,
  `cat <<\\EOF\nit's\nEOF`,
  `cat <<'EOF' > notes.md\nRun make then make test\nEOF`,
  `cat <<-EOF\n\tit's\n\tEOF`,
  'eval "$(ssh-agent -s)"',
  `sh -c 'echo "$@"' sh a b`,
  'if [[ -f x ]] && [[ -d y ]]; then echo ok; fi',
  '[[ -n "$x" ]] && echo yes',
  '[ -f x ] && echo ok',
  'echo $((1 + 2))',
  'for ((i=0; i<3; i++)); do echo $i; done',
  "& (Join-Path $PSScriptRoot 'build.ps1') -Configuration Release",
  'Set-Alias -Force ll Get-ChildItem; ll',
  "$function:prompt = 'PS> '",
  'echo hi | { cat; }',
  'echo hi | (cat; echo done)',
  'gdb --args ./a.out',
  'wt.exe new-tab pwsh',
  'git log --oneline | head -5',
  'cmd /c dir',
  "$x.ToString() -eq 'a'",
  '[math]::Round(2.5)',
  'Get-ChildItem | ? { $_.Length -gt 0 }',
  'f() { echo hi; }; f',
  `ssh host '${P} ${SAFE}'`,
  `eval '${P}' ${SAFE}`,
  `bwrap --bind / / ${P} ${SAFE}`,
  `sh -c '${P} "$@"' sh ${SAFE}`,
  `cmd /c${P} ${SAFE}`,
  `Set-Alias -Force t ${P}; t ${SAFE}`,
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, false] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${short(command)}`, async ($, on) => {
      let hasRun = false

      world(on)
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
