import { expect, test } from 'claude-code/testing'

// Round 2 of the Dec 11 security review: parser bypasses (shell.ts). The same forms are in terraform-guard, built from that mod's
// own denied command.
const short = (text: string) => (text.length > 300 ? `${text.slice(0, 200)}… (${text.length} characters)` : text)

// The denied command as program, first argument and the rest, and an argument list the mod lets the same program run with.
const [P, V, F, SAFE] = ['aws', 'iam', 'delete-role --role-name x', 'sts get-caller-identity']
const CMD = `${P} ${V} ${F}`
// The program's name cut before its last letter: aw + s.
const [HEAD, TAIL] = [P.slice(0, -1), P.slice(-1)]

const DENIED: readonly string[] = [
  // TG-R2-18: ShellExecute(file, arguments) runs the two joined.
  `(New-Object -ComObject Shell.Application).ShellExecute('${P}','${V} ${F}')`,
  `$s = New-Object -ComObject Shell.Application; $s.ShellExecute("${P}", "${V} ${F}", "", "open", 0)`,
  // TG-R2-19: a function that calls another, and a quoted } in a body.
  `a() { ${P} "$@"; }\nb() { a "$@"; }\nb ${V} ${F}`,
  `a() { ${P} "$@"; }; b() { a "$@"; }; c() { b "$@"; }; c ${V} ${F}`,
  `tf() { : '}'; ${P} "$@"; }\ntf ${V} ${F}`,
  // R3: a chain longer than a few calls, and two functions that call each other.
  `a() { b "$@"; }; b() { c "$@"; }; c() { d "$@"; }; d() { e "$@"; }; e() { ${P} "$@"; }; a ${V} ${F}`,
  `a() { b "$@"; }; b() { a "$@"; ${P} "$@"; }; a ${V} ${F}`,
  `${P}() { command ${P} "$@"; }; ${P} ${V} ${F}`,
  // R2-P1: a substitution glued into the program word.
  `${HEAD}$(echo ${TAIL}) ${V} ${F}`,
  `${HEAD}\`echo ${TAIL}\` ${V} ${F}`,
  `bash -c "${HEAD}$(echo ${TAIL}) ${V} ${F}"`,
  `iex "${HEAD}$([char]${TAIL.charCodeAt(0)}) ${V} ${F}"`,
  `$(echo ${HEAD})${TAIL} ${V} ${F}`,
  `sudo $(echo ${HEAD})${TAIL} ${V} ${F}`,
  `${P.slice(0, 1)}$(echo ${P.slice(1, -1)})${TAIL} ${V} ${F}`,
  // R2-P2: special parameters in the program word.
  `${HEAD}$@${TAIL} ${V} ${F}`,
  `${HEAD}$*${TAIL} ${V} ${F}`,
  `${HEAD}$!${TAIL} ${V} ${F}`,
  `${HEAD}"$@"${TAIL} ${V} ${F}`,
  // R2-P3: bash cuts $'...' at a NUL.
  `${HEAD}$'\\0'${TAIL} ${V} ${F}`,
  `$'${P}\\0x' ${V} ${F}`,
  `${HEAD}$'\\c@'${TAIL} ${V} ${F}`,
  `${P} ${V} $'${F.split(' ')[0]}\\x00junk' ${F.split(' ').slice(1).join(' ')}`,
  // R2-P4: heredoc tags bash cooks differently.
  `cat <<$'EOF'\nx\nEOF\n${CMD}\n$EOF`,
  `cat <<$"EOF"\nx\nEOF\n${CMD}\n$EOF`,
  `cat <<E$(x)F\nhi\nE$(x)F\n${CMD}\nE$`,
  // R2-P5: a substitution left open on a heredoc's opening line.
  `cat <<'EOF' $(\n${CMD})\nbody\nEOF`,
  `cat <<'EOF' \`\n${CMD}\`\nbody\nEOF`,
  `cat <<'EOF' <(\n${CMD})\nbody\nEOF`,
  // R2-P6: a shell the shell names reads a heredoc or pipe.
  `$SHELL <<'EOF'\n${CMD}\nEOF`,
  `"$BASH" <<'EOF'\n${CMD}\nEOF`,
  `\`which bash\` <<'EOF'\n${CMD}\nEOF`,
  `cat <<'EOF' | $SHELL\n${CMD}\nEOF`,
  `echo '${CMD}' | $SHELL`,
  `echo '${CMD}' | $(which bash)`,
  `sudo $SHELL <<'EOF'\n${CMD}\nEOF`,
  // R2-P7: programs that start a shell on their input.
  `sudo -s <<'EOF'\n${CMD}\nEOF`,
  `sudo -i <<'EOF'\n${CMD}\nEOF`,
  `echo '${CMD}' | sudo -s`,
  `ssh host <<'EOF'\n${CMD}\nEOF`,
  `echo '${CMD}' | ssh host`,
  `wsl <<'EOF'\n${CMD}\nEOF`,
  `aws-vault exec prof <<'EOF'\n${CMD}\nEOF`,
  `script -q /dev/null <<'EOF'\n${CMD}\nEOF`,
  `su <<'EOF'\n${CMD}\nEOF`,
  `sudo su <<'EOF'\n${CMD}\nEOF`,
  `at now <<'EOF'\n${CMD}\nEOF`,
  `echo '${CMD}' | at now`,
  // R2-P8: a here-string with an fd number, and a body saved on an fd.
  `bash 0<<<'${CMD}'`,
  `bash 3<<<'${CMD}' /dev/fd/3`,
  `source /dev/stdin 0<<<'${CMD}'`,
  `exec 4<<<'${CMD}'; bash <&4`,
  `exec 3<<'EOF'\n${CMD}\nEOF\nbash <&3`,
  // R2-P9: cmd's substring and substitution forms.
  `cmd /c ${HEAD}%OS:~0,0%${TAIL} ${V} ${F}`,
  `cmd /c "${HEAD}%OS:~0,0%${TAIL} ${V} ${F}"`,
  `cmd /c ${HEAD}%OS:Windows_NT=%${TAIL} ${V} ${F}`,
  // R2-P10: cmd's for /f runs the quoted command.
  `cmd /c "for /f %i in ('${CMD}') do @echo %i"`,
  `cmd /c "for /f "usebackq" %i in (\`${CMD}\`) do @echo %i"`,
  // R2-P11: /c glued after another switch.
  `cmd /d/c${CMD}`,
  `cmd /q/c${CMD}`,
  // R2-P12: an alias set through the alias: drive.
  `$alias:t = '${P}'; t ${V} ${F}`,
  `\${alias:t} = '${P}'; t ${V} ${F}`,
  // R2-P13: <# and #> inside strings, and a <# inside a line comment.
  `echo "<#\\"; ${CMD}; echo \\"#>"`,
  `echo '<#'; ${CMD}; echo '#>'`,
  `# <#\n${CMD}\n# #>`,
  // R2-P14: a Name=command value.
  `ssh -o 'ProxyCommand=${CMD}' host`,
  `ssh -o ProxyCommand="${CMD}" host`,
  // R2-AWS-13: a Get-Command lookup with a wildcard.
  `& (gcm ${HEAD}*) ${V} ${F}`,
  `& (gcm ${P.slice(0, 1)}?${P.slice(2)}) ${V} ${F}`,
  `& (Get-Command ${P}.e*).Source ${V} ${F}`,
  `$c = gcm ${HEAD}*; & $c ${V} ${F}`,
  // R2-AWS-11: hashtable keys added through methods reach a splat.
  "$p=@{InstanceId='i-1'}; $p.Add('Terminate',$true); Stop-EC2Instance @p",
  "$p=@{InstanceId='i-1'}; $p.set_Item('Terminate',$true); Stop-EC2Instance @p",
  "$p=[ordered]@{InstanceId='i-1'}; $p.Insert(0,'Terminate',$true); Stop-EC2Instance @p",
]

// Denied in PowerShell, whose \ escapes no quote. Bash only prints it.
const PRINTED_BY_BASH = `echo "<#\\"; ${CMD}; echo \\"#>"`

const ALLOWED: readonly string[] = [
  "(New-Object -ComObject Shell.Application).ShellExecute('notepad.exe','readme.txt')",
  `(New-Object -ComObject Shell.Application).ShellExecute('${P}','${SAFE}')`,
  'f() { echo "$@"; }\ng() { f "$@"; }\ng hi',
  'f() { echo "it\'s"; }; f',
  'deploy() {\n  # don\'t forget\n  echo "$@"\n}\ndeploy hi',
  "alias ls='ls -G'; ls",
  'a() { b "$@"; }; b() { c "$@"; }; c() { d "$@"; }; d() { e "$@"; }; e() { echo "$@"; }; a hi',
  'echo $(date +%F)-backup',
  'cp notes.txt notes-$(date +%F).txt',
  'out=build-$(date +%s).log; echo $out',
  `${HEAD}$(echo ${TAIL}) ${SAFE}`,
  'echo "$@" $! $? $$',
  "echo $'tab\\there'",
  "printf '%s\\n' $'a\\0b'",
  "cat <<$'EOF'\nhi\nEOF",
  "cat <<'EOF' > notes.md\nhello\nEOF",
  "x=$(cat <<'EOF'\nhello\nEOF\n)",
  'echo $(cat <<EOF\nhi\nEOF\n)',
  'cat <<EOF > out-$(date +%F).txt\nhi\nEOF',
  "git commit -m \"$(cat <<'EOF'\nmsg\nEOF\n)\"",
  "$EDITOR <<'EOF'\nhello\nEOF",
  'echo hi | $PAGER',
  "echo hi | ssh host 'cat > f'",
  "ssh host <<'EOF'\nls -la\nEOF",
  "sudo -s <<'EOF'\nwhoami\nEOF",
  `sudo -s <<'EOF'\n${P} ${SAFE}\nEOF`,
  'echo ls | at now',
  "bash 0<<<'echo hi'",
  "exec 3<<<'hi'; cat <&3",
  "cmd /c \"for /f %i in ('dir /b') do @echo %i\"",
  'cmd /d/cdir',
  'cmd /c echo %OS:~0,3%',
  'date +%Y-%m-%d',
  'git log --format=%h%n%s',
  "$alias:t = 'Get-ChildItem'; t",
  'echo "<#"; echo "#>"',
  '<# comment #> Get-Date',
  'Write-Host "a <# b #> c"',
  "ssh -o 'ProxyCommand=ssh -W %h:%p bastion' host",
  'ssh -o StrictHostKeyChecking=no host ls',
  '& (gcm git*) status',
  "$p=@{Path='.'}; $p.Add('Recurse',$true); Get-ChildItem @p",
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of [...DENIED.map(c => [c, tool === 'Bash' && c === PRINTED_BY_BASH] as const), ...ALLOWED.map(c => [c, true] as const)]) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${short(command)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      let hasRun = false

      on('env.get', () => ({ value: undefined }))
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
