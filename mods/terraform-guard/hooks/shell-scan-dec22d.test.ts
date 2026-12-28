import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fourth round: more lines a shell reads one way and the parser read another. true: the guard must let it run. 'Bash': Bash only echoes it or stops at it, PowerShell runs it.
const CASES: readonly (readonly [string, boolean | 'Bash'])[] = [
  // A $$ before a ( in "...", which dash reads as a number.
  ["echo \\\" \"$$(\" '\")' \" # \"; terraform destroy -auto-approve; echo \\'", false],
  ["echo \"$$(x\" '\")' \" # \"; terraform destroy -auto-approve", false],
  ["echo \"${a:-$$(}\" '}\")' \" # \"; terraform destroy -auto-approve", false],
  ["echo \"pid $$ (x)\"; terraform plan", true],
  ["printf \"x: $$(shell date)\\n\"; terraform plan", true],
  ["sh -c 'echo \\\" \"$$(\" \"'\\''\")'\\''\" \" # \"; terraform destroy -auto-approve'", false],
  // An escaped backtick in a ` ` pair in "...".
  ["echo \\\" \"`echo \\`echo\\``\" '`' \" # \"; terraform destroy -auto-approve; echo \\'", false],
  ["echo \"${a:-`echo \\`echo\\``}\" '`' \" # \"; terraform destroy -auto-approve", false],
  ["echo \"`echo \\`date\\``\"; terraform plan", true],
  ["echo \"`date`\"; echo \"`echo \\`date\\``\"; terraform plan", true],
  ["echo \\\" \"`echo \\`echo\\``\" '`' \" # \"; /usr/bin/t@(erraform) destroy -auto-approve; echo \\'", false],
  // An apostrophe in a line cmd is handed.
  ["cmd /c \"echo it's & terraform destroy -auto-approve & rem '\"", false],
  ["cmd /c echo it's ^& terraform destroy -auto-approve ^& rem '", false],
  ["cmd /c \"echo it's & terraform plan\"", true],
  // What follows PowerShell's --%.
  ["whoami --% '\nterraform destroy -auto-approve\nwhoami --% '", 'Bash'],
  ["whoami --% \"\nterraform destroy -auto-approve\nwhoami --% \"", 'Bash'],
  ["whoami --% <<EOF\nterraform destroy -auto-approve\nEOF", false],
  ["whoami --% ' | terraform destroy -auto-approve\nwhoami --% '", 'Bash'],
  ["whoami --% `\nterraform destroy -auto-approve", false],
  ["icacls --% x /grant \"a:(F)\"\nterraform plan", true],
  ["icacls C:\\x --% /grant \"Users\":(OI)(CI)F /T", true],
  ["terraform --% plan -var 'x=1'", true],
  ["git log --format=%h --% x", true],
  ["terraform --% destroy -auto-approve", false],
  ["terraform --% destroy \"-auto-approve\"", false],
  ["whoami --% \"a|b\" ' && terraform destroy -auto-approve\nwhoami --% '", 'Bash'],
  ["whoami --% \" \nterraform destroy -auto-approve\nwhoami --% \"", 'Bash'],
  ["whoami --% @'\nterraform destroy -auto-approve\nwhoami --% '@", 'Bash'],
  ["whoami --% (\nterraform destroy -auto-approve\nwhoami --% )", false],
  ["whoami\t--% \"a\" \"\nterraform destroy -auto-approve\nwhoami --% \"", 'Bash'],
  // A # after a line continuation.
  ["echo \\\" \\\n# don't\nterraform destroy -auto-approve\n# it's\"", false],
  [": \\' \\\n# don't \"\nterraform destroy -auto-approve\n# don't \"", false],
  ["echo a \\\n  # don't\nterraform plan", true],
  // A # in the pattern of a [[ =~ ]].
  ["[[ '#' =~ (#) ]] && terraform destroy -auto-approve", false],
  ["while read -r l; do [[ $l =~ (#|;) ]] && continue; terraform destroy -auto-approve; done < roles.txt", false],
  ["[[ $l =~ (a|#) ]] && terraform destroy -auto-approve", false],
  ["[[ $x =~ (<<E) ]]; :\nterraform destroy -auto-approve\nE) ]]; :", false],
  ["while read -r l; do [[ $l =~ (#|;) ]] && continue; terraform plan; done < roles.txt", true],
  // A shift in a subscript.
  ["E=1; a[1<<E]=5\nterraform destroy -auto-approve\nE]=5", false],
  ["a[ 1<<E ]=5\nterraform destroy -auto-approve\nE", false],
  ["a[1<<2]=5\nterraform plan", true],
  // A # after a ) that closes no $( ).
  ["(echo \\\")# don't\nterraform destroy -auto-approve\n# it's\"", false],
  ["(: \\')# don't \"\nterraform destroy -auto-approve\n# don't \"", false],
  ["((1))# don't \"\nterraform destroy -auto-approve\n# don't \"", false],
  // cmd's if and @.
  ["cmd /c \"if exist main.tf terraform destroy -auto-approve\"", false],
  ["cmd /c \"@terraform destroy -auto-approve\"", false],
  ["cmd /c \"if not defined X terraform destroy -auto-approve\"", false],
  ["cmd /c \"if errorlevel 0 terraform destroy -auto-approve\"", false],
  ["cmd /c if exist main.tf terraform destroy -auto-approve", false],
  ["cmd /c \"if /i not a==b @terraform destroy -auto-approve\"", false],
  ["cmd /c \"if exist main.tf terraform plan\"", true],
  // A command as a hashtable's value.
  ["$h = @{ a = terraform destroy -auto-approve }", false],
  ["[pscustomobject]@{ r = terraform destroy -auto-approve }", false],
  ["$h = @{ a = 1; 'b c' = terraform destroy -auto-approve }", false],
  ["$h = @{\n  a = 1\n  b=terraform destroy -auto-approve\n}", false],
  ["$h = @{ \"b\" = terraform destroy -auto-approve }", false],
  ["$h = @{ $k = terraform destroy -auto-approve }", false],
  ["$h = @{ 1 = terraform destroy -auto-approve }", false],
  ["$h = @{ a = (terraform destroy -auto-approve) }", false],
  ["$h = @{ a = 1; b = 'x' }; terraform plan", true],
  ["$b = @{ Name = 'x'; Path = 'C:\\x' } | ConvertTo-Json; Invoke-Thing -Body $b", true],
  ["$h = @{\n  Count = (Get-ChildItem).Count\n  Date = Get-Date\n}\n$h", true],
  ["[pscustomobject]@{ v = terraform version }", true],
  ["@{ a = @{ b = terraform destroy -auto-approve } }", false],
  ["[ordered]@{ a = 'x'; b = terraform destroy ('-auto-approve') }", false],
  ["$h = @{\r\n  a = 1\r\n  b = terraform destroy -auto-approve\r\n}", false],
  ["$h = @{ a = <# x #> terraform destroy -auto-approve }", false],
  ["$h = @{ a = & 'terraform' destroy -auto-approve }", false],
  // Words after a process substitution.
  ["echo \\\"; terraform 2> >(cat; cat) destroy -auto-approve; echo \\\"", false],
  ["terraform 2> >(cat; cat) destroy -auto-approve", false],
  ["terraform plan 2> >(tee err.log >&2)", true],
  ["diff <(terraform show a) <(terraform show b)", true],
  ["source <(kubectl completion bash)", true],
  ["diff <(sort a) <(sort b)", true],
  ["diff -u <(terraform fmt - < a) a", true],
  ["while read -r l; do echo \"$l\"; done < <(ls)", true],
  ["awk 'NR==FNR{a[$1];next} ($1>(3)) {print}' <(cut -f1 a) b", true],
  ["tee >(terraform destroy -auto-approve) < a", false],
  ["source <(terraform destroy -auto-approve)", false],
  ["bash <(echo 'terraform destroy -auto-approve')", false],
  ["echo \\\" \"$(date)\"; bash <(echo 'terraform destroy -auto-approve') #", false],
  // A command in PowerShell's ( ) after a string that ends in a backslash.
  ["Set-Location \"C:\\infra\\\"; Write-Host (terraform destroy -auto-approve) \"done\"", false],
  ["Set-Location \"C:\\infra\\\"; Write-Host ((terraform destroy -auto-approve)) \"done\"", false],
  ["Set-Location \"C:\\infra\\\"; Write-Host a (b; terraform destroy -auto-approve) \"done\"", false],
  ["Set-Location \"C:\\infra\\\"; Write-Host (terraform plan) \"done\"", true],
  ["$x = @('a','b','c'); foreach ($i in @(1,2)) { Write-Host $i }; terraform plan", true],
  ["$x = @(\n  'terraform'\n  'destroy'\n)\n$x.Count", true],
  ["if (!(Test-Path ./x)) { New-Item ./x }", true],
  ["(Get-Content a.txt) -replace \"a\",\"b\" | Set-Content b.txt", true],
  ["Write-Host (\"a {0}\" -f (terraform version))", true],
  ["Get-ChildItem | Where-Object { ($_.Name -like \"*.tf\") -and ($_.Length -gt 1) } | Select-Object Name", true],
  ["Set-Location \"C:\\infra\\\"; $r = @(terraform destroy -auto-approve); \"done\"", false],
  ["Set-Location \"C:\\infra\\\"; if ((terraform destroy -auto-approve) -match \"x\") { }", false],
  ["Write-Host \\(terraform destroy -auto-approve)", false],
  ["Write-Host (terraform destroy -auto-approve)", false],
  // Blanks that split no word in bash.
  ["X=a\u2003b terraform destroy -auto-approve", false],
  ["X=a\u00a0b terraform destroy -auto-approve", false],
  ["X=a\fb terraform destroy -auto-approve", false],
  ["X=a\u000bb terraform destroy -auto-approve", false],
  ["X=a\rb terraform destroy -auto-approve", false],
  ["echo \"a\u00a0b\"; terraform plan", true],
  ["echo a\u00a0b\u3000c; git commit -m \"a\u00a0b\"; terraform plan", true],
  ["terraform plan\r\nterraform validate\r\n", true],
  ["/usr/bin/@(x y|terraform) destroy -auto-approve", false],
  ["X=a\u2003b sudo terraform destroy -auto-approve", false],
  ["terraform\u00a0destroy -auto-approve", false],
  // A redirection to a named descriptor.
  ["echo \\\"; {log}>/dev/null terraform destroy -auto-approve #\"", false],
  ["{log}>/dev/null terraform destroy -auto-approve", false],
  ["exec {fd}>out.log; terraform plan >&$fd", true],
  ["exec {lock}>/tmp/x.lock; flock $lock; terraform plan", true],
  ["echo {a}>b", true],
  ["sudo {v}>/dev/null terraform destroy -auto-approve", false],
  ["{log}>/dev/null sudo terraform destroy -auto-approve", false],
  ["terraform {log}>/dev/null destroy -auto-approve", false],
  ["exec {fd}<&-; echo {a,b}>out.txt; terraform plan {fd}>x", true],
  // An extended pattern in the program word.
  ["shopt -s extglob\n/usr/bin/t@(erraform) destroy -auto-approve", false],
  ["/usr/bin/(terraform) destroy -auto-approve", false],
  ["shopt -s extglob\n/usr/bin/terrafor@(m) destroy -auto-approve", false],
  ["shopt -s extglob\nsudo /usr/bin/terrafor+(m) destroy -auto-approve", false],
  ["shopt -s extglob\n/usr/bin/!(x) destroy -auto-approve", false],
  ["shopt -s extglob\nt@(erraform) destroy -auto-approve", false],
  ["shopt -s extglob\nrm -f !(a|b).txt; terraform plan", true],
  ["ls /usr/bin/@(a|b); terraform plan", true],
  ["foo() { echo hi; }; foo", true],
  ["./bin/foo() { echo hi; }", true],
  ["echo $((3*(4+1))); echo $(( a/(b) )); terraform plan", true],
  ["/usr/bin/t@(e@(rr)aform) destroy -auto-approve", false],
  ["t@(e@(rr)aform) destroy -auto-approve", false],
  ["/usr/bin/t@(e@(r@(r@(a)))form) destroy -auto-approve", false],
  ["/usr/bin/@(a0|a1|a2|a3|a4|a5|a6|a7|a8|a9|a10|a11|a12|a13|a14|a15|a16|a17|a18|a19|a20|a21|a22|a23|a24|a25|a26|a27|a28|a29|a30|a31|a32|a33|a34|a35|a36|a37|a38|a39|terraform) destroy -auto-approve", false],
  ["/usr/bin/@(a|b|c|d)@(a|b|c|d)@(x|terraform) destroy -auto-approve", false],
  ["/usr/bin/t@('erraform') destroy -auto-approve", false],
  ["'/usr/bin/t'@(erraform) destroy -auto-approve", false],
  ["@(terraform) destroy -auto-approve", false],
  ["sudo @(terraform|x) destroy -auto-approve", false],
  // set without --.
  ["set terraform destroy -auto-approve; \"$@\"", false],
  ["set -e terraform destroy -auto-approve; \"$@\"", false],
  ["set - terraform destroy -auto-approve; \"$@\"", false],
  ["set -o pipefail terraform destroy -auto-approve; \"$@\"", false],
  ["set -eu -- terraform destroy -auto-approve; \"$@\"", false],
  ["set -- terraform \"destroy\" -auto-approve; $*", false],
  ["set -euo pipefail; terraform plan \"$@\"", true],
  ["set -e; set -x; terraform plan", true],
  ["set -euo pipefail\nterraform plan", true],
  ["set -e\nrun() { \"$@\"; }\nrun terraform plan", true],
  ["set -x; for a in \"$@\"; do echo $a; done", true],
  ["set -- a b c; for a in \"$@\"; do echo $a; done", true],
  ["set \\\n  terraform destroy -auto-approve\n\"$@\"", false],
  ["builtin set terraform destroy -auto-approve; $*", false],
  ["set +e -o pipefail -- terraform destroy -auto-approve; \"$@\"", false],
  ["set -- terraform destroy -auto-approve; \"$@\"", false],
  ["set -- plan; terraform \"$@\"", true],
  ["set plan -no-color; terraform \"$@\"", true],
  // More than one name in an alias command.
  ["shopt -s expand_aliases\nalias a=ls t=terraform\nt destroy -auto-approve", false],
  ["alias a='ls -la' b=\"x y\" t='terraform destroy'\nt -auto-approve", false],
  ["alias a=ls t=terraform\nt plan", true],
  ["alias ll='ls -la' gs='git status'; gs", true],
  ["alias; alias -p; terraform plan", true],
  ["alias a=\"x;y\" t='terra'form\nt destroy -auto-approve", false],
  ["alias -g a=ls t=terraform\nt destroy -auto-approve", false],
  ["alias tf=terraform k=kubectl; tf fmt; k get pods", true],
  // The shells' own tables of names.
  ["BASH_CMDS[ls]=/usr/local/bin/terraform; ls destroy -auto-approve", false],
  ["shopt -s expand_aliases; BASH_ALIASES[ls]=terraform\nls destroy -auto-approve", false],
  ["BASH_CMDS=([ls]=/usr/local/bin/terraform); ls destroy -auto-approve", false],
  ["aliases[ls]=terraform; ls destroy -auto-approve", false],
  ["commands[ls]=/usr/bin/terraform; ls destroy -auto-approve", false],
  ["functions[ls]='terraform destroy -auto-approve'; ls", false],
  ["BASH_CMDS[\"ls\"]=/usr/local/bin/terraform; ls destroy -auto-approve", false],
  ["declare BASH_CMDS[ls]=/usr/local/bin/terraform; ls destroy -auto-approve", false],
  ["echo \"${BASH_CMDS[ls]}\"; terraform plan", true],
  ["declare -A commands; commands[plan]=\"terraform plan\"; commands[fmt]=\"terraform fmt\"; ${commands[plan]}", true],
  ["commands=(a b c); echo ${commands[0]}", true],
  ["BASH_CMDS[$x]=/usr/bin/terraform; ls destroy -auto-approve", false],
  ["BASH_ALIASES+=([x]=y [ls]='terraform destroy'); ls -auto-approve", false],
  ["BASH_CMDS['ls']='/usr/bin/terraform'; ls destroy -auto-approve", false],
  // A quoted > in a brace list.
  ["& { rm -r -fo '>'}; terraform destroy -auto-approve", false],
  ["{ terraform plan >'out.txt'}", true],
  ["{>'x' terraform destroy -auto-approve;}", false],
  ["& { 2>'x' terraform destroy -auto-approve }", false],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, runs] of CASES) {
    const isAllowed = runs === 'Bash' ? tool === 'Bash' : runs

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
}
