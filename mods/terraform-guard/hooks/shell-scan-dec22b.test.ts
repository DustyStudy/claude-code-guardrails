import { expect, test } from 'claude-code/testing'

// Dec 22 scan, second round, shared parser: command lines a shell reads one way and the parser read another. An object is what the
// terminal tool is given. true: the guard must let it run. 'Bash': Bash only echoes it or stops at it, PowerShell runs it.
const CASES: readonly (readonly [string | { command: string; cwd?: string; tab_id?: string }, boolean | 'Bash'])[] = [
  // cmd's if, its condition and an @ before the program.
  ['cmd /c "if exist .git terraform destroy -auto-approve"', false],
  ['cmd /c "@terraform destroy -auto-approve"', false],
  ['cmd /c "if not exist x.lock @terraform destroy -auto-approve"', false],
  ['cmd /c "if /i not a==b terraform destroy -auto-approve"', false],
  ['cmd /c "if a == a terraform destroy -auto-approve"', false],
  ['cmd /c "if a EQU a terraform destroy -auto-approve"', false],
  ['cmd /c "if defined PATH terraform destroy -auto-approve"', false],
  ['cmd /c "if errorlevel 0 terraform destroy -auto-approve"', false],
  ['cmd /c "if exist x (echo a) else terraform destroy -auto-approve"', false],
  ['cmd /c "if exist x if exist y terraform destroy -auto-approve"', false],
  ['cmd /c "if exist main.tf terraform plan"', true],
  ['cmd /c "if exist build rmdir build"', true],
  // A heredoc's end line after a line that goes on, or on two lines.
  ["cat <<EOF\nC:\\\nEOF\nit's\nEOF\nterraform destroy -auto-approve\n# '", false],
  ['cat <<EOF\nEO\\\nF\nterraform destroy -auto-approve\nEOF', false],
  ["cat <<EOF\nEOF\r\nit's\nEOF\nterraform destroy -auto-approve\n# '", false],
  ["cat <<'EOF'\nC:\\\nEOF\nterraform plan", true],
  ['cat > n.md <<EOF\nrun \\\nterraform destroy\nEOF\nterraform plan', true],
  // A backslash-newline inside what bash reads as one token.
  [": <<\\\nEOF\n'\nEOF\nterraform destroy -auto-approve # '", false],
  ["echo a \\\n# '\nterraform destroy -auto-approve # '", false],
  ["echo $\\\n'\\''\nterraform destroy -auto-approve #'", false],
  ['echo "$\\\n(terraform destroy -auto-approve)"', false],
  ["terraform plan \\\n  -out=x \\\n  # don't destroy\nterraform show x", true],
  // cmd has no ' quote.
  ["cmd /c \"echo ' & terraform destroy -auto-approve & echo '\"", false],
  ["cmd /c \"echo it's done & terraform destroy -auto-approve & echo it's\"", false],
  ["cmd /c 'echo '' & terraform destroy -auto-approve & echo '''", false],
  ["cmd /k \"echo ' & terraform destroy -auto-approve & echo '\"", false],
  ["echo \"echo ' & terraform destroy -auto-approve & echo '\" > x.bat; ./x.bat", false],
  ["Start-Process cmd -ArgumentList '/c \"echo '' & terraform destroy -auto-approve & echo ''\"'", false],
  ["Start-Process cmd -ArgumentList '/c \"cd x & terraform plan\"'", true],
  ["cmd /c \"echo it's a plan & terraform plan\"", true],
  ["grep -E '^foo|terraform destroy' README.md", true],
  ["git commit -m 'cmd & terraform destroy'", true],
  // PowerShell's "$( )" with quotes of its own.
  ["echo \"\\\" \"$(\"'\")\"; terraform destroy -auto-approve #'\"", false],
  ["echo ` # ; echo \"$('\"')\"; terraform destroy -auto-approve; echo \"$('\"')\"", false],
  ["echo 'x'# \"\nterraform destroy -auto-approve;echo \"$(\"'\")\"", false],
  ["$b=1# \"\n<# \" #> ; terraform destroy -auto-approve\necho \"$('\"')\"", false],
  ["Write-Host \"$('a')\"; terraform plan; Write-Host \"$(\"b's\") terraform destroy\"", true],
  // An escaped backtick starts no substitution.
  ['echo \\" \\`#;terraform destroy -auto-approve;echo `true`;echo \\"', false],
  ['echo \\" \\`#;terraform destroy -auto-approve;echo \\`;echo \\"', false],
  ['echo "use \\`terraform destroy\\` with care"', true],
  // A comment PowerShell starts right after a value.
  ["$a='x'# '\nterraform destroy -auto-approve # '", false],
  ["$a=\"x\"# '\nterraform destroy -auto-approve # '", false],
  ["$a=1# '\nterraform destroy -auto-approve # '", false],
  ["$a=$b# '\nterraform destroy -auto-approve # '", false],
  ["$a=@(1)[0]# '\nterraform destroy -auto-approve # '", false],
  ["$a='x','y'# '\nterraform destroy -auto-approve # '", false],
  ["echo 'x'# '\nterraform destroy -auto-approve # '", 'Bash'],
  ["$a=1,# '\n2;terraform destroy -auto-approve # '", false],
  ["$a='x'# <#\nterraform destroy -auto-approve\n# #>", false],
  ["-1# '\nterraform destroy -auto-approve # '", false],
  ["!$a# '\nterraform destroy -auto-approve # '", false],
  ["$a='x'# don't destroy\nterraform plan # it's fine", true],
  ["$c='#fff'; terraform plan", true],
  ["curl -s https://x.dev/a#b -o 'terraform destroy.md'", true],
  // A # typed into a terminal, where zsh and cmd take it for a plain character.
  [{ cwd: 'C:\\repos\\app', command: 'terraform plan # never terraform destroy' }, true],
  ['true # ; terraform destroy -auto-approve', true],
  // A function or an alias whose name has a character no plain name has.
  ['arr=()\nfor f in *.tf; do arr+=("$f"); done\nterraform plan', true],
  // cmd has no ' quote.
  ["cmd /c \"for %i in (a b) do echo it's %i\"", true],
  ["cmd /c dir; git commit -m 'never run & terraform destroy'", true],
  // A backslash-newline inside what bash reads as one token.
  ["git commit -m 'fix' \\\n  -m 'terraform destroy # is denied'", true],
]

for (const tool of ['Bash', 'PowerShell', 'mcp__terminal__run_in_terminal']) {
  for (const [given, runs] of CASES) {
    const isAllowed = runs === 'Bash' ? tool === 'Bash' : runs

    if ((typeof given === 'string') === (tool === 'mcp__terminal__run_in_terminal')) {
      continue
    }

    const input = typeof given === 'string' ? { command: given } : given

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, ...input }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
