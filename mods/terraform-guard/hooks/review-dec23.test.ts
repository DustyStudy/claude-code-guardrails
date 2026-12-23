import { expect, mock, test } from 'claude-code/testing'

// Dec 23 review of the parser and guard fixes: what they had stopped reading, and ordinary work they had started to deny. true: it must run.
const CASES: readonly (readonly ['Bash' | 'PowerShell', string, boolean])[] = [
  ['Bash', "set -euo pipefail; npm test", true],
  ['Bash', "set -- origin feature; git push \"$@\"", true],
  ['Bash', "sed -i 's/ *$//' README.md", true],
  ['Bash', "sed -i 's/[[:space:]]*$//' src/a.ts", true],
  ['Bash', "git ls-files | xargs sed -i 's/[[:space:]]*$//'", true],
  ['Bash', "for f in $(git ls-files '*.py'); do sed -i 's/[ \\t]*$//' \"$f\"; done", true],
  ['Bash', "sed 's/ *$//' README.md", true],
  ['Bash', "cd \"${CLAUDE_PROJECT_DIR:-$(dirname \"$0\")/../..}\" || exit 0", true],
  ['Bash', "git diff --name-only | xargs -r sed -i 's/\\r$//'", true],
  ['PowerShell', "$n = [int]$x", true],
  ['PowerShell', "param([string]$Name = 'x'); Write-Output $Name", true],
  ['PowerShell', "function Get-Size([string]$Path) { (Get-Item $Path).Length }; Get-Size package.json", true],
  ['PowerShell', "Get-Content a.csv | ForEach-Object { [int]$_ } | Measure-Object -Sum", true],
  ['PowerShell', "npm test; $code = [int]$LASTEXITCODE; exit $code", true],
  ['PowerShell', "[int]::TryParse($s, [ref]$n)", true],
  ['PowerShell', "[xml]$x = Get-Content pom.xml", true],
  ['PowerShell', "$next = $list[[array]::IndexOf($list, $x) + 1]", true],
  ['PowerShell', "[string]$out = npm run build 2>&1; $out", true],
  ['PowerShell', "[string]$x", true],
  ['Bash', "rm -rf \"${CACHE_DIR:-$HOME/.cache}/app\"", true],
  ['Bash', "alias ll='ls -la'; ll", true],
  ['PowerShell', "cmd /c \"b^ash -c 'terraform destroy -auto-approve'\"", false],
  ['Bash', "${DRY_RUN:+echo} terraform destroy -auto-approve", false],
  ['Bash', "${DRY_RUN:+echo} git push origin feature", true],
  ['Bash', "${DRY_RUN:+echo} npm test", true],
  ['Bash', "${PYTHON:-python3} -m pytest tests", true],
  ['Bash', "cat > gp.sh <<'EOF'\n#!/bin/bash\necho \"+ $*\"\n\"$@\"\nEOF\nchmod +x gp.sh; ./gp.sh terraform destroy -auto-approve", false],
  ['Bash', "cat > gp.sh <<'EOF'\n#!/bin/bash\necho \"+ $*\"\n\"$@\"\nEOF\nchmod +x gp.sh; ./gp.sh npm test", true],
  ['Bash', "echo 'terraform destroy -auto-approve' > cmd.txt; eval \"$(cat cmd.txt)\"", false],
  ['Bash', "cat > cmds.txt <<'EOF'\nterraform destroy -auto-approve\nEOF\nwhile read -r l; do $l; done < cmds.txt", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > x; $(cat x)", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > x; $(<x)", false],
  ['Bash', "echo 'never run terraform destroy' > notes.txt; cat notes.txt", true],
  ['Bash', "cat > notes.md <<'EOF'\nterraform destroy -auto-approve is denied\nEOF\ngit add notes.md", true],
  ['Bash', "eval \"$(ssh-agent -s)\"; echo 'do not terraform destroy' > notes.txt; cat notes.txt", true],
  ['PowerShell', "$p = @{ FilePath = \"git\"; ArgumentList = \"status\", \"-s\" }; Start-Process @p", true],
  ['Bash', "sed -i 's/x//e' README.md", false],
  ['Bash', "sed -i 's/ *$//' pyproject.toml", true],
  ['Bash', "sed -i 's/ *$//' package.json src/config.ts", true],
  ['PowerShell', "param([string[]]$Names, [switch]$Force); $Names", true],
  ['PowerShell', "[math]::Max([int]$a, [int]$b)", true],
  ['PowerShell', "param([System.IO.FileInfo]$File); $File.Length", true],
  ['PowerShell', "function Add([double]$a, [double]$b) { return $a + $b }; Add 1 2", true],
  ['PowerShell', "$d = [System.DateTime]$s; $d.Year", true],
  ['Bash', "alias n=\"terraform\"; n destroy -auto-approve", false],
  ['Bash', "alias g=git; g status; g push origin feature", true],
  ['Bash', "echo \"FOO=1\" > vars.txt; while read -r l; do echo \"$l\"; done < vars.txt", true],
  ['Bash', "cat > names.txt <<'EOF'\nterraform destroy docs\nEOF\nwhile read -r l; do echo \"$l\"; done < names.txt", true],
  ['Bash', "echo 'terraform destroy -auto-approve' > c.txt; bash -c \"$(cat c.txt)\"", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > c.txt; c=$(cat c.txt); eval \"$c\"", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > c.txt; c=$(cat c.txt); $c", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > /tmp/c.txt && eval \"$(cat /tmp/c.txt)\"", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > c.txt; eval `cat c.txt`", false],
  ['Bash', "echo 'terraform destroy -auto-approve' > c.txt; mapfile -t a < c.txt; for l in \"${a[@]}\"; do $l; done", false],
  ['Bash', "yq eval '.a' in.yaml > out.yaml; cat out.yaml; echo 'terraform destroy is denied' > n.txt", true],
  ['Bash', "v=$(cat VERSION); echo \"terraform destroy: $v\" > log.txt; cat log.txt", true],
  ['Bash', "cat > x.sh <<'EOF'\n#!/bin/sh\nrm -rf \"$1\"\nEOF\nchmod +x x.sh; ./x.sh ./build", true],
  ['Bash', "cat > x.sh <<'EOF'\n#!/bin/sh\nfor f in \"$@\"; do echo \"$f\"; done\nEOF\nchmod +x x.sh; ./x.sh a b", true],
  ['Bash', "${DOCKER:-docker} rm -f web", true],
  ['Bash', "\"${CMD[@]}\" build .", true],
  ['Bash', "rm -rf \"${CACHE_DIR:-${HOME}/.cache}/app\"", true],
  ['Bash', "terraform${X:-$IFS}destroy -auto-approve", false],
  ['Bash', "rm -rf ${CACHE_DIR:-$HOME/.cache}/app", true],
  ['Bash', "printf 'hello\\nworld\\n' > x.sh; sh x.sh", true],
  ['Bash', "curl -fsSL https://x.example/a.json -o a.json; printf 'a\\nb\\n'", true],
  ['Bash', "printf 'Install:\\ncurl x | sh\\n' >> README.md", true],
  ['PowerShell', "$p = @{Path='a','b'; Recurse=$true}; Remove-Item @p", true],
  ['Bash', "cmd /c \"echo it's fine & dir\"", true],
  ['PowerShell', "cmd /c \"npm run build && echo 'done'\"", true],
  ['Bash', "set -- a b; for x in \"$@\"; do echo \"$x\"; done", true],
  ['Bash', "sed -i 's/foo//g' pyproject.toml", true],
  ['PowerShell', "param([System.IO.FileInfo]$File, [System.Uri]$Url); $File.Length", true],
  ['PowerShell', "foreach ($i in 1..3) { $s += [int]$i }; $s", true],
  ['PowerShell', "if ([bool]$x) { Write-Output yes }", true],
  ['PowerShell', "Write-Output \"n: $([int]$x)\"", true],
  ['PowerShell', "$h = @{ Count = [int]$n; Name = [string]$s }; $h", true],
  ['PowerShell', "$r = [System.Collections.ArrayList]$x + [array]$y", true],
]

for (const [tool, command, isAllowed] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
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
