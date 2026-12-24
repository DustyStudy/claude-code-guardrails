import { expect, test } from 'claude-code/testing'

// Dec 23: a JSON key named as a function, longer PowerShell scripts, and what must stay denied beside them.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *'.sh') echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["function awsx {\n    $ErrorActionPreference = 'Continue'   # stderr must not end it\n    $err = ($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { \"$_\" }) -join \"`n\"\n}\n$id = awsx sts get-caller-identity\n$Partition = $id.Arn.Split(':')[1]\nWrite-Host \"Partition: $Partition   Account: $($id.Account)   Region: $Region\"\n$Failed = 0; $Remain = 0; $Term = @()\nfunction Log($line) { $Report.Add($line); Write-Host $line }\nif (-not $id) { Log \"skipped       $what (not in resources.json)\"; return }", true, "PowerShell"],
  ["$runner = (Get-FileHash 'run-tests.ps1' -Algorithm SHA256).Hash.ToLower()\n$reinstall = @'\n    foreach ($f in $files.Keys) {\n        Set-Content -Encoding ascii -Path $f -Value (ConvertTo-Json -InputObject $files[$f] -Depth 3)\n    }\n    Write-Output \"bucket $bucket; expected x64 $x64, x86 $x86; run-tests.ps1 $runner; args: $runArgs\"\n'@\nSet-Content run-tests.ps1 $reinstall", true, "PowerShell"],
  ["clean() { rm -rf /etc; }; echo '{\"clean\":2}'; clean", false],
  ["clean() { rm -rf /etc; }; echo ,\n\"clean\" : x", false],
  ["clean() { \"$@\"; }; echo '{\"clean\":2}'; clean git push --force origin main", false],
  ["run() { shift | cat; \"$@\"; }\nrun git push --force origin main", false],
  ["run() { echo \"\\$ $1\"; shift; \"$@\"; }\nrun \"a $E\" rm -rf /etc", false],
  ["function awsx {\n    $ErrorActionPreference = 'Continue'   # stderr must not end it\n    $err = ($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { \"$_\" }) -join \"`n\"\n}\n$id = awsx sts get-caller-identity\n$Partition = $id.Arn.Split(':')[1]\nWrite-Host \"Partition: $Partition   Account: $($id.Account)   Region: $Region\"\n$Failed = 0; $Remain = 0; $Term = @()\nfunction Log($line) { $Report.Add($line); Write-Host $line }\nif (-not $id) { Log \"skipped       $what (not in resources.json)\"; return }\ngit push --force origin main", false, "PowerShell"],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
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
