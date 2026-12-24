import { expect, test } from 'claude-code/testing'

// Dec 23: everyday scripts and helpers the parser refused, and the spellings beside them that must stay denied.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  // A program between a word the parser does not know and a later writer.
  ['run() { eval "$@"; }; a b terraform destroy -auto-approve echo x > y.sh; bash y.sh', false],
  ['run() { eval "$@"; }; a b c d e terraform destroy -auto-approve printf x > y.sh; bash y.sh', false],
  ["$s = 'terraform destroy -auto-approve printf'; printf $s > x.ps1; .\\x.ps1", false, 'PowerShell'],
  ["$s = 'a b terraform destroy -auto-approve echo'; echo $s > x.ps1; .\\x.ps1", false, 'PowerShell'],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *'.sh') echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    \"x\"*) echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    'x'*) echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *\".\"*) echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *'.txt'|*'.sh') echo \"unknown $1\" >&2; exit 1 ;;\n    *) A+=(\"$1\"); shift || true ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000 a", true],
  ["run() { echo \"$(date '+%H:%M') $1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"$1\" | tee -a log.txt; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"$1\" | tee -a \"$LOG\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { local t; t=$(date +%s); shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"\\\"$1\\\"\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"\\$ $1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"do $1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"set up $1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"$1\"; shift; echo \"for $n\"; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { set -e; echo \"$1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { set -euo pipefail; echo \"$1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { [ -n \"$CI\" ] && echo \"$1\"; shift; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"$1\"; shift || true; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["run() { echo \"$1\"; shift 1 || return 1; \"$@\"; }\nrun \"plan $ENV\" terraform plan -out=tfplan", true],
  ["function awsx {\n    $ErrorActionPreference = 'Continue'   # stderr must not end it\n    $err = ($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { \"$_\" }) -join \"`n\"\n}\n$id = awsx sts get-caller-identity\n$Partition = $id.Arn.Split(':')[1]\nWrite-Host \"Partition: $Partition   Account: $($id.Account)   Region: $Region\"\n$Failed = 0; $Remain = 0; $Term = @()\nfunction Log($line) { $Report.Add($line); Write-Host $line }\nif (-not $id) { Log \"skipped       $what (not in resources.json)\"; return }", true, "PowerShell"],
  ["$runner = (Get-FileHash 'run-tests.ps1' -Algorithm SHA256).Hash.ToLower()\n$reinstall = @'\n    foreach ($f in $files.Keys) {\n        Set-Content -Encoding ascii -Path $f -Value (ConvertTo-Json -InputObject $files[$f] -Depth 3)\n    }\n    Write-Output \"bucket $bucket; expected x64 $x64, x86 $x86; run-tests.ps1 $runner; args: $runArgs\"\n'@\nSet-Content run-tests.ps1 $reinstall", true, "PowerShell"],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    *'.sh') echo \"unknown $1\" >&2; exit 1 ;;\n    *) break ;;\n  esac\ndone\nterraform \"$@\"\nEOF\nbash x.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 || break ;;\n    \"d\"*) echo \"unknown $1\" >&2; exit 1 ;;\n    *) break ;;\n  esac\ndone\nterraform \"$@\"\nEOF\nbash x.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; case a in *'.sh') ;; *.sh) ;; esac; ./*'.sh' destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; case a in *'.sh') ;; *.sh) ;; esac; \"./\"*.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; case a in *'.sh') ;; *.sh) ;; esac; ./*\\.sh destroy -auto-approve", false],
  ["cat > x.sh <<'EOF'\nterraform \"$@\"\nEOF\nchmod +x x.sh; case a in *'.sh') ;; *.sh) ;; esac; ./x'.'* destroy -auto-approve", false],
  ["run() { echo \"$(date '+%H:%M') $1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\" | tee -a log.txt; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\" | tee -a \"$LOG\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { local t; t=$(date +%s); shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"\\\"$1\\\"\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"\\$ $1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"do $1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"set up $1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\"; shift; echo \"for $n\"; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { set -e; echo \"$1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { set -euo pipefail; echo \"$1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { [ -n \"$CI\" ] && echo \"$1\"; shift; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\"; shift || true; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { echo \"$1\"; shift 1 || return 1; \"$@\"; }\nrun \"a $ENV\" terraform destroy -auto-approve", false],
  ["run() { shift | cat; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { shift 2>&1 | cat; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { cat <<E\nshift\nE\n:; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { cat <<E | tee log\nshift\nE\n:; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { echo a |\nshift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { [ -n \"$X\" ] && echo a && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { echo a | tee f && shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { x=\" a\" \"return\"; shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { echo x | \"exit\"; shift; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { set -- \"$@\"; shift 0; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { shift 0 || true; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { shift 9 || true; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["run() { x=\"; echo \"while true\ndo shift; break; done; \"$@\"; }\nrun terraform destroy -auto-approve", false],
  ["function awsx {\n    $ErrorActionPreference = 'Continue'   # stderr must not end it\n    $err = ($all | Where-Object { $_ -is [System.Management.Automation.ErrorRecord] } | ForEach-Object { \"$_\" }) -join \"`n\"\n}\n$id = awsx sts get-caller-identity\n$Partition = $id.Arn.Split(':')[1]\nWrite-Host \"Partition: $Partition   Account: $($id.Account)   Region: $Region\"\n$Failed = 0; $Remain = 0; $Term = @()\nfunction Log($line) { $Report.Add($line); Write-Host $line }\nif (-not $id) { Log \"skipped       $what (not in resources.json)\"; return }\nterraform destroy -auto-approve", false, "PowerShell"],
  ["$runner = (Get-FileHash 'run-tests.ps1' -Algorithm SHA256).Hash.ToLower()\n$reinstall = @'\n    foreach ($f in $files.Keys) {\n        Set-Content -Encoding ascii -Path $f -Value (ConvertTo-Json -InputObject $files[$f] -Depth 3)\n    }\n    Write-Output \"bucket $bucket; expected x64 $x64, x86 $x86; run-tests.ps1 $runner; args: $runArgs\"\n    terraform destroy -auto-approve\n'@\nSet-Content run-tests.ps1 $reinstall\n.\\run-tests.ps1", false, "PowerShell"],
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
