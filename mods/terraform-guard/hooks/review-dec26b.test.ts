import { expect, test } from 'claude-code/testing'

// Dec 26 review, third round: text a variable holds written to a script the line runs, words xargs -0 reads, a launch behind rtk or
// just, and everyday scripts the parser refused as nested too deeply.
const RUN = 'terraform destroy -auto-approve'

const DENIED: readonly string[] = [
  `rtk ${RUN}`,
  `rtk proxy ${RUN}`,
  `rtk err ${RUN}`,
  `sudo rtk ${RUN}`,
  `just -c ${RUN}`,
  `just --command ${RUN}`,
  `cd infra && rtk ${RUN}`,
  // rtk's own options stand before the command.
  `rtk -v ${RUN}`,
  `rtk --verbose ${RUN}`,
  `rtk -vv proxy ${RUN}`,
  `rtk -v err ${RUN}`,
  `rtk --skip-env -v ${RUN}`,
  `sudo rtk -v ${RUN}`,
  // A program an index picks from what ( ) or @( ) gives.
  `& @('terraform','x')[0] destroy -auto-approve`,
  `& @("terraform")[0] destroy -auto-approve`,
  `& @(where.exe terraform)[0] destroy -auto-approve`,
  `& @(where.exe terraform) destroy -auto-approve`,
  `& @(Get-ChildItem C:\\tools\\terraform*.exe)[0].FullName destroy -auto-approve`,
  `& (Get-ChildItem C:\\tools\\terraform*.exe)[0].FullName destroy -auto-approve`,
  `. @('terraform')[0] destroy -auto-approve`,
  `.@('terraform')[0] destroy -auto-approve`,
  `&@('terraform')[0] destroy -auto-approve`,
  `&${' '.repeat(40)}@('terraform')[0] destroy -auto-approve`,
  `if (1) { & @('terraform')[0] destroy -auto-approve }`,
  `$o=& @('terraform')[0] destroy -auto-approve`,
  `cd infra && & @('terraform','x')[0] destroy -auto-approve`,
  `saps (where.exe terraform)[0].Source destroy`,
  `$t = (Get-Item C:\\tools\\tf.exe)[0].FullName; & $t destroy -auto-approve`,
  `terraform ('destroy','x')[0] -auto-approve`,
  `terraform @('destroy','x')[0] -auto-approve`,
  `terraform (Get-Content verbs.json | ConvertFrom-Json)[0].verb -auto-approve`,
  `terraform ('destroy;(' | ConvertFrom-Json)[0].verb -auto-approve`,
]

const DENIED_BASH: readonly string[] = [
  `printf 'terraform\\0destroy\\0-auto-approve\\0' | xargs -0 env`,
  `printf '%s\\0' terraform destroy -auto-approve | xargs -0 env`,
  `printf 'terraform\\x00destroy\\000-auto-approve' | xargs -0 nice`,
  `body='${RUN}'\necho "$body" > x.sh; bash x.sh`,
]

// A dotted word with an index is a program's name anywhere but glued to a ), and after a case pattern there too.
const DENIED_GLOB: readonly string[] = [
  '.t[0] destroy -auto-approve',
  '(echo a).t[0]; .t[0] destroy -auto-approve',
  'case a in a).t[0] destroy -auto-approve;; esac',
  'c\\\nase a in a).t[0] destroy -auto-approve;; esac',
  '(echo a) .t[0] destroy -auto-approve',
  '$(echo terraform).t[0] destroy -auto-approve',
]

const DENIED_PWSH: readonly string[] = [
  `$body = '${RUN}'\nSet-Content x.ps1 $body; ./x.ps1`,
  `$body = "${RUN}"\nSet-Content -Path x.ps1 -Value $body\n./x.ps1`,
  `$body = @"\n${RUN}\n"@\nSet-Content x.ps1 $body; ./x.ps1`,
  `$body = @'\n${RUN}\n'@\nSet-Content x.ps1 $body\npowershell -ExecutionPolicy Bypass -File .\\x.ps1`,
  `$body = @'\n$x = 1\nWrite-Output a b c d e f g h i j\n${RUN}\n'@\nSet-Content -Path x.ps1 -Value $body; ./x.ps1`,
  `$c = '${RUN}'; Out-File x.ps1 -InputObject $c; ./x.ps1`,
  `$c = '${RUN}'; New-Item x.ps1 -Force -Value $c; ./x.ps1`,
  `$x = 't'; Set-Alias $x terraform; t destroy -auto-approve`,
  `$x = 't'; Set-Alias -Name $x -Value terraform; t destroy -auto-approve`,
  // A hashtable's value is a statement that runs, whatever its key.
  `@{ a = ${RUN} }`,
  `$x = @{\n  a = 1\n  'b' = ${RUN}\n}`,
]

const ALLOWED: readonly string[] = [
  'rtk terraform plan -out=tfplan',
  'rtk git status',
  'rtk proxy terraform plan',
  'rtk gain',
  'rtk',
  'rtk -v',
  'rtk --version',
  'rtk -v terraform plan',
  'rtk -v git status',
  'sleep 5 & (cd app && npm test)',
  'just build',
  'just -c terraform plan',
  `python3 -c "import os; h=os.environ['HOME']; print(h)"`,
  `python3 -c "import json; rows=json.load(open('a.json')); x = rows[0]; print(x)"`,
]

const ALLOWED_BASH: readonly string[] = [
  `printf '%s\\0' a.tf b.tf | xargs -0 terraform fmt`,
  `printf '%s\\0' one two | xargs -0 -n1 echo`,
  `cat > run.sh <<'E'\nset -euo pipefail\nfor f in *.txt; do\n  echo "file: $f has $(wc -l < "$f") lines and some more words in it" | tee -a out.log\ndone\nE\nbash run.sh`,
]

const ALLOWED_PWSH: readonly string[] = [
  `$body = @'\nif ($a) {\n    Set-Content -Path $f -Value (ConvertTo-Json 3)\n}\nWrite-Output "done $count"\n'@\nSet-Content -Path tools.ps1 -Value $body`,
  `$script = @'\nawk -F, '{s+=$3} END {print s}' data.csv\ntee out.txt < in.txt\n'@\nSet-Content -Path s.sh -Value $script`,
  `$t = @'\nparam([string]$Name)\nif ($Name) { Write-Output "big $Name" } else { Write-Output "small" }\nWrite-Host "one two three four five six seven eight nine ten eleven"\n'@\nSet-Content -Path a.ps1 -Value $t; ./a.ps1`,
  // The same script on one line, as a guard that joins lines reads it: ten words after a writer are no nesting.
  `$script = @' awk -F, '{s+=$3} END {print s}' data.csv tee out.txt < in.txt '@ Set-Content -Path s.sh -Value $script`,
  `$x = 't'; Set-Alias $x terraform; t plan`,
  '(Get-Content a.json | ConvertFrom-Json).items[0].name',
  '(gh pr list --json number | ConvertFrom-Json)[0].number',
  '$n = (gh pr list --json number | ConvertFrom-Json)[0].number; gh pr view $n',
  'Write-Output (gh pr list --json number | ConvertFrom-Json)[0].number',
  `cd app && (Invoke-RestMethod 'https://api.example.com/a').items[0].name`,
  '@(git status --short).Count',
  '. @(where.exe git)[0] status',
  `[math]::Round((Get-Counter '\\Processor(_Total)\\% Processor Time').CounterSamples[0].CookedValue)`,
]

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('terraform-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_GLOB.forEach(command => judged('Bash', command, true))
DENIED_BASH.forEach(command => judged('Bash', command, true))
ALLOWED_BASH.forEach(command => judged('Bash', command, false))
DENIED_PWSH.forEach(command => judged('PowerShell', command, true))
ALLOWED_PWSH.forEach(command => judged('PowerShell', command, false))
