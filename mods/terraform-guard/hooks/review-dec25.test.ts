import { expect, test } from 'claude-code/testing'

// Dec 25 parser review: lines real bash or PowerShell runs whole that the shared parser read cut short. Without a tool: Bash.
const DENIED: readonly (readonly [string, string?])[] = [
  // bash: a lone brace among a command's words is text, and the words after it are still the command's.
  ['terraform apply tfplan -var=x={ -auto-approve'],
  ['terraform apply tfplan} -auto-approve'],
  ['terraform apply tfplan { -auto-approve'],
  ['terraform -chdir=a} destroy -auto-approve'],
  ['timeout -s } 5 terraform destroy -auto-approve'],
  ['{ terraform -chdir=a} apply -auto-approve; }'],
  ['function f { terraform apply tfplan -var=x={ -auto-approve; }; f'],
  // PowerShell: an argument that starts with a quoted string ends at its closing quote.
  ['terraform "destroy"-auto-approve', 'PowerShell'],
  ['terraform apply "tfplan"-auto-approve', 'PowerShell'],
  ["terraform apply 'tfplan'-auto-approve", 'PowerShell'],
  ['terraform apply "$plan"-auto-approve', 'PowerShell'],
  // PowerShell: a call in ( ) whose own argument is a ( ), one after a comment with a quote in it, and one with a Unicode dash.
  ["[void](terraform apply tfplan ('-auto-approve'))", 'PowerShell'],
  ['Write-Host (terraform apply (Get-Plan) -auto-approve)', 'PowerShell'],
  ["@( <# it's #> terraform apply -auto-approve )", 'PowerShell'],
  ['1 + (terraform apply tfplan \u2013auto-approve)', 'PowerShell'],
  // base64 text the line decodes for a shell, however it reaches it.
  [`bash -c "$(echo ${btoa('terraform destroy -auto-approve')} | base64 -d)"`],
  [`eval "$(base64 -d <<< ${btoa('terraform destroy -auto-approve')})"`],
  [`x=${btoa('terraform destroy -auto-approve')}; eval "$(echo "$x" | base64 --decode)"`],
  [`$c = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("${btoa('terraform destroy -auto-approve')}")); Invoke-Expression $c`, 'PowerShell'],
  // A pipe's output an eval or a -c runs, as one piped to a shell.
  [`eval "$(echo 'terraform destroy -auto-approve' | cat)"`],
  [`bash -c "$(printf '%s' 'terraform destroy -auto-approve' | cat)"`],
  // Kept denied: a << in arithmetic is a shift, and the last character after it is read too.
  ["((x=1<<2))\n: $(echo ')')\nterraform apply tfplan -auto-approve"],
]

const ALLOWED: readonly string[] = [
  'if ($?) { terraform apply tfplan } else { Write-Host no }',
  'if($?){terraform apply tfplan}',
  'try { terraform apply tfplan } catch { throw }',
  '& { terraform apply tfplan }',
  'Measure-Command { terraform apply tfplan }',
  'Invoke-Command -ScriptBlock { terraform apply tfplan } -ErrorAction Stop',
  "foreach ($d in 'a','b') { terraform -chdir=\"$d\" apply tfplan }",
  '{ terraform apply tfplan; }',
  'function f { terraform apply tfplan; }; f',
  'terraform apply "$dir"-tfplan',
  '$out = (terraform show -json (Resolve-Path tfplan))',
  'x=$((1<<2)); echo "$x"',
  `echo "$(echo 'terraform destroy -auto-approve' | cat)"`,
  `eval "$(echo "$TOKEN" | jq -r '.env')"`,
  `echo ${btoa('terraform destroy -auto-approve')} | base64 -d`,
  `bash -c "$(echo ${btoa('terraform plan -out=tfplan')} | base64 -d)"`,
]

for (const [command, tool = 'Bash'] of DENIED) {
  test(`${tool} is denied: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun ? 'it ran' : answer).toContain('terraform-guard: ')
    expect(answer).not.toContain('guard failed')
  })
}

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of ALLOWED) {
    test(`${tool} runs: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))

      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true
        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun ? '' : answer).toBe('')
    })
  }
}
