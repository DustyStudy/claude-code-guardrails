import { expect, test } from 'claude-code/testing'

// Dec 25 parser review: lines real bash or PowerShell runs whole that the shared parser read cut short. Without a tool: Bash.
const DENIED: readonly (readonly [string, string?])[] = [
  // bash: a lone brace among a command's words is text, and the words after it are still the command's.
  ['kubectl --context a} delete namespace prod'],
  ['helm --kube-context } uninstall x -n prod'],
  ['gcloud --project a} projects delete x'],
  // Text the line decodes, or a pipe gives, for a shell.
  [`eval "$(base64 -d <<< ${btoa('kubectl delete namespace prod')})"`],
  [`bash -c "$(echo 'kubectl delete namespace prod' | cat)"`],
  [`iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa('kubectl delete namespace prod')}')))`, 'PowerShell'],
  [`eval "$(true; echo 'kubectl delete namespace prod')"`],
  [`bash -c "set -e; $(echo 'kubectl delete namespace prod' | cat)"`],
  [`$(echo 'kubectl delete namespace prod' | cat)`],
  [`$(base64 -d <<< ${btoa('kubectl delete namespace prod')})`],
  [`python3 -c "import os,base64; os.system(base64.b64decode('${btoa('kubectl delete namespace prod')}').decode())"`],
  [`& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa('kubectl delete namespace prod')}'))))`, 'PowerShell'],
  ["kubectl --context 'it''s'delete namespace prod", 'PowerShell'],
  [`kubectl --context $c.Name'delete' namespace prod`, 'PowerShell'],
  ['kubectl --context "$c"delete namespace prod', 'PowerShell'],
  // PowerShell: an argument that starts with a quoted string ends at its closing quote.
  [`kubectl "delete"'namespace' prod`, 'PowerShell'],
  [`az "group"'delete' -n x --yes`, 'PowerShell'],
  // PowerShell: a call in ( ) whose own argument is a ( ).
  ['Write-Host (kubectl --context (Get-Context) delete namespace prod)', 'PowerShell'],
]

const ALLOWED: readonly string[] = [
  "docker ps --format '{{.Names}}' && kubectl get ns",
  'kubectl get pods -o jsonpath={.items[*].metadata.name}',
  'kubectl --context "$ctx"-prod get pods',
  "kubectl --context 'it''s' get pods",
  'kubectl --context $c.Name get pods',
  `eval "$(kubectl completion bash; echo)"`,
  `kubectl create secret generic s --from-literal=a="$(echo a | base64 -d)" -n dev`,
  'kubectl delete pod "$p"-0 -n dev',
  'if ($?) { kubectl get ns } else { Write-Host no }',
  'Write-Host (kubectl --context (Get-Context) get ns)',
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

    expect(hasRun ? 'it ran' : answer).toContain('cloud-guard: ')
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
