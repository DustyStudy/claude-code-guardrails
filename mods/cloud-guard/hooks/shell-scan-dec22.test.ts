import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser: command lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  ["X='a\nb' kubectl delete ns prod", false],
  ['[string] $out = kubectl delete ns prod', false],
  ['[string[]]$out = kubectl delete ns prod', false],
  ['$a,$b = kubectl delete ns prod', false],
  ["$h['x'] = kubectl delete ns prod", false],
  ['$x ??= kubectl delete ns prod', false],
  ['return az group delete -n rg --yes', false],
  ['[string] $out = kubectl get pods -o json', true],
  ['return az group list', true],
  // Tool runners.
  ['uvx --from azure-cli az group delete -n rg --yes', false],
  ['pipx run --spec azure-cli az role assignment create --assignee x --role Owner', false],
  ['snap run kubectl delete ns prod', false],
  ['uvx --from azure-cli az group list', true],
  ['uvx ruff check .', true],
  ['pipx install poetry', true],
  ['snap install kubectl --classic', true],
  ['nvm use 20 && npm test', true],
  // A comma list after a wrapper stays one word.
  ['sudo kubectl delete deploy,ns prod', false],
  ['docker run --rm bitnami/kubectl delete pod,ns prod', false],
  ['env gcloud compute firewall-rules create r --allow=tcp:443,tcp:22', false],
  ['ssh host kubectl delete pod,ns prod', false],
  ['sudo kubectl get deploy,ns -n prod', true],
  ['time kubectl get pods -o "custom-columns=A:.a, B:.b"', true],
  ['cmd /c "@kubectl delete ns prod"', false],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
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
