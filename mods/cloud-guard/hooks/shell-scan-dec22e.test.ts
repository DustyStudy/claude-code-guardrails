import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, fifth round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // PowerShell's leading keywords and targets.
  ["foreach ($x in kubectl delete ns prod) {}", false],
  ["$a, $b = az group delete -n x --yes", false],
  ["return az group delete -n x --yes", false],
  // PowerShell's keywords, further forms.
  ["foreach ($x in &kubectl delete ns prod) {}", false],
  ["foreach ($x in & kubectl delete ns prod) {}", false],
  ["foreach ($x in (kubectl get ns -o name)) { echo $x }", true],
  ["return $r = kubectl delete ns prod", false],
  ["return $r += kubectl delete ns prod", false],
  ["return [string]$r = kubectl delete ns prod", false],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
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
