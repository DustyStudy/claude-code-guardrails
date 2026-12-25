import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, third round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Programs that run another, and tools with a verb that does.
  ['uvx --from azure-cli az group delete -n prod --yes', false],
  ['multipass exec vm -- az group delete -n prod --yes', false],
  ['limactl shell default kubectl delete namespace prod', false],
  ['mosh host -- kubectl delete namespace prod', false],
  ['buildah run c kubectl delete namespace prod', false],
  ['crictl exec c kubectl delete namespace prod', false],
  ['lxc-attach -n c -- kubectl delete namespace prod', false],
  ['flox activate -- kubectl delete namespace prod', false],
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
