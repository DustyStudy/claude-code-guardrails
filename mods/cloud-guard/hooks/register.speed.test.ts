import { expect, test } from 'claude-code/testing'

// Each near-64 KB command is read in quickly: many calls to every tool, long option lists, many filled-in words.
test('long commands are read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  for (const command of [
    'az group list; '.repeat(4_000),
    `az network nsg rule create ${'--destination-port-ranges 80 '.repeat(2_000)}`,
    `kubectl get pods ${'-n $NS '.repeat(7_000)}`,
    'gcloud projects describe p && '.repeat(2_000),
    `pulumi up ${'--plan p.json '.repeat(4_000)}`,
    `Set-AzStorageAccount ${'-Name x '.repeat(7_000)}`,
    'helm list -n prod | '.repeat(3_000),
  ]) {
    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})
