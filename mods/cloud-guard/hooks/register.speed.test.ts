import { expect, test } from 'claude-code/testing'

// Each near-64 KB command is read in quickly: many calls to every tool, long option lists, many filled-in words.
test('long commands are read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  for (const command of [
    'az group list; '.repeat(4_000),
    `az network nsg rule create ${'--destination-port-ranges 80 '.repeat(2_000)}`,
    `kubectl get pods ${'-n $NS '.repeat(7_000)}`,
    'gcloud projects describe p && '.repeat(2_000),
    `pulumi up ${'--plan p.json '.repeat(4_000)}`,
    `Set-AzStorageAccount ${'-Name x '.repeat(7_000)}`,
    'helm list -n prod | '.repeat(3_000),
    `kubectl ${'--unk delete '.repeat(4_000)}`,
    `kubectl exec -${'i'.repeat(60_000)} pod -- ls`,
    `npm run ${'cdk '.repeat(15_000)}`,
    `pulumi up --yes ${'--message --plan=x '.repeat(3_000)}`,
    `pulumi destroy ${'unset PULUMI_SKIP_CONFIRMATIONS '.repeat(1_800)}`,
    `pulumi up; ${`unset ${'a'.repeat(60)} b c d e f PULUMI_SKIP_CONFIRMATIONS; `.repeat(500)}`,
    `pulumi up; ${'PULUMI_SKIP_CONFIRMATIONS= '.repeat(2_300)}`,
    `helm uninstall web; ${'HELM_NAMESPACE=dev '.repeat(3_300)}`,
    `Add-AzNetworkSecurityRuleConfig ${'-DestinationPortRange 443, 80, 81 '.repeat(1_800)}`,
    `Add-AzNetworkSecurityRuleConfig -DestinationPortRange ${'443, '.repeat(12_000)}80`,
    `python ${'-mazure.cli '.repeat(5_000)}`,
    `Remove-AzResourceGroup ${"-Tag '-WhatIf' ".repeat(4_000)}`,
  ]) {
    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  }
})
