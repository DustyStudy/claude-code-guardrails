import { expect, test } from 'claude-code/testing'

const many = (count: number, one: (name: string) => string) => Array.from({ length: count }, (_, i) => one(i.toString(36).padStart(3, 'a'))).join(' ')

// Each near-64 KB command is read in quickly: many calls to every tool, long option lists, many filled-in words. One test a command,
// since the engine stops a test at 5 seconds in all.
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
  `minikube ${'kubectl -- '.repeat(5_000)}`,
  'k0s kubectl get ns; '.repeat(3_000),
  `Remove-AzResourceGroup ${"-Tag '-WhatIf' ".repeat(4_000)}`,
  `az deployment group create ${'--parameters a=$B '.repeat(3_500)}`,
  `az network nsg rule update --set ${'sourceAddressPrefix=10.0.0.0/8 '.repeat(2_000)}`,
  `az network nsg rule update --set '${'access=[{'.repeat(7_000)}'`,
  `az resource update --set 'allowBlobPublicAccess${' '.repeat(60_000)}false'`,
  `az monitor diagnostic-settings create --logs '${'retentionPolicy:{'.repeat(3_700)}'`,
  `az storage account update ${'--set a=b '.repeat(6_000)}`,
  `gcloud compute firewall-rules create r --allow '^;^${'tcp:80;'.repeat(9_000)}'`,
  `gsutil acl ch -${'a'.repeat(60_000)} gs://b`,
  // Thousands of distinct calls, each of which reads the whole command.
  `alias p='pulumi up -y --plan'\n${many(5_000, one => `p ${one};`)}`,
  many(1_900, one => `pulumi up --plan ${one} -y;`),
  many(2_400, one => `helm uninstall ${one} -n dev;`),
  many(3_500, one => `cdk deploy ${one};`),
  many(2_600, one => `kubectl apply -f ${one};`),
  // Inline code: many strings, strings that name a CLI, quotes never closed, an escape in an escape.
  `python -c "import subprocess; run([${"'az',".repeat(9_000)}])"`,
  `python -c "import subprocess\n${many(190, one => `f('az storage account update ${one} ${'--set a=b '.repeat(28)}')\n`)}"`,
  `python -c "import subprocess; '${"\\\\'".repeat(18_000)}"`,
  `node -e 'child_process ${'"`'.repeat(28_000)}'`,
  `vim ${'!vim '.repeat(12_000)}!az a`,
  `perl -e 'system qw/${'open "'.repeat(9_000)}'`,
  `perl -e 'qx|${'q/ qx! kubectl '.repeat(4_000)}'`,
  `awk '${'print "" '.repeat(6_500)}'`,
  `Rscript -e 'system2(${'"kubectl", c('.repeat(4_500)}'`,
  `python -c "import azure.cli; ${"f('group list -n x'); ".repeat(2_500)}"`,
  `pulumi up; ${'unset PULUMI_OPTION_YES; '.repeat(2_500)}`,
  `kubectl apply -f - <<'EOF'\n${'  # a\n'.repeat(10_000)}EOF`,
  many(700, one => `kubectl create rolebinding ${one} --clusterrole=view --dry-run=client | kubectl apply -f -;`),
  `oc rsh ${'web -- '.repeat(8_000)}`,
  `${'A=1; '.repeat(9_000)}kubectl exec -n $A web-0 -- ls`,
  `NS=web; ${'kubectl exec -n $NS web-0 -- ls; '.repeat(1_600)}`,
  `NS=web; kubectl exec -n $NS web-0 -- ${"''".repeat(28_000)}`,
  `yes | ${'azd '.repeat(14_000)}`,
  `${'yes | azd down; '.repeat(3_500)}`,
  `New-AzVm ${'-OpenPorts @(80'.repeat(4_000)}`,
  `node ${'cdk '.repeat(15_000)}`,
]) {
  test(`a long command is read quickly: ${command.slice(0, 70)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const started = Date.now()
    await $.tool.call({ tool: 'Bash', command })
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}

// A tool that takes the call in fields, with many of them.
test('an MCP input of many fields is read quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: {} as never }))

  const items = Array.from({ length: 5_000 }, (_, i) => ({ kind: `Kind${i}`, name: `x${i}`, manifest: 'kind: Deployment' }))
  const started = Date.now()
  await $.tool.call({ tool: 'mcp__kubernetes__kubectl_delete_and_apply', items } as never)

  expect(Date.now() - started).toBeLessThan(5_000)
})

// One long argument text beside many command-like keys makes a long line of each.
test('an MCP input of many long command lines is denied quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: {} as never }))

  const keys = Object.fromEntries(Array.from({ length: 60 }, (_, i) => [`a${i}_cmd`, `k${i}`]))
  const started = Date.now()
  const ran = await $.tool.call({ tool: 'mcp__x__run', ...keys, args: 'kubectl get pods; '.repeat(3_500) } as never)

  expect(Date.now() - started).toBeLessThan(5_000)
  expect(JSON.stringify(ran)).toContain('more command lines than the guard reads')
})
