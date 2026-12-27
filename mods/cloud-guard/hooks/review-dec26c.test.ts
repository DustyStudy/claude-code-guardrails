import { expect, test } from 'claude-code/testing'

// Dec 26 review, fourth round: the deletes of whole gcloud and az resources, kubectl drain, and kubectl by its short name.
const DENIED: readonly string[] = [
  'kubectl drain node-1 --ignore-daemonsets',
  'kubectl --context prod drain n1',
  'k delete ns prod',
  'k drain n1',
  'sudo k delete ns prod',
  'xargs -I{} k delete ns {} < list.txt',
  'sudo kubectl $OP ns prod',
  'alias k=kubectl; k delete ns prod',
  'oc adm drain n1',
  'gcloud storage rm -r gs://b',
  'gcloud storage buckets delete gs://b',
  'gsutil rb gs://b',
  'gsutil -m rm -r gs://b/**',
  'gcloud compute instances delete vm-1 --quiet',
  'gcloud --project p compute instances delete vm-1',
  'gcloud sql instances delete db-1 -q',
  'gcloud container clusters delete c1 --quiet',
  'gcloud iam service-accounts delete x@y',
  'gcloud run services delete s --quiet',
  'gcloud beta run jobs delete j',
  'gcloud functions delete f --quiet',
  'gcloud secrets delete s --quiet',
  'gcloud pubsub topics delete t',
  'gcloud dns managed-zones delete z',
  'az vm delete -n v -g rg --yes',
  'az --subscription s vm delete -n v -g rg --yes',
  'az aks delete -n v -g rg --yes',
  'az storage account delete -n s --yes',
  'az storage container delete -n c',
  'az sql db delete -n d -s s -g rg --yes',
  'az cosmosdb delete -n c -g rg --yes',
  'az webapp delete -n w -g rg',
  'az functionapp delete -n f -g rg',
  'az network vnet delete -n v -g rg',
  'az acr delete -n a --yes',
  'az ad app delete --id x',
]

const DENIED_PWSH: readonly string[] = ['Remove-AzVM -Name v -ResourceGroupName rg -Force', 'Remove-AzStorageAccount -Name s -ResourceGroupName rg -Force']

const ALLOWED: readonly string[] = [
  'kubectl drain --help',
  'kubectl drain n1 --dry-run=server',
  'kubectl cordon n1',
  'kubectl scale deploy api --replicas=0',
  'kubectl delete pod x',
  'k get pods',
  'k logs drain',
  // A key or a file named k behind a wrapper is no kubectl.
  'sudo cp a /tmp/k "$X"',
  'xargs -I{} gcloud kms keys versions list --key k --location {} < list.txt',
  'timeout 60 aws s3api get-object --bucket b --key k "$OUT"',
  'gcloud compute instances describe delete',
  'gcloud compute instances delete --help',
  'gcloud compute instances delete-access-config vm-1',
  'gcloud compute instances list --filter="name=$N"',
  'gcloud run deploy delete --image i',
  'gcloud secrets versions access latest --secret="$S"',
  'gcloud storage rm gs://b/a.txt',
  'gcloud storage rm -r gs://b/build/',
  'gsutil rm -r gs://b/tmp/x',
  'gsutil cp a gs://b',
  'az vm start -n v -g rg',
  'az vm show -n delete -g rg',
  'az vm delete --help',
  'az storage blob delete -c c -n x',
  'az network nsg rule delete -n r --nsg-name n -g rg',
  'az vm start --ids $(az vm list -g rg --query "[].id" -o tsv)',
]

const ALLOWED_PWSH: readonly string[] = ['Remove-AzVM -Name v -ResourceGroupName rg -WhatIf', 'Get-AzVM', 'Remove-AzVMExtension -Name e -VMName v -ResourceGroupName rg']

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
      expect(hasRun ? 'it ran' : answer).toContain('cloud-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}

DENIED_PWSH.forEach(command => judged('PowerShell', command, true))
ALLOWED_PWSH.forEach(command => judged('PowerShell', command, false))
