import { expect, test } from 'claude-code/testing'

// Each command and whether it runs (true) or is denied (false), through Bash and PowerShell.
const CASES: readonly (readonly [string, boolean])[] = [
  // Azure: logging and Defender for Cloud.
  ['az monitor diagnostic-settings delete --name d --resource r', false],
  ['az monitor diagnostic-settings subscription delete --name d', false],
  ['az monitor log-profiles delete --name default', false],
  ['az monitor log-analytics workspace delete -g rg -n ws --force', false],
  ['az security pricing create -n VirtualMachines --tier free', false],
  ['az security pricing create -n VirtualMachines --tier=Free', false],
  ['az security auto-provisioning-setting update --name default --auto-provision off', false],
  ['az security setting update --name MCAS --enabled false', false],
  ['az security workspace-setting delete --name default', false],
  ['az security contact delete --name default', false],
  ['az security pricing create -n VirtualMachines --tier standard', true],
  ['az security pricing list', true],
  ['az monitor diagnostic-settings list --resource r', true],
  ['az monitor diagnostic-settings create --name d --resource r --workspace w --logs "[]"', true],
  // Azure: access.
  ['az role assignment create --assignee x --role Owner --scope /subscriptions/s', false],
  ['az role assignment delete --assignee x --role Reader', false],
  ['az role definition update --role-definition role.json', false],
  ['az role definition create --role-definition @role.json', false],
  ['az ad sp create-for-rbac --name app --role Contributor', false],
  ['az ad app credential reset --id 00000000-0000-0000-0000-000000000000', false],
  ['az ad sp credential reset --id x --append', false],
  ['az ad app federated-credential create --id x --parameters f.json', false],
  ['az ad app permission admin-consent --id x', false],
  ['az --subscription s role assignment create --assignee x --role Owner', false],
  ['az role assignment list --assignee x', true],
  ['az role definition list --name Reader', true],
  ['az ad sp list --display-name app', true],
  ['az ad app credential list --id x', true],
  // Azure: Key Vault.
  ['az keyvault delete --name kv', false],
  ['az keyvault purge --name kv', false],
  ['az keyvault secret purge --vault-name kv --name s', false],
  ['az keyvault key purge --vault-name kv --name k', false],
  ['az keyvault certificate purge --vault-name kv --name c', false],
  ['az keyvault key delete --vault-name kv --name k', false],
  ['az keyvault update --name kv --enable-purge-protection false', false],
  ['az keyvault create --name kv -g rg --enable-soft-delete false', false],
  ['az keyvault update --name kv --enable-purge-protection true', true],
  ['az keyvault secret delete --vault-name kv --name s', true],
  ['az keyvault secret list --vault-name kv', true],
  ['az keyvault create --name kv -g rg --enable-purge-protection', true],
  // Azure: storage.
  ['az storage account update -n sa -g rg --allow-blob-public-access true', false],
  ['az storage account update -n sa -g rg --allow-blob-public-access', false],
  ['az storage account create -n sa -g rg --allow-shared-key-access=true', false],
  ['az storage account update -n sa -g rg $FLAGS', false],
  ['az storage container create -n c --account-name sa --public-access blob', false],
  ['az storage container set-permission -n c --account-name sa --public-access container', false],
  ['az storage container-rm update -n c --storage-account sa --public-access Blob', false],
  ['az storage account update -n sa -g rg --allow-blob-public-access false', true],
  ['az storage account update -n $NAME -g rg --min-tls-version TLS1_2', true],
  ['az storage account create -n sa -g rg --allow-shared-key-access false', true],
  ['az storage container create -n c --account-name sa --public-access off', true],
  ['az storage account show -n $NAME', true],
  ['az storage blob list -c c --account-name sa', true],
  // Azure: scopes and policy.
  ['az group delete -n rg --yes', false],
  ['az group delete --name rg --yes --no-wait', false],
  ['az account management-group delete --name mg', false],
  ['az account subscription cancel --id s', false],
  ['az policy assignment delete --name a', false],
  ['az policy exemption create --name e --policy-assignment a --exemption-category Waiver', false],
  ['az group list', true],
  ['az group create -n rg -l eastus', true],
  ['az policy assignment list', true],
  ['az group show -n delete', true],
  // Azure: NSG rules.
  ["az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --source-address-prefixes '*'", false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 3389', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 20-25 --source-address-prefixes Internet', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 80 3389 --source-address-prefixes 0.0.0.0/0', false],
  ["az network nsg rule update -g rg --nsg-name n -n r --source-address-prefixes '*'", false],
  ['az network nsg rule update -g rg --nsg-name n -n r --destination-port-ranges 22', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --source-address-prefixes 10.0.0.0/8', true],
  ["az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 443 --source-address-prefixes '*'", true],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --access Deny', true],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --direction Outbound', true],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100', true],
  ['az network nsg rule update -g rg --nsg-name n -n r --description web', true],
  ['az network nsg rule list -g rg --nsg-name n', true],
  // Azure: through wrappers, a filled-in operation, a program the shell names, python -m azure.cli.
  ["bash -c 'az group delete -n rg --yes'", false],
  ['az $ARGS', false],
  ['az role assignment $OP --assignee x', false],
  ['$AZ group delete -n rg --yes', false],
  ['python -m azure.cli group delete -n rg --yes', false],
  ['az.cmd group delete -n rg --yes', false],
  ['az group $OP -n rg', false],
  ['az account show', true],
  ['$AZ group list', true],
  ['echo az group delete -n rg', true],
  // Az PowerShell.
  ['Remove-AzDiagnosticSetting -ResourceId r -Name d', false],
  ['Remove-AzLogProfile -Name default', false],
  ['Set-AzSecurityPricing -Name VirtualMachines -PricingTier Free', false],
  ['Set-AzSecurityAutoProvisioningSetting -Name default', false],
  ['New-AzRoleAssignment -ObjectId x -RoleDefinitionName Owner -Scope /subscriptions/s', false],
  ['Remove-AzRoleAssignment -ObjectId x -RoleDefinitionName Reader', false],
  ['New-AzRoleDefinition -InputFile role.json', false],
  ['New-AzADAppCredential -ApplicationId x', false],
  ['New-AzADSpCredential -ObjectId x', false],
  ['New-AzADServicePrincipal -DisplayName app', false],
  ['Remove-AzKeyVault -VaultName kv -Force', false],
  ['Remove-AzKeyVault -VaultName kv -InRemovedState -Location eastus -Force', false],
  ['Remove-AzKeyVaultKey -VaultName kv -Name k -Force', false],
  ['Remove-AzKeyVaultSecret -VaultName kv -Name s -InRemovedState -Force', false],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowBlobPublicAccess $true', false],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowSharedKeyAccess:$true', false],
  ['New-AzStorageContainer -Name c -Permission Blob', false],
  ['Remove-AzResourceGroup -Name rg -Force', false],
  ['Az.Resources\\Remove-AzResourceGroup -Name rg -Force', false],
  ['Remove-AzManagementGroup -GroupName mg', false],
  ['Remove-AzPolicyAssignment -Name a -Scope s', false],
  ['New-AzPolicyExemption -Name e -PolicyAssignment $a -ExemptionCategory Waiver', false],
  ['Add-AzNetworkSecurityRuleConfig -Name r -NetworkSecurityGroup $nsg -Access Allow -Protocol Tcp -Direction Inbound -Priority 100 -SourceAddressPrefix * -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 3389', false],
  ['New-AzNetworkSecurityRuleConfig -Name r -Access Allow -Protocol Tcp -Direction Inbound -Priority 100 -SourceAddressPrefix Internet -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 22,443', false],
  ["pwsh -c 'Remove-AzResourceGroup -Name rg -Force'", false],
  ['Remove-AzResourceGroup -Name rg -WhatIf', true],
  ['Set-AzSecurityPricing -Name VirtualMachines -PricingTier Standard', true],
  ['Set-AzSecurityAutoProvisioningSetting -Name default -EnableAutoProvision', true],
  ['Remove-AzKeyVaultSecret -VaultName kv -Name s -Force', true],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowBlobPublicAccess $false', true],
  ['New-AzStorageContainer -Name c -Permission Off', true],
  ['Get-AzRoleAssignment -ObjectId x', true],
  ['Get-AzResourceGroup -Name rg', true],
  ['Add-AzNetworkSecurityRuleConfig -Name r -NetworkSecurityGroup $nsg -Access Allow -Protocol Tcp -Direction Inbound -Priority 100 -SourceAddressPrefix 10.0.0.0/8 -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 22', true],
  ['Add-AzNetworkSecurityRuleConfig -Name r -NetworkSecurityGroup $nsg -Access Allow -Protocol Tcp -Direction Inbound -Priority 100 -SourceAddressPrefix * -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 443', true],
  // Google Cloud: IAM, keys, org policy.
  ['gcloud projects add-iam-policy-binding p --member=user:x@example.com --role=roles/owner', false],
  ['gcloud projects remove-iam-policy-binding p --member=user:x@example.com --role=roles/viewer', false],
  ['gcloud projects set-iam-policy p policy.json', false],
  ['gcloud organizations add-iam-policy-binding 123 --member=user:x --role=roles/owner', false],
  ['gcloud iam service-accounts add-iam-policy-binding sa@p.iam.gserviceaccount.com --member=user:x --role=roles/iam.serviceAccountTokenCreator', false],
  ['gcloud storage buckets add-iam-policy-binding gs://b --member=allUsers --role=roles/storage.objectViewer', false],
  ['gcloud beta projects add-iam-policy-binding p --member=user:x --role=roles/owner', false],
  ['gcloud --project p projects add-iam-policy-binding p --member=user:x --role=roles/owner', false],
  ['gcloud iam service-accounts keys create key.json --iam-account sa@p.iam.gserviceaccount.com', false],
  ['gcloud iam roles create r --project p --permissions x', false],
  ['gcloud org-policies set-policy policy.yaml', false],
  ['gcloud org-policies delete constraints/iam.disableServiceAccountKeyCreation --project p', false],
  ['gcloud resource-manager org-policies disable-enforce compute.requireOsLogin --project p', false],
  ['gcloud projects get-iam-policy p', true],
  ['gcloud iam service-accounts keys list --iam-account sa@p.iam.gserviceaccount.com', true],
  ['gcloud org-policies describe constraints/x --project p', true],
  ['gcloud iam roles describe roles/viewer', true],
  // Google Cloud: logging, KMS, storage, deletes, firewall, SCC.
  ['gcloud logging sinks delete s', false],
  ['gcloud logging sinks update s --disabled', false],
  ['gcloud logging buckets delete _Default --location global', false],
  ['gcloud logging exclusions create e --log-filter x', false],
  ['gcloud logging settings update --organization 1 --disable-default-sink', false],
  ['gcloud kms keys versions destroy 1 --key k --keyring r --location global', false],
  ['gcloud storage buckets update gs://b --predefined-default-object-acl=publicRead', false],
  ['gcloud storage buckets update gs://b --no-public-access-prevention', false],
  ['gcloud storage cp x gs://b --predefined-acl publicRead', false],
  ['gsutil iam ch allUsers:objectViewer gs://b', false],
  ['gsutil acl ch -u AllUsers:R gs://b/o', false],
  ['gsutil defacl set public-read gs://b', false],
  ['gsutil -m cp -a public-read x gs://b', false],
  ['gsutil pap set unspecified gs://b', false],
  ['gcloud projects delete p', false],
  ['gcloud projects delete p --quiet', false],
  ['gcloud resource-manager folders delete 123', false],
  ['gcloud compute firewall-rules create r --allow tcp:22', false],
  ['gcloud compute firewall-rules create r --allow=tcp:3389 --source-ranges=0.0.0.0/0', false],
  ['gcloud compute firewall-rules create r --rules tcp:20-30 --action allow --source-ranges 0.0.0.0/0', false],
  ['gcloud compute firewall-rules create r --allow all --source-ranges 0.0.0.0/0', false],
  ['gcloud compute firewall-rules update r --source-ranges 0.0.0.0/0', false],
  ['gcloud scc notifications delete n --organization 1', false],
  ['gcloud scc muteconfigs create m --organization 1 --filter x', false],
  ['gcloud scc findings set-mute f --organization 1 --source s --mute MUTED', false],
  ['gcloud scc manage services update security-health-analytics --organization 1 --enablement-state DISABLED', false],
  ['gcloud logging sinks list', true],
  ['gcloud logging read "severity>=ERROR" --limit 10', true],
  ['gcloud kms keys versions list --key k --keyring r --location global', true],
  ['gcloud storage cp x gs://b/public-read.txt', true],
  ['gcloud storage ls gs://b', true],
  ['gsutil cp x gs://b', true],
  ['gsutil iam get gs://b', true],
  ['gcloud projects describe p', true],
  ['gcloud projects list', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 10.0.0.0/8', true],
  ['gcloud compute firewall-rules create r --allow tcp:443', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-tags bastion', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 0.0.0.0/0 --direction EGRESS', true],
  ['gcloud compute firewall-rules update r --description web', true],
  ['gcloud compute instances describe $VM --zone z', true],
  ['gcloud scc findings list 1 --source s', true],
  ['gcloud projects $OP p --member=user:x --role=roles/owner', false],
  ['$GCLOUD projects delete p', false],
  // Kubernetes.
  ['kubectl delete namespace prod', false],
  ['kubectl delete ns prod', false],
  ['kubectl delete ns/prod', false],
  ['kubectl delete pod,ns x', false],
  ['kubectl delete crd widgets.example.com', false],
  ['kubectl delete customresourcedefinitions.apiextensions.k8s.io widgets.example.com', false],
  ['kubectl delete pv data-0', false],
  ['kubectl delete pods --all -n web', false],
  ['kubectl delete deploy -A -l app=x', false],
  ['kubectl -n kube-system delete ns x', false],
  ['kubectl --context prod delete namespace x', false],
  ['kubectl $VERB ns x', false],
  ['kubectl delete $KIND x', false],
  ['oc delete project-x ns/x', false],
  ['k3s kubectl delete ns x', false],
  ['docker run --rm bitnami/kubectl delete ns x', false],
  ['kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=me', false],
  ['kubectl create clusterrolebinding x --clusterrole cluster-admin --serviceaccount=default:sa', false],
  ['kubectl exec -n kube-system coredns-1 -- sh', false],
  ['kubectl exec -it --namespace=kube-system etcd-0 -- etcdctl get /', false],
  ['kubectl -n kube-system exec etcd-0 -- ls', false],
  ['kubectl exec -nkube-system etcd-0 -- ls', false],
  ['kubectl exec -n $NS pod -- ls', false],
  ['$K delete ns x', false],
  // A dry run only prints; a filled-in or none value is no dry run.
  ['kubectl delete ns x --dry-run=client', true],
  ['kubectl create clusterrolebinding x --clusterrole=cluster-admin --user=me --dry-run=client -o yaml', true],
  ['helm uninstall web -n prod --dry-run', true],
  ['kubectl delete ns x --dry-run=none', false],
  ['kubectl delete ns x --dry-run=$MODE', false],
  ['kubectl delete ns x --dry-run none', false],
  ['kubectl $VERB ns x --dry-run=client', false],
  ['kubectl delete pod web-1', true],
  ['kubectl delete pod $POD -n web', true],
  ['kubectl delete -f deploy.yaml', true],
  ['kubectl get ns', true],
  ['kubectl get pods -n $NS', true],
  ['kubectl get pods -n kube-system', true],
  ['kubectl logs -n kube-system coredns-1', true],
  ['kubectl exec -n web pod -- ls', true],
  ['kubectl exec pod -- ls', true],
  ['kubectl create clusterrolebinding x --clusterrole=view --user=me', true],
  ['kubectl create namespace dev', true],
  ['kubectl describe pv data-0', true],
  // Helm.
  ['helm uninstall web -n prod', false],
  ['helm uninstall web --namespace=prod-east', false],
  ['helm delete web --namespace production', false],
  ['helm uninstall web -n $NS', false],
  ['HELM_NAMESPACE=prod helm uninstall web', false],
  ['helm uninstall web -n dev', true],
  ['helm uninstall web', true],
  ['helm list -n prod', true],
  ['helm upgrade web chart -n prod', true],
  // Pulumi.
  ['pulumi up --yes', false],
  ['pulumi up -y -s dev', false],
  ['pulumi up --skip-preview', false],
  ['pulumi update --yes', false],
  ['pulumi --cwd infra up --yes', false],
  ['PULUMI_SKIP_CONFIRMATIONS=true pulumi up', false],
  ['pulumi up $FLAGS', false],
  ['pulumi destroy --yes', false],
  ['pulumi destroy -y -s dev', false],
  ['pulumi down --yes', false],
  ['pulumi stack rm dev --force', false],
  ['pulumi stack rm --force --yes dev', false],
  ['pulumi preview --save-plan=plan.json && pulumi up --plan=plan.json --yes', false],
  ['pulumi up --plan $PLAN --yes', false],
  ['pulumi up --plan=plan.json --yes', true],
  ['pulumi up --plan plan.json -y -s dev', true],
  ['pulumi preview', true],
  ['pulumi preview --save-plan=plan.json', true],
  ['pulumi up', true],
  ['pulumi destroy', true],
  ['pulumi stack rm dev', true],
  ['pulumi stack ls', true],
  ['pulumi up --yes=false', true],
  // CDK.
  ['cdk deploy --require-approval never', false],
  ['cdk deploy MyStack --require-approval=never', false],
  ['npx cdk deploy --all --require-approval never', false],
  ['npx aws-cdk deploy --require-approval never', false],
  ['cdk destroy --force', false],
  ['cdk destroy MyStack -f', false],
  ['npx cdk destroy --all --force', false],
  ['npm run cdk -- deploy --require-approval never', false],
  ['yarn cdk deploy --require-approval never', false],
  ['pnpm cdk destroy --force', false],
  ['npm run cdk -- deploy', true],
  ['npm run build', true],
  ['cdk deploy', true],
  ['cdk deploy --require-approval broadening', true],
  ['cdk diff', true],
  ['cdk synth', true],
  ['cdk destroy MyStack', true],
  // CDK as a versioned package, and past the runner's own options.
  ['npx aws-cdk@2.1000.0 destroy --all --force', false],
  ['npx aws-cdk@2 deploy --require-approval never', false],
  ['npx cdk@latest destroy --force', false],
  ['bunx aws-cdk@^2 destroy --force', false],
  ['pnpm dlx aws-cdk@2.1.0 destroy --force', false],
  ['yarn dlx aws-cdk@2 deploy --require-approval never', false],
  ['npm exec aws-cdk@2 -- destroy --force', false],
  ['npm --prefix infra run cdk -- destroy --all --force', false],
  ['npm --prefix packages/cdk run cdk -- destroy --force', false],
  ['npm exec --yes -- cdk destroy --force', false],
  ['pnpm --filter infra exec cdk destroy --force', false],
  ['npm run cdk -w infra -- destroy --force', false],
  ['npm run cdk --workspace infra -- --app x destroy --force', false],
  ['npm run cdk destroy -w infra -- --force', false],
  ['npx aws-cdk@2.1000.0 deploy', true],
  ['npx aws-cdk@2.1000.0 diff', true],
  ['npm install aws-cdk@2.1000.0 --force', true],
  ['npm install --save-dev aws-cdk aws-cdk-lib', true],
  ['npm --prefix infra run cdk -- deploy', true],
  ['npm --prefix infra run cdk -- destroy MyStack', true],
  ['npm run cdk -w infra -- diff', true],
  ['pnpm --filter cdk run build', true],
  ['npm test -- --watch packages/cdk $FILE', true],
  ['npm --prefix infra run cdk -- $ARGS', false],
  // OpenShift projects are namespaces.
  ['oc delete project prod', false],
  ['oc delete projects/prod', false],
  ['oc delete project.project.openshift.io prod', false],
  ['oc get projects', true],
  ['oc project prod', true],
  ['oc new-project dev', true],
  // Google Cloud logs, log views and muting.
  ['gcloud logging logs delete projects/p/logs/syslog --quiet', false],
  ['gcloud logging views add-iam-policy-binding _AllLogs --bucket=_Default --location=global --member=user:x@example.com --role=roles/logging.viewAccessor', false],
  ['gcloud scc findings bulk-mute --organization 1 --filter x', false],
  ['gcloud scc findings bulk-mute --organization 1 --filter x --mute-state=muted', false],
  ['gcloud logging logs list', true],
  ['gcloud logging views list --bucket=_Default --location=global', true],
  ['gcloud logging read $FILTER --limit 10', true],
  ['gcloud logging tail $FILTER', true],
  ['gcloud logging write $LOG hello', true],
  ['gcloud help projects add-iam-policy-binding', true],
  ['gcloud scc findings bulk-mute --organization 1 --filter x --mute-state=undefined', true],
  // Azure policy assignments switched off.
  ['az policy assignment update --name a --enforcement-mode DoNotEnforce', false],
  ['az policy assignment create --name a --policy p -e DoNotEnforce', false],
  ['az policy assignment update --name a --enforcement-mode $MODE', false],
  ['az policy assignment update --name a --not-scopes /subscriptions/s', false],
  ['Set-AzPolicyAssignment -Name a -EnforcementMode DoNotEnforce', false],
  ['Update-AzPolicyAssignment -Name a -NotScope /subscriptions/s/resourceGroups/rg', false],
  ['az policy assignment create --name a --policy p --scope /subscriptions/s', true],
  ['az policy assignment update --name a --enforcement-mode Default', true],
  ['az policy assignment update --name a --not-scopes ""', true],
  ['New-AzPolicyAssignment -Name a -PolicyDefinition $p -Scope /subscriptions/s', true],
  // A dry run that is overridden, another program's, another option's value, or that the operation does not have.
  ['kubectl delete ns prod --dry-run=client --dry-run=none', false],
  ['kubectl delete ns prod --dry-run --dry-run=false', false],
  ["kubectl exec -n kube-system etcd-0 -- sh -c 'ls' --dry-run=client", false],
  ['oc rsh -n kube-system etcd-0 ls --dry-run=client', false],
  ['kubectl delete ns prod --field-selector --dry-run=client', false],
  ['helm uninstall web -n prod --dry-run --dry-run=false', false],
  ['helm uninstall web -n prod --description --dry-run', false],
  ['kubectl delete ns x --ignore-not-found --dry-run=client', true],
  ['kubectl delete ns x --dry-run=client -o name', true],
  ['kubectl delete ns $NS --dry-run=server', true],
  ['helm uninstall web -n prod --keep-history --dry-run', true],
  ['helm uninstall web --dry-run -n prod', true],
  // Grouped one-letter options.
  ['pulumi destroy -yf -s prod', false],
  ['pulumi up -yf', false],
  ['pulumi up -fy', false],
  ['pulumi destroy -ysprod', false],
  ['pulumi stack rm -fy prod', false],
  ['cdk destroy -vf', false],
  ['kubectl exec -itn kube-system etcd-0 -- sh', false],
  ['kubectl exec -itnkube-system etcd-0 -- sh', false],
  ['kubectl exec -n$NS etcd-0 -- sh', false],
  ['kubectl delete pods -Al app=x', false],
  ['pulumi destroy -sfoxy', true],
  ['pulumi preview -js prod', true],
  ['pulumi up -ys prod --plan=plan.json', true],
  ['kubectl exec -itn web pod -- sh', true],
  ['kubectl exec -it web-1 -- bash', true],
  ['kubectl delete -Rf manifests', true],
  ['kubectl delete -nweb pod $POD', true],
  ['kubectl get pods -n$NS -owide', true],
  // An option no list holds, with a value, before the path or inside it.
  ['pulumi --memprofilerate 1 destroy --yes', false],
  ['pulumi --memprofilerate 1 --non-interactive destroy --yes', false],
  ['gcloud --flags-file f.yaml projects delete p --quiet', false],
  ['gcloud projects --flags-file f.yaml delete p', false],
  ['gcloud --flags-file f.yaml beta projects add-iam-policy-binding p --member=user:x --role=roles/owner', false],
  ['gcloud --flags-file list projects add-iam-policy-binding p --member=user:x --role=roles/owner', false],
  ['kubectl --as-user-extra a=b delete ns prod', false],
  ['kubectl --kuberc f delete ns prod', false],
  ['kubectl --as-user-extra delete delete ns prod', false],
  ['kubectl delete --cascade ns prod', false],
  ['gcloud --flags-file f.yaml projects list', true],
  ['pulumi --memprofilerate 1 preview', true],
  ['pulumi --non-interactive preview', true],
  ['kubectl --as-user-extra a=b get ns', true],
  ['kubectl delete --force pod web-1', true],
  ['kubectl delete --now pod $POD', true],
  ['kubectl delete --ignore-not-found pod $POD -n web', true],
  ['gcloud --quiet help projects delete', true],
  // PULUMI_SKIP_CONFIRMATIONS set without an =.
  ['Set-Item Env:PULUMI_SKIP_CONFIRMATIONS true; pulumi destroy', false],
  ['export PULUMI_SKIP_CONFIRMATIONS=$V; pulumi destroy', false],
  ['printf -v PULUMI_SKIP_CONFIRMATIONS true; export PULUMI_SKIP_CONFIRMATIONS; pulumi up', false],
  ['PULUMI_SKIP_CONFIRMATIONS=false pulumi up', true],
  ['unset PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['Remove-Item Env:PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  // Azure Resource Manager by hand.
  ['az rest --method delete --url "https://management.azure.com/subscriptions/s/resourcegroups/prod?api-version=2021-04-01"', false],
  ['az rest -m PUT --url https://management.azure.com/x --body @role.json', false],
  ['az rest --method=patch --uri https://graph.microsoft.com/v1.0/x', false],
  ['az rest -mdelete --url https://management.azure.com/x', false],
  ['az rest --method $M --url https://management.azure.com/x', false],
  ['Invoke-AzRestMethod -Path /subscriptions/s/resourcegroups/prod?api-version=1 -Method DELETE', false],
  ['Invoke-AzRest -Path /x -Method:PUT -Payload $body', false],
  ['Invoke-AzRestMethod -Path /x -Method $m', false],
  ['az rest --url https://graph.microsoft.com/v1.0/me', true],
  ['az rest --method get --url https://management.azure.com/subscriptions?api-version=2021-04-01', true],
  ['az rest --method GET --url $URL', true],
  ['Invoke-AzRestMethod -Path /subscriptions/s?api-version=1 -Method GET', true],
  ['Invoke-AzRestMethod -Path /subscriptions/s?api-version=1', true],
  // The internet in halves, and in other spellings.
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 0.0.0.0/1,128.0.0.0/1', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 0::/0', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 2000::/3', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 0.0.0.0/0 --direction EGRESS --direction INGRESS', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --source-address-prefixes 0.0.0.0/1 128.0.0.0/1', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --access Deny --access Allow', false],
  ['Add-AzNetworkSecurityRuleConfig -Name r -NetworkSecurityGroup $nsg -Access Allow -Protocol Tcp -Direction Inbound -Priority 100 -SourceAddressPrefix 0.0.0.0/1,128.0.0.0/1 -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 22', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 203.0.113.7/32,192.168.0.0/16', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges fd00::/8', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges 2001:db8::/32', true],
  // Ports opened by other commands.
  ['az vm open-port -g rg -n vm --port 3389', false],
  ["az vm open-port -g rg -n vm --port '*'", false],
  ['az vm open-port -g rg -n vm --port 80,22', false],
  ['az vm create -g rg -n vm --image Ubuntu2204 --nsg-rule SSH', false],
  ['gcloud compute network-firewall-policies rules create 1000 --firewall-policy p --action allow --direction INGRESS --src-ip-ranges 0.0.0.0/0 --layer4-configs tcp:22', false],
  ['gcloud compute firewall-policies rules update 1000 --firewall-policy p --src-ip-ranges 0.0.0.0/0', false],
  ['gcloud compute firewall-policies rules create 1000 --firewall-policy p --action allow --layer4-configs all', false],
  ['az vm open-port -g rg -n vm --port 443', true],
  ['az vm create -g rg -n vm --image Ubuntu2204', true],
  ['az vm create -g rg -n vm --image Ubuntu2204 --nsg-rule NONE', true],
  ['gcloud compute network-firewall-policies rules create 1000 --firewall-policy p --action allow --src-ip-ranges 10.0.0.0/8 --layer4-configs tcp:22', true],
  ['gcloud compute network-firewall-policies rules create 1000 --firewall-policy p --action allow --src-ip-ranges 0.0.0.0/0 --layer4-configs tcp:443', true],
  ['gcloud compute network-firewall-policies rules create 1000 --firewall-policy p --action deny --src-ip-ranges 0.0.0.0/0 --layer4-configs all', true],
  ['gcloud compute network-firewall-policies rules list --firewall-policy p', true],
  // A delete by API path.
  ['kubectl delete --raw /api/v1/namespaces/prod', false],
  ['kubectl delete --raw=/api/v1/namespaces/prod', false],
  ['kubectl delete --raw /api/v1/namespaces/prod --dry-run=client', false],
  ['kubectl get --raw /healthz', true],
  // Other ways to cluster-admin.
  ['oc adm policy add-cluster-role-to-user cluster-admin x', false],
  ['oc adm policy add-cluster-role-to-group cluster-admin devs', false],
  ['oc adm policy add-cluster-role-to-user -z default cluster-admin', false],
  ['oc policy add-role-to-user cluster-admin x -n web', false],
  ['kubectl set subject clusterrolebinding cluster-admin --user=x', false],
  ['kubectl create rolebinding x --clusterrole=cluster-admin --user=x -n kube-system', false],
  ['kubectl patch clusterrolebinding cluster-admin --type=json -p "[]"', false],
  ['kubectl edit clusterrolebindings.rbac.authorization.k8s.io/cluster-admin', false],
  ['oc adm policy add-cluster-role-to-user view $USER', true],
  ['oc policy add-role-to-user edit x -n web', true],
  ['oc adm policy who-can get pods', true],
  ['kubectl create rolebinding x --clusterrole=edit --user=$USER -n dev', true],
  ['kubectl set subject rolebinding x --user=x', true],
  ['kubectl set image deploy/web web=web:2', true],
  ['kubectl patch deploy web -p "{}"', true],
  ['kubectl edit deploy web', true],
  ['kubectl get clusterrolebinding cluster-admin', true],
  // Other ways into a kube-system pod.
  ['oc rsh -n kube-system etcd-0 etcdctl get /', false],
  ['kubectl debug -n kube-system etcd-0 --image=busybox --target=etcd', false],
  ['kubectl attach -n kube-system etcd-0', false],
  ['kubectl cp kube-system/etcd-0:/var/lib/etcd .', false],
  ['kubectl cp -n kube-system etcd-0:/var/lib/etcd .', false],
  ['oc rsh -n web pod', true],
  ['kubectl debug -it web-1 --image=busybox', true],
  ['kubectl cp web/pod:/tmp/x .', true],
  ['kubectl cp kube-system/values.yaml web-1:/tmp/', true],
  ['kubectl port-forward -n kube-system svc/metrics 8080:80', true],
  // Az PowerShell: a -WhatIf that is a value, short parameter names, values by position.
  ["Remove-AzResourceGroup -Name prod -Force -OutVariable '-WhatIf'", false],
  ['Remove-AzResourceGroup -Name prod -Force -OutVariable `-WhatIf', false],
  ['Remove-AzResourceGroup -Name prod -Force -- -WhatIf', false],
  ['Remove-AzResourceGroup -Name prod -Force -Tag a, -WhatIf', false],
  ['Set-AzStorageContainerAcl backups Container -Context $ctx', false],
  ['New-AzStorageContainer c Blob', false],
  ['New-AzStorageContainer -Name c Blob', false],
  ['New-AzStorageContainer c -Verbose Blob', false],
  ['Set-AzStorageContainerAcl -Name c -Pe Blob', false],
  ['Set-AzStorageContainerAcl -Name c -PublicAccess Blob', false],
  ['Update-AzRmStorageContainer -Name c -Pub Blob', false],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowB $true', false],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowS $true', false],
  ['Set-AzSecurityPricing -Name VirtualMachines -Pricing Free', false],
  ["pwsh -c 'Remove-AzResourceGroup -Name rg -WhatIf'", true],
  ["Remove-AzResourceGroup -Name 'rg' -Force -WhatIf", true],
  ['New-AzStorageContainer -Name container -Context $ctx', true],
  ['New-AzStorageContainer blob -Context $ctx', true],
  ['New-AzStorageContainer -Name $name -Context $sa.Context', true],
  ['New-AzStorageContainer $name -Context $ctx -Permission Off', true],
  ['New-AzStorageContainer -Name $c -Context (New-AzStorageContext -StorageAccountName sa -UseConnectedAccount) -ErrorAction Stop | Out-Null', true],
  ['New-AzStorageContainer @params', true],
  ['Set-AzStorageAccount -ResourceGroupName rg -Name sa -AllowCrossTenantReplication $true', true],
  // A filled-in word after a switch is loose.
  ['pulumi destroy --refresh $FLAGS', false],
  ['pulumi destroy --refresh $(cat f)', false],
  ['az storage account update -n sa -g rg --debug $(cat f)', false],
  ['az storage account update -n sa -g $RG --https-only $ONLY', true],
  ['pulumi destroy -s $STACK', true],
  ['gsutil -m cp -r $DIR gs://b', true],
  // The Azure CLI as a module.
  ['python -mazure.cli group delete -n prod --yes', false],
  ['python3 -Im azure.cli group delete -n prod --yes', false],
  ['python -m azure.cli.__main__ group delete -n prod --yes', false],
  ['python -m runpy azure.cli group delete -n prod --yes', false],
  ['python -mazure.cli group list', true],
  ['python -m pytest azure.cli', true],
  // A --plan that is another option's value.
  ['pulumi up --yes --message --plan=plan.json -s prod', false],
  ['pulumi up --yes -m --plan=plan.json', false],
  ['pulumi up --yes --message --plan plan.json', false],
  ['pulumi up --yes --refresh --diff --plan=plan.json -m "ship it"', true],
  ['pulumi up --skip-preview --non-interactive --plan plan.json', true],
  // Set-AzStorageContainerAcl: a position after -PassThru.
  ['Set-AzStorageContainerAcl backups -PassThru Container', false],
  ['Set-AzStorageContainerAcl -PassThru backups Blob -Context $ctx', false],
  ['Set-AzStorageContainerAcl backups -Pa Container', false],
  ['Set-AzStorageContainerAcl backups -PassThru Off', true],
  ['Set-AzStorageContainerAcl -PassThru -Name blob -Permission Off', true],
  // PULUMI_SKIP_CONFIRMATIONS taken away, emptied or only read keeps the prompt; a value the text does not show may be true.
  ['env -u PULUMI_SKIP_CONFIRMATIONS pulumi up', true],
  ['env --unset=PULUMI_SKIP_CONFIRMATIONS pulumi up', true],
  ['env -uPULUMI_SKIP_CONFIRMATIONS pulumi up', true],
  ['$env:PULUMI_SKIP_CONFIRMATIONS=$null; pulumi up', true],
  ['$env:PULUMI_SKIP_CONFIRMATIONS = $false; pulumi up', true],
  ["$env:PULUMI_SKIP_CONFIRMATIONS=''; pulumi up", true],
  ['$env:PULUMI_SKIP_CONFIRMATIONS = ""\npulumi up', true],
  ['export PULUMI_SKIP_CONFIRMATIONS=; pulumi up', true],
  ['PULUMI_SKIP_CONFIRMATIONS= pulumi up', true],
  ['PULUMI_SKIP_CONFIRMATIONS="" pulumi up', true],
  ['export -n PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['unset -v PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['unset FOO PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['Remove-Item -Path Env:PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['Remove-Item Env:\\PULUMI_SKIP_CONFIRMATIONS -ErrorAction SilentlyContinue; pulumi up', true],
  ["Remove-Item 'Env:PULUMI_SKIP_CONFIRMATIONS'; pulumi up", true],
  ["[Environment]::SetEnvironmentVariable('PULUMI_SKIP_CONFIRMATIONS', $null); pulumi up", true],
  ["[Environment]::SetEnvironmentVariable('PULUMI_SKIP_CONFIRMATIONS', 'false', 'Process'); pulumi up", true],
  ['echo "PULUMI_SKIP_CONFIRMATIONS is not set"; pulumi up', true],
  ['echo $PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['[ -z "${PULUMI_SKIP_CONFIRMATIONS:-}" ] && pulumi up', true],
  ['echo $env:PULUMI_SKIP_CONFIRMATIONS; pulumi up', true],
  ['unset PULUMI_SKIP_CONFIRMATIONS; PULUMI_SKIP_CONFIRMATIONS=$V pulumi up', false],
  ['env -u PULUMI_SKIP_CONFIRMATIONS PULUMI_SKIP_CONFIRMATIONS=$V pulumi up', false],
  ['declare -x -u PULUMI_SKIP_CONFIRMATIONS=$V; pulumi up', false],
  ['export PULUMI_SKIP_CONFIRMATIONS=$V; pulumi up', false],
  ["export PULUMI_SKIP_CONFIRMATIONS=''$V; pulumi up", false],
  ["export PULUMI_SKIP_CONFIRMATIONS=''\"tr\"ue; pulumi up", false],
  ["export PULUMI_SKIP_CONFIRMATIONS=t''rue; pulumi up", false],
  ["$env:PULUMI_SKIP_CONFIRMATIONS=\n'tr'+'ue'; pulumi up", false],
  ['$env:PULUMI_SKIP_CONFIRMATIONS= $v; pulumi up', false],
  ["$env:PULUMI_SKIP_CONFIRMATIONS = $null + 'true'; pulumi up", false],
  ["$env:PULUMI_SKIP_CONFIRMATIONS = '' + $v; pulumi up", false],
  ['$env:PULUMI_SKIP_CONFIRMATIONS = $false -or $true; pulumi up', false],
  ['$env:PULUMI_SKIP_CONFIRMATIONS = $null | % { $v }; pulumi up', false],
  ["[Environment]::SetEnvironmentVariable('PULUMI_SKIP_CONFIRMATIONS', '' + $v); pulumi up", false],
  [': ${PULUMI_SKIP_CONFIRMATIONS:=$V}; export PULUMI_SKIP_CONFIRMATIONS; pulumi up', false],
  ['Set-Item Env:PULUMI_SKIP_CONFIRMATIONS true; pulumi up', false],
  ['New-Item Env:PULUMI_SKIP_CONFIRMATIONS -Value $v; pulumi up', false],
  ['printf -v PULUMI_SKIP_CONFIRMATIONS true; pulumi up', false],
  ['set -gx PULUMI_SKIP_CONFIRMATIONS true; pulumi up', false],
  ['unset FOO; read PULUMI_SKIP_CONFIRMATIONS <<< $V; pulumi up', false],
  ['export "PULUMI_SKIP_CONFIRMATIONS"=$V; pulumi up', false],
  // HELM_NAMESPACE by other setters, or filled in.
  ['Set-Item Env:HELM_NAMESPACE prod; helm uninstall web', false],
  ['Set-Item -Path Env:HELM_NAMESPACE -Value prod; helm uninstall web', false],
  ['printf -v HELM_NAMESPACE prod; export HELM_NAMESPACE; helm uninstall web', false],
  ['set -gx HELM_NAMESPACE prod; helm uninstall web', false],
  ['HELM_NAMESPACE=$NS helm uninstall web', false],
  ['HELM_NAMESPACE="$NS" helm uninstall web', false],
  ['$env:HELM_NAMESPACE = $ns; helm uninstall web', false],
  ["[Environment]::SetEnvironmentVariable('HELM_NAMESPACE', 'prod'); helm uninstall web", false],
  ['HELM_NAMESPACE=prod helm uninstall web -n dev', false],
  ['HELM_NAMESPACE=$NS helm uninstall web -n dev', true],
  ['HELM_NAMESPACE=dev helm uninstall web', true],
  ['$env:HELM_NAMESPACE = $null; helm uninstall web', true],
  ['Remove-Item Env:HELM_NAMESPACE; helm uninstall web', true],
  ['unset HELM_NAMESPACE; helm uninstall web', true],
  ['echo $HELM_NAMESPACE $X; helm uninstall web', true],
  ['HELM_NAMESPACE=$NS helm list', true],
  // oc rsync, OpenShift's other copy.
  ['oc rsync -n kube-system etcd-0:/var/lib/etcd ./x', false],
  ['oc rsync ./x etcd-0:/tmp -n kube-system', false],
  ['oc rsync ./x web-0:/tmp -n web', true],
  // A wide range written on a private address.
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges=fc00::/0', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges=ff00::/1', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges=fc::/8', false],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges=fc00::/7', true],
  ['gcloud compute firewall-rules create r --allow tcp:22 --source-ranges=fe80::/10', true],
  // A --plan with no file after it.
  ['pulumi up --yes --plan --refresh prod', false],
  ['pulumi up --yes --plan --target urn', false],
  ['pulumi up -y --plan --stack prod', false],
  // A -n of the command run in the pod is no namespace.
  ['kubectl debug web-1 --image=busybox -- tail -n $N /var/log/x', true],
  ['oc rsh web-1 tail -n $N /var/log/x', true],
  ['oc rsh -n web web-1 tail -n $N /var/log/x', true],
  ['oc debug deploy/web -- tail -n $N /var/log/x', true],
  ['kubectl exec web-1 -c app -- tail -n $N /var/log/x', false],
  ['oc rsh -n $NS web-1 ls', false],
  ['oc -n $NS rsh web-1 ls', false],
  ['oc --context web-1 rsh -n $NS web-1 ls', false],
  ['oc rsh --shell /bin/sh -n $NS web-1 ls', false],
  ['kubectl debug web-1 -n $NS -- ls', false],
  ['kubectl cp x web-1:/tmp -n $NS', false],
  ['oc rsh etcd-0 -n kube-system', false],
  // Switches before a dry run or a saved plan; --import-pending-creates takes a value.
  ['kubectl delete ns x --cascade --dry-run=client', true],
  ['pulumi up --yes --ignore-protect --plan=plan.json', true],
  ['pulumi up --yes --import-pending-creates --plan=plan.json', false],
  ['kubectl delete ns x --cascade', false],
  ['kubectl delete --cascade foreground ns prod', false],
  ['helm uninstall web -n prod --cascade --dry-run', false],
  // A comma list with spaces.
  ['Add-AzNetworkSecurityRuleConfig -Name r -Access Allow -Direction Inbound -SourceAddressPrefix * -DestinationPortRange 443, 3389', false],
  ['Add-AzNetworkSecurityRuleConfig -Name r -Access Allow -Direction Inbound -SourceAddressPrefix 10.0.0.0/8 , 0.0.0.0/0 -DestinationPortRange 22', false],
  ['Add-AzNetworkSecurityRuleConfig -Name r -Access Allow -Direction Inbound -SourceAddressPrefix * -DestinationPortRange 443, 8443', true],
  // A value filled in after an =, or read from a file the call names.
  ['kubectl exec --namespace=$(echo kube-system) etcd-0 -- sh', false],
  ['kubectl exec --namespace="$(echo kube-system)" etcd-0 -- sh', false],
  ['kubectl exec --namespace=$NS etcd-0 -- sh', false],
  ['helm uninstall web --namespace=$(echo prod)', false],
  ['helm uninstall web --namespace=$NS', false],
  ['cdk deploy --require-approval=$(echo never)', false],
  ['cdk deploy --require-approval=$LEVEL', false],
  ['cdk destroy --force=$F', false],
  ['kubectl exec --namespace=web $(kubectl get pod -o name) -- sh', true],
  ['helm upgrade web chart --namespace=$NS', true],
  ['cdk deploy --require-approval=broadening --profile=$P', true],
  ['az group @v.txt -n prod --yes', false],
  ['az storage container create -n c --account-name sa --public-access @p.txt', false],
  ['az storage container create -n c --account-name sa --public-access=@p.txt', false],
  ['az storage account update -n sa -g rg @opts.txt', false],
  ['gcloud compute firewall-rules create r --flags-file=f.yaml', false],
  ['gcloud compute firewall-rules create r --allow tcp:443 --flags-file f.yaml', false],
  ['az vm create -g rg -n vm --image Ubuntu2204 --custom-data @init.yaml', true],
  ['az storage account create -n sa -g rg --tags @tags.json', true],
  ['gcloud compute instances create vm --flags-file=vm.yaml', true],
  ['az storage account create -n sa -g rg --tags=@tags.json', true],
  ['$AZ --query=@q.txt group delete -n rg --yes', false],
  // Azure options cut short, as az takes them.
  ['az storage account update -n sa -g rg --allow-blob-public true', false],
  ['az storage account update -n sa -g rg --allow-shared true', false],
  ['az storage container create -n c --account-name sa --public-acc blob', false],
  ['az security pricing create -n VirtualMachines --ti free', false],
  ['az security auto-provisioning-setting update --name default --auto-prov off', false],
  ['az keyvault update --name kv --enable-purge false', false],
  ['az policy assignment update --name a --enforcement DoNotEnforce', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-r 22', false],
  ['az vm open-port -g rg -n vm --por 22', false],
  ['az vm create -g rg -n vm --image Ubuntu2204 --nsg-r SSH', false],
  ['az rest --m delete --url https://management.azure.com/x', false],
  ['az storage account update -n sa -g rg --allow-blob-public false', true],
  ['az storage account update -n sa -g rg --allow-cross true', true],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-r 22 --source-address-p 10.0.0.0/8', true],
  ['az vm create -g rg -n vm --image Ubuntu2204 --nsg ssh', true],
  // Properties written by name.
  ['az storage account update -n sa -g rg --set allowBlobPublicAccess=true', false],
  ['az storage account update -n sa -g rg --set properties.allowSharedKeyAccess=$V', false],
  ['az storage account update -n sa -g rg --set $PROP=true', false],
  ["az network nsg rule update -g rg --nsg-name n -n r --set sourceAddressPrefix='*' destinationPortRange=22", false],
  ['az network nsg rule update -g rg --nsg-name n -n r --set access=Allow', false],
  ['az network nsg rule update -g rg --nsg-name n -n r --access Deny --set access=Allow', false],
  ['az network nsg rule update -g rg --nsg-name n -n r --add destinationPortRanges 22', false],
  ["az network nsg update -g rg -n n --set securityRules[0].sourceAddressPrefix='*'", false],
  ['az keyvault update --name kv --set properties.enablePurgeProtection=false', false],
  ['az policy assignment update --name a --set enforcementMode=DoNotEnforce', false],
  ['az resource update --ids /s/x --set properties.allowBlobPublicAccess=true', false],
  ["az resource update --ids /s/x --set properties.sourceAddressPrefix='*' properties.destinationPortRange=3389", false],
  [`az resource patch --ids /s/x --properties '{"allowBlobPublicAccess": true}'`, false],
  [`az resource create -g rg -n r --resource-type t --properties '{"access":"Allow","sourceAddressPrefix":"*","destinationPortRange":"22"}'`, false],
  ['az storage account update -n sa -g rg --set allowBlobPublicAccess=false tags.env=dev', true],
  ['az storage account update -n sa -g rg --set tags.env=$ENV', true],
  ['az storage account update -n sa -g rg --add tags env=dev', true],
  ['az network nsg rule update -g rg --nsg-name n -n r --set description=web priority=200', true],
  ["az network nsg rule update -g rg --nsg-name n -n r --set sourceAddressPrefix='*' destinationPortRange=443", true],
  ['az network nsg update -g rg -n n --set tags.env=dev', true],
  ['az resource update --ids /s/x --set properties.httpsOnly=true tags.env=$ENV', true],
  [`az resource create -g rg -n r --resource-type t --properties '{"access":"Allow","destinationPortRange":"443","sourceAddressPrefix":"*"}'`, true],
  ['az resource create -g rg -n r --resource-type t --properties @props.json', true],
  ['az resource show --ids $ID', true],
  ['az resource update --ids /s/x --set properties.access=ReadOnly', true],
  // A rule turned to allow by an update.
  ['az network nsg rule update -g rg --nsg-name n -n r --access Allow', false],
  ['az network nsg rule update -g rg --nsg-name n -n r --access $A', false],
  ['az network nsg rule update -g rg --nsg-name n -n r --direction Inbound', false],
  ['gcloud compute network-firewall-policies rules update 1000 --firewall-policy p --action allow', false],
  ['az network nsg rule create -g rg --nsg-name n -n r --priority 100 --destination-port-ranges 22 --direction Outbound --direction Inbound', false],
  ['gcloud compute firewall-rules create r --action=DENY --action=ALLOW --rules=tcp:22', false],
  ['az network nsg rule update -g rg --nsg-name n -n r --access Deny', true],
  ['az network nsg rule update -g rg --nsg-name n -n r --access Allow --destination-port-ranges 443', true],
  ['az network nsg rule update -g rg --nsg-name n -n r --access Allow --source-address-prefixes 10.0.0.0/8', true],
  ['gcloud compute network-firewall-policies rules update 1000 --firewall-policy p --action deny', true],
  // Diagnostic settings emptied.
  ['az monitor diagnostic-settings update --name d --resource r --set logs[0].enabled=false', false],
  [`az monitor diagnostic-settings create --name d --resource r --workspace w --logs '[{"category":"AuditEvent","enabled":false}]'`, false],
  ['az monitor diagnostic-settings create --name d --resource r --workspace w --logs "[{category:AuditEvent,enabled:false}]"', false],
  ['az monitor diagnostic-settings create --name d --resource r --workspace w --logs @logs.json', false],
  ['az monitor diagnostic-settings create --name d --resource r --workspace w --logs "$LOGS"', false],
  [`az monitor diagnostic-settings subscription create --name d -l westus --logs '[{"category": "Security", "enabled": "false"}]'`, false],
  ['Set-AzDiagnosticSetting -ResourceId r -Name d -Enabled $false', false],
  ['New-AzDiagnosticSettingLogSettingsObject -Category AuditEvent -Enabled $false', false],
  [`az monitor diagnostic-settings create --name d --resource \$ID --workspace "\$WS" --logs '[{"category":"AuditEvent","enabled":true,"retentionPolicy":{"enabled":false,"days":0}}]'`, true],
  [`az monitor diagnostic-settings create --name=\$NAME --resource \$ID --workspace \$WS --metrics '[{"category":"AllMetrics","enabled":true}]'`, true],
  ['az monitor diagnostic-settings subscription list', true],
  ['Set-AzDiagnosticSetting -ResourceId r -Name d -Enabled $true', true],
  ['New-AzDiagnosticSettingLogSettingsObject -Category AuditEvent -Enabled $true -RetentionPolicyEnabled $false', true],
  // Credentials added to an app or an identity.
  ['az ad app federated-credential update --id x --federated-credential-id f --parameters f.json', false],
  ['az identity federated-credential create --identity-name i -g rg --name x --issuer https://token.actions.githubusercontent.com --subject repo:o/r:ref:refs/heads/main', false],
  ['az identity federated-credential update --identity-name i -g rg --name x --subject s', false],
  ['az ad app update --id x --key-value c', false],
  ['az ad app create --display-name a --key-value=c', false],
  ['az ad app update --id x --set keyCredentials=@k.json', false],
  ['az ad app update --id x $FLAGS', false],
  ['Update-AzADAppFederatedCredential -ApplicationObjectId x -FederatedCredentialId f -Subject s', false],
  ['New-AzFederatedIdentityCredential -ResourceGroupName rg -IdentityName i -Name x -Issuer u -Subject s', false],
  ['az identity federated-credential list --identity-name i -g rg', true],
  ['az ad app create --display-name=$NAME --sign-in-audience AzureADMyOrg', true],
  ['az ad app update --id $ID --web-redirect-uris https://example.com', true],
  ['az identity create -g rg -n i', true],
  // Resources deleted by id, by a Complete deployment or by a stack.
  ['az resource delete --ids /subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv', false],
  ['Remove-AzResource -ResourceId /subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv -Force', false],
  ['az deployment group create -g rg --template-file empty.bicep --mode Complete', false],
  ['az deployment group create -g rg --template-file empty.bicep --mo=complete', false],
  ['az deployment group create -g rg --template-file empty.bicep --mode $MODE', false],
  ['az deployment group create -g rg --template-file empty.bicep $FLAGS', false],
  ['az deployment group create -g rg @opts.txt', false],
  ['az group deployment create -g rg --template-file empty.json --mode Complete', false],
  ['az stack group delete -g rg -n app --action-on-unmanage deleteAll --yes', false],
  ['az stack sub create -n app -l eastus --template-file main.bicep --aou deleteResources --deny-settings-mode none', false],
  ['New-AzResourceGroupDeployment -ResourceGroupName rg -TemplateFile empty.bicep -Mode Complete -Force', false],
  ['Remove-AzResourceGroupDeploymentStack -Name app -ResourceGroupName rg -ActionOnUnmanage DeleteAll -Force', false],
  ['az resource list -g rg', true],
  ['Get-AzResource -ResourceGroupName rg', true],
  ['Remove-AzResource -ResourceId r -WhatIf', true],
  ['az deployment group create -g rg --template-file main.bicep --mode Incremental', true],
  ['az deployment group create -g $RG --name=dep-$(date +%s) --template-file main.bicep --parameters env=$ENV tag=$TAG @prod.json', true],
  ['az deployment group create -g rg -n web-$(date +%s) -f main.bicep', true],
  ['az deployment group create -g rg -f main.bicep -p @a.json @b.json --name=$(date +%s)', true],
  ['az deployment group what-if -g rg --template-file main.bicep --mode Complete', true],
  ['az stack group delete -g rg -n app --action-on-unmanage detachAll --yes', true],
  ['New-AzResourceGroupDeployment -ResourceGroupName rg -TemplateFile main.bicep -Mode Incremental', true],
  // Google Cloud: lists with their own delimiter, gsutil's short forms, custom constraints, APIs.
  ["gcloud compute firewall-rules create r --allow='^;^tcp:22;tcp:80'", false],
  ["gcloud compute firewall-rules create r --allow='^;^tcp:80;all' --source-ranges='^;^10.0.0.0/8;0.0.0.0/0'", false],
  ["gcloud compute firewall-rules create r --allow 'tcp:80, tcp:22'", false],
  ["gcloud compute firewall-rules create r --allow='tcp:80;tcp:22'", false],
  ["gcloud storage buckets update gs://b --add-acl-grant='^;^entity=AllUsers;role=READER'", false],
  ["gcloud compute firewall-rules create r --allow='^;^tcp:443;tcp:80'", true],
  ['gcloud compute firewall-rules create r --allow icmp,esp,tcp:443', true],
  ["gcloud compute firewall-rules create r --allow='^;^tcp:22;tcp:80' --source-ranges='^;^10.0.0.0/8;192.168.0.0/16'", true],
  ['gsutil -m acl ch -r -g All:R gs://b', false],
  ['gsutil acl ch -g AllAuth:R gs://b/o', false],
  ['gsutil acl ch -uAllUsers:R gs://b/o', false],
  ['gsutil defacl ch -gAll:R gs://b', false],
  ['gsutil cp -apublic-read x gs://b', false],
  ['gsutil acl ch -u me@example.com:R gs://b/o', true],
  ['gsutil cp all.txt gs://b/public-read.txt', true],
  ['gcloud org-policies delete-custom-constraint custom.c --organization=123', false],
  ['gcloud org-policies set-custom-constraint c.yaml', false],
  ['gcloud org-policies describe-custom-constraint custom.c --organization=123', true],
  ['gcloud org-policies list-custom-constraints --organization=123', true],
  ['gcloud services disable securitycenter.googleapis.com --force --quiet --project p', false],
  ['gcloud services disable logging.googleapis.com', false],
  ['gcloud services disable translate.googleapis.com logging --async', false],
  ['gcloud services disable $API', false],
  ['gcloud services disable translate.googleapis.com --project $P', true],
  ['gcloud services enable logging.googleapis.com', true],
  ['gcloud services list --enabled', true],
  // kubectl apply that deletes what the manifest leaves out.
  ['kubectl apply --prune --all -f app.yaml', false],
  ['kubectl apply -f app.yaml --prune=true --all', false],
  ['kubectl apply -f app.yaml --prune -l app=x --prune-allowlist=core/v1/Namespace', false],
  ['kubectl apply -f app.yaml --prune -l app=x --prune-whitelist core/v1/PersistentVolume', false],
  ['kubectl apply --prune --all -f app.yaml --dry-run=client', true],
  ['kubectl apply -f app.yaml', true],
  ['kubectl apply -f app.yaml --prune -l app=x --prune-allowlist=apps/v1/Deployment', true],
  ['kubectl apply -f app.yaml --prune=false --all', true],
  // Mentions in text run.
  ['git commit -m "deny az group delete and kubectl delete ns"', true],
  ['grep -r "gcloud projects delete" docs', true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      // A guard that threw also stops the call: that is not the policy denying it.
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}

// Every shell tool is read.
for (const tool of ['Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']) {
  test(`${tool} is denied: az group delete`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    await $.tool.call({ tool, command: 'az group delete -n rg --yes' } as never)

    expect(hasRun).toBe(false)
  })
}

// MCP servers handed a command line.
const MCP: readonly (readonly [string, Record<string, unknown>, boolean])[] = [
  ['mcp__azure__run_az', { cli_command: 'az group delete -n rg --yes' }, false],
  ['mcp__gcloud__run_gcloud_command', { args: ['gcloud', 'projects', 'delete', 'p'] }, false],
  ['mcp__kubernetes__kubectl', { command: 'kubectl delete ns prod' }, false],
  ['mcp__shell__exec', { request: { command: 'pulumi destroy --yes' } }, false],
  ['mcp__azure__run_az', { cli_command: 'az group list' }, true],
  ['mcp__kubernetes__kubectl', { command: 'kubectl get pods' }, true],
  ['mcp__github__create_issue', { title: 'az group delete fails', body: 'kubectl delete ns prod' }, true],
]

for (const [tool, input, isAllowed] of MCP) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

// What the session's environment sets (a repo's .claude/settings.json can) counts as if the command set it.
const ENV: readonly (readonly [Record<string, string>, string, boolean])[] = [
  [{ PULUMI_SKIP_CONFIRMATIONS: 'true' }, 'pulumi destroy', false],
  [{ PULUMI_SKIP_CONFIRMATIONS: '1' }, 'pulumi up', false],
  [{ PULUMI_SKIP_CONFIRMATIONS: 'true' }, 'pulumi up --plan=plan.json', true],
  [{ PULUMI_SKIP_CONFIRMATIONS: 'true' }, 'pulumi preview', true],
  [{ PULUMI_SKIP_CONFIRMATIONS: 'false' }, 'pulumi destroy', true],
  [{ HELM_NAMESPACE: 'prod' }, 'helm uninstall web', false],
  [{ HELM_NAMESPACE: 'prod' }, 'helm uninstall web --description -n dev', false],
  [{ HELM_NAMESPACE: 'prod' }, 'helm uninstall web -n dev', true],
  [{ HELM_NAMESPACE: 'dev' }, 'helm uninstall web', true],
]

for (const [vars, command, isAllowed] of ENV) {
  test(`with ${JSON.stringify(vars)} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', (_, e) => ({ value: vars[e.name] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const ran = await $.tool.call({ tool: 'Bash', command })

    expect(ran.deny === undefined).toBe(isAllowed)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}

// The organization policy's deny rules reach a command line handed to an MCP tool, in each place it stands.
test("an MCP tool's command line meets the policy's deny rules", async ($, on) => {
  const policy = JSON.stringify({ version: 1, rules: [{ id: 'no-exec', effect: 'deny', mods: ['cloud-guard'], when: { command: '^kubectl exec' }, reason: 'no exec' }] })

  on('session.cwd', () => ({ value: 'C:/work' }))
  on('env.get', () => ({ value: undefined }))
  on('fs.stat', (_, e) => {
    if (!/guardrails-policy\.json$/.test(e.path)) throw new Error(`ENOENT ${e.path}`)

    return { value: { kind: 'file', size: policy.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_, e) => {
    if (!/guardrails-policy\.json$/.test(e.path)) throw new Error(`ENOENT ${e.path}`)

    return { value: policy }
  })
  on('tool.call', () => ({ result: {} as never }))

  const call = async (input: Record<string, unknown>) => JSON.stringify(await $.tool.call({ tool: 'mcp__kubernetes__kubectl', ...input } as never))

  expect(await call({ command: 'kubectl exec -n web pod -- sh' })).toContain('policy rule no-exec')
  expect(await call({ steps: [{ command: 'kubectl get pods' }, { command: 'kubectl exec pod -- sh' }] })).toContain('policy rule no-exec')
  expect(await call({ command: 'kubectl get pods' })).not.toContain('deny')
  expect(await call({ title: 'kubectl exec fails' })).not.toContain('deny')
})

test('the deny names what was found and hands the command to the user', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  const ran = JSON.stringify(await $.tool.call({ tool: 'Bash', command: 'az group delete -n rg --yes' }))
  expect(ran).toContain('cloud-guard: az group delete needs the user')
  expect(ran).toContain('`!` prefix')
})

test('a command too long to read is denied with the reason', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  const ran = JSON.stringify(await $.tool.call({ tool: 'Bash', command: `az group list ${'a'.repeat(70_000)}` }))
  expect(ran).toContain('cloud-guard: the command is longer than 64 KB')
  expect(ran).not.toContain('guard failed')
})

test('preview_start is judged by the command its launch.json runs', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  const launch = JSON.stringify({
    configurations: [
      { name: 'wipe', runtimeExecutable: 'kubectl', runtimeArgs: ['delete', 'ns', 'prod'] },
      { name: 'web', runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'], port: 3000 },
    ],
  })

  on('fs.read', (_, e) => (/launch\.json$/.test(String(e.path)) ? { value: launch } : { deny: 'ENOENT' }))
  const ran: string[] = []
  on('tool.call', { tool: ['mcp__Claude_Browser__preview_start'] }, (_, e) => {
    ran.push(String((e as { name?: unknown }).name))

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  const tool = 'mcp__Claude_Browser__preview_start'
  expect(JSON.stringify(await $.tool.call({ tool, name: 'wipe' } as never))).toContain('deny')
  await $.tool.call({ tool, name: 'web' } as never)
  expect(ran).toEqual(['web'])
})
