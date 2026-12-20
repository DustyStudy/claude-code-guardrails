import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { settle } from './policy'
import { DYNAMIC, commandOf, invocations, launchCommandOf, namedByShell, unreadable } from './shell'

// The browser pane's preview_start, here and from a cloud session linked to this machine.
const PREVIEW = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
const ASK_USER = "needs the user's explicit confirmation. Give them the exact command to run themselves with the `!` prefix."
const r = String.raw

// A program by name, with a folder before it and a Windows extension after it (az.cmd, gcloud.cmd, kubectl.exe).
const bin = (names: string) => new RegExp(r`^(.*[\\/])?(${names})(\.exe|\.cmd|\.bat|\.ps1)?$`, 'i')

// A word the shell fills in: the parser's DYNAMIC, a NUL where a substitution stood, a variable ($X, ${X}, $(x), `x`) or cmd's %X%.
// A filled-in word may be any word, or several: it is read as the one that denies.
const isFilled = (word: string) => word === DYNAMIC || /[\0$`]|%\w+%|![\w]+!/.test(word)
const isOption = (word: string) => word.startsWith('-') && !isFilled(word)

// Every value given an option the pattern names: --name v, --name=v, and -nv for a one-letter one. With `list`, every word up to
// the next option (az's --source-address-prefixes 10.0.0.0/8 '*').
const valuesOf = (args: readonly string[], names: RegExp, list = false): string[] =>
  args.flatMap((word, i) => {
    if (!isOption(word)) {
      return []
    }

    const eq = word.indexOf('=')

    if (eq > 0) {
      return names.test(word.slice(0, eq)) ? [word.slice(eq + 1)] : []
    }

    const glued = /^-([a-zA-Z])(.+)$/.exec(word)

    if (glued !== null && names.test(`-${glued[1]}`)) {
      return [(glued[2] ?? '').replace(/^=/, '')]
    }

    if (!names.test(word)) {
      return []
    }

    const rest = args.slice(i + 1)
    const end = rest.findIndex(isOption)
    const taken = rest.slice(0, end < 0 ? rest.length : end)

    return list ? taken : taken.slice(0, 1)
  })

// An option's value is one the pattern matches, or one the shell fills in.
const valueIs = (args: readonly string[], names: RegExp, value: RegExp, list = false) =>
  valuesOf(args, names, list).some(one => isFilled(one) || value.test(one))

const ON = /^(true|yes|y|1|on|enabled?)$/i
const OFF = /^(false|no|n|0|off|disabled?)$/i
// A switch set on: bare (--yes), given a value that is not false (--yes=true, --allow-blob-public-access true), or one filled in.
const isOn = (args: readonly string[], names: RegExp) =>
  args.some((word, i) => {
    if (!isOption(word)) {
      return false
    }

    const eq = word.indexOf('=')

    if (!names.test(eq > 0 ? word.slice(0, eq) : word)) {
      return false
    }

    const value = eq > 0 ? word.slice(eq + 1) : args[i + 1]

    // A next word that is no boolean is the call's own (pulumi up --yes stack), so the switch stands bare.
    if (value === undefined || (eq < 0 && !ON.test(value) && !OFF.test(value) && !isFilled(value))) {
      return true
    }

    return isFilled(value) || !OFF.test(value)
  })

// The words that are not options, the values of the `valued` options left out: a tool's command path comes first.
// shortcut: an option not in `valued` is read as a switch, so a value it takes before the path (kubectl --unknown x delete ns y)
// stands first and the path is not found; add the option to the tool's list when one is seen.
const positional = (args: readonly string[], valued: RegExp): string[] => {
  const out: string[] = []

  for (let i = 0; i < args.length; i++) {
    const word = args[i] ?? ''

    if (word === '--') {
      out.push(...args.slice(i + 1))
      break
    }

    if (!isOption(word)) {
      out.push(word)
    } else if (!word.includes('=') && valued.test(word)) {
      i++
    }
  }

  return out
}

// A filled-in word that is no option's value ($FLAGS, not --name $NAME) may be any options at all.
const hasLooseFilled = (args: readonly string[]) =>
  args.some((word, i) => isFilled(word) && !(i > 0 && isOption(args[i - 1] ?? '') && !(args[i - 1] ?? '').includes('=')))

type Rule = {
  id: string
  // The command path, one pattern a word from the first the tool reads (az role assignment create). With `anywhere`, the one
  // pattern may stand at any of the first five words, before a read verb (gcloud storage buckets add-iam-policy-binding).
  path: readonly RegExp[]
  anywhere?: boolean
  what: string
  // Denies only when this holds of the call's words, the whole command, or its command path (lead words gone); without it the path alone denies.
  when?: (args: readonly string[], command: string, path: readonly string[]) => boolean
  // A filled-in word that is no option's value may carry the option `when` looks for (az storage account update -n x $FLAGS).
  loose?: boolean
}

// `dryRun`: the call only prints what it would do (kubectl --dry-run=client), so a literal match runs.
type Tool = { name: string; binary: RegExp; valued: RegExp; lead?: RegExp; dryRun?: (args: readonly string[]) => boolean; rules: readonly Rule[] }

// --dry-run, --dry-run=client|server|true, or --dry-run client; a filled-in value is not taken for one.
const isDryRun = (args: readonly string[]) =>
  args.some((one, i) => /^--dry-run(=(client|server|true))?$/i.test(one) && (one.includes('=') || !/^(none|false)$/i.test(args[i + 1] ?? '') || isFilled(args[i + 1] ?? '')))

const words = (...each: string[]) => each.map(one => new RegExp(`^(${one})$`, 'i'))

// --- Azure CLI ---------------------------------------------------------------------------------------------------------------

const OPEN_SOURCE = /^(\*|0\.0\.0\.0(\/0)?|::\/0|internet|any)$/i
// A port list or range that takes in 22 or 3389: 22, 3389, *, 0-65535, 20-25.
const coversManagement = (ports: string) =>
  ports === '' ||
  ports.split(/[,\s]+/).filter(Boolean).some(one => {
    if (one === '*' || /^any$/i.test(one)) {
      return true
    }

    const [low = NaN, high = low] = one.split('-').map(Number)

    return [22, 3389].some(port => low <= port && port <= high)
  })

// An NSG rule that lets the internet reach 22 or 3389. A new rule's source is * and its port 80 unless given; an update
// changes only what it names, so an open source or a management port with the other unnamed is read as open.
const nsgOpen = (isCreate: boolean) => (args: readonly string[]) => {
  if (valuesOf(args, /^--access$/).some(one => /^deny$/i.test(one)) || valuesOf(args, /^--direction$/).some(one => /^outbound$/i.test(one))) {
    return false
  }

  const sources = valuesOf(args, /^--source-address-prefix(es)?$/, true)
  const ports = valuesOf(args, /^--destination-port-ranges?$/, true)
  const isOpen = sources.length > 0 ? sources.some(one => isFilled(one) || OPEN_SOURCE.test(one)) : isCreate ? true : undefined
  const isManagement = ports.length > 0 ? ports.some(one => isFilled(one) || coversManagement(one)) : isCreate ? false : undefined

  return isOpen !== false && isManagement !== false && (isOpen !== undefined || isManagement !== undefined)
}

const AZ: Tool = {
  name: 'az',
  binary: bin('az'),
  valued: /^(--subscription|-o|--output|--query)$/,
  rules: [
    // Logging and detection turned off: diagnostic settings (the activity log's export is the subscription's), log profiles, the
    // Log Analytics workspace itself, Defender for Cloud's plans, auto-provisioning, workspace, contacts and settings.
    { id: 'az-logging', path: words('monitor', 'diagnostic-settings', 'delete'), what: 'az monitor diagnostic-settings delete' },
    { id: 'az-logging', path: words('monitor', 'diagnostic-settings', 'subscription', 'delete'), what: 'az monitor diagnostic-settings subscription delete' },
    { id: 'az-logging', path: words('monitor', 'log-profiles', 'delete'), what: 'az monitor log-profiles delete' },
    { id: 'az-logging', path: words('monitor', 'log-analytics', 'workspace', 'delete'), what: 'az monitor log-analytics workspace delete' },
    {
      id: 'az-defender',
      path: words('security', 'pricing', 'create|update'),
      what: 'a Defender for Cloud plan set to Free',
      when: args => valueIs(args, /^--tier$/, /^free$/i),
      loose: true,
    },
    {
      id: 'az-defender',
      path: words('security', 'auto-provisioning-setting', 'update'),
      what: 'Defender for Cloud auto-provisioning turned off',
      when: args => valueIs(args, /^--auto-provision$/, OFF),
      loose: true,
    },
    {
      id: 'az-defender',
      path: words('security', 'setting', 'update'),
      what: 'a Defender for Cloud setting turned off',
      when: args => valueIs(args, /^--enabled$/, OFF),
      loose: true,
    },
    { id: 'az-defender', path: words('security', 'workspace-setting|contact', 'delete'), what: 'a Defender for Cloud workspace or contact deleted' },
    // Access: role assignments and definitions, Entra app and service principal credentials, admin consent.
    { id: 'az-access', path: words('role', 'assignment|definition', 'create|delete|update'), what: 'an Azure role assignment or definition change' },
    { id: 'az-access', path: words('ad', 'app|sp', 'credential', 'reset'), what: 'az ad credential reset' },
    { id: 'az-access', path: words('ad', 'sp', 'create-for-rbac'), what: 'az ad sp create-for-rbac' },
    { id: 'az-access', path: words('ad', 'app', 'federated-credential', 'create'), what: 'az ad app federated-credential create' },
    { id: 'az-access', path: words('ad', 'app', 'permission', 'admin-consent'), what: 'az ad app permission admin-consent' },
    // Key Vault: a vault or key deleted, anything purged, soft delete or purge protection turned off.
    { id: 'az-keyvault', path: words('keyvault', 'delete|purge'), what: 'a key vault deleted or purged' },
    { id: 'az-keyvault', path: words('keyvault', 'key|secret|certificate', 'purge'), what: 'a key vault item purged' },
    { id: 'az-keyvault', path: words('keyvault', 'key', 'delete'), what: 'az keyvault key delete' },
    {
      id: 'az-keyvault',
      path: words('keyvault', 'create|update'),
      what: 'key vault purge protection or soft delete turned off',
      when: args => valueIs(args, /^--enable-(purge-protection|soft-delete)$/, OFF),
      loose: true,
    },
    // Storage opened: anonymous blob access, shared keys, a public container.
    {
      id: 'az-storage',
      path: words('storage', 'account', 'create|update'),
      what: 'storage public blob access or shared key access turned on',
      when: args => isOn(args, /^--allow-(blob-public|shared-key)-access$/),
      loose: true,
    },
    {
      id: 'az-storage',
      path: words('storage', 'container|container-rm', 'create|update|set-permission'),
      what: 'a storage container opened to the public',
      when: args => valueIs(args, /^--public-access$/, /^(blob|container)$/i),
      loose: true,
    },
    // Whole scopes deleted, and policy taken off.
    { id: 'az-delete', path: words('group', 'delete'), what: 'az group delete' },
    { id: 'az-delete', path: words('account', 'management-group', 'delete'), what: 'az account management-group delete' },
    { id: 'az-delete', path: words('account', 'subscription', 'cancel'), what: 'az account subscription cancel' },
    { id: 'az-policy', path: words('policy', 'assignment', 'delete'), what: 'az policy assignment delete' },
    { id: 'az-policy', path: words('policy', 'exemption', 'create'), what: 'az policy exemption create' },
    // An NSG rule that opens SSH or RDP to the internet.
    { id: 'az-nsg', path: words('network', 'nsg', 'rule', 'create'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(true), loose: true },
    { id: 'az-nsg', path: words('network', 'nsg', 'rule', 'update'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(false), loose: true },
  ],
}

// --- Google Cloud ------------------------------------------------------------------------------------------------------------

// A firewall rule that lets 0.0.0.0/0 reach 22 or 3389. A new rule with no source ranges, tags or service accounts takes
// 0.0.0.0/0; an update changes only what it names, as for an NSG.
const PROTOCOL_PORTS = /^(all|tcp|udp|sctp|6|17|132)(:(.*))?$/i
const firewallOpen = (isCreate: boolean) => (args: readonly string[]) => {
  if (valuesOf(args, /^--direction$/).some(one => /^(egress|out)$/i.test(one)) || valuesOf(args, /^--action$/).some(one => /^deny$/i.test(one))) {
    return false
  }

  const sources = valuesOf(args, /^--source-ranges$/).flatMap(one => one.split(','))
  const rules = valuesOf(args, /^--(allow|rules)$/).flatMap(one => one.split(','))
  const hasOtherSource = valuesOf(args, /^--source-(tags|service-accounts)$/).length > 0
  const isOpen = sources.length > 0 ? sources.some(one => isFilled(one) || OPEN_SOURCE.test(one)) : isCreate ? !hasOtherSource : undefined
  const isManagement =
    rules.length > 0 ? rules.some(one => isFilled(one) || coversManagement(PROTOCOL_PORTS.exec(one)?.[3] ?? (PROTOCOL_PORTS.test(one) ? '' : '-'))) : isCreate ? false : undefined

  return isOpen !== false && isManagement !== false && (isOpen !== undefined || isManagement !== undefined)
}

// allUsers and allAuthenticatedUsers as members (allUsers:objectViewer, -u AllUsers:R, --member=allUsers), a public canned ACL
// (-a public-read, --predefined-acl=publicRead), and public access prevention turned off.
const PUBLIC_GCS =
  /(^|[=:,])(allusers|allauthenticatedusers)(:|,|$)|(^|[=,])(public-?read(-?write)?|authenticated-?read)$|^--no-public-access-prevention$|^--public-access-prevention=(inherited|unspecified)$/i

const GCLOUD_VALUED =
  /^(--project|--account|--configuration|--format|--flatten|--verbosity|--impersonate-service-account|--billing-project|--trace-token|--access-token-file|--filter|--limit|--page-size|--sort-by|--region|--zone|--location)$/
const GCLOUD: Tool = {
  name: 'gcloud',
  binary: bin('gcloud'),
  valued: GCLOUD_VALUED,
  lead: /^(alpha|beta|preview)$/,
  rules: [
    // Any resource's IAM policy: projects, folders, organizations, service accounts, buckets, keys, services.
    {
      id: 'gcp-iam',
      path: words('(add|remove)-iam-policy-binding|set-iam-policy'),
      anywhere: true,
      what: 'a Google Cloud IAM policy change',
    },
    { id: 'gcp-iam', path: words('iam', 'service-accounts', 'keys', 'create|upload'), what: 'a service account key created' },
    { id: 'gcp-iam', path: words('iam', 'roles', 'create|update|delete|undelete'), what: 'a custom IAM role change' },
    {
      id: 'gcp-org-policy',
      path: words('org-policies', 'set-policy|reset|delete|enable-enforce|disable-enforce|allow|deny|set'),
      what: 'an organization policy change',
    },
    {
      id: 'gcp-org-policy',
      path: words('resource-manager', 'org-policies', 'set-policy|reset|delete|enable-enforce|disable-enforce|allow|deny|set'),
      what: 'an organization policy change',
    },
    // Logs routed away or dropped: sinks, buckets, exclusions, the default sink settings.
    { id: 'gcp-logging', path: words('logging', 'sinks|buckets', 'delete|update'), what: 'a logging sink or bucket changed or deleted' },
    { id: 'gcp-logging', path: words('logging', 'exclusions', 'create|update'), what: 'a logging exclusion' },
    { id: 'gcp-logging', path: words('logging', 'settings', 'update'), what: 'gcloud logging settings update' },
    { id: 'gcp-kms', path: words('kms', 'keys', 'versions', 'destroy'), what: 'gcloud kms keys versions destroy' },
    { id: 'gcp-storage', path: words('storage'), what: 'a Cloud Storage bucket or object opened to the public', when: args => args.some(one => PUBLIC_GCS.test(one)), loose: true },
    { id: 'gcp-delete', path: words('projects', 'delete'), what: 'gcloud projects delete' },
    { id: 'gcp-delete', path: words('resource-manager', 'folders', 'delete'), what: 'gcloud resource-manager folders delete' },
    {
      id: 'gcp-firewall',
      path: words('compute', 'firewall-rules', 'create'),
      what: 'a firewall rule opening 22 or 3389 to 0.0.0.0/0',
      when: firewallOpen(true),
      loose: true,
    },
    {
      id: 'gcp-firewall',
      path: words('compute', 'firewall-rules', 'update'),
      what: 'a firewall rule opening 22 or 3389 to 0.0.0.0/0',
      when: firewallOpen(false),
      loose: true,
    },
    // Security Command Center: notifications deleted, findings muted, a service or module disabled.
    {
      id: 'gcp-scc',
      path: words('scc'),
      what: 'Security Command Center turned off or muted',
      when: (args, _, path) =>
        path.some(one => /^(delete|disable|set-mute)$/i.test(one)) ||
        (path.some(one => /^mute-?configs$/i.test(one)) && path.some(one => /^(create|update)$/i.test(one))) ||
        args.some(one => /DISABLED|INACTIVE|MUTED/i.test(one)),
      loose: true,
    },
  ],
}

const GSUTIL: Tool = {
  name: 'gsutil',
  binary: bin('gsutil'),
  valued: /^(-o|-h|-u|-i)$/,
  rules: [
    { id: 'gcp-iam', path: words('iam', 'ch|set'), what: 'a bucket IAM policy change' },
    {
      id: 'gcp-storage',
      path: words('acl|defacl|cp|mv|rsync|rewrite|compose'),
      what: 'a Cloud Storage bucket or object opened to the public',
      when: args => args.some(one => PUBLIC_GCS.test(one)),
      loose: true,
    },
    { id: 'gcp-storage', path: words('pap', 'set'), what: 'public access prevention turned off', when: args => args.some(one => /^(unspecified|inherited)$/i.test(one)), loose: true },
  ],
}

// --- Kubernetes --------------------------------------------------------------------------------------------------------------

const KUBE_VALUED =
  /^(-n|--namespace|--context|--cluster|--kubeconfig|--user|-s|--server|--token|--as|--as-group|--as-uid|--request-timeout|--cache-dir|--certificate-authority|--client-certificate|--client-key|--tls-server-name|-v|--v|--log-file|--log-dir|--vmodule|--password|--username|--profile|--profile-output|-l|--selector|-o|--output|-f|--filename|-k|--kustomize|-c|--container|--field-selector|--template|-L|--label-columns|--clusterrole|--group|--serviceaccount|--grace-period|--timeout|--cascade)$/
// Kinds whose delete takes everything in them, or data with them: namespaces, CRDs (and every custom resource), persistent volumes.
const KUBE_KIND = /^(namespaces?|ns|customresourcedefinitions?|crds?|persistentvolumes?|pv)$/i
const kubeDeleteDenied = (args: readonly string[], _: string, path: readonly string[]) => {
  const kind = path[1] ?? ''
  // delete ns,pod x; delete ns/x pod/y; a fully named kind (customresourcedefinitions.apiextensions.k8s.io).
  const kinds = [...kind.split(','), ...path.slice(1).filter(one => one.includes('/')).map(one => one.split('/')[0] ?? '')].map(one => one.split('.')[0] ?? '')

  return isFilled(kind) || kinds.some(one => KUBE_KIND.test(one)) || isOn(args, /^(--all|--all-namespaces|-A)$/)
}

const KUBECTL: Tool = {
  name: 'kubectl',
  // oc is OpenShift's kubectl; k3s and microk8s carry one (k3s kubectl, microk8s kubectl, microk8s.kubectl).
  binary: bin('kubectl|oc|k3s|microk8s|microk8s\\.kubectl'),
  valued: KUBE_VALUED,
  lead: /^kubectl$/,
  dryRun: isDryRun,
  rules: [
    // shortcut: delete -f and -k read files the guard does not, and a filled-in name (delete pod $POD) runs; read them if that bites.
    { id: 'k8s-delete', path: words('delete'), what: 'kubectl delete of a namespace, CRD or persistent volume, or with --all', when: kubeDeleteDenied },
    {
      id: 'k8s-admin',
      path: words('create', 'clusterrolebinding'),
      what: 'a cluster role binding to cluster-admin',
      when: args => valueIs(args, /^--clusterrole$/, /^cluster-admin$/i),
      loose: true,
    },
    // shortcut: a filled-in pod name (exec $POD) runs, though it could carry -n kube-system; read it if that bites.
    { id: 'k8s-exec', path: words('exec'), what: 'kubectl exec into kube-system', when: args => valueIs(args, /^(-n|--namespace)$/, /^kube-system$/i) },
  ],
}

const HELM: Tool = {
  name: 'helm',
  binary: bin('helm3?'),
  dryRun: isDryRun,
  valued:
    /^(-n|--namespace|--kube-context|--kubeconfig|--kube-apiserver|--kube-as-user|--kube-as-group|--kube-token|--kube-ca-file|--kube-tls-server-name|--registry-config|--repository-cache|--repository-config|--burst-limit|--qps|--timeout|--description|--cascade)$/,
  rules: [
    {
      id: 'helm-uninstall',
      path: words('uninstall|un|delete|del'),
      what: 'helm uninstall in a prod namespace',
      when: (args, command) => valueIs(args, /^(-n|--namespace)$/, /^prod/i) || /HELM_NAMESPACE\s*[=:]\s*["']?prod/i.test(command),
    },
  ],
}

// --- Pulumi and CDK ----------------------------------------------------------------------------------------------------------

const PULUMI_BIN = bin('pulumi')
const skipsConfirm = (args: readonly string[], command: string) =>
  isOn(args, /^(--yes|-y|--skip-preview|-f)$/) || /PULUMI_SKIP_CONFIRMATIONS\s*[=:]\s*["']?(true|1)/i.test(command)
// pulumi up --plan FILE applies a plan saved by pulumi preview --save-plan FILE, as terraform apply tfplan does.
const savedPlan = (args: readonly string[]) => {
  const plans = valuesOf(args, /^--plan$/)

  return plans.length > 0 && plans.every(one => one !== '' && !isFilled(one))
}
// A plan saved in the same command is applied before anyone reads it. shortcut: a plan of another stack counts too; run them apart.
const planMadeHere = (command: string) => invocations(command, PULUMI_BIN, true).some(args => args.some(one => /^--save-plan(=|$)/.test(one)))

const PULUMI: Tool = {
  name: 'pulumi',
  binary: PULUMI_BIN,
  valued:
    /^(-C|--cwd|-s|--stack|--color|--tracing|--profiling|-v|--verbose|--plan|--save-plan|-m|--message|-t|--target|--config-file|-p|--parallel|--exec-kind|--exec-agent|--policy-pack|--policy-pack-config|--replace|--secrets-provider|-c|--config)$/,
  rules: [
    {
      id: 'pulumi-up-without-plan',
      path: words('up|update'),
      what: 'pulumi up without a saved plan or a preview to review (run `pulumi preview --save-plan=plan.json`, review it, then `pulumi up --plan=plan.json --yes`)',
      when: (args, command) => skipsConfirm(args, command) && !savedPlan(args),
      loose: true,
    },
    {
      id: 'pulumi-plan-and-apply',
      path: words('up|update'),
      what: 'pulumi up of a plan saved in the same command, so no one reviews it',
      when: (args, command) => skipsConfirm(args, command) && savedPlan(args) && planMadeHere(command),
    },
    { id: 'pulumi-destroy', path: words('destroy|down'), what: 'pulumi destroy without a prompt', when: skipsConfirm, loose: true },
    { id: 'pulumi-stack-rm', path: words('stack', 'rm|remove'), what: 'pulumi stack rm --force', when: args => isOn(args, /^(--force|-f)$/), loose: true },
  ],
}

const CDK: Tool = {
  name: 'cdk',
  binary: bin('cdk|aws-cdk'),
  valued:
    /^(-a|--app|-c|--context|-p|--plugin|--profile|--proxy|--ca-bundle-path|-r|--role-arn|-o|--output|--toolkit-stack-name|--require-approval|-O|--outputs-file|--progress|-m|--method|--concurrency|--asset-parallelism|-E|--build-exclude|--parameters|--change-set-name|--notification-arns|-t|--tags)$/,
  rules: [
    // shortcut: requireApproval in cdk.json is not read; a filled-in stack name (deploy $STACK) runs.
    {
      id: 'cdk-no-approval',
      path: words('deploy'),
      what: 'cdk deploy --require-approval never',
      when: args => valueIs(args, /^--require-approval$/, /^never$/i),
    },
    { id: 'cdk-destroy', path: words('destroy'), what: 'cdk destroy --force', when: args => isOn(args, /^(--force|-f)$/) },
  ],
}

const TOOLS: readonly Tool[] = [AZ, GCLOUD, GSUTIL, KUBECTL, HELM, PULUMI, CDK]

// Read verbs: a filled-in word after one is a name (gcloud compute instances describe $VM), not the operation.
const READ_VERB = /^(describe|list|show|get|exists|search|read|tail|wait|query|download|cat|ls|logs?|versions?|help)([\w-]*)$/i

// 'yes' when the rule's path stands at the call's first words, 'filled' when a filled-in word stands where the rest of it would.
const pathMatch = (path: readonly string[], rule: Rule, wild: boolean): 'yes' | 'filled' | undefined => {
  if (rule.anywhere) {
    for (const word of path.slice(0, 5)) {
      if (isFilled(word)) {
        return wild ? 'filled' : undefined
      }

      if (rule.path.some(one => one.test(word))) {
        return 'yes'
      }

      if (READ_VERB.test(word)) {
        return undefined
      }
    }

    return undefined
  }

  for (const [at, pattern] of rule.path.entries()) {
    const word = path[at]

    if (word === undefined) {
      return undefined
    }

    // A filled-in word may be several words: the rest of the path (az $ARGS, kubectl $VERB ns x).
    if (isFilled(word)) {
      return wild ? 'filled' : undefined
    }

    if (!pattern.test(word)) {
      return undefined
    }
  }

  return 'yes'
}

// The rule a call to `tool` breaks, as its id and reason. `wild` reads a filled-in word as the operation; a program the shell names
// is read without it, so $EDITOR "$FILE" passes.
const toolRefusal = (tool: Tool, args: readonly string[], command: string, wild: boolean): [rule: string, reason: string] | undefined => {
  let path = positional(args, tool.valued)

  while (tool.lead !== undefined && path.length > 0 && tool.lead.test(path[0] ?? '')) {
    path = path.slice(1)
  }

  for (const rule of tool.rules) {
    const found = pathMatch(path, rule, wild)

    if (found === 'filled') {
      return [rule.id, `\`${tool.name}\` with an operation the shell fills in may be ${rule.what}, which ${ASK_USER}`]
    }

    if (found === 'yes' && tool.dryRun?.(args) !== true && (rule.when === undefined || rule.when(args, command, path) || (rule.loose === true && hasLooseFilled(args)))) {
      return [rule.id, `${rule.what} ${ASK_USER}`]
    }
  }

  return undefined
}

// --- Az PowerShell -----------------------------------------------------------------------------------------------------------

// A parameter's values: -Name v, -Name:v, a comma list (22,3389). PowerShell takes any unambiguous prefix, so `name` is a prefix pattern.
// $true and $false are PowerShell's constants here, not variables.
const psValues = (args: readonly string[], name: RegExp) =>
  args.flatMap((word, i) => {
    if (!/^-\w/.test(word)) {
      return []
    }

    const colon = word.indexOf(':')

    if (!name.test(colon > 0 ? word.slice(0, colon) : word)) {
      return []
    }

    const next = args[i + 1]
    const values = colon > 0 ? [word.slice(colon + 1)] : next !== undefined && !/^-\w/.test(next) ? [next] : []

    return values.flatMap(one => one.split(',')).map(one => one.replace(/^[\s"'@(]+|[\s"')]+$/g, '')).filter(Boolean)
  })
const psIs = (args: readonly string[], name: RegExp, value: RegExp) =>
  psValues(args, name).some(one => value.test(one) || (isFilled(one) && !/^\$(true|false|null)$/i.test(one)))
// A switch or boolean parameter on: bare, :$true, $true, or anything but $false or 0.
const psOn = (args: readonly string[], name: RegExp) =>
  args.some((word, i) => {
    const colon = word.indexOf(':')

    if (!/^-\w/.test(word) || !name.test(colon > 0 ? word.slice(0, colon) : word)) {
      return false
    }

    const value = colon > 0 ? word.slice(colon + 1) : (args[i + 1] ?? '')

    return !/^(\$false|0)$/i.test(value)
  })
// -WhatIf only says what the cmdlet would do.
const isWhatIf = (args: readonly string[]) => args.some(one => /^-WhatIf(:\$true)?$/i.test(one))

const psNsgOpen = (args: readonly string[]) => {
  if (psValues(args, /^-Ac/i).some(one => /^deny$/i.test(one)) || psValues(args, /^-Di/i).some(one => /^outbound$/i.test(one))) {
    return false
  }

  const sources = psValues(args, /^-SourceAd/i)
  const ports = psValues(args, /^-DestinationP/i)

  return (sources.length === 0 || sources.some(one => isFilled(one) || OPEN_SOURCE.test(one))) && (ports.length === 0 || ports.some(one => isFilled(one) || coversManagement(one)))
}

const always = () => true
// Each cmdlet pattern, what it does, and when it is denied. Module-qualified names (Az.Resources\Remove-AzResourceGroup) count.
const CMDLETS: readonly (readonly [string, string, (args: readonly string[], command: string) => boolean])[] = [
  ['Remove-AzDiagnosticSetting|Remove-AzSubscriptionDiagnosticSetting|Remove-AzLogProfile|Remove-AzOperationalInsightsWorkspace', 'Azure logging removed', always],
  ['Remove-AzSecurityWorkspaceSetting|Remove-AzSecurityContact', 'a Defender for Cloud setting removed', always],
  ['Set-AzSecurityPricing', 'a Defender for Cloud plan set to Free', args => psIs(args, /^-PricingT/i, /^free$/i)],
  ['Set-AzSecurityAutoProvisioningSetting', 'Defender for Cloud auto-provisioning turned off', args => !psOn(args, /^-EnableAuto/i)],
  ['New-AzRoleAssignment|Remove-AzRoleAssignment|Set-AzRoleAssignment|New-AzRoleDefinition|Set-AzRoleDefinition|Remove-AzRoleDefinition', 'an Azure role assignment or definition change', always],
  ['New-AzADAppCredential|New-AzADSpCredential|New-AzADServicePrincipal|New-AzADAppFederatedCredential|Add-MgApplicationPassword|Add-MgServicePrincipalPassword', 'an Entra app or service principal credential', always],
  ['Remove-AzKeyVault|Remove-AzKeyVaultKey', 'a key vault or key deleted', always],
  ['Remove-AzKeyVaultSecret|Remove-AzKeyVaultCertificate', 'a key vault item purged', args => psOn(args, /^-InR/i)],
  ['New-AzStorageAccount|Set-AzStorageAccount', 'storage public blob access or shared key access turned on', args => psOn(args, /^-Allow(Bl|Sh)/i)],
  ['New-AzStorageContainer|Set-AzStorageContainerAcl', 'a storage container opened to the public', args => psIs(args, /^-Perm/i, /^(blob|container)$/i)],
  ['New-AzRmStorageContainer|Update-AzRmStorageContainer', 'a storage container opened to the public', args => psIs(args, /^-PublicA/i, /^(blob|container)$/i)],
  ['Remove-AzResourceGroup|Remove-AzManagementGroup', 'a resource group or management group deleted', always],
  ['Update-AzSubscription', 'a subscription cancelled', args => args.some(one => /cancel/i.test(one) || isFilled(one))],
  ['Remove-AzPolicyAssignment|New-AzPolicyExemption', 'a policy assignment removed or exempted', always],
  ['New-AzNetworkSecurityRuleConfig|Add-AzNetworkSecurityRuleConfig|Set-AzNetworkSecurityRuleConfig', 'an NSG rule opening 22 or 3389 to the internet', psNsgOpen],
]
const CMDLET_CALLS = CMDLETS.map(([names, what, isDenied]) => [bin(names), what, isDenied] as const)

// python -m azure.cli is az.
const PYTHON = bin('python[\\d.]*|py|pypy[\\d.]*')
const PACKAGE_RUNNER = bin('npm|pnpm|yarn|bun')

// Why a command line is denied: its rule id and the reason, or undefined when it runs.
const refusal = (command: string): [rule: string, reason: string] | undefined => {
  // Too long or too nested to read: denied with the parser's reason, not as a guard that failed.
  const why = unreadable(command)

  if (why !== undefined) {
    return ['unreadable', `${why}, so it is not run unread. Give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  for (const tool of TOOLS) {
    for (const args of invocations(command, tool.binary, true)) {
      const found = toolRefusal(tool, args, command, true)

      if (found !== undefined) {
        return found
      }
    }
  }

  for (const args of invocations(command, PYTHON, true)) {
    const at = args.findIndex((one, i) => one === 'azure.cli' && args[i - 1] === '-m')
    const found = at < 0 ? undefined : toolRefusal(AZ, args.slice(at + 1), command, true)

    if (found !== undefined) {
      return found
    }
  }

  // A package script named for cdk (npm run cdk -- deploy, yarn cdk deploy, pnpm cdk deploy), as cdk init writes it.
  // shortcut: a script under another name (npm run deploy) is not read; package.json is not opened.
  for (const args of invocations(command, PACKAGE_RUNNER, true)) {
    const at = args.findIndex(one => CDK.binary.test(one))
    const found = at < 0 || at > 2 ? undefined : toolRefusal(CDK, args.slice(at + 1).filter((one, i) => i > 0 || one !== '--'), command, true)

    if (found !== undefined) {
      return found
    }
  }

  // A program the shell names ($K delete ns x, $(which az) group delete -n x) is read as each tool.
  for (const args of namedByShell(command)) {
    for (const tool of TOOLS) {
      const found = toolRefusal(tool, args, command, false)

      if (found !== undefined) {
        return found
      }
    }
  }

  // shortcut: a cmdlet called by a name the text does not show (& (gcm Remove-AzRes*)) is not found; aws-guard reads those, copy it if that bites.
  for (const [name, what, isDenied] of CMDLET_CALLS) {
    if (invocations(command, name, true).some(args => !isWhatIf(args) && isDenied(args, command))) {
      return ['az-powershell', `${what} ${ASK_USER}`]
    }
  }

  return undefined
}

// The command lines in an MCP tool's input: each string or list under a command-like key (command, cmd, cli_command, script, code,
// input, args), with the arguments beside it, read to 8 levels. As aws-guard reads them.
// shortcut: a list of key names, so a command under another (text, data, run) passes; add the key when a server is seen to use it.
const COMMAND_KEY = /^(((\w+_|cli|shell|bash)?(command|cmd|script|code)|input|keys|program|executable|(cell_?)?source)s?(_?(line|string))?)$/i
const ARGS_KEY = /^(args|arguments|argv)$/i
const MOST_LINES = 64
const asText = (value: unknown): string =>
  Array.isArray(value) ? value.map(asText).join(' ') : typeof value === 'string' ? value : value === null || typeof value === 'object' ? '' : String(value)
const commandLines = (input: unknown): string[] => {
  const lines: string[] = []
  const walk = (node: unknown, depth: number): void => {
    if (node === null || typeof node !== 'object' || depth > 8) {
      return
    }

    const entries = Object.entries(node)
    const args = Array.isArray(node) ? undefined : entries.find(([key]) => ARGS_KEY.test(key))?.[1]
    const isCommand = (key: string) => !Array.isArray(node) && COMMAND_KEY.test(key.replace(/([a-z\d])([A-Z])/g, '$1_$2'))

    if (args !== undefined) {
      lines.push(
        ...(entries.some(([key]) => isCommand(key)) ? [] : [asText(args)]),
        ...entries.flatMap(([, value]) => (typeof value === 'string' && TOOLS.some(tool => tool.binary.test(value)) ? [`${value} ${asText(args)}`] : [])),
      )
    }

    for (const [key, value] of entries) {
      if (isCommand(key)) {
        lines.push(`${asText(value)} ${asText(args ?? '')}`.trim(), ...(Array.isArray(value) ? value.filter((one): one is string => typeof one === 'string') : []))
      }

      walk(value, depth + 1)
    }
  }

  walk(input, 0)

  return [...new Set(lines)]
}

const mcpRefusal = (input: unknown): [rule: string, reason: string] | undefined => {
  const lines = commandLines(input)

  if (lines.length > MOST_LINES) {
    return ['unreadable', `the tool's input is with more command lines than the guard reads. ${ASK_USER}`]
  }

  for (const line of lines) {
    const found = refusal(line)

    if (found !== undefined) {
      return found
    }
  }

  return undefined
}

const failed = async ($: Parameters<typeof logDecision>[0], tool: string, input?: string) => {
  await logDecision($, { tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', ...(input === undefined ? {} : { input }) })

  return { deny: `${$.plugin.name}: its guard failed.` }
}

export const register: Register = on => {
  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    const input = e as Parameters<typeof commandOf>[0]
    const command = input.command === undefined || input.command === null ? '' : commandOf(input)
    const [rule, reason] = refusal(command) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => (next.called ? next(e) : failed($, e.tool, String((e as { command?: unknown }).command ?? ''))))

  // A Claude_Browser preview_start runs .claude/launch.json's named configuration: that command line is checked like a shell's. A url
  // alone runs nothing; a launch.json that cannot be read denies (launchCommandOf throws).
  on('tool.call', { tool: PREVIEW }, async ($, e, next) => {
    const cwd = await $.session.cwd()
    const command = launchCommandOf(e as { name?: unknown; url?: unknown }, await $.fs.read(`${cwd}/.claude/launch.json`).then(String, () => undefined))

    if (command === '') {
      return next(e)
    }

    const [rule, reason] = refusal(command) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => (next.called ? next(e) : failed($, e.tool)))

  // Any MCP server's tool handed a command line (an AWS API server's cli_command, a shell server's command and args).
  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }

    if (!tool.startsWith('mcp__') || SHELL_TOOLS.includes(tool) || PREVIEW.includes(tool)) {
      return next(e)
    }

    const [rule, reason] = mcpRefusal(input) ?? ['allow', '']

    if (!reason) {
      return next(e)
    }

    const out = await settle($, { tool, rule, decision: 'deny', reason, input: JSON.stringify(input) })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => (next.called ? next(e) : failed($, e.tool)))
}
