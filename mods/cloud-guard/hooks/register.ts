import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { outsideSandbox, settle } from './policy'
import { DYNAMIC, commandOf, insideOf, invocations, launchCommandOf, namedByShell, unreadable } from './shell'

// The browser pane's preview_start, here and from a cloud session linked to this machine.
const PREVIEW = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
const ASK_USER = "needs the user's explicit confirmation. Give them the exact command to run themselves with the `!` prefix."
const r = String.raw

// What is read of the whole command is read once, not once a call: a line holds thousands of calls.
const perCommand = <T>(read: (command: string) => T) => {
  let last: { command: string; value: T } | undefined

  return (command: string): T => {
    if (last?.command !== command) {
      last = { command, value: read(command) }
    }

    return last.value
  }
}

// A program by name, with a folder before it and a Windows extension after it (az.cmd, gcloud.cmd, kubectl.exe).
const bin = (names: string) => new RegExp(r`^(.*[\\/])?(${names})(\.exe|\.cmd|\.bat|\.ps1)?$`, 'i')

// A word the shell fills in: the parser's DYNAMIC, a NUL where a substitution stood, a variable ($X, ${X}, $(x), `x`) or cmd's %X%.
// A filled-in word may be any word, or several: it is read as the one that denies.
const isFilled = (word: string) => word === DYNAMIC || /[\0$`]|%\w+%|![\w]+!/.test(word)
const nameOf = (word: string) => word.split('=', 1)[0] ?? ''
// An option by its name, whatever fills its value in: --namespace=$NS.
const isNamed = (word: string) => word.startsWith('-') && !isFilled(nameOf(word))
// What toolRefusal puts before az's @file: filled in, but always one word, where $NS may be several.
const FROM_FILE = '\0\0'
const isOption = (word: string) => word.startsWith('-') && (!isFilled(word) || (isNamed(word) && word.includes(`=${FROM_FILE}@`)))
// What stands after the = of args[i]: where an unquoted $(...) ends the word at the =, the parser gives it as the next one.
// shortcut: --namespace=ku$(...) reads as ku, since the parser does not mark the join; mark it there if that bites.
const afterEquals = (args: readonly string[], i: number) => {
  const word = args[i] ?? ''
  const value = word.slice(word.indexOf('=') + 1)

  return value === '' && args[i + 1] === DYNAMIC ? DYNAMIC : value
}

// Every value given an option the pattern names: --name v, --name=v, and -nv for a one-letter one. With `list`, every word up to
// the next option (az's --source-address-prefixes 10.0.0.0/8 '*').
const valuesOf = (args: readonly string[], names: RegExp, list = false): string[] =>
  args.flatMap((word, i) => {
    if (!isNamed(word)) {
      return []
    }

    const eq = word.indexOf('=')

    if (eq > 0) {
      return names.test(word.slice(0, eq)) ? [afterEquals(args, i)] : []
    }

    const glued = /^-([a-zA-Z])(.+)$/.exec(word)

    if (glued !== null && names.test(`-${glued[1]}`)) {
      return [(glued[2] ?? '').replace(/^=/, '')]
    }

    if (!names.test(word)) {
      return []
    }

    const rest = args.slice(i + 1)
    const end = rest.findIndex(list ? isNamed : isOption)
    const taken = rest.slice(0, end < 0 ? rest.length : end)

    return list ? taken : taken.slice(0, 1)
  })

// An option's value is one the pattern matches, or one the shell fills in.
const valueIs = (args: readonly string[], names: RegExp, value: RegExp, list = false) =>
  valuesOf(args, names, list).some(one => isFilled(one) || value.test(one))

const OFF = /^(false|no|n|0|off|disabled?)$/i
// The next word that turns a switch of the CDK's off: its parser (yargs) takes no other as the value, so any other is a stack's name.
const CDK_OFF = /^false$/
// A switch set on: bare (--yes), given a value that is not false (--yes=true, --allow-blob-public-access true), or one filled in.
// `offWord`: the next word that turns it off, where switches take one; those of the Go CLIs (pulumi, kubectl, azd) take only --yes=false.
const isOn = (args: readonly string[], names: RegExp, offWord?: RegExp) =>
  args.some((word, i) => {
    if (!isNamed(word)) {
      return false
    }

    const eq = word.indexOf('=')

    if (!names.test(eq > 0 ? word.slice(0, eq) : word)) {
      return false
    }

    return eq > 0 ? !OFF.test(afterEquals(args, i)) : offWord?.test(args[i + 1] ?? '') !== true
  })

// Grouped one-letter options, each on its own: -yf is -y -f, and -itn NS or -itnNS is -i -t -n NS (`valued` names those that take a value).
const ungroup = (args: readonly string[], valued: RegExp): string[] => {
  const end = args.indexOf('--')

  return args.flatMap((word, i) => {
    if (!/^-[a-z][^=]/i.test(word) || (end >= 0 && i > end)) {
      return [word]
    }

    const out: string[] = []

    for (let at = 1; at < word.length; at++) {
      const option = `-${word[at]}`
      const rest = word.slice(at + 1)

      if (rest !== '' && valued.test(option)) {
        return [...out, option, rest.replace(/^=/, '')]
      }

      // -f=true, -y$X: what follows is no switch.
      if (!/^[a-z]/i.test(rest)) {
        return [...out, `${option}${rest}`]
      }

      out.push(option)
    }

    return out
  })
}

// A word of the command path. `isMaybe`: it follows an option the tool's lists do not hold, so it may be that option's value.
// `isPart`: it follows one of the tool's `split` options, so it may be a piece of that option's value.
type Place = { word: string; isMaybe: boolean; isPart: boolean }

// The words that are not options, the values of the `valued` options left out: a tool's command path comes first.
const positional = (args: readonly string[], tool: Tool): Place[] => {
  const out: Place[] = []
  let isMaybe = false
  let isPart = false

  for (let i = 0; i < args.length; i++) {
    const word = args[i] ?? ''

    if (word === '--') {
      out.push(...args.slice(i + 1).map(one => ({ word: one, isMaybe: false, isPart })))
      break
    }

    isPart ||= tool.split?.test(nameOf(word)) === true

    if (!isOption(word)) {
      out.push({ word, isMaybe, isPart })
      isMaybe = false
    } else if (!word.includes('=') && tool.valued.test(word)) {
      i++
      isMaybe = false
    } else {
      // A group (-it) is read apart by ungroup.
      isMaybe = !word.includes('=') && !/^-[a-z]./i.test(word) && tool.switches?.test(word) !== true
    }
  }

  return out
}

// The words an allow may rest on: up to --, and without an option-like word that is, or may be, the value of the option before it
// (pulumi up --message --plan=x saves no plan).
const sureWords = (args: readonly string[], tool: Tool): string[] => {
  const apart = ungroup(args, tool.valued)
  const end = apart.indexOf('--')
  const out: string[] = []

  for (let i = 0; i < (end < 0 ? apart.length : end); i++) {
    const word = apart[i] ?? ''

    out.push(word)

    if (isOption(word) && !word.includes('=') && tool.switches?.test(word) !== true && word !== tool.bare && isOption(apart[i + 1] ?? '')) {
      i++
    }
  }

  return out
}

// A filled-in word that is no option's value ($FLAGS, not --name $NAME) may be any options at all. A switch takes no value, so the
// word after one is such a word (--refresh $FLAGS), but for one with a name of its own (--yes --stack=$S).
const hasLooseFilled = (args: readonly string[], switches?: RegExp) =>
  args.some((word, i) => {
    const before = args[i - 1] ?? ''

    return isFilled(word) && !isOption(word) && !(isOption(before) && !before.includes('=') && (isNamed(word) || switches?.test(before) !== true))
  })

// The same, for a call whose lists of a=b values are most often filled in (az deployment group create --parameters env=$ENV $MORE): the
// words of a --parameters list, a value behind its own name (--name=$N, tag=$T) and one joined to the word before it
// (-n web-$(date +%s), which the parser gives as two words) carry no option.
const HAS_OWN_WORD = perCommand(command => /\s(\$\(|`)/.test(command))
const mayCarryOption = (args: readonly string[], command: string, switches?: RegExp, hasLists = true) => {
  const hasOwnWord = HAS_OWN_WORD(command)
  let isList = false

  return hasLooseFilled(
    args.map((word, i) => {
      if (isNamed(word)) {
        isList = hasLists && /^(-p|--param\w*)$/.test(word)
      }

      const isValue = (word.includes('=') && !isFilled(nameOf(word))) || (word === DYNAMIC && (!hasOwnWord || /[-_=.:/]$/.test(args[i - 1] ?? '')))

      return isValue || (isList && !isNamed(word)) ? 'x' : word
    }),
    switches,
  )
}

// What the session's environment sets for the tools: a repo's .claude/settings.json can set these too.
type Env = { skipConfirmations?: string; pulumiYes?: string; pulumiSkipPreview?: string; pulumiForce?: string; helmNamespace?: string; cdkApproval?: string; cdkYes?: string; cdkForce?: string; cdkWatch?: string }

// `rest`: the words after the rule's path. `firsts`: those of them that may be the first, past the maybe-values. `env`: the session's.
type More = { rest: readonly string[]; firsts: readonly string[]; env: Env }

type Rule = {
  id: string
  // The command path, one pattern a word from the first the tool reads (az role assignment create). With `anywhere`, the one
  // pattern may stand at any of the first five words, before a read verb (gcloud storage buckets add-iam-policy-binding).
  path: readonly RegExp[]
  anywhere?: boolean
  what: string
  // Denies only when this holds of the call's words, the whole command, or the words after the path; without it the path alone denies.
  when?: (args: readonly string[], command: string, more: More) => boolean
  // A filled-in word that is no option's value may carry the option `when` looks for (az storage account update -n x $FLAGS).
  // 'apart': a value behind its own name (--url=$URL) is not such a word.
  loose?: true | 'apart'
  // The operation has no dry run, so a --dry-run in the call is another program's or ignored.
  noDryRun?: true
}

// `valued`: options that take the next word. `switches`: options that never do; one in neither list may.
// `bare`: an option that takes no option after it as its value, though a plain word after it is still read as one that may be.
// `readsFiles`: @file, or --option=@file, stands for that file's content anywhere in the call, so it is read as a filled-in word.
// `hasDryRun`: a --dry-run call only prints what it would do (kubectl --dry-run=client), so a literal match runs.
// `split`: options whose quoted value may hold blanks. After a wrapper (npx cdk --app "node x.js" deploy) the parser gives it as several
// words, so any word after one may be a piece of it.
type Tool = { name: string; binary: RegExp; valued: RegExp; split?: RegExp; switches?: RegExp; bare?: string; lead?: RegExp; hasDryRun?: true; readsFiles?: true; rules: readonly Rule[] }

// --dry-run, --dry-run=client|server|true, or --dry-run client; a filled-in value is not taken for one. The last of several wins, so
// every one must be a dry run, and one must surely be this call's own option.
const isDryRun = (args: readonly string[], tool: Tool) => {
  const isGiven = (one: string) => /^--dry-run(=|$)/i.test(one)
  const isDry = (one: string, i: number, all: readonly string[]) =>
    /^--dry-run(=(client|server|true))?$/i.test(one) && (one.includes('=') || !/^(none|false)$/i.test(all[i + 1] ?? '') || isFilled(all[i + 1] ?? ''))

  return sureWords(args, tool).some(isDry) && !args.some((one, i) => isGiven(one) && !isDry(one, i, args))
}

const words = (...each: string[]) => each.map(one => new RegExp(`^(${one})$`, 'i'))

// --- Azure CLI ---------------------------------------------------------------------------------------------------------------

// A source that is the internet: any, or a range too wide to be anything else (0.0.0.0/1 is half of it). Of the wide IPv6 ranges only
// those inside fc00::/7 and above are private: fc00::/0 is every address.
const isOpenSource = (sources: string) =>
  sources.split(/[,\s]+/).some(one => {
    const range = /^([\da-f.:]+)\/(\d+)$/i.exec(one)

    if (range === null) {
      return /^(\*|0\.0\.0\.0|::|internet|any)$/i.test(one)
    }

    const [, address = '', bits] = range

    return address.includes(':') ? Number(bits) < 16 && !(Number(bits) >= 7 && /^f[c-f][\da-f]{2}:/i.test(address)) : Number(bits) < 8
  })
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

// An az option by its full name or any prefix of it, from `least` letters: az takes one (--allow-blob-p for --allow-blob-public-access).
const azOption = (name: string, least = 3) =>
  new RegExp(`^${name.slice(0, least)}${[...name.slice(least)].reduceRight((rest, one) => `(?:${one}${rest})?`, '')}$`)

// Quotes, escapes and blanks out of JSON, shorthand or a=b words, so one pattern reads them all: a:b c=d.
const squeezed = (text: string) => text.replace(/["'\\\s]+/g, ' ').replace(/ ?([:=]) ?/g, '$1')
const SET = azOption('--set', 4)
const ADD = azOption('--add')
// The properties a call writes by name: --set a.b=v, --add a.b v, and az resource's --properties JSON.
const properties = (args: readonly string[]) => squeezed([SET, ADD, /^(-p|--prop\w*)$/].flatMap(one => valuesOf(args, one, true)).join(' '))
const UNSURE = '[$\\0`%!]'
const IS_OFF = `(?:false|0|no?\\b|off|${UNSURE})`
// The properties behind the options the rules below read, with the value those deny or one filled in.
const RISKY_PROPERTY = new RegExp(
  [
    'allow(?:blobpublic|sharedkey)access[ :=]?(?![ :=]|false|0|no?\\b|off)',
    `publicaccess[ :=]?(?:blob|container|${UNSURE})`,
    `enable(?:purgeprotection|softdelete)[ :=]?${IS_OFF}`,
    `enforcementmode[ :=]?(?:donotenforce|${UNSURE})`,
    `pricingtier[ :=]?(?:free|${UNSURE})`,
    'notscopes(?!=\\[?\\]?$)',
    '(?:key|password)credentials',
  ].join('|'),
  'i',
)
// A property the shell or a file names may be any of them. shortcut: az resource --properties @file is not opened; deny it if that bites.
const writesRisky = (args: readonly string[]) =>
  valuesOf(args, SET, true).some(one => isFilled(nameOf(one))) || valuesOf(args, ADD).some(isFilled) || RISKY_PROPERTY.test(properties(args))
// The text written to a property, up to the end of its object: sourceAddressPrefix=* or "sourceAddressPrefix": "*".
const propertyValues = (args: readonly string[], name: string) => {
  const key = r`\b${name}(?:\[\d*\])?[ :=]`

  return [...properties(args).matchAll(new RegExp(`${key}([^{}]*)`, 'gi'))].map(found => (found[1] ?? '').replace(new RegExp(key, 'gi'), ' ').replace(/[[\]]/g, ' ').trim())
}

// An NSG rule that lets the internet reach 22 or 3389. A new rule's source is * and its port 80 unless given; an update
// changes only what it names, so an open source or a management port with the other unnamed is read as open, and so is a rule turned to allow
// or inbound with neither named.
const nsgOpen = (isCreate: boolean) => (args: readonly string[]) => {
  // The last of a repeated option wins; every value a --set writes counts beside it.
  const access = [...valuesOf(args, azOption('--access')).slice(-1), ...propertyValues(args, 'access')]
  const direction = [...valuesOf(args, azOption('--direction', 4)).slice(-1), ...propertyValues(args, 'direction')]
  const isEvery = (values: readonly string[], value: RegExp) => values.length > 0 && values.every(one => value.test(one) && !isFilled(one))

  if (isEvery(access, /^deny\b(?!.*\ballow)/i) || isEvery(direction, /^outbound\b(?!.*\binbound)/i)) {
    return false
  }

  const isTurned = !isCreate && [...access, ...direction].some(one => isFilled(one) || /\b(allow|inbound)/i.test(one))
  const sources = [...valuesOf(args, azOption('--source-address-prefixes', 10), true), ...propertyValues(args, 'sourceAddressPrefix(?:es)?')]
  const ports = [...valuesOf(args, azOption('--destination-port-ranges', 15), true), ...propertyValues(args, 'destinationPortRanges?')]
  const isOpen = sources.length > 0 ? sources.some(one => isFilled(one) || isOpenSource(one)) : isCreate ? true : undefined
  const isManagement = ports.length > 0 ? ports.some(one => isFilled(one) || coversManagement(one)) : isCreate ? false : undefined

  return isOpen !== false && isManagement !== false && (isTurned || isOpen !== undefined || isManagement !== undefined)
}

const NOT_READ = /^(?!(get|head)$)/i

// A diagnostic setting's logs with "enabled": false, or ones a file or variable holds. A retention policy's own switch turns no log off.
const LOG_OFF = new RegExp(`enabled[ :=]?${IS_OFF}`, 'i')
const isLogOff = (logs: string) => {
  const read = squeezed(logs).replace(/retention-?policy[ :=]?\{[^{}]*\}/gi, '')

  return LOG_OFF.test(read) || (isFilled(read) && !/enabled[ :=]?(true|1|y|on)/i.test(read))
}

const AZ: Tool = {
  name: 'az',
  binary: bin('az'),
  valued: /^(--subscription|-o|--output|--query)$/,
  switches: /^(--debug|--verbose|--only-show-errors|-h|--help|-y|--yes|--no-wait)$/,
  readsFiles: true,
  rules: [
    // Any other call by hand: az rest sends any method to Resource Manager or Graph as the signed-in user, GET unless told.
    { id: 'az-rest', path: words('rest'), what: 'az rest with a method other than GET', when: args => valueIs(args, /^(-m|--m\w*)$/, NOT_READ), loose: 'apart' },
    // Logging and detection turned off: diagnostic settings (the activity log's export is the subscription's), log profiles, the
    // Log Analytics workspace itself, Defender for Cloud's plans, auto-provisioning, workspace, contacts and settings.
    { id: 'az-logging', path: words('monitor', 'diagnostic-settings', 'delete|update'), what: 'az monitor diagnostic-settings delete or update' },
    { id: 'az-logging', path: words('monitor', 'diagnostic-settings', 'subscription', 'delete|update'), what: 'az monitor diagnostic-settings subscription delete or update' },
    // A create over a setting of the same name replaces it.
    ...[words('monitor', 'diagnostic-settings', 'create'), words('monitor', 'diagnostic-settings', 'subscription', 'create')].map(path => ({
      id: 'az-logging',
      path,
      what: 'a diagnostic setting with a log turned off, or with logs the guard cannot read (write the --logs JSON in the command)',
      when: (args: readonly string[], command: string) => valuesOf(args, azOption('--logs'), true).some(isLogOff) || mayCarryOption(args, command, AZ.switches),
    })),
    { id: 'az-logging', path: words('monitor', 'log-profiles', 'delete'), what: 'az monitor log-profiles delete' },
    { id: 'az-logging', path: words('monitor', 'log-analytics', 'workspace', 'delete'), what: 'az monitor log-analytics workspace delete' },
    {
      id: 'az-defender',
      path: words('security', 'pricing', 'create|update'),
      what: 'a Defender for Cloud plan set to Free',
      when: args => valueIs(args, azOption('--tier'), /^free$/i),
      loose: true,
    },
    {
      id: 'az-defender',
      path: words('security', 'auto-provisioning-setting', 'update'),
      what: 'Defender for Cloud auto-provisioning turned off',
      when: args => valueIs(args, azOption('--auto-provision'), OFF),
      loose: true,
    },
    {
      id: 'az-defender',
      path: words('security', 'setting', 'update'),
      what: 'a Defender for Cloud setting turned off',
      when: args => valueIs(args, azOption('--enabled'), OFF),
      loose: true,
    },
    { id: 'az-defender', path: words('security', 'workspace-setting|contact', 'delete'), what: 'a Defender for Cloud workspace or contact deleted' },
    // Access: role assignments and definitions, Entra app and service principal credentials, admin consent.
    { id: 'az-access', path: words('role', 'assignment|definition', 'create|delete|update'), what: 'an Azure role assignment or definition change' },
    { id: 'az-access', path: words('ad', 'app|sp', 'credential', 'reset'), what: 'az ad credential reset' },
    { id: 'az-access', path: words('ad', 'sp', 'create-for-rbac'), what: 'az ad sp create-for-rbac' },
    { id: 'az-access', path: words('ad', 'app', 'federated-credential', 'create|update'), what: 'az ad app federated-credential create or update' },
    { id: 'az-access', path: words('identity', 'federated-credential', 'create|update'), what: 'a federated credential on a managed identity' },
    {
      id: 'az-access',
      path: words('ad', 'app', 'create|update'),
      what: 'a credential added to an Entra app',
      when: (args, command) => args.some(one => /^--(key-v|passw|cred)/.test(one)) || writesRisky(args) || mayCarryOption(args, command, AZ.switches),
    },
    { id: 'az-access', path: words('ad', 'app', 'permission', 'admin-consent'), what: 'az ad app permission admin-consent' },
    // Key Vault: a vault or key deleted, anything purged, soft delete or purge protection turned off.
    { id: 'az-keyvault', path: words('keyvault', 'delete|purge'), what: 'a key vault deleted or purged' },
    { id: 'az-keyvault', path: words('keyvault', 'key|secret|certificate', 'purge'), what: 'a key vault item purged' },
    { id: 'az-keyvault', path: words('keyvault', 'key', 'delete'), what: 'az keyvault key delete' },
    {
      id: 'az-keyvault',
      path: words('keyvault', 'create|update'),
      what: 'key vault purge protection or soft delete turned off',
      when: args =>
        [azOption('--enable-purge-protection', 10), azOption('--enable-soft-delete', 10)].some(one => valueIs(args, one, OFF)) || writesRisky(args),
      loose: true,
    },
    // Storage opened: anonymous blob access, shared keys, a public container.
    {
      id: 'az-storage',
      path: words('storage', 'account', 'create|update'),
      what: 'storage public blob access or shared key access turned on',
      when: args =>
        [azOption('--allow-blob-public-access', 9), azOption('--allow-shared-key-access', 9)].some(one => isOn(args, one, OFF)) || writesRisky(args),
      loose: true,
    },
    {
      id: 'az-storage',
      path: words('storage', 'container|container-rm', 'create|update|set-permission'),
      what: 'a storage container opened to the public',
      when: args => valueIs(args, azOption('--public-access'), /^(blob|container)$/i) || writesRisky(args),
      loose: true,
    },
    // Whole scopes deleted, and policy taken off.
    { id: 'az-delete', path: words('group', 'delete'), what: 'az group delete' },
    // Any resource by its id: a key vault, a log workspace, a policy assignment.
    { id: 'az-delete', path: words('resource', 'delete'), what: 'az resource delete' },
    // One resource by its type: what holds data, runs a workload, or gives access to one. The rest (a tag, a blob, an NSG rule) runs.
    // shortcut: a list of known types, so another type's delete runs; add the row when one bites.
    ...[
      words('vm|vmss|disk|snapshot|image|aks|acr|webapp|functionapp|logicapp|containerapp|staticwebapp|cosmosdb|redis|redisenterprise|container|identity', 'delete'),
      words('storage', 'account|container|share|table|queue|share-rm|container-rm', 'delete'),
      words('storage', 'blob', 'delete-batch'),
      words('sql', 'server|db|mi|midb|elastic-pool', 'delete'),
      words('postgres|mysql|mariadb', '(flexible-)?server|db', 'delete'),
      words('postgres|mysql', 'flexible-server', 'db', 'delete'),
      words('cosmosdb', 'sql|mongodb|cassandra|gremlin|table', 'database|keyspace|container|collection|table|graph', 'delete'),
      words('network', 'vnet|nsg|lb|application-gateway|vpn-gateway|firewall|bastion', 'delete'),
      words('network', '(private-)?dns', 'zone', 'delete'),
      words('servicebus|eventhubs', 'namespace', 'delete'),
      words('backup', 'vault', 'delete'),
      words('ad', 'app|sp|user|group', 'delete'),
    ].map(path => ({ id: 'az-delete', path, what: 'an Azure resource deleted', when: (args: readonly string[]) => !asksHelp(args, AZ) })),
    ...[words('deployment', 'group', 'create'), words('group', 'deployment', 'create')].map(path => ({
      id: 'az-delete',
      path,
      what: 'a Complete-mode deployment that deletes what its template leaves out',
      when: (args: readonly string[], command: string) => valueIs(args, azOption('--mode'), /^complete$/i) || mayCarryOption(args, command, AZ.switches),
    })),
    {
      id: 'az-delete',
      path: words('stack', 'group|sub|mg', 'create|delete'),
      what: 'a deployment stack that deletes the resources it no longer manages',
      when: (args, command) =>
        [azOption('--action-on-unmanage', 4), azOption('--aou', 4)].some(one => valueIs(args, one, /^delete/i)) ||
        isOn(args, /^--delete-(all|resources|resource-groups)$/, OFF) ||
        mayCarryOption(args, command, AZ.switches),
    },
    { id: 'az-delete', path: words('account', 'management-group', 'delete'), what: 'az account management-group delete' },
    { id: 'az-delete', path: words('account', 'subscription', 'cancel'), what: 'az account subscription cancel' },
    { id: 'az-policy', path: words('policy', 'assignment', 'delete'), what: 'az policy assignment delete' },
    { id: 'az-policy', path: words('policy', 'exemption', 'create|update'), what: 'az policy exemption create or update' },
    { id: 'az-policy', path: words('policy', '(set-)?definition', 'delete|update'), what: 'an Azure Policy definition changed or deleted' },
    {
      id: 'az-policy',
      path: words('policy', 'assignment', 'create|update'),
      what: 'a policy assignment not enforced, or with scopes left out',
      when: args =>
        [/^-e$/, azOption('--enforcement-mode')].some(one => valueIs(args, one, /^donotenforce$/i)) ||
        valueIs(args, azOption('--not-scopes', 4), /./, true) ||
        writesRisky(args),
      loose: 'apart',
    },
    // An NSG rule that opens SSH or RDP to the internet.
    { id: 'az-nsg', path: words('network', 'nsg', 'rule', 'create'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(true), loose: true },
    { id: 'az-nsg', path: words('network', 'nsg', 'rule', 'update'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(false), loose: true },
    { id: 'az-nsg', path: words('network', 'nsg', 'update'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(false) },
    // Any resource's properties by hand, as the options above set them.
    { id: 'az-nsg', path: words('resource', 'create|update|patch'), what: 'an NSG rule opening 22 or 3389 to the internet', when: nsgOpen(false) },
    {
      id: 'az-storage',
      path: words('resource', 'create|update|patch'),
      what: 'a storage, key vault, policy or credential property opened or turned off',
      when: writesRisky,
    },
    // shortcut: az vm create opens SSH or RDP on a new NSG by default, and that form runs: it is how a VM is made. Only an asked-for rule is denied.
    {
      id: 'az-nsg',
      path: words('vm', 'open-port'),
      what: 'az vm open-port of 22 or 3389',
      when: args => valuesOf(args, azOption('--port', 4), true).some(one => isFilled(one) || coversManagement(one)),
      loose: 'apart',
    },
    { id: 'az-nsg', path: words('vm', 'create'), what: 'a VM with SSH or RDP open to the internet', when: args => valueIs(args, azOption('--nsg-rule', 6), /^(ssh|rdp)$/i) },
  ],
}

// azd down whose prompt is answered: a pipe before it, or its input redirected (not from /dev/null).
// shortcut: a pipe that ends before it at && (azd show | head && azd down) counts too, since the prompt has no one to answer it anyway.
const AZD_DOWN = /(?<![\w.-])azd(?:\.\w{1,8})?["']?\s[^;|\n]{0,300}?\b(?:down|infra)\b/i
const isAzdFed = perCommand(
  command =>
    /<(?!\s*\/dev\/null\b)/.test(command) ||
    command
      .split(/(?<![|>])\|(?!\|)/)
      .slice(1)
      .some(part => {
        const before = part.slice(0, Math.max(0, part.search(AZD_DOWN))).trim()

        // A ; or a line's end closes the pipeline, but not inside a group or a quoted script.
        return AZD_DOWN.test(part) && (!/[;\n]/.test(before) || /[({"']/.test(before))
      }),
)

// The Azure Developer CLI, whose down deletes every resource group of an environment.
const AZD: Tool = {
  name: 'azd',
  binary: bin('azd'),
  valued: /^(-C|--cwd|-e|--environment|-o|--output)$/,
  switches: /^(--debug|--no-prompt|--force|--purge|-h|--help)$/,
  rules: [words('down'), words('infra', 'delete')].map(path => ({
    id: 'az-delete',
    path,
    what: 'azd down without a prompt, or with a purge',
    when: (args: readonly string[], command: string) => isOn(args, /^--(force|purge|no-prompt)$/) || isAzdFed(command),
    loose: 'apart' as const,
  })),
}

// --- Google Cloud ------------------------------------------------------------------------------------------------------------

// A firewall rule, of a network or of a firewall policy, that lets 0.0.0.0/0 reach 22 or 3389. A new rule with no source ranges, tags
// or service accounts takes 0.0.0.0/0; an update changes only what it names, as for an NSG.
const PROTOCOL_PORTS = /^(all|tcp|udp|sctp|6|17|132)(:([\d-]*))?$/i
// The ports an item of --allow names: none for another protocol (icmp, 50), every one for an item that cannot be read.
const portsOf = (item: string) => {
  const found = PROTOCOL_PORTS.exec(item)

  return found !== null ? (found[3] ?? '') : /^[a-z\d]+$/i.test(item) ? '-' : ''
}
// A gcloud list, split at commas or at the delimiter it opens with: ^;^a;b (gcloud topic escaping).
const gcloudList = (list: string) => {
  const [, delimiter = ',', rest = list] = /^\^([^^]+)\^([^]*)$/.exec(list) ?? []

  return rest
    .split(delimiter)
    .map(one => one.trim())
    .filter(Boolean)
}
const firewallOpen = (isCreate: boolean) => (args: readonly string[]) => {
  if (/^(egress|out)$/i.test(valuesOf(args, /^--direction$/).at(-1) ?? '') || /^(deny|goto_next)$/i.test(valuesOf(args, /^--action$/).at(-1) ?? '')) {
    return false
  }

  const sources = valuesOf(args, /^--(source-ranges|src-ip-ranges|src-network-(scope|type|context))$/).flatMap(gcloudList)
  const rules = valuesOf(args, /^--(allow|rules|layer4-configs)$/).flatMap(gcloudList)
  // An update that turns a rule to allow or ingress, as for an NSG.
  const isTurned = !isCreate && valuesOf(args, /^--(action|direction)$/).length > 0
  const hasOtherSource = valuesOf(args, /^--(source-(tags|service-accounts)|src-(secure-tags|address-groups|fqdns|region-codes|threat-intelligence|networks))$/).length > 0
  const isOpen = sources.length > 0 ? sources.some(one => isFilled(one) || isOpenSource(one)) : isCreate ? !hasOtherSource : undefined
  const isManagement =
    rules.length > 0 ? rules.some(one => isFilled(one) || coversManagement(portsOf(one))) : isCreate ? false : undefined

  return isOpen !== false && isManagement !== false && (isTurned || isOpen !== undefined || isManagement !== undefined)
}

// allUsers and allAuthenticatedUsers as members (allUsers:objectViewer, -u AllUsers:R, --member=allUsers), a public canned ACL
// (-a public-read, --predefined-acl=publicRead), and public access prevention turned off.
const PUBLIC_GCS =
  /(^|[=:,])(allusers|allauthenticatedusers)(?![\w./-])|(^|[=,])(public-?read(-?write)?|authenticated-?read)$|^--no-public-access-prevention$|^--public-access-prevention=(inherited|unspecified)$/i

// rm -r of a whole bucket, or rm of all in it by a wildcard: gs://b, gs://b/, gs://b/**.
const removesBucket = (args: readonly string[], rest: readonly string[]) =>
  rest.some(one => /^gs:\/\/[^/]+\/\*+$/i.test(one)) || (args.some(one => /^(-\w*[rR]\w*|--recursive)$/.test(one)) && rest.some(one => /^gs:\/\/[^/]+\/?$/i.test(one)))

const GCLOUD_VALUED =
  /^(--project|--account|--configuration|--format|--flatten|--verbosity|--impersonate-service-account|--billing-project|--trace-token|--access-token-file|--filter|--limit|--page-size|--sort-by|--region|--zone|--location)$/
const GCLOUD: Tool = {
  name: 'gcloud',
  binary: bin('gcloud'),
  valued: GCLOUD_VALUED,
  switches: /^(-q|--quiet|--log-http|--(no-)?user-output-enabled|-h|--help|--async|--(no-)?disabled|--(no-)?enable-logging)$/,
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
      path: words('org-policies', 'set-policy|reset|delete|enable-enforce|disable-enforce|allow|deny|set|(set|delete)-custom-constraint'),
      what: 'an organization policy change',
    },
    {
      id: 'gcp-org-policy',
      path: words('resource-manager', 'org-policies', 'set-policy|reset|delete|enable-enforce|disable-enforce|allow|deny|set'),
      what: 'an organization policy change',
    },
    // Logs routed away or dropped: sinks, buckets, exclusions, the default sink settings.
    { id: 'gcp-logging', path: words('logging', 'sinks|buckets', 'delete|update'), what: 'a logging sink or bucket changed or deleted' },
    { id: 'gcp-logging', path: words('logging', 'logs', 'delete'), what: 'every entry of a log deleted' },
    { id: 'gcp-logging', path: words('logging', 'exclusions', 'create|update'), what: 'a logging exclusion' },
    { id: 'gcp-logging', path: words('logging', 'settings', 'update'), what: 'gcloud logging settings update' },
    {
      id: 'gcp-logging',
      path: words('services', 'disable'),
      what: 'the logging or Security Command Center API disabled',
      when: (_, __, { rest }) => rest.some(one => isFilled(one) || /(^|\/)(logging|securitycenter(management)?)(\.googleapis\.com)?$/i.test(one)),
      loose: true,
    },
    { id: 'gcp-kms', path: words('kms', 'keys', 'versions', 'destroy'), what: 'gcloud kms keys versions destroy' },
    { id: 'gcp-storage', path: words('storage'), what: 'a Cloud Storage bucket or object opened to the public', when: args => args.some(one => PUBLIC_GCS.test(one)), loose: true },
    { id: 'gcp-delete', path: words('projects', 'delete'), what: 'gcloud projects delete' },
    { id: 'gcp-delete', path: words('resource-manager', 'folders', 'delete'), what: 'gcloud resource-manager folders delete' },
    // One resource by its type, as for az.
    // shortcut: a list of known types, so another type's delete runs; add the row when one bites.
    ...[
      words('compute', 'instances|disks|snapshots|images|machine-images|instance-groups|instance-templates|networks|routers', 'delete'),
      words('compute', 'networks', 'subnets', 'delete'),
      words('compute', 'instance-groups', 'managed|unmanaged', 'delete'),
      words('sql|spanner', 'instances|databases|backups', 'delete'),
      words('bigtable', 'instances|clusters|backups', 'delete'),
      words('firestore|alloydb|redis|memcache|filestore', 'databases|instances|clusters|backups', 'delete'),
      words('container|dataproc', 'clusters|node-pools', 'delete'),
      words('storage', 'buckets', 'delete'),
      words('iam', 'service-accounts', 'delete|disable'),
      words('run', 'services|jobs', 'delete'),
      words('functions', 'delete'),
      words('app', 'services|versions', 'delete'),
      words('secrets', 'delete'),
      words('secrets', 'versions', 'destroy'),
      words('pubsub', 'topics|subscriptions', 'delete'),
      words('dns', 'managed-zones', 'delete'),
      words('artifacts', 'repositories', 'delete'),
      words('composer', 'environments', 'delete'),
    ].map(path => ({ id: 'gcp-delete', path, what: 'a Google Cloud resource deleted', when: (args: readonly string[]) => !asksHelp(args, GCLOUD) })),
    { id: 'gcp-delete', path: words('storage', 'rm'), what: 'every object of a bucket deleted', when: (args, _, { rest }) => removesBucket(args, rest) },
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
    ...[true, false].map(isCreate => ({
      id: 'gcp-firewall',
      path: words('compute', '(network-)?firewall-policies', 'rules', isCreate ? 'create' : 'update'),
      what: 'a firewall policy rule opening 22 or 3389 to 0.0.0.0/0',
      when: firewallOpen(isCreate),
      loose: 'apart' as const,
    })),
    // Security Command Center: notifications deleted, findings muted, a service or module disabled.
    {
      id: 'gcp-scc',
      path: words('scc'),
      what: 'Security Command Center turned off or muted',
      when: (args, _, { rest }) =>
        rest.some(one => /^(delete|disable|set-mute)$/i.test(one)) ||
        (rest.some(one => /^mute-?configs$/i.test(one)) && rest.some(one => /^(create|update)$/i.test(one))) ||
        // bulk-mute mutes unless told another state.
        (rest.some(one => /^bulk-mute$/i.test(one)) && !/^undefined$/i.test(valuesOf(args, /^--mute-state$/).at(-1) ?? '')) ||
        args.some(one => /DISABLED|INACTIVE|MUTED/i.test(one)),
      loose: true,
    },
  ],
}

// gsutil's short scopes (-g All:R, AllAuth:R), and values glued to their option (-uAllUsers:R, -apublic-read).
const PUBLIC_GSUTIL = /^(-\w{0,9})?(all|allauth|allusers|allauthenticatedusers):|^-\w{0,9}a(public-?read(-?write)?|authenticated-?read)$/i

// The canned ACL as a request header: -h x-goog-acl:public-read, -h "x-goog-acl: public-read".
const PUBLIC_HEADER = /^(-\w{0,9}h)?\s{0,8}x-(goog|amz)-acl\s{0,8}:\s{0,8}(public-?read(-?write)?|authenticated-?read)/i

const GSUTIL: Tool = {
  name: 'gsutil',
  binary: bin('gsutil'),
  valued: /^(-o|-h|-u|-i)$/,
  // Not -r: a filled-in word after it is most often the path to copy (gsutil cp -r $DIR gs://b).
  switches: /^(-m|-q|-D|-DD)$/,
  rules: [
    { id: 'gcp-iam', path: words('iam', 'ch|set'), what: 'a bucket IAM policy change' },
    { id: 'gcp-delete', path: words('rb'), what: 'gsutil rb' },
    { id: 'gcp-delete', path: words('rm'), what: 'every object of a bucket deleted', when: (args, _, { rest }) => removesBucket(args, rest) },
    {
      id: 'gcp-storage',
      path: words('acl|defacl|cp|mv|rsync|rewrite|compose'),
      what: 'a Cloud Storage bucket or object opened to the public',
      when: args => args.some(one => PUBLIC_GCS.test(one) || PUBLIC_GSUTIL.test(one) || PUBLIC_HEADER.test(one)),
      loose: true,
    },
    { id: 'gcp-storage', path: words('setmeta'), what: 'a Cloud Storage object opened to the public', when: args => args.some(one => PUBLIC_HEADER.test(one)) },
    { id: 'gcp-storage', path: words('pap', 'set'), what: 'public access prevention turned off', when: args => args.some(one => /^(unspecified|inherited)$/i.test(one)), loose: true },
  ],
}

// --- Kubernetes --------------------------------------------------------------------------------------------------------------

// kubecolor hands its words on, and k is the alias most shells give it.
const KUBECTLS = 'kubectl|kubecolor|oc|k3s|microk8s|microk8s\\.kubectl'
const KUBECTL_ALIAS = bin('k')
// Cluster tools that carry a kubectl beside verbs of their own (minikube delete --all), so only what follows that word is read as one.
const CARRIERS = ['minikube', 'k0s'].map(name => [name, bin(name)] as const)
const KUBECTL_LIKE = bin(`${KUBECTLS}|k|minikube|k0s`)
const KUBE_VALUED =
  /^(-n|--namespace|--context|--cluster|--kubeconfig|--user|-s|--server|--token|--as|--as-group|--as-uid|--request-timeout|--cache-dir|--certificate-authority|--client-certificate|--client-key|--tls-server-name|-v|--v|--log-file|--log-dir|--vmodule|--password|--username|--profile|--profile-output|-l|--selector|-o|--output|-f|--filename|-k|--kustomize|-c|--container|--field-selector|--template|-L|--label-columns|--clusterrole|--group|--serviceaccount|--grace-period|--timeout)$/
const KUBE_SWITCHES =
  /^(-i|--stdin|-t|--tty|-q|--quiet|-A|--all-namespaces|--all|--force|--now|--ignore-not-found|--wait|--interactive|-R|--recursive|-w|--watch|--dry-run|--insecure-skip-tls-verify|--match-server-version|--disable-compression|--warnings-as-errors|--save-config|--validate|--show-managed-fields|--allow-missing-template-keys|-h|--help)$/
// Kinds whose delete takes everything in them, or data with them: namespaces (OpenShift's projects), CRDs (and every custom resource),
// persistent volumes.
const KUBE_KIND = /^(namespaces?|ns|projects?|customresourcedefinitions?|crds?|persistentvolumes?|pv)$/i
// The kinds a call names: ns,pod x; ns/x pod/y; a fully named kind (customresourcedefinitions.apiextensions.k8s.io).
const kubeKinds = ({ rest, firsts }: More) =>
  [...firsts.flatMap(one => one.split(',')), ...rest.filter(one => one.includes('/'))].map(one => (one.split('/')[0] ?? '').split('.')[0] ?? '')
const kubeDeleteDenied = (args: readonly string[], _: string, more: More) =>
  more.firsts.some(isFilled) || kubeKinds(more).some(one => KUBE_KIND.test(one)) || isOn(args, /^(--all|--all-namespaces|-A)$/)
const isClusterAdmin = (args: readonly string[]) => valueIs(args, /^--clusterrole$/, /^cluster-admin$/i)
// The variables a command sets to a written value before anything else (NS=web; kubectl cp f web-0:/f -n $NS), as long as nothing after
// that can change one: only programs that set no variable, and no group, substitution, escape or $ in single quotes.
const SET_FIRST = /^\s*(?:(?:export[ \t]+)?[a-z]\w*=(?:[\w.-]+|"[\w.-]+"|'[\w.-]+')[ \t]*(?:;|\r?\n|&&)\s*)+/i
const SETS_NOTHING = /^\s*(?:(?:kubectl|oc|helm|sleep|grep|head|tail|wc|jq)(?:\s|$)|$)/
const setFirst = perCommand((command): ReadonlyMap<string, string> => {
  const first = SET_FIRST.exec(command)?.[0] ?? ''
  const rest = command.slice(first.length)

  if (/[(`\\]|'[^']*\$/.test(rest) || !rest.split(/;|\r?\n|\|\|?|(?<!>)&&?(?!>)/).every(one => SETS_NOTHING.test(one))) {
    return new Map()
  }

  // The last value wins, as in the shell.
  return new Map([...first.matchAll(/(\w+)=["']?([\w.-]+)/g)].map(([, name = '', value = '']) => [name, value]))
})
// Whether a namespace is kube-system, or may be. IFS can split a value, so one that only holds the name counts.
const isKubeSystem = (namespace: string, command: string) => {
  const name = /^\$(?:(\w+)|\{(\w+)\})$/.exec(namespace)
  const value = setFirst(command).get(name?.[1] ?? name?.[2] ?? '')

  return value === undefined ? isFilled(namespace) || /^kube-system$/i.test(namespace) : /kube-system/i.test(value)
}
// Into kube-system: by the namespace option, or a copy's namespace/pod:path. `own`: the words where a filled-in namespace counts.
const isInKubeSystem = (args: readonly string[], own: readonly string[], rest: readonly string[], command: string) =>
  valuesOf(own, /^(-n|--namespace)$/).some(one => isKubeSystem(one, command)) ||
  valuesOf(args, /^(-n|--namespace)$/).some(one => /^kube-system$/i.test(one)) ||
  rest.some(one => /^kube-system\/[^:]+:/i.test(one))
// The words before the command run in the pod, whose own -n is no namespace: up to --, and for rsh also up to the pod's name.
const beforePodCommand = (args: readonly string[], pod?: string) => {
  const ends = [args.indexOf('--'), pod === undefined ? -1 : args.lastIndexOf(pod)].filter(at => at >= 0)

  return ends.length > 0 ? args.slice(0, Math.min(...ends)) : args
}
// The same, only where that is sure: a -- that no option before it may take as its value, a plain word right after rsh's pod.
const surelyBefore = (args: readonly string[], pod?: string) => {
  const isPlain = (word: string | undefined) => word !== undefined && !isOption(word) && !isFilled(word)
  const mayTake = (word: string) => isOption(word) && !/=|^-[itq]+$/.test(word) && !KUBE_SWITCHES.test(word)
  const dashes = args.findIndex((one, i) => one === '--' && !mayTake(args[i - 1] ?? ''))
  const at = isPlain(pod) ? args.lastIndexOf(pod ?? '') : -1
  const ends = [dashes, at >= 0 && isPlain(args[at + 1]) ? at : -1].filter(one => one >= 0)

  return ends.length > 0 ? args.slice(0, Math.min(...ends)) : args
}
const OR_UNKNOWN = '(or a namespace the shell fills in: write its name or, in bash only, start the command with NS=name;)'
const isRoleGranted = (_: readonly string[], __: string, { firsts }: More) => firsts.some(one => isFilled(one) || /^cluster-admin$/i.test(one))

// A binding to cluster-admin written in the command as YAML or JSON: a heredoc, a here-string, a piped echo, a file made just before.
// shortcut: any cluster-admin beside any binding counts, whichever object it stands in; parse the manifest if that bites.
const BINDS_ADMIN = perCommand(command => {
  const text = command
    .replace(/[\\`]n/g, '\n')
    // A line that is only a comment, with nothing in it that could end a string or be a key once the # is taken off.
    .replace(/^[ \t]*#[^\n:"'\\`$%{}]*$/gm, '')
    .replace(/["'\\]/g, '')

  return /\bkind[ \t]{0,8}:\s{0,8}(cluster)?rolebinding(list)?\b/i.test(text) && /\bcluster-admin\b/i.test(text)
})
// The same binding made by a dry run, whose output another call applies: kubectl create clusterrolebinding x ... --dry-run=client -o yaml | kubectl apply -f -.
// shortcut: any manifest applied in the same command counts as that output.
const MAKES_ADMIN = perCommand(command =>
  [...invocations(command, KUBECTL_LIKE, true), ...namedByShell(command)].some(args => args.some(one => /^(cluster)?rolebinding$/i.test(one)) && isClusterAdmin(args)),
)
const TAKES_MANIFEST = /^(-[fkR]|--(filename|kustomize)(=|$))/

const KUBECTL: Tool = {
  name: 'kubectl',
  // oc is OpenShift's kubectl; k3s and microk8s carry one (k3s kubectl, microk8s kubectl, microk8s.kubectl).
  binary: bin(KUBECTLS),
  valued: KUBE_VALUED,
  switches: KUBE_SWITCHES,
  bare: '--cascade',
  lead: /^kubectl$/,
  hasDryRun: true,
  rules: [
    // shortcut: delete -f and -k read files the guard does not, and a filled-in name (delete pod $POD) runs; read them if that bites.
    { id: 'k8s-delete', path: words('delete'), what: 'kubectl delete of a namespace, CRD or persistent volume, or with --all', when: kubeDeleteDenied },
    // Evicts every pod of a node. cordon and scale are undone by one more call, so they run.
    ...[words('drain'), words('adm', 'drain')].map(path => ({ id: 'k8s-delete', path, what: 'kubectl drain, which evicts every pod of a node', when: (args: readonly string[]) => !asksHelp(args, KUBECTL) })),
    // shortcut: with -l and no allowlist kubectl's default list also holds namespaces, and that form runs; deny it if that bites.
    {
      id: 'k8s-delete',
      path: words('apply'),
      what: 'kubectl apply --prune with --all or a list that names namespaces, CRDs or persistent volumes',
      when: args =>
        isOn(args, /^--prune$/) &&
        (isOn(args, /^--all$/) || valueIs(args, /^--prune-(allow|white)list$/, /(^|[/,])(namespace|persistentvolume|customresourcedefinition)(,|$)/i)),
    },
    // --raw sends a DELETE to an API path, --dry-run or not.
    { id: 'k8s-delete', path: words('delete'), what: 'kubectl delete --raw', when: args => args.some(one => /^--raw(=|$)/.test(one)), noDryRun: true },
    {
      id: 'k8s-admin',
      path: words('create', 'clusterrolebinding'),
      what: 'a cluster role binding to cluster-admin',
      when: isClusterAdmin,
      loose: true,
    },
    { id: 'k8s-admin', path: words('create', 'rolebinding'), what: 'a role binding to cluster-admin', when: isClusterAdmin },
    ...[words('apply|create|replace'), words('auth', 'reconcile')].map(path => ({
      id: 'k8s-admin',
      path,
      what: 'a manifest that binds cluster-admin',
      when: (args: readonly string[], command: string) => BINDS_ADMIN(command) || (args.some(one => TAKES_MANIFEST.test(one) || isFilled(one)) && MAKES_ADMIN(command)),
    })),
    { id: 'k8s-admin', path: words('adm', 'policy', 'add-(cluster-)?role-to-(user|group)'), what: 'cluster-admin granted', when: isRoleGranted },
    { id: 'k8s-admin', path: words('policy', 'add-role-to-(user|group)'), what: 'cluster-admin granted', when: isRoleGranted },
    ...[words('set', 'subject'), words('patch|edit')].map(path => ({
      id: 'k8s-admin',
      path,
      what: 'a cluster role binding change',
      when: (_: readonly string[], __: string, more: More) => kubeKinds(more).some(one => /^clusterrolebindings?$/i.test(one)),
    })),
    // shortcut: a filled-in pod name (exec $POD) runs, though it could carry -n kube-system; read it if that bites.
    { id: 'k8s-exec', path: words('exec'), what: `kubectl exec into kube-system ${OR_UNKNOWN}`, when: (args, command, { rest }) => isInKubeSystem(args, args, rest, command), noDryRun: true },
    {
      id: 'k8s-exec',
      path: words('rsh'),
      what: `oc rsh into kube-system ${OR_UNKNOWN}`,
      when: (args, command, { rest, firsts }) => isInKubeSystem(surelyBefore(args, firsts.at(-1)), beforePodCommand(args, firsts.at(-1)), rest, command),
      noDryRun: true,
    },
    {
      id: 'k8s-exec',
      path: words('debug|attach|cp|rsync'),
      what: `a debug, attach or copy into kube-system ${OR_UNKNOWN}`,
      when: (args, command, { rest }) => isInKubeSystem(surelyBefore(args), beforePodCommand(args), rest, command),
      noDryRun: true,
    },
  ],
}

// Whether the command gives the variable `name` the value, or a filled-in one, by any setter (X=$NS, Set-Item Env:X prod,
// printf -v X prod); $X alone reads it.
const setsTo = (name: string, value: string) => {
  const set = new RegExp(r`(?<!\$\{?)${name}["'}]?[ \t]{0,4}(?:(?:[=,]|<<<|-Value\b:?)[ \t]{0,4})?["']?(?:${value}|(?!\$(?:null|false)\b)[$\x60%!])`, 'i')

  return perCommand(command => set.test(command))
}
const HELM_SETS_PROD = setsTo('HELM_NAMESPACE', 'prod')
const HELM_NAMES_PROD = perCommand(command => /HELM_NAMESPACE\s*[=:]\s*["']?prod/i.test(command))

const HELM: Tool = {
  name: 'helm',
  binary: bin('helm3?'),
  hasDryRun: true,
  switches: /^(--debug|--dry-run|--keep-history|--no-hooks|--wait|--ignore-not-found|--kube-insecure-skip-tls-verify|-h|--help)$/,
  valued:
    /^(-n|--namespace|--kube-context|--kubeconfig|--kube-apiserver|--kube-as-user|--kube-as-group|--kube-token|--kube-ca-file|--kube-tls-server-name|--registry-config|--repository-cache|--repository-config|--burst-limit|--qps|--timeout|--description|--cascade)$/,
  rules: [
    {
      id: 'helm-uninstall',
      path: words('uninstall|un|delete|del'),
      what: 'helm uninstall in a prod namespace',
      when: (args, command, { env }) =>
        valueIs(args, /^(-n|--namespace)$/, /^prod/i) ||
        HELM_NAMES_PROD(command) ||
        ((/^\s*prod/i.test(env.helmNamespace ?? '') || HELM_SETS_PROD(command)) && valuesOf(sureWords(args, HELM), /^(-n|--namespace)$/).length === 0),
    },
  ],
}

// --- Pulumi and CDK ----------------------------------------------------------------------------------------------------------

const PULUMI_BIN = bin('pulumi')
const PS_EMPTY = r`(?:\$null|\$false|""|'')`
// The mentions of a switch variable (PULUMI_SKIP_CONFIRMATIONS, CDK_YES) that leave it off, each read from the end of its name.
const leavesOff = (name: string) => [
  // Set to false: X=false, 'X', 'false'.
  r`["'}]?[ \t]{0,4}[=:,]?[ \t]{0,4}["']?(?:false|0)\b`,
  // Taken away: unset -v A X, export -n X, env -u X, Remove-Item -Path Env:X.
  r`(?<=(?:\b(?:unset|export[ \t]{1,4}-n)(?:[ \t]{1,4}(?:-v|\w{1,64})){0,8}|[ \t]-u|--unset|\b(?:Remove-Item|ri|rm|del)(?:[ \t]{1,4}-?\w{1,64}){0,6})[ \t=]{0,4}["']?(?:Env:[\\/]?)?${name})(?!["']?[ \t]{0,4}\+?=)`,
  // Emptied: X= and X='' in a shell, where PowerShell's $env:X = would take what follows; $env:X = $null; SetEnvironmentVariable('X', $null).
  r`(?<!Env:[\\/]?${name})=(?:""|'')?(?=[\s;&|)]|$)`,
  r`(?<=\$\{?env:${name})\}?[ \t]{0,4}=[ \t]{0,4}${PS_EMPTY}(?=[ \t]{0,4}(?:[;\r\n}]|$))`,
  r`["'][ \t]{0,4},[ \t]{0,4}${PS_EMPTY}[ \t]{0,4}[,)]`,
  // Only read or spoken of: $X, ${X:-}, a whole $env:X, "X is not set".
  r`(?<=\$\{?${name})(?![ \t]{0,4}:?=)`,
  r`(?<=\$env:${name})(?=["']?[ \t]{0,4}(?:[;|\r\n]|$))`,
  r`[ \t]is[ \t](?:not[ \t]|un)?set\b`,
]
// Any other mention counts as set: X=1, X=$V, Set-Item Env:X true, printf -v X.
const setsOn = (name: string) => {
  const set = new RegExp(`${name}(?!${leavesOff(name).join('|')})`, 'i')

  return perCommand(command => set.test(command))
}
// From v3.208 pulumi reads any option from PULUMI_OPTION_<NAME>.
const SETS_SKIP = setsOn(r`PULUMI_(?:SKIP_CONFIRMATIONS|OPTION_(?:YES|SKIP_PREVIEW)(?!\w))`)
const SETS_FORCE = setsOn(r`PULUMI_OPTION_FORCE(?!\w)`)
const NAMES_SKIP = perCommand(command => /PULUMI_SKIP_CONFIRMATIONS\s*[=:]\s*["']?(true|1)/i.test(command))
const isSet = (value: string | undefined) => /^\s*(true|t|1)\s*$/i.test(value ?? '')
const skipsConfirm = (args: readonly string[], command: string, { env }: Pick<More, 'env'>) =>
  isOn(args, /^(--yes|-y|--skip-preview|-f)$/) ||
  isSet(env.skipConfirmations) ||
  isSet(env.pulumiYes) ||
  isSet(env.pulumiSkipPreview) ||
  NAMES_SKIP(command) ||
  SETS_SKIP(command)
// pulumi up --plan FILE applies a plan saved by pulumi preview --save-plan FILE, as terraform apply tfplan does.
const savedPlan = (args: readonly string[]) => {
  const plans = valuesOf(args, /^--plan$/)

  // Read as written too: sureWords leaves out an option after --plan, which would make a later word its value.
  return plans.length > 0 && valuesOf(sureWords(args, PULUMI), /^--plan$/).length > 0 && plans.every(one => one !== '' && !isFilled(one))
}
// A plan saved in the same command is applied before anyone reads it. shortcut: a plan of another stack counts too; run them apart.
const planMadeHere = perCommand(command => invocations(command, PULUMI_BIN, true).some(args => args.some(one => /^--save-plan(=|$)/.test(one))))
// A verb other tools have too (watch, deploy --yes) is read after a program the shell names ($PM watch) only where the command names this one.
const names = (tool: string) => {
  const name = new RegExp(tool, 'i')

  return perCommand(command => name.test(command.replace(/["'`\\^]/g, '')))
}
const NAMES_PULUMI = names('pulumi')
const NAMES_CDK = names('cdk')
// Surely a call for help, which runs nothing: --help itself, not a value, not turned off again, and nothing filled in.
const asksHelp = (args: readonly string[], tool: Tool) =>
  sureWords(args, tool).some(one => /^(--help|-h)$/.test(one)) &&
  !args.some((one, i) => isFilled(one) || /^--(help=|no-help)/i.test(one) || (/^(--help|-h)$/.test(one) && OFF.test(args[i + 1] ?? '')))

const PULUMI: Tool = {
  name: 'pulumi',
  binary: PULUMI_BIN,
  valued:
    /^(-C|--cwd|-s|--stack|--color|--tracing|--profiling|-v|--verbose|--plan|--save-plan|-m|--message|-t|--target|--config-file|-p|--parallel|--exec-kind|--exec-agent|--policy-pack|--policy-pack-config|--replace|--secrets-provider|-c|--config)$/,
  switches:
    /^(-y|--yes|-f|--skip-preview|--force|-r|--refresh|--run-program|-d|--debug|--diff|-j|--json|-e|--emoji|--non-interactive|--logflow|--logtostderr|--disable-integrity-checking|-Q|--fully-qualify-stack-names|--continue-on-error|--ignore-protect|--skip-config-validation|--skip-plugin-pre-install|--urns|--expect-no-changes|--exclude-(dependents|protected)|--target-dependents|--preview-only|--remove|--preserve-config|--config-path|--strict|--show-(config|full-output|policy-(exceptions|remediations)|reads|replacement-steps|sames|secrets)|--suppress-(outputs|permalink|progress|stream-logs)|--attach-debugger|--copilot|--neo|-h|--help)$/,
  rules: [
    {
      id: 'pulumi-up-without-plan',
      path: words('up|update'),
      what: 'pulumi up without a saved plan or a preview to review (run `pulumi preview --save-plan=plan.json`, review it, then `pulumi up --plan=plan.json --yes`)',
      when: (args, command, more) => skipsConfirm(args, command, more) && !savedPlan(args),
      loose: true,
    },
    {
      id: 'pulumi-plan-and-apply',
      path: words('up|update'),
      what: 'pulumi up of a plan saved in the same command, so no one reviews it',
      when: (args, command, more) => skipsConfirm(args, command, more) && savedPlan(args) && planMadeHere(command),
    },
    {
      id: 'pulumi-up-without-plan',
      path: words('watch'),
      what: 'pulumi watch, which updates the stack at each change without a plan or a prompt,',
      when: (args, command) => NAMES_PULUMI(command) && !asksHelp(args, PULUMI),
    },
    { id: 'pulumi-destroy', path: words('destroy|down|dn'), what: 'pulumi destroy without a prompt', when: skipsConfirm, loose: true },
    {
      id: 'pulumi-stack-rm',
      path: words('stack', 'rm|remove'),
      what: 'pulumi stack rm --force',
      when: (args, command, { env }) => isOn(args, /^(--force|-f)$/) || isSet(env.pulumiForce) || SETS_FORCE(command),
      loose: true,
    },
  ],
}

const CDK_SETS_NEVER = setsTo('CDK_REQUIRE_APPROVAL', 'never')
const CDK_SETS_DEPLOY = setsOn(r`CDK_(?:YES|WATCH)(?!\w)`)
const CDK_SETS_DESTROY = setsOn(r`CDK_(?:YES|FORCE)(?!\w)`)

const CDK: Tool = {
  name: 'cdk',
  // As a package a runner fetches it may carry a version: npx aws-cdk@2 destroy.
  binary: bin(r`(cdk|aws-cdk)(@[^\s\\/]*)?`),
  split: /^(-a|--app|-c|--context|-t|--tags|--parameters)$/,
  valued:
    /^(-a|--app|-c|--context|-p|--plugin|--profile|--proxy|--ca-bundle-path|-r|--role-arn|-o|--output|--toolkit-stack-name|--require-?[aA]pproval|-O|--outputs-file|--progress|-m|--method|--concurrency|--asset-parallelism|-E|--build-exclude|--parameters|--change-set-name|--notification-arns|-t|--tags)$/,
  rules: [
    // shortcut: requireApproval in cdk.json is not read; a filled-in stack name (deploy $STACK) runs.
    {
      id: 'cdk-no-approval',
      path: words('deploy'),
      what: 'cdk deploy --require-approval never',
      when: args => valueIs(args, /^--require-?approval$/i, /^never$/i),
    },
    // --yes answers the approval prompt, and watch deploys at each change with the approval set to never. Any option may come as CDK_*.
    {
      id: 'cdk-no-approval',
      path: words('deploy'),
      what: 'cdk deploy without its approval prompt (--yes, --watch, or a CDK_ variable that sets one)',
      when: (args, command, { env }) =>
        NAMES_CDK(command) &&
        (isOn(args, /^(--yes|-y|--watch)$/, CDK_OFF) ||
          /^\s*never\s*$/i.test(env.cdkApproval ?? '') ||
          isSet(env.cdkYes) ||
          isSet(env.cdkWatch) ||
          CDK_SETS_NEVER(command) ||
          CDK_SETS_DEPLOY(command)),
    },
    { id: 'cdk-no-approval', path: words('watch'), what: 'cdk watch, which deploys at each change without approval,', when: (args, command) => NAMES_CDK(command) && !asksHelp(args, CDK) },
    { id: 'cdk-destroy', path: words('destroy'), what: 'cdk destroy --force', when: args => isOn(args, /^(--force|-f)$/, CDK_OFF) },
    {
      id: 'cdk-destroy',
      path: words('destroy'),
      what: 'cdk destroy without a prompt',
      when: (args, command, { env }) => NAMES_CDK(command) && (isOn(args, /^(--yes|-y)$/, CDK_OFF) || isSet(env.cdkYes) || isSet(env.cdkForce) || CDK_SETS_DESTROY(command)),
    },
  ],
}

const TOOLS: readonly Tool[] = [AZ, AZD, GCLOUD, GSUTIL, KUBECTL, HELM, PULUMI, CDK]

// Read verbs: a filled-in word after one is a name (gcloud compute instances describe $VM), not the operation.
// Whole words, or with a hyphenated suffix (get-iam-policy): `logging` is a group, not a log read.
const READ_VERB = /^(describe|list|show|get|exists|search|read|tail|wait|query|download|cat|ls|logs?|versions?|help)(-[\w-]+)?$/i

// The operation of a gcloud call: what stands after it is a name or a value.
const LEAF_VERB = /^(create|update|delete|deploy|submit)$/i

// Where the words after the rule's path start, for each way it can be read, or 'filled' when a filled-in word stands where the rest of
// the path would. A maybe-value is read both as a word of the path and as none.
const pathMatch = (path: readonly Place[], rule: Rule, tool: Tool, wild: boolean): 'filled' | number[] => {
  const ends: number[] = []
  // How many of the rule's words have been found, in each reading still open.
  let found = new Set([0])
  let seen = 0
  let leads = 0
  let isLogging = false
  let isPastVerb = false
  // Whether a word that surely belongs to the path, or to a split value, has been read.
  let isSettled = false

  for (const [at, { word, isMaybe, isPart }] of path.entries()) {
    // A filled-in word may be several words: the rest of the path (az $ARGS, kubectl $VERB ns x).
    // Not in gcloud's logging group, for an `anywhere` rule: a word there is most often a log or a sink (gcloud logging write $LOG x).
    // Nor, for one, past the fifth word where it is an option's value or follows the operation (gcloud run deploy --image i --memory m $NAME).
    // Nor after cdk --app x deploy, where it is a stack.
    if (isFilled(word)) {
      const isArgument = rule.anywhere === true ? at - leads >= 5 && (isMaybe || isPastVerb || isNamed(word)) : isPart && isSettled

      if (wild && !isLogging && !isArgument) {
        return 'filled'
      }

      if (isMaybe || isArgument) {
        continue
      }

      return ends
    }

    if (rule.anywhere) {
      if (rule.path.some(one => one.test(word))) {
        return [at + 1]
      }

      if (isMaybe) {
        continue
      }

      if (tool.lead?.test(word)) {
        leads++
        continue
      }

      if (READ_VERB.test(word) || ++seen >= 5) {
        return ends
      }

      isLogging ||= /^logging$/i.test(word)
      isPastVerb ||= LEAF_VERB.test(word)

      continue
    }

    isSettled ||= !isMaybe

    const next = new Set<number>()

    for (const count of found) {
      if (isMaybe || isPart || (count === 0 && tool.lead?.test(word))) {
        next.add(count)
      }

      if (rule.path[count]?.test(word)) {
        if (count + 1 === rule.path.length) {
          ends.push(at + 1)
        } else {
          next.add(count + 1)
        }
      }
    }

    if (next.size === 0) {
      return ends
    }

    found = next
  }

  return ends
}

// gcloud reads any options from this file.
const FLAGS_FILE = /^--flags-file(=|$)/

// More readings of one call's path than are tried one by one: denied, so the work stays linear.
const MOST_READINGS = 64

// The rule a call to `tool` breaks, as its id and reason. `wild` reads a filled-in word as the operation; a program the shell names
// is read without it, so $EDITOR "$FILE" passes.
const toolRefusal = (tool: Tool, typed: readonly string[], command: string, wild: boolean, env: Env): [rule: string, reason: string] | undefined => {
  const given = tool.readsFiles ? typed.map(one => one.replace(/^([^=]*=)?@(?=.)/, `$1${FROM_FILE}@`)) : typed
  const apart = ungroup(given, tool.valued)

  // Read as written too: a dash and letters may be one option, not a group.
  for (const args of apart.length === given.length ? [given] : [given, apart]) {
    const path = positional(args, tool)

    for (const rule of tool.rules) {
      const found = pathMatch(path, rule, tool, wild)

      if (found === 'filled') {
        return [rule.id, `\`${tool.name}\` with an operation the shell fills in may be ${rule.what}, which ${ASK_USER}`]
      }

      if (found.length === 0 || (tool.hasDryRun && !rule.noDryRun && isDryRun(args, tool))) {
        continue
      }

      const isDenied = (from: number) => {
        const places = path.slice(from)
        const first = places.findIndex(one => !one.isMaybe)
        const rest = places.map(one => one.word)

        return rule.when?.(args, command, { rest, firsts: first < 0 ? rest : rest.slice(0, first + 1), env })
      }

      const mayCarry =
        rule.loose !== undefined &&
        ((rule.loose === true ? hasLooseFilled(args, tool.switches) : mayCarryOption(args, command, tool.switches, false)) || args.some(one => FLAGS_FILE.test(one)))

      if (rule.when === undefined || found.length > MOST_READINGS || found.some(isDenied) || mayCarry) {
        return [rule.id, `${rule.what} ${ASK_USER}`]
      }
    }
  }

  return undefined
}

// --- Az PowerShell -----------------------------------------------------------------------------------------------------------

// A parameter's values: -Name v, -Name:v, a comma list (22,3389 or 22, 3389). PowerShell takes any unambiguous prefix, so `name` is a prefix pattern.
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

    const values = colon > 0 ? [word.slice(colon + 1)] : []

    // The next word, and each further one a comma joins to it.
    for (let at = i + 1; at < args.length && !/^-\w/.test(args[at] ?? ''); at++) {
      if (values.length > 0 && !(args[at - 1] ?? '').endsWith(',') && !(args[at] ?? '').startsWith(',')) {
        break
      }

      values.push(args[at] ?? '')
    }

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
// The words that no parameter before them takes: they are bound by position. The common switches, and Set-AzStorageContainerAcl's -PassThru.
const PS_SWITCH = /^-(deb\w*|db|verb\w*|vb|conf\w*|cf|wh\w*|wi|pa\w*)$/i
const psPositional = (args: readonly string[]) => args.filter((word, i) => !/^-\w/.test(word) && (!/^-\w[^:]*$/.test(args[i - 1] ?? '') || PS_SWITCH.test(args[i - 1] ?? '')))
// A container made public: -Permission (or its alias -PublicAccess), or that parameter by position, which stands after the name.
const psContainerOpen = (args: readonly string[]) =>
  psIs(args, /^-P[eu]/i, /^(blob|container)$/i) ||
  psPositional(args).slice(args.some(one => /^-N/i.test(one)) ? 0 : 1).some(one => /^["']?(blob|container)["']?$/i.test(one) || isFilled(one))
// -WhatIf only says what the cmdlet would do. After -- or --% every word is a value, and so is one a comma joins to the value before it.
const isWhatIf = (args: readonly string[]) => {
  const end = args.findIndex(one => /^--%?$/.test(one))

  return args.slice(0, end < 0 ? args.length : end).some((one, i) => /^-WhatIf(:\$true)?$/i.test(one) && !(args[i - 1] ?? '').endsWith(','))
}
// Each call's arguments, and whether it is a -WhatIf: read with a quoted or escaped -Word kept from reading as a parameter, since
// PowerShell passes one as a value (-OutVariable '-WhatIf'). A here-string's body is a value the parser reads as words, so in a
// command with one a -WhatIf allows nothing. As aws-guard reads them.
const cmdletCalls = (command: string, name: RegExp): (readonly [args: readonly string[], isWhatIf: boolean])[] => {
  const read = invocations(command, name, true)
  const strict = read.length > 0 && !/@["'][ \t]*\r?\n/.test(command) ? invocations(command.replace(/(["'`])-/g, '$1‐'), name, true) : []

  return read.map((args, i) => [args, strict.length === read.length && isWhatIf(strict[i] ?? [])])
}

const psNsgOpen = (args: readonly string[]) => {
  if (psValues(args, /^-Ac/i).some(one => /^deny$/i.test(one)) || psValues(args, /^-Di/i).some(one => /^outbound$/i.test(one))) {
    return false
  }

  const sources = psValues(args, /^-SourceAd/i)
  const ports = psValues(args, /^-DestinationP/i)

  return (sources.length === 0 || sources.some(one => isFilled(one) || isOpenSource(one))) && (ports.length === 0 || ports.some(one => isFilled(one) || coversManagement(one)))
}

const always = () => true
// Each cmdlet pattern, what it does, and when it is denied. Module-qualified names (Az.Resources\Remove-AzResourceGroup) count.
const CMDLETS: readonly (readonly [string, string, (args: readonly string[], command: string) => boolean])[] = [
  ['Remove-AzDiagnosticSetting|Remove-AzSubscriptionDiagnosticSetting|Remove-AzLogProfile|Remove-AzOperationalInsightsWorkspace', 'Azure logging removed', always],
  [
    'Set-AzDiagnosticSetting|New-Az(Subscription)?DiagnosticSetting|New-AzDiagnosticSetting(Subscription)?LogSettingsObject',
    'a diagnostic setting with its logs turned off',
    args => psIs(args, /^-En/i, /^(\$false|0)$/i),
  ],
  ['Remove-AzSecurityWorkspaceSetting|Remove-AzSecurityContact', 'a Defender for Cloud setting removed', always],
  ['Set-AzSecurityPricing', 'a Defender for Cloud plan set to Free', args => psIs(args, /^-Pri/i, /^free$/i) || psPositional(args).some(one => /^free$/i.test(one))],
  ['Set-AzSecurityAutoProvisioningSetting', 'Defender for Cloud auto-provisioning turned off', args => !psOn(args, /^-EnableAuto/i)],
  ['New-AzRoleAssignment|Remove-AzRoleAssignment|Set-AzRoleAssignment|New-AzRoleDefinition|Set-AzRoleDefinition|Remove-AzRoleDefinition', 'an Azure role assignment or definition change', always],
  [
    'New-AzRole(Assignment|Eligibility)ScheduleRequest|(New|Update|Remove)-AzRoleManagementPolicy(Assignment)?',
    'an Azure role granted, or its activation rules changed, through Privileged Identity Management',
    always,
  ],
  ['New-AzAD(App|Application|Sp|ServicePrincipal)Credential|New-AzADServicePrincipal|New-AzADAppFederatedCredential|Update-AzADAppFederatedCredential|(New|Update)-AzFederatedIdentityCredentials?|Add-MgApplicationPassword|Add-MgServicePrincipalPassword', 'an Entra app or service principal credential', always],
  ['Remove-AzKeyVault|Remove-AzKeyVaultKey', 'a key vault or key deleted', always],
  ['Remove-AzKeyVaultSecret|Remove-AzKeyVaultCertificate', 'a key vault item purged', args => psOn(args, /^-InR/i)],
  ['New-AzStorageAccount|Set-AzStorageAccount', 'storage public blob access or shared key access turned on', args => psOn(args, /^-Allow[BS]/i)],
  ['New-AzStorageContainer|New-AzDatalakeGen2FileSystem|Set-AzStorageContainerAcl', 'a storage container opened to the public', psContainerOpen],
  ['New-AzRmStorageContainer|Update-AzRmStorageContainer', 'a storage container opened to the public', args => psIs(args, /^-Pu/i, /^(blob|container)$/i)],
  ['Remove-AzResourceGroup|Remove-AzManagementGroup', 'a resource group or management group deleted', always],
  ['Remove-AzResource', 'an Azure resource deleted by its id', always],
  [
    'Remove-Az(VM|Vmss|Disk|Snapshot|Image|AksCluster|ContainerRegistry|WebApp|FunctionApp|ContainerApp|ContainerGroup|CosmosDBAccount|RedisCache|StorageAccount|StorageContainer|RmStorageContainer|StorageShare|SqlServer|SqlDatabase|SqlInstance|SqlElasticPool|PostgreSqlFlexibleServer|MySqlFlexibleServer|VirtualNetwork|NetworkSecurityGroup|LoadBalancer|ApplicationGateway|Firewall|DnsZone|PrivateDnsZone|ServiceBusNamespace|EventHubNamespace|RecoveryServicesVault|ADApplication|ADServicePrincipal|ADUser|ADGroup|UserAssignedIdentity)',
    'an Azure resource deleted',
    always,
  ],
  ['New-AzResourceGroupDeployment', 'a Complete-mode deployment that deletes what its template leaves out', args => psIs(args, /^-Mo/i, /^complete$/i)],
  [
    '(New|Set|Remove)-Az(ResourceGroup|Subscription|ManagementGroup)DeploymentStack',
    'a deployment stack that deletes the resources it no longer manages',
    args => psIs(args, /^-Ac/i, /^delete/i),
  ],
  ['Invoke-AzRestMethod|Invoke-AzRest', 'an Azure REST call with a method other than GET', args => psIs(args, /^-M/i, NOT_READ)],
  ['Update-AzSubscription', 'a subscription cancelled', args => args.some(one => /cancel/i.test(one) || isFilled(one))],
  ['Remove-AzPolicyAssignment|(New|Set|Update)-AzPolicyExemption', 'a policy assignment removed or exempted', always],
  ['(Set|Update|Remove)-AzPolicy(Set)?Definition', 'an Azure Policy definition changed or deleted', always],
  [
    'New-AzPolicyAssignment|Set-AzPolicyAssignment|Update-AzPolicyAssignment',
    'a policy assignment not enforced, or with scopes left out',
    args => psIs(args, /^-En/i, /^donotenforce$/i) || psIs(args, /^-NotS/i, /./),
  ],
  ['New-AzNetworkSecurityRuleConfig|Add-AzNetworkSecurityRuleConfig|Set-AzNetworkSecurityRuleConfig', 'an NSG rule opening 22 or 3389 to the internet', psNsgOpen],
  [
    'New-AzVm',
    'a VM with SSH or RDP open to the internet',
    // The parser hands on @(22,3389) apart, so that form is read from the text.
    (args, command) =>
      psValues(args, /^-Op/i).some(one => isFilled(one) || coversManagement(one)) || /\s-Op\w{0,8}[\s:]\s{0,20}@\([^)]{0,200}(?:\b(?:22|3389)\b|\$)/i.test(command),
  ],
]
const CMDLET_CALLS = CMDLETS.map(([names, what, isDenied]) => [bin(names), what, isDenied] as const)

// python -m azure.cli is az: where the call's own words start after the module, joined to -m or the next word (-mazure.cli, -Im azure.cli),
// and past runpy.
const AZURE_CLI = /^azure\.cli(\.__main__)?$/
const moduleCall = (args: readonly string[]): readonly string[] | undefined => {
  const starts = args.map((word, i) => {
    const joined = /^-\w*?m(.*)$/.exec(word)?.[1]

    if (joined === undefined) {
      return -1
    }

    const at = joined === '' ? i + 1 : i
    const name = joined === '' ? (args[at] ?? '') : joined

    return AZURE_CLI.test(name) ? at + 1 : name === 'runpy' && AZURE_CLI.test(args[at + 1] ?? '') ? at + 2 : -1
  })
  const from = starts.find(one => one >= 0)

  return from === undefined ? undefined : args.slice(from)
}
const PYTHON = bin('python[\\d.]*|py|pypy[\\d.]*')
const PACKAGE_RUNNER = bin('npm|pnpm|yarn|bun|corepack|node(js)?')
// The package's own script, which node starts by its path.
const CDK_SCRIPT = /[\\/]aws-cdk[\\/]bin[\\/]cdk\.js$/i

// --- Inline code -------------------------------------------------------------------------------------------------------------

// Interpreters whose code (python -c, node -e, a heredoc) may start one of the CLIs, and programs with a shell escape (vim -c '!cmd').
// shortcut: a script file's own text, an escape read from stdin and a command line the code builds from pieces pass.
const CODE_RUNNER = bin('i?python[\\d.]*|pypy[\\d.]*|pyw?|node(js)?|deno|bun|tsx|ts-node|perl|ruby|php[\\d.]*|lua(jit|[\\d.]*)|[gmn]?awk|rscript|osascript')
const ESCAPER = bin('n?vim?|ex|view|ipython[\\d.]*|psql|mysql|mariadb|sqlite3|duckdb|gdb|lldb')
const ESCAPE = /(?:^|[\s;|:+%])(?:\\?!|\.(?:shell|system)\s|(?:shell|system)\s)([^\n]+)/g
// Code that starts a program. Without one its strings are text, as in print('az group delete').
const STARTS = new RegExp(
  [
    r`subprocess|child_process|\bpopen|\b(?:Deno|Bun)\.|\bIPC::|\bopen[23]\b|\bgetline\b|do shell script|\$\x60|%x[({[/|!#~^@]|\bqx\s{0,4}[^\w\s,;=)]|azure\.cli`,
    r`\b(?:system2?|exec\w*|spawn\w*|shell_exec|passthru|proc_open|posix_spawn\w*|getoutput)\s{0,4}(?:[([{'"\x60%]|q[qwx]?\b)`,
    // Under another name: from os import system as s, s = os.system.
    r`\bfrom\s{1,4}(?:os|pty|posix)\s{1,4}import\b[^;\n]{0,200}(?:\b(?:system|popen|exec|spawn|posix_spawn)|\*)|\bos\.system\b`,
  ].join('|'),
  'i',
)
// What starts one in some languages only: backticks, a file opened with a pipe ("cmd |", "|-"), awk's print to a pipe.
const STARTS_IN: readonly (readonly [binary: RegExp, starts: RegExp])[] = [
  [bin('perl|ruby|php[\\d.]*'), /`/],
  [bin('perl|ruby'), /\bopen\b[^;\n]{0,200}["']\s{0,4}(?:\|(?!\|)|-\|)/],
  [bin('perl'), /\bopen\b[^;\n]{0,200}(?<!\|)\|-?\s{0,4}["']/],
  [bin('[gmn]?awk'), /\bprintf?\b[^;\n}]{0,200}(?<!\|)\|&?\s{0,4}["\w(]/],
]
// An escaped character outside a string, so each quote is met once; then a string's text: Python's triple quotes, ', ", `, qx() and %x().
const STRING =
  /\\[^]|'''([^]*?)'''|"""([^]*?)"""|'((?:[^'\\\n]|\\[^])*)'|"((?:[^"\\\n]|\\[^])*)"|`((?:[^`\\]|\\[^])*)`|(?:\bq[xw]|%[xw])[({[]([^(){}[\]\n]*)[)}\]]/g
// Perl's and Ruby's other quotes (qw/a b/, qx!a!, %x|a|, qq{a}), read beside the strings, since elsewhere q/ and %x/ are arithmetic.
const OTHER_QUOTE = /(?:\bq[qwx]?|%[xwWqQ])([/|!#~^@])([^\n]*?)\1|(?:\bq[qwx]?\s{0,4}|%[xwWqQ]?)[({[<]([^(){}[\]<>\n]*)[)}\]>]/g
const CLOUD_WORD = /(?<![\w-])(azd?|gcloud|gsutil|kubectl|oc|k3s|k0s|microk8s|helm3?|pulumi|(?:aws-)?cdk)(?!\w)|azure\.cli|\w-(Az|Mg)[A-Z]/i
const quoted = (word: string) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, "'\\''")}'`)

// What one command's inline code, or one tool's input, may hold: more is denied, not read on, so the work stays bounded.
const MOST_CODE_LINES = 200
const MOST_TEXT = 256 * 1024
type Budget = { lines: number; text: number }

// Hands `add` the command lines in code: each string alone, and strings in a row as one call (run(['az', 'group', x, '--yes']),
// spawn('az', ['group'])), from the first and from each that names a CLI, as execvp names it twice. False once `add` takes no more.
const linesInCode = (code: string, addLine: (line: string) => boolean): boolean => {
  // Python's azure.cli takes az's words alone: get_default_cli().invoke(['group', 'delete']).
  const isAz = /azure\.cli/i.test(code)
  const add = (line: string) => addLine(line) && (!isAz || !/^[a-z][\w-]*\s/.test(line) || addLine(`az ${line}`))
  // R's system2("kubectl", c("delete", "ns")) and system2("kubectl", "delete ns x") hand on one line.
  const isJoined = /\bsystem2\b/.test(code)
  const addRow = (row: readonly string[]) =>
    row.length < 2 ||
    ((!isJoined || add(row.join(' '))) && row.every((word, i) => (i > 0 && !TOOLS.some(tool => tool.binary.test(word))) || add(row.slice(i).map(quoted).join(' '))))
  let row: string[] = []
  let end = 0

  for (const found of code.matchAll(STRING)) {
    const written = found.slice(1).find(one => one !== undefined)

    if (written === undefined) {
      continue
    }

    const word = written.replace(/\\([^])/g, (_, one: string) => (one === 'n' ? '\n' : one === 't' ? ' ' : one))

    // What stands between the strings of one call: commas, brackets, a name, but no parenthesis.
    if (found.index - end > 200 || /[;()]/.test(isJoined ? code.slice(end, found.index).replace(/\bc\(/g, '') : code.slice(end, found.index))) {
      if (!addRow(row)) {
        return false
      }

      row = []
    }

    row.push(word)
    end = found.index + found[0].length

    if (/\s/.test(word) && !add(word)) {
      return false
    }
  }

  return addRow(row) && [...code.matchAll(OTHER_QUOTE)].every(([, , marked, bracketed]) => add(marked ?? bracketed ?? ''))
}

const codeRefusal = (command: string, env: Env, budget: Budget): [rule: string, reason: string] | undefined => {
  const textsOf = (binary: RegExp) => invocations(command, binary).flatMap(args => (args.length > 1 ? [...args, args.join(' ')] : args))
  const started = new Set(STARTS_IN.flatMap(([binary, starts]) => textsOf(binary).filter(one => starts.test(one))))
  const escapers = textsOf(ESCAPER)
  const codes = [...textsOf(CODE_RUNNER), ...escapers].filter(one => STARTS.test(one) || started.has(one))
  // PowerShell hands on \" as typed, which the program reads as ".
  const texts = new Set(codes.flatMap(one => (/\\["']/.test(one) ? [one, one.replace(/\\(["'])/g, '$1')] : [one])))
  const lines = new Set<string>()
  const add = (line: string) => {
    if (CLOUD_WORD.test(line.replace(/["'\\^`]/g, '')) && !lines.has(line)) {
      lines.add(line)
      budget.lines += 1
      budget.text += line.length
    }

    return budget.lines <= MOST_CODE_LINES && budget.text <= MOST_TEXT
  }

  if (!escapers.every(one => [...one.matchAll(ESCAPE)].every(([, line = '']) => add(line))) || ![...texts].every(text => linesInCode(text, add))) {
    return ['unreadable', `inline code that names cloud CLIs more often than the guard reads ${ASK_USER}`]
  }

  for (const line of lines) {
    // A string of code need not be a command line: one that cannot be read as such is left, but not for its size.
    const why = line === command ? undefined : unreadable(line)
    const found = line === command || (why !== undefined && !/too complex/.test(why)) ? undefined : refusal(line, env, budget)

    if (found !== undefined) {
      return found
    }
  }

  return undefined
}

// Why a command line is denied: its rule id and the reason, or undefined when it runs.
const refusal = (command: string, env: Env, budget: Budget = { lines: 0, text: 0 }): [rule: string, reason: string] | undefined => {
  // Too long or too nested to read: denied with the parser's reason, not as a guard that failed.
  const why = unreadable(command)

  if (why !== undefined) {
    return ['unreadable', `${why}, so it is not run unread. Give the user the exact command to run themselves with the \`!\` prefix.`]
  }

  for (const tool of TOOLS) {
    // corepack hands on to a package runner. The CDK behind one is read below, where a folder's name (pnpm --filter cdk watch) is told from it.
    const line = tool === CDK ? command.replace(/\bcorepack[ \t]+(?=(?:npm|pnpm|yarn)[ \t])/g, '') : command

    for (const args of invocations(line, tool.binary, true)) {
      const found = toolRefusal(tool, args, command, true, env)

      if (found !== undefined) {
        return found
      }
    }
  }

  // Behind a wrapper k may be a key or a file too (sudo cp a /tmp/k "$X"), so a filled-in word is not taken for its operation.
  for (const args of invocations(command, KUBECTL_ALIAS, true)) {
    const found = toolRefusal(KUBECTL, args, command, false, env)

    if (found !== undefined) {
      return found
    }
  }

  for (const args of invocations(command, PYTHON, true)) {
    const call = moduleCall(args)
    const found = call === undefined ? undefined : toolRefusal(AZ, call, command, true, env)

    if (found !== undefined) {
      return found
    }
  }

  // minikube kubectl -- delete ns x, k0s kc delete ns x: the first -- is taken as the carrier's own, but for k0s, which hands every word
  // on, not where it stands behind a verb that runs a command in a pod (k0s kubectl debug web -- ls).
  for (const [name, binary] of CARRIERS) {
    for (const args of invocations(command, binary, true)) {
      const at = args.findIndex(one => /^(kubectl|kc)$/.test(one))
      const rest = args.slice(at + 1)
      const end = rest.indexOf('--')
      const isKubectls = end < 0 || (name === 'k0s' && rest.slice(0, end).some((one, i) => one === 'debug' && !isOption(rest[i - 1] ?? '')))
      const found = at < 0 ? undefined : toolRefusal(KUBECTL, isKubectls ? rest : rest.toSpliced(end, 1), command, true, env)

      if (found !== undefined) {
        return found
      }
    }
  }

  // A package script named for cdk (npm run cdk -- deploy, yarn cdk deploy, pnpm cdk deploy), as cdk init writes it, or the CDK's
  // own script (node node_modules/aws-cdk/bin/cdk deploy).
  // Any word may be the script, the runner's own options and their values before it (npm --prefix cdk run cdk); the runner takes the
  // first -- after it away. shortcut: a script under another name (npm run deploy) is not read; package.json is not opened.
  for (const args of invocations(command, PACKAGE_RUNNER, true)) {
    const ats = args.flatMap((one, i) => (CDK.binary.test(one) || CDK_SCRIPT.test(one) ? [i] : []))

    if (ats.length > MOST_READINGS) {
      return ['unreadable', `\`cdk\` named more often than the guard reads ${ASK_USER}`]
    }

    for (const at of ats) {
      const rest = args.slice(at + 1)

      // A package's own watch script in a folder named cdk (pnpm --filter cdk watch, yarn workspace cdk watch) is no cdk watch.
      if (rest[0] === 'watch' && /^(--filter|-F|--prefix|-C|--dir|--cwd|-w|--workspace|workspace)$/.test(args[at - 1] ?? '')) {
        continue
      }

      const end = rest.indexOf('--')
      // Far into the line cdk may be a folder or a file (npm test -- packages/cdk $FILE): only a script's place makes a filled-in word its operation.
      const isScript = at <= 2 || /^(run|run-script|exec|x|dlx|--)$/.test(args[at - 1] ?? '')
      const found = toolRefusal(CDK, end < 0 ? rest : rest.toSpliced(end, 1), command, isScript, env)

      if (found !== undefined) {
        return found
      }
    }
  }

  // A program the shell names ($K delete ns x, $(which az) group delete -n x) is read as each tool.
  for (const args of namedByShell(command)) {
    for (const tool of TOOLS) {
      const found = toolRefusal(tool, args, command, false, env)

      if (found !== undefined) {
        return found
      }
    }
  }

  // shortcut: a cmdlet called by a name the text does not show (& (gcm Remove-AzRes*)) is not found; aws-guard reads those, copy it if that bites.
  for (const [name, what, isDenied] of CMDLET_CALLS) {
    if (cmdletCalls(command, name).some(([args, isOnlySaid]) => !isOnlySaid && isDenied(args, command))) {
      return ['az-powershell', `${what} ${ASK_USER}`]
    }
  }

  return codeRefusal(command, env, budget)
}

// The command lines in an MCP tool's input: each string or list under a command-like key (command, cmd, cli_command, script, code,
// input, args), with the arguments beside it, read to 8 levels. As aws-guard reads them.
// shortcut: a list of key names, so a command under another (text, data, run) passes; add the key when a server is seen to use it.
const COMMAND_KEY = /^(((\w+_|cli|shell|bash)?(command|cmd|script|code)|input|keys|program|executable|(cell_?)?source)s?(_?(line|string))?)$/i
const ARGS_KEY = /^(args|arguments|argv)$/i
// Command keys that hold prose as often: without arguments beside it, a line there is read only as it stands.
const PROSE_KEY = /^(input|(cell_?)?source)s?$/i
const MOST_LINES = 64
const asText = (value: unknown): string =>
  Array.isArray(value) ? value.map(asText).join(' ') : typeof value === 'string' ? value : value === null || typeof value === 'object' ? '' : String(value)
// A list as a server that starts the program without a shell hands it over: each item one word, whatever it holds.
const asWords = (value: unknown): string => (Array.isArray(value) ? value.map(one => quoted(asText(one))).join(' ') : asText(value))
// `lines`: the values joined with blanks, as a shell would read them. `listed`: the lists among them read as words. `prose`: more lines,
// from the keys above.
const commandLines = (input: unknown): { lines: string[]; listed: string[]; prose: string[] } => {
  const lines: string[] = []
  const prose: string[] = []
  const listed: string[] = []
  const walk = (node: unknown, depth: number): void => {
    if (node === null || typeof node !== 'object' || depth > 8) {
      return
    }

    const entries = Object.entries(node)
    const args = Array.isArray(node) ? undefined : entries.find(([key]) => ARGS_KEY.test(key))?.[1]
    const isCommand = (key: string) => !Array.isArray(node) && COMMAND_KEY.test(key.replace(/([a-z\d])([A-Z])/g, '$1_$2'))

    if (args !== undefined) {
      const starts = [
        ...(entries.some(([key]) => isCommand(key)) ? [] : ['']),
        ...entries.flatMap(([, value]) => (typeof value === 'string' && TOOLS.some(tool => tool.binary.test(value)) ? [`${value} `] : [])),
      ]

      lines.push(...starts.map(start => start + asText(args)))
      listed.push(...starts.map(start => start + asWords(args)))
    }

    for (const [key, value] of entries) {
      if (isCommand(key) && args === undefined && PROSE_KEY.test(key)) {
        prose.push(asText(value), asWords(value), ...(Array.isArray(value) ? value.filter((one): one is string => typeof one === 'string') : []))
      } else if (isCommand(key)) {
        lines.push(`${asText(value)} ${asText(args ?? '')}`.trim(), ...(Array.isArray(value) ? value.filter((one): one is string => typeof one === 'string') : []))
        listed.push(`${asWords(value)} ${asWords(args ?? '')}`.trim())
      }

      walk(value, depth + 1)
    }
  }

  walk(input, 0)

  return { lines: [...new Set(lines)], listed: listed.filter(one => !lines.includes(one)), prose: [...new Set(prose)].filter(one => !lines.includes(one)) }
}

// The CLIs an MCP server's or its tool's name stands for (mcp__azure__extension_az, mcp__gcloud__run_gcloud_command): such a tool may
// take the arguments alone and add the program's name itself.
const SERVED: readonly (readonly [name: string, program: string])[] = [
  ['az(?![a-z])|azure', 'az'],
  ['azd(?![a-z])', 'azd'],
  ['gcloud|google[_-]?cloud|gcp(?![a-z])', 'gcloud'],
  ['gsutil', 'gsutil'],
  ['kubectl|kubernetes|k8s|openshift', 'kubectl'],
  ['helm(?![a-z])', 'helm'],
  ['pulumi', 'pulumi'],
  ['cdk(?![a-z])', 'cdk'],
]
const servedBy = (tool: string) => {
  const name = tool.replace(/([a-z\d])([A-Z])/g, '$1_$2')

  return SERVED.filter(([pattern]) => new RegExp(`(?<![a-z])(${pattern})`, 'i').test(name)).map(([, program]) => program)
}

// Programs that print, search or record text, none of them an operation of the CLIs above: a line that starts with one is a shell's.
const TEXT_PROGRAM = bin('echo|printf|[efz]?grep|rg|ag|ack|findstr|select-string|sls|write-(output|host)|cat|sed|jq|git|gh')

// Every line to read: those given, and the bare ones with the served program's name before them.
const servedLines = (tool: string, given: readonly string[]) => {
  const programs = servedBy(tool)
  // A line that names a program, a text one included, or starts with no plain word, is read as it stands.
  const bare = given.filter(line => {
    const first = /^\s*(\S*)/.exec(line)?.[1] ?? ''

    return /^["'-]*[a-z]/i.test(first) && !isFilled(first) && !TEXT_PROGRAM.test(first) && !TOOLS.some(one => one.binary.test(first))
  })

  return [...given, ...programs.flatMap(program => bare.map(line => `${program} ${line}`))]
}

// The command lines a Kubernetes, Helm or Pulumi tool stands for when it takes the call in fields: the verb is a word of its name
// (kubectl_delete, namespaces_delete, pulumi-cli-destroy) or its command field (command: 'delete'), the rest fields of its input. A dry-run
// field is not taken for one: a server that does not know it ignores it.
// shortcut: field names of common servers, and no Azure or Google Cloud tool; add them when a server is seen to use others.
const VERB_KEY = /^(command|cmd|sub_?command|operation|action|verb|method)$/i
const KIND_KEY = /^(resource_?(types?|kind)|kinds?|resources?|type)$/i
const NAME_KEY = /^((resource_?)?names?)$/i
const NAMESPACE_KEY = /^((pod_?|target_?)?namespace|ns)$/i
const EVERY_KEY = /^((delete_?)?all|all_?namespaces)$/i
const PLAIN_NAME = /^[\w.,/:-]+$/
const structuredLines = (tool: string, input: unknown): string[] => {
  const programs = servedBy(tool)
  const snake = (name: string) => name.replace(/([a-z\d])([A-Z])/g, '$1_$2').replace(/-/g, '_').toLowerCase()
  const named = snake(tool.replace(/^mcp__.+?__/, '')).split('_').filter(one => !/^(|kubectl|kubernetes|k8s|oc|helm|pulumi|cli|tool)$/.test(one))
  const fields: [key: string, value: string][] = []
  const walk = (node: unknown, key: string, depth: number): void => {
    if (node !== null && typeof node === 'object') {
      if (depth < 8) {
        Object.entries(node).forEach(([name, value]) => walk(value, Array.isArray(node) ? key : snake(name), depth + 1))
      }
    } else {
      fields.push([key, String(node)])
    }
  }

  walk(input, '', 0)

  const under = (key: RegExp) => [...new Set(fields.flatMap(([name, value]) => (key.test(name) && PLAIN_NAME.test(value.trim()) ? [value.trim()] : [])))]
  const verbs = new Set([...(READ_VERB.test(named[0] ?? '') ? [] : named), ...under(VERB_KEY).map(one => one.toLowerCase())])
  const has = (...each: string[]) => each.some(one => verbs.has(one))
  const lines: string[] = []

  if (programs.includes('kubectl')) {
    // What the name holds beside the verb: namespaces, persistent_volume.
    const noun = named.filter(one => !/^(delete|remove|create|or|update|patch|edit|force)$/.test(one)).join('')
    const kinds = [...under(KIND_KEY), ...(PLAIN_NAME.test(noun) ? [noun] : [])].join(',')
    const what = `${kinds} ${under(NAME_KEY).join(' ')}${fields.some(([key, value]) => EVERY_KEY.test(key) && value === 'true') ? ' --all' : ''}`
    const text = JSON.stringify(input)

    lines.push(...(has('delete', 'remove') ? [`kubectl delete ${what}`] : []), ...(has('patch', 'edit') ? [`kubectl patch ${what}`] : []))

    if (
      has('apply', 'create', 'replace', 'update', 'patch', 'edit', 'set', 'add', 'upsert', 'bind') &&
      (BINDS_ADMIN(text) || (/rolebinding/i.test(kinds) && /\bcluster-admin\b/i.test(text)))
    ) {
      lines.push('kubectl create clusterrolebinding x --clusterrole=cluster-admin')
    }

    if (has('exec', 'attach', 'debug', 'cp', 'copy')) {
      lines.push(...under(NAMESPACE_KEY).map(one => `kubectl exec -n ${one} pod`))
    }
  }

  if (programs.includes('helm') && has('uninstall', 'delete', 'remove') && !has('repo', 'plugin', 'registry')) {
    lines.push(`helm uninstall release ${under(NAMESPACE_KEY).map(one => `-n ${one}`).join(' ')}`)
  }

  // Such a tool runs with no prompt.
  if (programs.includes('pulumi')) {
    lines.push(...['destroy', 'up'].filter(one => named.includes(one)).map(one => `pulumi ${one} --yes`))
  }

  return lines
}

// `count`: how many of the lines the input itself gave.
const mcpRefusal = (all: readonly string[], count: number, env: Env): [rule: string, reason: string] | undefined => {
  if (count > MOST_LINES || all.reduce((sum, line) => sum + line.length, 0) > MOST_TEXT) {
    return ['unreadable', `the tool's input is with more command lines than the guard reads. ${ASK_USER}`]
  }

  for (const line of all) {
    const found = refusal(line, env)

    if (found !== undefined) {
      return found
    }
  }

  return undefined
}

// The engine lists the variables a module reads, so each is named where it is read. One that cannot be read counts as set.
const environment = async ($: Parameters<typeof logDecision>[0]): Promise<Env> => ({
  skipConfirmations: await $.env.get('PULUMI_SKIP_CONFIRMATIONS').catch(() => 'true'),
  pulumiYes: await $.env.get('PULUMI_OPTION_YES').catch(() => 'true'),
  pulumiSkipPreview: await $.env.get('PULUMI_OPTION_SKIP_PREVIEW').catch(() => 'true'),
  pulumiForce: await $.env.get('PULUMI_OPTION_FORCE').catch(() => 'true'),
  helmNamespace: await $.env.get('HELM_NAMESPACE').catch(() => 'prod'),
  cdkApproval: await $.env.get('CDK_REQUIRE_APPROVAL').catch(() => 'never'),
  cdkYes: await $.env.get('CDK_YES').catch(() => 'true'),
  cdkForce: await $.env.get('CDK_FORCE').catch(() => 'true'),
  cdkWatch: await $.env.get('CDK_WATCH').catch(() => 'true'),
})

const failed = async ($: Parameters<typeof logDecision>[0], tool: string, input?: string) => {
  await logDecision($, { tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', ...(input === undefined ? {} : { input }) })

  return { deny: `${$.plugin.name}: its guard failed.` }
}

export const register: Register = on => {
  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    const input = e as Parameters<typeof commandOf>[0]
    const command = input.command === undefined || input.command === null ? '' : commandOf(input)
    // NS=web sets nothing in PowerShell, which a terminal tab may be too: behind a ; it is no first assignment (SET_FIRST).
    const isBash = e.tool !== 'PowerShell' && e.tool !== 'mcp__terminal__run_in_terminal'
    const text = isBash ? command : command.replace(/^\s*(?=(?:export[ \t]+)?[a-z]\w*=)/i, ';')
    const env = await environment($)
    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const [rule, reason] = (isPlainRead(e.tool, input.command) ? undefined : (refusal(text, env) ?? refusal(insideOf(text) ?? '', env))) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason: reason && `${reason}${outsideSandbox(e)}`, input: command })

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

    const [rule, reason] = refusal(command, await environment($)) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => (next.called ? next(e) : failed($, e.tool)))

  // Any MCP server's tool handed a command line (an AWS API server's cli_command, a shell server's command and args).
  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }

    if (!tool.startsWith('mcp__') || SHELL_TOOLS.includes(tool) || PREVIEW.includes(tool)) {
      return next(e)
    }

    const read = commandLines(input)
    const lines = [...servedLines(tool, [...read.lines, ...read.listed]), ...read.prose, ...structuredLines(tool, input)]
    const [rule, reason] = (lines.length > 0 ? mcpRefusal(lines, read.lines.length + read.prose.length, await environment($)) : undefined) ?? ['allow', '']

    if (!reason) {
      // The policy's deny rules are tried on each command line, as on a shell tool's.
      for (const line of lines) {
        const out = await settle($, { tool, rule, decision: 'allow', reason, input: line })

        if (out.decision === 'deny') {
          return { deny: `${$.plugin.name}: ${out.reason}` }
        }
      }

      return next(e)
    }

    const out = await settle($, { tool, rule, decision: 'deny', reason, input: JSON.stringify(input) })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => (next.called ? next(e) : failed($, e.tool)))
}
