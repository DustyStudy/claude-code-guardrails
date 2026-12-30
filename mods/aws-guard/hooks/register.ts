import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { isPlainRead } from './plain'
import { outsideSandbox, settle } from './policy'
import { DYNAMIC, commandOf, insideOf, inUnknownFolder, invocations, launchCommandOf, namedByShell, Unreadable, unreadable } from './shell'

// The browser pane's preview_start, here and from a cloud session linked to this machine.
const PREVIEW = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']

// awsv2 is the awscliv2 package's entry point, aws2 the v2 preview's.
const BINARY = /^(.*[\\/])?aws(v?2)?(\.exe|\.cmd)?$/i
// The AWS CLI's container image, which takes the call as the binary does: docker run amazon/aws-cli iam delete-role.
const IMAGE = /(^|\/)aws-cli(:[\w.-]+)?(@sha256:\w+)?$/i
// Programs that run aws from their own arguments and are not among the shared parser's wrappers: python (-m awscli is pip's AWS CLI),
// the package and environment runners, the credential helpers, ssh and the container tools.
// shortcut: a list of names, so a runner not named here hides the call; add it when one is seen in use.
const RUNNER =
  /^(.*[\\/])?(i?py(thon[\d.]*)?w?|pypy[\d.]*|uvx?|poetry|pipx|pipenv|pdm|hatch|rye|conda|mamba|micromamba|pixi|npx|bunx|saml2aws|aws-okta|aws-sso-util|aws-sso|awsume|granted|assume|gimme-aws-creds|chamber|ssh|sshpass|docker|podman|nerdctl|devcontainer|kubectl|nix|cmake|fd|fdfind|rsync|scp|mosh|autossh|dbclient|plink|pssh|pdsh|clush|fab|salt|knife|tsh|multipass|limactl|lima|colima|orb|crictl|ctr|buildah|ansible|abduco|tsp|ts|task-spooler|timelimit|nc|ncat|man|less|tar|sort|zip|xonsh|elvish|osh|ysh|oil|ion|rc|busybox|flox|brew|bundle|foreman|overmind|honcho|pm2|forever)(\.exe|\.cmd)?$/i
// The CLI as the package a runner fetches and runs, the call following it: uvx awscli iam delete-role, pipx run awscli==1.36.0 ...,
// uvx 'awscli>=1.30' ..., uvx awscli[examples] ..., uvx awscliv2 ..., nix run nixpkgs#awscli2 -- ...
const PACKAGE = /(^|[#.])awscli(v?2)?(\[[\w,-]*\])?([=<>~!@][^\s/]*)?$/
// Global options that take a value, which is not the service or the operation.
const VALUE_OPTION =
  /^--(profile|region|output|endpoint-url|query|color|ca-bundle|cli-read-timeout|cli-connect-timeout|cli-binary-format)$/
// Global options that take none, and an option written with its value (--endpoint-url=x): the word after one is not its value.
const NO_VALUE = /^--(debug|no-verify-ssl|no-paginate|no-sign-request|no-cli-pager|(no-)?cli-auto-prompt|version)$|=/
// More option-led words before the operation, or more aws calls in one runner or cmdlet calls in one command, than any real
// command has: denied, not read on, so the work stays linear in the command's length.
const MOST = 64
const TOO_LONG = 'with more options than the guard reads'
const UNREAD = 'with an operation the shell fills in (write a variable that is one value in double quotes: --region "$R")'
// Put in a second reading of the command before each $( ), ` ` and ( ), so the word a substitution stands in or is joined to is
// known: the parser says only that a call has one. A Unicode noncharacter, so no command is written with it.
const MARK = '\uFDD3'
// cmd's variable, also with a substring or replace modifier (%PATH:~0,0% is empty, %X:a=b%), read from its opening: the parser
// splits a modifier's value at its comma, as cmd's own delimiter, though cmd expands it first.
const CMD_VAR = String.raw`[%!]\w+[:%!]`
// A word the shell fills in: a marked substitution, a variable ($OP, ${OP}, $env:OP, cmd's %OP% and !OP!), a glob (r? is rb
// beside a file of that name) or PowerShell's @splat.
const FILLED = new RegExp(String.raw`[$${MARK}*?[]|${CMD_VAR}|^@\w`)
const FEEDS = /(?<![\w-])(?:g?xargs|parallel)(?![\w-])/i
// Put in that second reading before each $ and opening backtick that is not surely inside double quotes: bash splits what an
// unquoted one leaves into words, so `--profile $P` can be `--profile x iam delete-role`. cmd pastes %P% in as text, quoted or not.
const UNQUOTED = '\uFDD4'
const SPLIT = new RegExp(String.raw`${UNQUOTED}|${CMD_VAR}`)
// The verbs of the Organizations and Identity Center writes: no service's name starts with one.
const WRITE_VERB =
  /^(accept|attach|cancel|close|create|decline|delete|deregister|detach|disable|enable|invite|leave|move|provision|put|register|remove|tag|untag|update)-/
const r = String.raw
// The operations denied, by AWS CLI service: what turns off logging or detection, opens S3 to the public, changes who can do what
// in IAM or KMS, or destroys data that IAM often allows. Creating and deploying (create-role, put-object, run-instances) pass.
// shortcut: an SDK script file and a cmdlet name only known at run time pass (see sdkCall and throughVariables); upgrade if those come into use.
// shortcut: a list of known calls, not a read allowlist, so a service or operation not named here runs; add the row when one bites.
const DB_DELETE = 'delete-(tenant-database|db-instance|db-cluster|global-cluster|db-snapshot|db-cluster-snapshot|db-(instance|cluster)-automated-backup)'
const OPERATIONS: Readonly<Record<string, readonly string[]>> = {
  // Any Organizations call but a read.
  organizations: [r`(?!describe-|list-|help$)[a-z][\w-]*`],
  iam: [
    r`(delete|remove)-[\w-]+`,
    '(attach|detach|put)-(user|group|role)-policy',
    'put-(user|role)-permissions-boundary',
    'update-assume-role-policy',
    'create-policy-version',
    'set-default-policy-version',
    'add-user-to-group',
    '(create|update)-(access-key|login-profile)',
    '(upload|update)-(ssh-public-key|signing-certificate)',
    '(create|reset|update)-service-specific-credential',
    'deactivate-mfa-device',
    'update-account-password-policy',
    // Any change to a federation provider: create, update, add or remove a client ID or thumbprint.
    r`(?!get-|list-)[\w-]{0,40}(saml|open-id-connect)-provider[\w-]{0,40}`,
  ],
  // IAM Identity Center: any call but a read hands out account access; its directory's users and groups are who gets it.
  'sso-admin': [r`(?!describe-|list-|get-|help$)[a-z][\w-]*`],
  identitystore: [r`(create|update|delete)-[\w-]+`],
  // A trust anchor or profile lets any certificate the anchor signs take a role; a CRL is what revokes one, and an attribute
  // mapping decides which session tags a certificate sets.
  rolesanywhere: [
    '(create|update|enable)-(trust-anchor|profile)',
    r`delete-[\w-]+`,
    '(import|update|enable|disable)-crl',
    'put-attribute-mapping',
  ],
  // Writes a CSV's static keys into the credentials file. The bare wizard (aws configure) is denied in mutation.
  configure: ['import'],
  kms: [
    'schedule-key-deletion',
    'delete-imported-key-material',
    'disable-key',
    'disable-key-rotation',
    'put-key-policy',
    '(create|revoke|retire)-grant',
    '(delete|disconnect)-custom-key-store',
  ],
  cloudtrail: [
    'stop-logging',
    'stop-event-data-store-ingestion',
    '(delete|update)-(trail|event-data-store)',
    'put-(event|insight)-selectors',
  ],
  guardduty: [
    r`(delete|disassociate)-[\w-]+`,
    'disable-organization-admin-account',
    'stop-monitoring-members',
    r`update-(detector|member-detectors|organization-configuration|malware-[\w-]+)`,
    // A filter can archive findings as they arrive and an IP set can trust an address.
    '(create|update)-(filter|ip-set|trusted-entity-set)',
    'archive-findings',
  ],
  // A recorder put again can record nothing (allSupported=false, an exclusion list).
  configservice: ['stop-configuration-recorder', r`delete-[\w-]+`, 'disassociate-resource-types', 'put-configuration-recorder'],
  securityhub: [
    r`(disable|delete|disassociate)-[\w-]+`,
    'batch-disable-standards',
    'update-standards-control',
    'batch-update-standards-control-associations',
    'update-(organization|security-hub)-configuration',
    // Central configuration: a policy can turn Security Hub off in every account it reaches.
    'update-configuration-policy',
    'start-configuration-policy-(dis)?association',
  ],
  // The other detection services: turned off, their findings archived as they arrive (a filter or archive rule), or an account
  // let go from the administrator that watches it.
  inspector2: ['disable', 'disable-delegated-admin-account', 'disassociate-member', '(create|update)-filter'],
  macie2: [
    'disable-(macie|organization-admin-account)',
    'disassociate-(member|from-administrator-account|from-master-account)',
    'delete-member',
    'update-macie-session',
    '(create|update)-findings-filter',
  ],
  accessanalyzer: ['delete-analyzer', '(create|update|apply)-archive-rule', 'update-findings'],
  detective: ['delete-(graph|members)', 'disable-organization-admin-account', 'disassociate-membership'],
  // Cloud Control creates, changes and deletes any resource type, the guarded ones too (AWS::IAM::Role, AWS::KMS::Key,
  // AWS::S3::BucketPolicy), by a type name that may sit in a variable or a file: every write is denied.
  cloudcontrol: ['(create|update|delete)-resource'],
  // A subscription or metric filter is what feeds a log group to a SIEM or an alarm; an account policy is an account-wide
  // subscription filter, and a destination is where one sends.
  logs: ['delete-log-(group|stream)', 'put-retention-policy', 'delete-(subscription|metric)-filter', 'delete-(account-policy|destination)'],
  ec2: [
    'delete-flow-logs',
    'terminate-instances',
    'delete-(snapshot|volume)',
    'disable-ebs-encryption-by-default',
    'disable-(image|snapshot)-block-public-access',
  ],
  // Terminates an instance as ec2 terminate-instances does.
  autoscaling: ['terminate-instance-in-auto-scaling-group'],
  s3: ['rb'],
  s3api: [
    '(put|delete)-public-access-block',
    '(put|delete)-bucket-policy',
    'put-bucket-acl',
    'delete-bucket-encryption',
    'delete-bucket',
    'delete-objects',
  ],
  // An access point's policy opens the bucket's data as a bucket policy does.
  s3control: ['(put|delete)-public-access-block', 'put-(access-point|multi-region-access-point|bucket)-policy(-for-object-lambda)?'],
  // DocumentDB and Neptune take the RDS API under their own names.
  rds: [DB_DELETE, 'stop-activity-stream'],
  docdb: [DB_DELETE],
  neptune: [DB_DELETE],
  // DocumentDB Elastic clusters and Neptune Analytics graphs are deleted through services of their own.
  'docdb-elastic': ['delete-cluster(-snapshot)?'],
  'neptune-graph': ['delete-graph(-snapshot)?'],
  dynamodb: ['delete-(table|backup)'],
  backup: [r`delete-[\w-]+`],
  efs: ['delete-file-system'],
  fsx: ['delete-(file-system|backup|volume)'],
  redshift: ['delete-cluster(-snapshot)?', 'batch-delete-cluster-snapshots', 'disable-logging'],
  'redshift-serverless': ['delete-(namespace|workgroup|snapshot)'],
  dsql: ['delete-cluster'],
  memorydb: ['delete-(multi-region-)?cluster', 'delete-snapshot'],
  keyspaces: ['delete-(keyspace|table)'],
  'timestream-write': ['delete-(database|table)'],
  'timestream-influxdb': ['delete-db-(instance|cluster)'],
  elasticache: ['delete-(replication-group|global-replication-group|cache-cluster|serverless-cache|snapshot|serverless-cache-snapshot)'],
  opensearch: ['delete-domain'],
  es: ['delete-elasticsearch-domain'],
  opensearchserverless: ['delete-collection'],
  route53: ['delete-hosted-zone', 'delete-query-logging-config'],
  route53resolver: ['(delete|disassociate)-resolver-query-log-config'],
  bedrock: ['delete-model-invocation-logging-configuration'],
  securitylake: [r`delete-[\w-]+`],
  route53domains: ['delete-domain', 'disable-domain-transfer-lock', 'transfer-domain-to-another-aws-account'],
  // Dec 16 pass 2: more stores of data, and the web firewalls and DDoS protection, removed.
  lightsail: ['delete-(relational-database(-snapshot)?|instance(-snapshot)?|disk(-snapshot)?|bucket)'],
  eks: ['delete-cluster'],
  ecr: ['delete-repository', 'batch-delete-image'],
  glacier: ['delete-(vault|archive)'],
  s3tables: ['delete-(table-bucket|table|namespace)'],
  s3vectors: ['delete-(vector-bucket|index)'],
  'cognito-idp': ['delete-user-pool'],
  ssm: ['delete-parameters?'],
  wafv2: ['delete-web-acl', 'disassociate-web-acl', 'delete-logging-configuration'],
  'network-firewall': ['delete-firewall', 'disassociate-firewall-policy'],
  shield: ['delete-(protection|subscription)'],
  // A stack takes every resource it manages with it.
  cloudformation: ['delete-(stack|stack-set|stack-instances)'],
}
const DENIED = new Map(
  Object.entries(OPERATIONS).map(([service, operations]) => [service, new RegExp(`^(${operations.join('|')})$`)]),
)
// Services whose every call but a read is denied: any word is an operation of theirs.
const ANY_WRITE = new Set(['organizations', 'sso-admin'])
const has = (parameter: RegExp) => (args: readonly string[]) => args.some(arg => parameter.test(arg))
// A word the shell fills in (a substitution or a variable; a glob's characters are often a quoted JSON value's), or a file:// the
// CLI reads it from, or an http(s):// one CLI v1 fetches (cli_follow_urlparam is on by default): its value is not read.
const SHELL_FILLED = new RegExp(String.raw`[$${MARK}]|${CMD_VAR}`)
const isShellFilled = (word: string) => SHELL_FILLED.test(word)
// The CLI's shorthand reads a file for one key too: commands@=file://c.txt.
const isUnread = (word: string) => isShellFilled(word) || /^(fileb?|https?):\/\/|@=["']?fileb?:\/\//i.test(word)
// An option `option` names whose value is unread: a variable (--acl $ACL, --acl=$ACL), a file:// (--workflow file://w.json), or a
// substitution the command's text places after it (`valued`: the parser keeps no word where one stood). With `alone`, also a
// substitution after no option, or a variable after none, which can be any option and its value (bash splits $(echo --acl public-read)).
// shortcut: a substitution alone in a call that also has one as an option's value is not told apart; read the places if that bites.
// `isFilled` says which values are unread, when a written value with one filled-in part (docker pull $IMAGE) is ordinary.
const unreadValue =
  (option: RegExp, alone = false, isFilled = isUnread) =>
  (args: readonly string[], valued: ReadonlySet<string> = new Set()): boolean => {
    const options = args.filter(word => valued.has(word))

    return (
      (args.includes(DYNAMIC) && (options.some(word => option.test(word)) || (alone && options.length === 0))) ||
      args.some((arg, i) => {
        const before = args[i - 1] ?? ''

        return (
          (option.test(before) && !before.includes('=') && isFilled(arg)) ||
          (option.test(arg) && arg.includes('=') && isFilled(arg.slice(arg.indexOf('=') + 1))) ||
          (alone && isShellFilled(arg) && !before.startsWith('-'))
        )
      })
    )
  }
// A value that is nothing but what the shell fills in ("$P", "$(cat p.json)") or a file, and a remote shell's command that is
// (commands="$CMD", {"commands":["ls","$CMD"]}). The parser leaves a blank where a substitution stood.
const FILL = String.raw`${UNQUOTED}?["']?${UNQUOTED}?(?:${MARK}|\$(?:\{[^{}]{0,200}\}|(?:env:)?\w+)|[%!]\w+(?::[^%!]{0,200})?[%!])\s*["']?`
const WHOLLY_FILLED = new RegExp(String.raw`^(?:${FILL}$|(?:fileb?|https?):\/\/)|@=["']?fileb?:\/\/`, 'i')
const FILLED_COMMAND = new RegExp(String.raw`(?<!\w)commands?["']?\s*[=:]\s*\[?\s*(?:(?:"[^"]*"|'[^']*'|[^\s"'[\],]+)\s*,\s*)*${FILL}(?=[\],}]|$)`, 'i')
const isWhollyUnread = (word: string) => WHOLLY_FILLED.test(word)
const isRemoteUnread = (word: string) => WHOLLY_FILLED.test(word) || FILLED_COMMAND.test(word)
// Options with no value, by a prefix too, or with it joined: the word after one stands on its own.
const FLAG = /^--(rec\w*|qui\w*|on[\w-]*|dr[\w-]*|no-[\w-]+|debug|debug-session-enabled|(privileged-mode|insecure-ssl|report-build-status)-override)$|=/
// A word that begins with what the shell fills in, so it can be an option (s3://$BUCKET/key cannot): $R, "$R", %R%, @splat.
const LEADS_FILLED = new RegExp(String.raw`^${UNQUOTED}?([$${MARK}]|${CMD_VAR}|@\w)`)
// The words that are no option and no option's value, the service and operation first.
const plainWords = (args: readonly string[]): string[] => {
  let option = ''

  return args.filter((word, i) => {
    const before = args[i - 1] ?? ''

    if (word.startsWith('-')) {
      option = word

      return false
    }

    // shortcut: every word after a list option (--fleet-ids $A $B) is taken for its value, though a variable there can be an option.
    // PowerShell's *> $null stays among the words.
    return !(before.startsWith('-') && !FLAG.test(before)) && !/^[*\d]>{1,2}$/.test(before) && !/^--(groups|[\w-]+-ids|environment-variables-override)$/.test(option)
  })
}
// Any substitution among the arguments can be the option that destroys, and so can a variable or splat among more plain words than
// the call takes (`plain`: s3 rm's one path), or one in an option's own name (--$R). In code a variable may stand past the call's end.
const orDynamic =
  (isDenied: (args: readonly string[]) => boolean, plain = 0) =>
  (args: readonly string[], _valued?: ReadonlySet<string>, isShell = false) => {
    const words = isShell ? plainWords(args) : []

    return (
      args.includes(DYNAMIC) ||
      isDenied(args) ||
      (words.length > 2 + plain && words.some(word => LEADS_FILLED.test(word))) ||
      (isShell && args.some(word => word.startsWith('-') && isShellFilled(word.split('=')[0] ?? '')))
    )
  }
// An ACL that opens objects to anyone (AllUsers) or any AWS account (AuthenticatedUsers): a canned one (the cmdlets' PublicRead
// too) or a grant to their group. An ACL policy given as JSON input is not read.
const PUBLIC_ACL = has(/(^|[:=])(public-?read(-?write)?|authenticated-?read)$|acs\.amazonaws\.com\/groups\/global\/|^--(acc|cli-i)/i)
// By any prefix: --a and --g start no other option of these calls but --generate-cli-skeleton.
const ACL_OPTION = /^--(a|g(r|=|$))/
// A snapshot or image shared with everyone, the group `all`, when added: removing `all` is how a public share is taken back, and
// sharing with one account (a DR copy) runs. A permission given as JSON input or a file is not read. The CLI takes a JSON list
// for a list option too: --values-to-add '["all"]'.
const PUBLIC_SHARE = (args: readonly string[]) =>
  has(/^--cli-i|^fileb?:\/\//i)(args) ||
  (has(/(^|[:=[,\s])["']?all["']?(?=$|[\],\s])|Group["']?\s*[=:]\s*["']?all\b/i)(args) &&
    has(/(^|[:=])["']?add["']?$|^-(-values-to-a|ValuesToA)|_Add$|Add["']?\s*[=:]/i)(args))
// Suppressing a finding hides it; marking one NOTIFIED or RESOLVED still runs. The V2 (OCSF) API sets a StatusId: 3 is Suppressed
// and 5 Archived ("StatusId":3 in JSON, StatusId=3 in shorthand, -StatusId 3 for a cmdlet). The CLI reads a number with Python's
// int(), so 03, +3, ' 3', 0_3 and another script's digit are 3 too, and PowerShell reads 0x3.
const SUPPRESSED = /SUPPRESSED|^--cli-i|StatusId[\s=:"'+0_x]*(?:[35](?!\d)|[^\x00-\x7F])/i
// A --status-id that is a number, but not one written plainly that leaves the finding in view.
const HIDING_STATUS = /^(?!["']?(?:[0124]|99)["']?$)["'\s]*(?:[+\d]|[^\x00-\x7F])/
// An option written as any prefix of its name (--b, --back, --backup-retention-period=0), as the CLI takes it, from its third character.
const prefixOf = (name: string) =>
  new RegExp(`^${name.slice(0, 3)}${[...name.slice(3)].reduceRight((rest, one) => `(?:${one === '-' ? '\\-' : one}${rest})?`, '')}(?==|$)`)
const BACKUP_DAYS = prefixOf('--backup-retention-period')
const anyPrefixOf = (...names: readonly string[]) => new RegExp(names.map(name => prefixOf(name).source).join('|'))
const SHARE_OPTION = anyPrefixOf('--values-to-add', '--group-names', '--launch-permission', '--create-volume-permission', '--operation-type', '--attribute-name')
const DOCUMENT = prefixOf('--document-name')
const BUILDSPEC = prefixOf('--buildspec-override')
const JOB_OVERRIDES = anyPrefixOf('--container-overrides', '--node-overrides', '--ecs-properties-override', '--eks-properties-override')
const STEPS = anyPrefixOf('--steps', '--bootstrap-actions')
const USER_DATA = prefixOf('--user-data')
const PARAMETERS = prefixOf('--parameters')
// An SSM Automation runbook named for what it destroys or turns off (AWS-TerminateEC2Instance, AWSConfigRemediation-DeleteIAMRole).
const RUNBOOK = /Delete|Terminate|Disable|Remove|Detach|Revoke|Deregister|Disassociate|Purge/i
// One as an entry's Name in a batch of associations; an AssociationName is a label.
const BATCH_RUNBOOK = new RegExp(String.raw`(?<!\w)Name["']?\s*[=:]\s*["']?[\w.:/-]{0,200}?(${RUNBOOK.source})`, 'i')
// An option's value, written after it or joined with =.
const valueOf = (option: RegExp, value: RegExp) => (args: readonly string[]) =>
  args.some((arg, i) => {
    const before = args[i - 1] ?? ''

    return (option.test(before) && !before.includes('=') && value.test(arg)) || (option.test(arg) && arg.includes('=') && value.test(arg.slice(arg.indexOf('=') + 1)))
  })
// A call whose option carries a command a remote shell or a container runs: JSON input, or a value unread in whole, is denied.
const unreadCommand =
  (options: RegExp, isFilled = isRemoteUnread) =>
  (args: readonly string[], valued: ReadonlySet<string>) =>
    has(/^--cli-i/)(args) || unreadValue(options, false, isFilled)(args, valued)
// AWS's own documents that run no command a parameter carries: their parameters may be unread. Every name given must be one, and the
// value must stay one word: a split $P or a bare $(...) can add another --document-name.
const PLAIN_DOCUMENT = /^AWS-(StartPortForwardingSession(ToRemoteHost)?|StartSSHSession|RunPatchBaseline|UpdateSSMAgent|GatherSoftwareInventory)$/
const runsNoCommand = (args: readonly string[]) =>
  !args.includes(DYNAMIC) &&
  !has(/^--cli-i/)(args) &&
  valueOf(DOCUMENT, PLAIN_DOCUMENT)(args) &&
  !valueOf(DOCUMENT, new RegExp(`^(?!${PLAIN_DOCUMENT.source.slice(1)})`))(args) &&
  !valueOf(PARAMETERS, SPLIT)(args)
// AWS-ConfigureAWSPackage runs the scripts of the package it is told: only AWS's own by its name written out runs, as no other account
// can publish under aws, amazon or amzn. shortcut: a batch of associations and a maintenance window's task are not read for it.
const PACKAGE_DOCUMENT = /(^|\/)AWS-ConfigureAWSPackage$/i
const installsUnread = (text: string) => {
  const names = [...text.matchAll(/(?<![\w$-])name["']?\s{0,20}[=:]\s{0,20}(\[[^\]]*\]|"[^"]*"|'[^']*'|[^\s,;}]*)/gi)].flatMap(([, value = '']) =>
    value.split(/[[\]\s,"'@()]+/).filter(Boolean),
  )

  return names.length === 0 || /\\u/i.test(text) || !names.every(one => /^(aws|amazon|amzn)[\w-]*$/i.test(one))
}
// Calls denied only with the option that makes them destroy or expose: one `s3 rm`, a secret deleted with its recovery window and
// a private upload still run. The CLI takes an option by any unambiguous prefix, so the shortest one is matched. A row that reads
// an option's value denies when the shell fills that value in; a substitution elsewhere (--bucket $(terraform output ...)) runs.
// An instance (or launch configuration) given a role, by a profile or a launch template, runs its user-data with that role: user-data
// from a file or the shell, or one cloud-init fetches (#include, a URL), is not read.
// JSON input (--cli-input-json, from its shortest prefix --cli-i) can carry both, and is not read.
const bootScript = (args: readonly string[], valued: ReadonlySet<string>) =>
  has(/^--cli-i/)(args) ||
  (has(anyPrefixOf('--iam-instance-profile', '--launch-template'))(args) &&
    (unreadValue(USER_DATA)(args, valued) || valueOf(USER_DATA, /#include|:\/\//)(args)))
// User-data stored in a template or an attribute is base64, which the guard does not decode.
const storedBoot = (option: RegExp) => (args: readonly string[], valued: ReadonlySet<string>) =>
  has(/UserData["']?\s*[:=]|^--cli-i/i)(args) || unreadValue(option)(args, valued)
// A config key that holds a static key, a command the next call runs (credential_process), or the role and the profile calls run as.
const CONFIG_KEY = /(^|\.)(aws_(access_key_id|secret_access_key|session_token)|credential_process|role_arn|source_profile)$/i
const LOGGED_TO = /LogDestinationConfigs["']?\s*[:=]\s*\[\s*\{/i
const LOGGING_ON = /LoggingEnabled["']?\s*[:=]|^fileb?:\/\//i
// A security group rule that lets the internet reach SSH or RDP: --port 22 --cidr 0.0.0.0/0, a range over either, every port, or the
// same in --ip-permissions, --security-group-rules or an SDK call's arguments. A block of 2^25 addresses or more (0.0.0.0/2, 2000::/3)
// counts as the internet; 10.0.0.0/8 and fc00::/7 do not.
// shortcut: a --cidr the shell fills in and rules in a file:// are not read.
const isWorld = (range: string) => /^(?:\d{1,3}\.){3}\d{1,3}\/0*[0-7]$|^(?=.*(?:::|(?:[\da-f]+:){7}))[\da-f:.]+\/0*[0-6]$/i.test(range.trim())
type PortRule = { protocol?: string; from?: string; to?: string; ranges: string[]; isGrouped: boolean }
const isOpenRule = ({ protocol = '', from, to = from, ranges }: PortRule) => {
  const [first, last] = [Number(from), Number(to)]

  return (
    ranges.some(isWorld) &&
    // A port of an ICMP rule is a message type.
    !/^(icmp(v?6)?|1|58)$/i.test(protocol) &&
    (from === undefined || Number.isNaN(first) || first < 0 || [22, 3389].some(port => first <= port && !(port > last)))
  )
}
const PORT_FIELD: Readonly<Record<string, 'protocol' | 'from' | 'to'>> = { ipprotocol: 'protocol', fromport: 'from', toport: 'to' }
const RULE_PART = /"((?:[^"\\]|\\[\s\S]){0,300})"|'([^']{0,300})'|([\da-f:.]{2,60}\/\d{1,3})(?!\w)|([\w$.+-]+(?:\/\d{1,3}(?!\w))?)|([{(])|([)}])|(=>|[=:])|([,;])/gi
// The rules in JSON, the CLI's shorthand, code or a hashtable. Each { } or ( ) with a port or protocol of its own is one, with the
// ranges of those inside it (IpRanges); a field set again starts another. One that names no range (a variable) and no group may use
// any range of the text.
const opensInText = (text: string): boolean => {
  const fresh = () => ({ rules: [{ ranges: [], isGrouped: false }] as PortRule[], isRule: false, hasGroup: false })
  const stack = [fresh()]
  const rules: PortRule[] = []
  const world: string[] = []
  let last = ''
  let key = ''

  const close = () => {
    const done = stack.pop() ?? fresh()
    const around = stack.at(-1)?.rules.at(-1)

    if (done.isRule) {
      rules.push(...done.rules)
    } else if (around !== undefined) {
      around.ranges.push(...done.rules.flatMap(rule => rule.ranges))
      around.isGrouped ||= done.hasGroup
    }
  }

  for (const [, double, single, range, word, open, closer, sign] of text.matchAll(RULE_PART)) {
    const value = double ?? single ?? range?.replace(/^:(?=\d+\.)/, '') ?? word
    const frame = stack.at(-1) ?? fresh()

    if (value !== undefined) {
      const field = PORT_FIELD[key]

      if (field !== undefined) {
        if (frame.rules.at(-1)?.[field] !== undefined) {
          frame.rules.push({ ranges: [], isGrouped: false })
        }

        Object.assign(frame.rules.at(-1) ?? {}, { [field]: value })
        frame.isRule = true
      } else if (/^[\da-f:.]+\/\d{1,3}$/i.test(value) || (/^(cidr|ip(v6)?ranges?$)/.test(key) && /\/\d{1,3}$/.test(value))) {
        frame.rules.at(-1)?.ranges.push(value)
        world.push(...(isWorld(value) ? [value] : []))
      }

      frame.hasGroup ||= /^(groupid|groupname|prefixlistid)$/.test(key)
      last = value
      key = ''
    } else if (sign !== undefined) {
      key = last.replace(/^.*\./, '').replace(/[_-]/g, '').toLowerCase()
    } else if (open !== undefined) {
      stack.push(fresh())
      key = ''
    } else if (closer === undefined) {
      key = ''
    } else if (stack.length > 1) {
      close()
    }
  }

  while (stack.length > 0) {
    close()
  }

  return world.length > 0 && (rules.length === 0 || rules.some(rule => isOpenRule(rule.ranges.length > 0 || rule.isGrouped ? rule : { ...rule, ranges: world })))
}
// Read as written, and with its quotes gone, as they may be the shell's around the code; a description is no field in either.
const opensToWorld = (written: string): boolean => {
  const text = written
    .replace(/\\u([\da-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/description\\?["']?\s{0,20}(?:=>|[=:])\s{0,20}(\\?["'])[^"'\\]{0,300}\1/gi, ' ')
    // A value code fills in is no { } of its own: f'{ip}/32', "${IP}/32".
    .replace(/\$?\{[\w.$]{1,60}\}/g, 'x')

  return opensInText(text) || opensInText(text.replace(/\\?["']/g, ''))
}
// `isShell` says the words are a shell's, not code's.
const opensManagement = (args: readonly string[], _valued?: ReadonlySet<string>, isShell = false): boolean => {
  // An option takes every word up to the next, by any prefix of its name.
  let option = ''
  const values = args.flatMap((word): (readonly [option: string, value: string])[] => {
    if (!/^--[a-z]/.test(word)) {
      return [[option, word]]
    }

    option = word.split('=')[0] ?? ''

    return word.includes('=') ? [[option, word.slice(word.indexOf('=') + 1)]] : []
  })
  const given = (name: string) => values.filter(([one]) => prefixOf(name).test(one)).map(([, value]) => value)
  const [cidrs, ports, protocols] = [given('--cidr'), given('--port'), given('--protocol')]
  const written = ['--ip-permissions', '--security-group-rules', '--cli-input-json', '--cli-input-yaml'].flatMap(given)

  if (!isShell && cidrs.length === 0 && written.length === 0) {
    return opensToWorld(args.join(' '))
  }

  return (
    opensToWorld(written.join(' ')) ||
    (ports.length === 0 ? [''] : ports).some(port => {
      const [, from, to] = /^(\d+)(?:-(\d+))?$/.exec(port) ?? []

      return isOpenRule({ protocol: protocols.at(-1), from, to, ranges: cidrs, isGrouped: false })
    })
  )
}
const DENIED_WITH = new Map<string, (args: readonly string[], valued: ReadonlySet<string>, isShell?: boolean) => boolean>([
  // A buildspec read from a file or the shell runs commands the guard has not read, with the project's role.
  // shortcut: any buildspec override (inline YAML the guard does not parse, a file, an S3 object) or JSON input is denied; read the
  // YAML if a plain override is often needed.
  ...['codebuild start-build', 'codebuild start-build-batch'].map(call => [call, orDynamic(has(new RegExp(`${BUILDSPEC.source}|^--cli-i`)))] as const),
  ['ec2 authorize-security-group-ingress', opensManagement],
  ['ec2 modify-security-group-rules', opensManagement],
  // A job's overrides or steps from a file or the shell are not read.
  ['batch submit-job', (args: readonly string[], valued: ReadonlySet<string>) => has(/^--cli-i/)(args) || unreadValue(JOB_OVERRIDES)(args, valued)],
  // A boot script from a file or the shell runs unread with the instance's role.
  ['ec2 run-instances', bootScript],
  ['autoscaling create-launch-configuration', bootScript],
  ['ec2 create-launch-template', storedBoot(prefixOf('--launch-template-data'))],
  ['ec2 create-launch-template-version', storedBoot(prefixOf('--launch-template-data'))],
  ['ec2 request-spot-instances', storedBoot(prefixOf('--launch-specification'))],
  // Up to a fleet's launch specifications, as a spot instance's.
  ['ec2 request-spot-fleet', storedBoot(prefixOf('--spot-fleet-request-config'))],
  [
    'ec2 modify-instance-attribute',
    (args, valued, isShell) => orDynamic(has(/^--u|(^|=)userData$|^--cli-i/i))(args, valued, isShell) || unreadValue(prefixOf('--attribute'))(args, valued),
  ],
  // An AMI deregistered with its snapshots deleted, and a fleet cancelled with its instances terminated; --no-terminate-instances runs.
  ['ec2 deregister-image', orDynamic(has(/^--(del|cli-i)/))],
  ...['ec2 cancel-spot-fleet-requests', 'ec2 delete-fleets'].map(call => [call, orDynamic(has(/^--(t|cli-i)/))] as const),
  // A group deleted with its instances terminated; without --force-delete a group that still has instances is not deleted.
  ['autoscaling delete-auto-scaling-group', orDynamic(has(/^--(f|cli-i)/))],
  // A schedule's or a rule's targets from a file or the shell are not read.
  ...['scheduler create-schedule', 'scheduler update-schedule'].map(call => [call, (args: readonly string[], valued: ReadonlySet<string>) => has(/^--cli-i/)(args) || unreadValue(prefixOf('--target'))(args, valued)] as const),
  ['events put-targets', (args: readonly string[], valued: ReadonlySet<string>) => has(/^--cli-i/)(args) || unreadValue(prefixOf('--targets'))(args, valued)],
  ...['emr add-steps', 'emr create-cluster'].map(
    call => [call, (args: readonly string[], valued: ReadonlySet<string>) => has(/^--cli-i/)(args) || unreadValue(STEPS)(args, valued)] as const,
  ),
  ['s3 rm', orDynamic(has(/^--rec/), 1)],
  // Its JSON input can carry ForceDeleteWithoutRecovery, and is not read.
  ['secretsmanager delete-secret', orDynamic(has(/^--(f|cli-i)/))],
  // `profile.dev.aws_secret_access_key` names one profile's. Setting the region still runs, also of a profile the shell names;
  // a key the shell fills in ($KEY, profile.dev.$KEY) is not read.
  // The CLI reads a config file's key names in any case, so AWS_SECRET_ACCESS_KEY is the same key.
  [
    'configure set',
    (args, valued, isShell) => orDynamic(has(CONFIG_KEY), Infinity)(args, valued, isShell) || isShellFilled((plainWords(args)[2] ?? '').replace(/^.*\./, '')),
  ],
  // A bucket's access logging turned off: a status with no LoggingEnabled. shortcut: a status from a file runs unread, as turning
  // logging on is often written so.
  [
    's3api put-bucket-logging',
    (args, _valued, isShell) => !(isShell ? valueOf(/^--(bucket-l|cli-i)/, LOGGING_ON) : has(LOGGING_ON))(args),
  ],
  // A member's Macie session paused; ENABLED written out turns it on. Code gives the value as Status=ENABLED.
  [
    'macie2 update-member-session',
    (args, valued, isShell) =>
      has(/^--cli-i|PAUSED/i)(args) ||
      (isShell
        ? !valueOf(/^--s/, /^ENABLED$/)(args) || valueOf(/^--s/, /^(?!ENABLED$)/)(args) || unreadValue(/^--s/, true)(args, valued)
        : !has(/^status=ENABLED$/i)(args)),
  ],
  // The firewall's logging put again can log nothing, as a trail or recorder updated can: only a written, non-empty list runs.
  [
    'network-firewall update-logging-configuration',
    (args, valued, isShell) =>
      has(/^--cli-i/)(args) || !(isShell ? valueOf(/^--l/, LOGGED_TO) : has(LOGGED_TO))(args) || (isShell === true && unreadValue(/^--l/, true)(args, valued)),
  ],
  // shortcut: a copy's paths are often substitutions (s3 cp $(ls *.zip) s3://b/), so there only an ACL option's own value counts.
  ...['s3 cp', 's3 sync', 's3 mv'].map(call => [call, (args: readonly string[], valued: ReadonlySet<string>) => PUBLIC_ACL(args) || unreadValue(ACL_OPTION)(args, valued)] as const),
  ...['put-object', 'put-object-acl', 'copy-object', 'create-bucket', 'create-multipart-upload'].map(
    operation => [`s3api ${operation}`, (args: readonly string[], valued: ReadonlySet<string>) => PUBLIC_ACL(args) || unreadValue(ACL_OPTION, true)(args, valued)] as const,
  ),
  ...['ec2 modify-snapshot-attribute', 'ec2 modify-image-attribute']
    .concat(['rds', 'docdb', 'neptune'].flatMap(service => [`${service} modify-db-snapshot-attribute`, `${service} modify-db-cluster-snapshot-attribute`]))
    .map(call => [call, (args: readonly string[], valued: ReadonlySet<string>) => PUBLIC_SHARE(args) || unreadValue(SHARE_OPTION, true)(args, valued)] as const),
  // ObjectWriter and BucketOwnerPreferred turn ACLs back on, the step before a public ACL; BucketOwnerEnforced runs.
  [
    's3api put-bucket-ownership-controls',
    (args, valued) => has(/ObjectWriter|BucketOwnerPreferred|^--cli-i|^fileb?:\/\//i)(args) || unreadValue(/^--ow/, true)(args, valued),
  ],
  ['securityhub batch-update-findings', (args, valued) => has(SUPPRESSED)(args) || unreadValue(/^--w/, true)(args, valued)],
  [
    'securityhub batch-update-findings-v2',
    (args, valued) => has(/^--cli-i/)(args) || valueOf(/^--st/, HIDING_STATUS)(args) || unreadValue(/^--st/, true)(args, valued),
  ],
  // Archiving a finding (the older UpdateFindings API) hides it as suppressing does.
  ['securityhub update-findings', (args, valued) => has(/ARCHIVED|^--cli-i/i)(args) || unreadValue(/^--r/, true)(args, valued)],
  // An automation rule that suppresses every finding it matches, as a GuardDuty archive filter does.
  ...['create-automation-rule', 'batch-update-automation-rules', 'create-automation-rule-v2', 'update-automation-rule-v2'].map(
    operation =>
      [`securityhub ${operation}`, (args: readonly string[], valued: ReadonlySet<string>) => has(SUPPRESSED)(args) || unreadValue(/^--(ac|up)/, true)(args, valued)] as const,
  ),
  // The CLI reads the days with Python's int(), so 0_0, ' 0' and another script's zero are 0 too: a value with no 1-9 in it.
  // A backup retention of 0 deletes a database's automated backups at once; turning point-in-time recovery off deletes a table's.
  ...['rds', 'docdb', 'neptune']
    .flatMap(service => [`${service} modify-db-instance`, `${service} modify-db-cluster`])
    .map(
      call =>
        [
          call,
          (args: readonly string[], valued: ReadonlySet<string>) =>
            valueOf(BACKUP_DAYS, /^[^1-9a-z]+$/i)(args) || has(/^--cli-i/)(args) || unreadValue(BACKUP_DAYS)(args, valued),
        ] as const,
    ),
  [
    'dynamodb update-continuous-backups',
    (args, valued) => has(/PointInTimeRecoveryEnabled["']?\s*[=:]\s*["']?false|^--cli-i|^fileb?:\/\//i)(args) || unreadValue(/^--p/, true)(args, valued),
  ],
  // An Automation runbook that deletes, terminates or turns something off (AWS-TerminateEC2Instance, AWS-DeleteCloudFormationStack),
  // or one named by the shell or a file. Only the runbook's name is read (--document-name, a change request's DocumentName), not
  // its parameters (Comment="Remove old tags").
  ...['start-automation-execution', 'start-change-request-execution'].map(
    operation =>
      [
        `ssm ${operation}`,
        (args: readonly string[], valued: ReadonlySet<string>) =>
          valueOf(DOCUMENT, RUNBOOK)(args) ||
          has(new RegExp(String.raw`DocumentName["']?\s*[=:]\s*["']?[^"',}\]]*(${RUNBOOK.source})`, 'i'))(args) ||
          has(/^--cli-i/)(args) ||
          unreadValue(/^--(doc|runb)/, true)(args, valued),
      ] as const,
  ),
  // A runbook run by a State Manager association or a maintenance-window task, by its name, or a command one runs.
  ...['create-association', 'update-association'].map(
    operation =>
      [
        `ssm ${operation}`,
        (args: readonly string[], valued: ReadonlySet<string>) =>
          valueOf(prefixOf('--name'), RUNBOOK)(args) || unreadValue(prefixOf('--name'))(args, valued) || unreadCommand(PARAMETERS)(args, valued) ||
          (valueOf(prefixOf('--name'), PACKAGE_DOCUMENT)(args) && installsUnread(args.join(' '))),
      ] as const,
  ),
  [
    'ssm create-association-batch',
    (args, valued) => has(BATCH_RUNBOOK)(args) || has(/^--cli-i/)(args) || unreadValue(prefixOf('--entries'))(args, valued),
  ],
  ...['register-task-with-maintenance-window', 'update-maintenance-window-task'].map(
    operation =>
      [
        `ssm ${operation}`,
        // A Lambda function's or a state machine's ARN in a variable names no runbook.
        (args: readonly string[], valued: ReadonlySet<string>) =>
          valueOf(prefixOf('--task-arn'), RUNBOOK)(args) ||
          has(/^--cli-i/)(args) ||
          (!valueOf(prefixOf('--task-type'), /^(LAMBDA|STEP_FUNCTIONS)$/)(args) &&
            (unreadValue(prefixOf('--task-arn'))(args, valued) || unreadCommand(anyPrefixOf('--task-invocation-parameters', '--task-parameters'))(args, valued))),
      ] as const,
  ),
  // A command a remote shell or a container is handed, from a file, JSON input or the shell, is not read.
  ...['ssm send-command', 'ssm start-session'].map(
    call =>
      [
        call,
        (args: readonly string[], valued: ReadonlySet<string>) =>
          (unreadCommand(PARAMETERS)(args, valued) && !runsNoCommand(args)) || (valueOf(DOCUMENT, PACKAGE_DOCUMENT)(args) && installsUnread(args.join(' '))),
      ] as const,
  ),
  ...['ecs run-task', 'ecs start-task'].map(call => [call, unreadCommand(prefixOf('--overrides'), isWhollyUnread)] as const),
  ['ecs execute-command', unreadCommand(prefixOf('--command'), isWhollyUnread)],
  // A document an Automation or Run Command later runs: its content is read for a denied call (an aws:executeAwsApi step's Api, a
  // script's SDK call, a command line), and content from a file or the shell is not read, so it is denied.
  ...['create-document', 'update-document'].map(
    operation =>
      [
        `ssm ${operation}`,
        (args: readonly string[], valued: ReadonlySet<string>) =>
          deniedIdentifier(args.join(' ')) !== undefined ||
          has(/DesiredState["']?\s*[=:]\s*["']?terminated/i)(args) ||
          has(/^--cli-i/)(args) ||
          unreadValue(/^--con/, true)(args, valued),
      ] as const,
  ),
])
const GUARDED = new Set([...DENIED.keys(), ...[...DENIED_WITH.keys()].map(call => call.split(' ')[0] ?? '')])
// Whether the text could start a call that is denied: it names aws, a guarded service or a denied operation, quotes and escapes gone,
// or holds a $'...' or a brace list, which can spell one. Every deny of the marked reading (denied) needs one of these words, so a
// line with none that only that reading cannot parse (Python's print(x['a']['b'])) is judged by the line as written. Not one whose
// sed script the shell fills in: that may run a file nobody read.
const NAMES_AWS = new RegExp(
  [
    r`(?<![\w-])aws(?![a-z\d_]|-(?!cli))|awscli|AWS\.Tools|\$'|\{[^\s{}]*,[^\s{}]*\}`,
    `(?<![\\w-])(?:${[...GUARDED].join('|')})(?![\\w-])`,
    // Those of one plain word (rb, disable) are read where they stand: the line as written shows them.
    r`(?<![\w-])(?=\w+-)(?:${[...DENIED].filter(([service]) => !ANY_WRITE.has(service)).map(([, operations]) => operations.source.slice(1, -1)).join('|')}|${[...DENIED_WITH.keys()].map(call => call.split(' ')[1]).join('|')})(?![\w-])`,
  ].join('|'),
  'i',
)
const canNameAws = (text: string) => NAMES_AWS.test(text) || NAMES_AWS.test(text.replace(/\\\r?\n|["'\\^`]/g, ''))
// The option that makes a call only say what it would do, for the services that have one.
const DRY_RUN = new Map([
  ['ec2', '--dry-run'],
  ['s3', '--dryrun'],
])

// The AWS Tools for PowerShell cmdlets for the same calls, module-qualified or not, a line per service's noun prefix.
// shortcut: Remove-<prefix>* also takes the untag cmdlets (Remove-IAMRoleTag), which the CLI's untag-* does not; exclude them if that bites.
const CMDLET_NAME = [
  // Any Organizations verb but Get (Move-ORGAccount, New-ORGOrganization); Exchange's Remove-OrganizationRelationship is not one.
  r`(?!Get-)[a-z]+-ORG(?!aniz)\w+`,
  r`Remove-IAM\w+|(Register|Unregister|Write)-IAM(User|Group|Role)Policy|Set-IAM(User|Role)PermissionsBoundary`,
  r`Update-IAMAssumeRolePolicy|New-IAMPolicyVersion|Set-IAMDefaultPolicyVersion|Add-IAMUserToGroup`,
  r`(New|Update)-IAM(AccessKey|LoginProfile)|(New|Reset|Update)-IAMServiceSpecificCredential|Disable-IAMMFADevice`,
  r`(Publish|Update)-IAM(SSHPublicKey|SigningCertificate)`,
  // Identity Center's admin cmdlets but Get; the identity store's writes, by full noun (Find- and Assert-IDS* are reads).
  r`(?!Get-)[a-z]+-SSOADMN\w+|(New|Update|Remove)-IDS(User|Group(Membership)?|IdentityStore)`,
  r`(New|Update|Enable)-IAMRA(TrustAnchor|Profile)|(Import|Update|Enable|Disable)-IAMRACrl|Write-IAMRAAttributeMapping`,
  r`Update-IAMAccountPasswordPolicy|(?!Get-)[a-z]+-IAM\w{0,40}(SAML|OpenIDConnect)Provider\w{0,40}`,
  r`Request-KMSKeyDeletion|Remove-KMSImportedKeyMaterial|Disable-KMSKey(Rotation)?|Write-KMSKeyPolicy`,
  r`(New|Revoke|Disable)-KMSGrant|(Remove|Disconnect)-KMSCustomKeyStore`,
  r`Stop-CT(Logging|EventDataStoreIngestion)|(Remove|Update)-CT(Trail|EventDataStore)|Write-CT(Event|Insight)Selector`,
  r`(Remove|Unregister|Stop)-GD\w+|Disable-GDOrganizationAdminAccount|Update-GD(Detector|MemberDetector|OrganizationConfiguration|Malware\w+|Filter|IPSet|TrustedEntitySet)|New-GD(Filter|IPSet|TrustedEntitySet)`,
  // ArchiveFindings is Backup-GDFinding in AWS.Tools.GuardDuty; Restore-GDFinding unarchives and runs.
  r`Backup-GDFinding`,
  r`Stop-CFGConfigurationRecorder|Remove-CFG\w+|Unregister-CFGResourceType`,
  r`(Disable|Remove|Unregister)-SHUB\w+|Update-SHUB(StandardsControl\w*|OrganizationConfiguration|SecurityHubConfiguration|ConfigurationPolicy)`,
  r`Start-SHUBConfigurationPolicy(Dis)?association`,
  r`Remove-CWL(LogGroup|LogStream|SubscriptionFilter|MetricFilter|AccountPolicy|Destination)|Write-CWLRetentionPolicy`,
  r`Stop-ASInstanceInAutoScalingGroup|Remove-EC2(FlowLogs?|Instance|Snapshot|Volume)|Disable-EC2(EbsEncryptionByDefault|(Image|Snapshot)BlockPublicAccess)`,
  r`(Add|Remove)-S3C?PublicAccessBlock|(Write|Remove)-S3BucketPolicy|Set-S3ACL|Remove-S3BucketEncryption|Remove-S3Bucket`,
  r`Write-S3C(AccessPoint|MultiRegionAccessPoint|Bucket)Policy(ForObjectLambda)?`,
  r`Remove-(RDS|DOC|NPT)(TenantDatabase|DBInstance|DBCluster|GlobalCluster|DBSnapshot|DBClusterSnapshot|DB(Instance|Cluster)AutomatedBackup)`,
  r`Remove-DOCECluster(Snapshot)?|Remove-NEPTGGraph(Snapshot)?`,
  r`Remove-DDB(Table|Backup)|Remove-BAK\w+|Remove-EFSFileSystem|Remove-R53HostedZone`,
  // shortcut: the DSQL noun prefix is assumed from the module's name; correct it if the module uses another.
  r`Remove-FSX(FileSystem|Backup|Volume)|Remove-RSS?(Cluster|ClusterSnapshot(Batch)?|Namespace|Workgroup|Snapshot)|Remove-DSQLCluster`,
  // MemoryDB, Keyspaces, Timestream, Lightsail, ElastiCache and OpenSearch. shortcut: the noun prefixes are the modules' as known
  // (MDB, KS, TSW, TIDB, LS, EC, OS, ES, OSS); correct one if a module uses another.
  r`Remove-MDB(MultiRegion)?(Cluster|Snapshot)|Remove-KS(Keyspace|Table)|Remove-TSW(Database|Table)|Remove-TIDBDb(Instance|Cluster)`,
  r`Remove-LS(RelationalDatabase(Snapshot)?|Instance(Snapshot)?|Disk(Snapshot)?|Bucket)|Remove-EC(ReplicationGroup|GlobalReplicationGroup|CacheCluster|ServerlessCache|Snapshot|ServerlessCacheSnapshot)`,
  r`Remove-(OS|ES)Domain|Remove-OSSCollection`,
  r`(Remove|Move)-R53DDomain\w*|Disable-R53DDomainTransferLock`,
  // Dec 22: logging and detection turned off. shortcut: the noun prefixes are the modules' as known (R53R, BDR, SLK).
  r`Remove-WAF2LoggingConfiguration|Update-NWFWLoggingConfiguration|Disable-RSLogging|Stop-RDSActivityStream|Update-MAC2MemberSession`,
  r`Remove-R53QueryLoggingConfig|(Remove|Unregister)-R53RResolverQueryLogConfig\w*|Remove-BDRModelInvocationLoggingConfiguration|Remove-SLK\w+`,
  // Cloud Control, Config's recorder, and the other detection services. shortcut: the noun prefixes are the modules' as known
  // (CCA, INS2, MAC2, IAMAA, DTCT); correct one if a module uses another. Remove-IAMAAAnalyzer is a Remove-IAM cmdlet already.
  r`(New|Update|Remove)-CCAResource|Write-CFGConfigurationRecorder`,
  r`(Disable|Unregister|Remove)-INS2\w+|(New|Update)-INS2Filter|(Disable|Unregister|Remove)-MAC2\w+|Update-MAC2MacieSession|(New|Update)-MAC2FindingsFilter`,
  r`(New|Update|Start)-IAMAAArchiveRule|Update-IAMAAFinding|(Remove|Disable|Unregister)-DTCT\w+`,
  // Dec 16 pass 2. shortcut: the noun prefixes are the modules' as known (EKS, ECR, GLC, S3T, S3V, CGIP, SSM, WAF2, NWFW, SHLD).
  r`Remove-EKSCluster|Remove-ECR(Repository|ImageBatch)|Remove-GLC(Vault|Archive)|Remove-S3T(TableBucket|Table|Namespace)`,
  r`Remove-S3V(VectorBucket|Index)|Remove-CGIPUserPool|Remove-SSMParameter(Collection)?`,
  r`Remove-WAF2WebACL(Association)?|Remove-NWFWFirewall|Unregister-NWFWFirewallPolicy|Remove-SHLD(Protection|Subscription)`,
  r`Remove-CFNStack(Set|Instance|InstanceSet)?`,
].join('|')
const named = (name: string) => new RegExp(r`^([\w.]+\\)?(${name})$`, 'i')
const CMDLET = named(CMDLET_NAME)
const CMDLET_IN_TEXT = new RegExp(r`(?<![\w-])(${CMDLET_NAME})(?![\w-])`, 'i')
// -AccessKey, -SecretKey, -SessionToken, -Credential (the only C parameter) or their aliases AK, SK, ST; -Se and -St alone are ambiguous.
// A parameter given anything but $false or 0: -TerminateInstance $true, -DeleteAssociatedSnapshot:$true, or a value the shell fills in.
const isOn = (parameter: RegExp) => (args: readonly string[]) =>
  args.some((word, i) => parameter.test(word) && !/^(\$false|0)$/i.test(word.includes(':') ? word.slice(word.indexOf(':') + 1) : (args[i + 1] ?? '')))
// A runbook's name as the parameter's value, or as a positional word shaped like one (AWS-TerminateEC2Instance).
const namesRunbook = (parameter: RegExp) => (args: readonly string[]) =>
  args.some((word, i) => {
    const before = args[i - 1] ?? ''

    return word.startsWith('-')
      ? parameter.test(word) && RUNBOOK.test(word.slice(word.indexOf(':') + 1 || word.length))
      : RUNBOOK.test(word) && (before.startsWith('-') ? parameter.test(before) : /^["']?[\w.:/]+-[\w.:/-]+["']?$/.test(word))
  })
// Whether a cmdlet's `parameter` (or a splat, @p, that can hold it) is given what PowerShell fills in: a parenthesis, or a variable.
// One the command sets to a written value ($doc = 'AWS-UpdateSSMAgent', $p = @{...}) is judged by `bad` in the command's text.
// `name` and `parameter` hold no capturing group.
const READS_FILE = /Get-Content|(?<![\w-])(gc|cat|type)\s|ConvertFrom-|\.Read\w*\(/i
// How each variable is set in the command, by its worst assignment: 0 to a written value, 1 to text with a variable in it, 2 to
// anything else (a call, another variable).
const ASSIGNS =
  /\$\{?([\w:]+)\}?\s{0,20}(?:[-+*/%]|\?\?)?=(?![=~])\s{0,20}(?:\[[\w.]{1,60}\]\s{0,20})?("[^"\n]{0,2000}|'|@\{|@\((?!\s{0,20}[\w&$(.])|\d+(?=\s{0,20}(?:[;|)}\n]|$)))?/g
const assignments = (text: string): ReadonlyMap<string, number> => {
  const set = new Map<string, number>()

  for (const [, name = '', value] of text.matchAll(ASSIGNS)) {
    const level = value === undefined || /^"\s*\$/.test(value) ? 2 : value.startsWith('"') && value.includes('$') ? 1 : 0

    set.set(name.toLowerCase(), Math.max(level, set.get(name.toLowerCase()) ?? 0))
  }

  return set
}
// A value's variables, '' for a parenthesis or a call: its single-quoted text is gone.
const VARIABLE = /\$(?!(?:true|false|null)\b)\{?([\w:]*)|(?<!@)\((?!\s{0,20}(?:@\{|\)))()|@\(\s{0,20}(?=[a-z&(.])()/gi
const variablesOf = (value: string): string[] => [...value.replace(/'[^']*'/g, '').matchAll(VARIABLE)].map(([, name]) => (name ?? '').toLowerCase())
// A parameter's value: one item, or a list of them.
const VALUE_ITEM = r`(?:'[^']*'|"[^"]*"|@?\([^)]{0,2000}|[^\s,'"()])+`
const filledIn = (command: string, name: string, parameter: string, bad: RegExp): boolean => {
  const text = command.replace(/`\r?\n/g, ' ')
  const cmdlet = new RegExp(r`(?<![\w-])(?:${name})(?![\w-])`, 'i')
  const filled = new RegExp(r`\s(?:-(?:${parameter})(?::|\s)\s{0,20}(?!\(?\s{0,20}@\{)(${VALUE_ITEM}(?:\s{0,20},\s{0,20}${VALUE_ITEM})*)|@([a-z_]\w*))`, 'gi')
  const set = assignments(text)
  // Each statement from the cmdlet's name on, once: the work stays linear.
  const used = text.split(/[;|\n]/).flatMap(statement => {
    const at = statement.search(cmdlet)

    return at < 0 ? [] : [...statement.slice(at).matchAll(filled)].flatMap(([, value, splat]) => (splat === undefined ? variablesOf(value ?? '') : [splat.toLowerCase()]))
  })

  return used.some(one => set.get(one) !== 0) || (used.length > 0 && bad.test(text))
}
// Whether a hashtable's `key` (@{commands=$c}) is given what PowerShell fills in: a variable not set to a written value, a
// parenthesis, or a bare call (@{commands=gc x}). With `partly`, a written string with a variable in it is read as it is.
const keyFilledIn = (command: string, key: string, partly: boolean): boolean => {
  const set = assignments(command)
  const keyed = new RegExp(r`(?<![\w-])["']?(?:${key})["']?\s{0,20}=\s{0,20}((?:'[^']*'|"[^"]*"|\([^)]{0,2000}|[^;}\n'"(]){0,2000})`, 'gi')

  return [...command.matchAll(keyed)].some(([, value = '']) => {
    const bare = partly ? value.replace(/"(?!\s{0,20}\$(?:[\w:]+|\{[^}"]*\}|\([^"]*\))\s{0,20}")[^"]*"/g, '') : value

    return /^[a-z&.[]/i.test(bare) || variablesOf(bare).some(one => (set.get(one) ?? 2) > (partly ? 1 : 0))
  })
}
// The remote command of the CLI's send-command and association rows: the parameters' hashtable, or its own commands key.
const remoteFilledIn = (command: string, name: string): boolean =>
  filledIn(command, name, r`(?:\w{1,60}_)?P(?:a\w*)?|TaskInvocationParameter\w*`, READS_FILE) || keyFilledIn(command, 'commands?', true)
// A variable set to a number that is not a status that leaves a finding in view.
const OTHER_STATUS = /=\s{0,20}["']?\s{0,20}(?!(?:[0124]|99)["']?\s{0,20}(?:[;|)}\n]|$))[+\d]/
const QUOTED_RUNBOOK = new RegExp(String.raw`["'][\w.:/-]{0,200}?(${RUNBOOK.source})`, 'i')
const hasKey = has(/^-(Ac|AK(:|$)|Sec|SK(:|$)|Ses|ST(:|$)|C)/i)
// Cmdlets denied only by their arguments: Stop-EC2Instance -Terminate, a secret deleted with no recovery window, Remove-S3Object
// without the one -Key it deletes (a piped or listed set of keys), and a static key saved to a profile (-StoreAs, or the
// default profile Initialize-AWSDefaultConfiguration writes); switching profile or keys for the shell only run.
// PowerShell takes a parameter by any unambiguous prefix.
// Each test gets the call's words and the whole command.
const SHARE_CMDLET = 'Edit-(?:EC2(?:Snapshot|Image)|(?:RDS|DOC|NPT)DB(?:Cluster)?Snapshot)Attribute'
const SEND_CMDLET = 'Send-SSMCommand|Start-SSMSession'
const ASSOCIATION_CMDLET = '(?:New|Update)-SSMAssociation'
const WINDOW_CMDLET = 'Register-SSMTaskWithMaintenanceWindow|Update-SSMMaintenanceWindowTask'
const CMDLET_WITH: readonly (readonly [string, string, (args: readonly string[], command: string) => boolean])[] = [
  ['Stop-EC2Instance', 'Stop-EC2Instance -Terminate', has(/^-T/i)],
  ['Unregister-EC2Image', 'Unregister-EC2Image -DeleteAssociatedSnapshot', isOn(/^-Del/i)],
  // The permission is often a hashtable or an object set before the call, so the whole command's text counts.
  ['Grant-EC2SecurityGroupIngress|Edit-EC2SecurityGroupRule', 'a security group opened to the internet on SSH or RDP', (_, command) => opensToWorld(command)],
  ['Stop-EC2SpotFleetRequest|Remove-EC2Fleet', 'a fleet cancelled with its instances terminated', isOn(/^-T/i)],
  ['Remove-ASAutoScalingGroup', 'Remove-ASAutoScalingGroup -ForceDelete', isOn(/^-ForceD/i)],
  ['Remove-SECSecret', 'Remove-SECSecret -ForceDeleteWithoutRecovery', has(/^-(ForceD|Del)/i)],
  ['Write-S3BucketLogging', "a bucket's access logging turned off", (args, command) => !has(/^-(LoggingConfig_)?TargetB/i)(args) || /TargetB\w*(?::|\s)\s{0,20}(?:\$null\b|''|"")/i.test(command)],
  ['Remove-S3Object', 'Remove-S3Object', args => !has(/^-Key(:|$)/i)(args)],
  ['Set-AWSCredentials?', 'Set-AWSCredential -StoreAs', args => has(/^-StoreA/i)(args) && hasKey(args)],
  ['Initialize-AWSDefault(Configuration|s)', 'Initialize-AWSDefaultConfiguration', hasKey],
  // The CLI rows' public ACLs, public shares and suppressed findings; -PublicReadOnly and -PublicReadWrite are switches.
  // An ACL the shell fills in (-CannedACLName $acl, "public-$x") is unread, as the CLI's --acl $ACL is.
  [
    '(Write|Copy)-S3Object|New-S3Bucket',
    'an S3 write with a public ACL',
    args => has(/^-Pub/i)(args) || PUBLIC_ACL(args) || args.some((word, i) => /^-Can/i.test(word) && /[$(`]|^@/.test(word.includes(':') ? word.slice(word.indexOf(':') + 1) : (args[i + 1] ?? ''))),
  ],
  [
    SHARE_CMDLET,
    'a snapshot or image shared with all',
    (args, command) =>
      PUBLIC_SHARE(args) ||
      filledIn(command, SHARE_CMDLET, r`ValuesToA\w*|G\w*|UserG\w*|O\w*|LaunchPermission(?:_A\w*)?|CreateVolumePermission(?:_A\w*)?`, /["']all["']/i) ||
      keyFilledIn(command, 'Group(?:Names?)?', false),
  ],
  // BatchUpdateFindings, CreateAutomationRule(V2), BatchUpdateAutomationRules and UpdateAutomationRuleV2 by their module names.
  [
    r`Update-SHUBFindingsBatch(V2)?|New-SHUBAutomationRule(V2)?|Edit-SHUBUpdateAutomationRule|Update-SHUBAutomationRuleV2`,
    'a Security Hub finding suppressed',
    // Anywhere in the command: the status sits in a hashtable (-Action @{...; Status='SUPPRESSED'}) or a variable set before.
    (_, command) => SUPPRESSED.test(command) || filledIn(command, 'Update-SHUBFindingsBatchV2', r`St\w*`, OTHER_STATUS),
  ],
  ['Update-SHUBFinding', 'Update-SHUBFinding -RecordState ARCHIVED', has(/ARCHIVED/i)],
  ['Write-S3BucketOwnershipControl', 'an S3 bucket with ACLs turned back on', (_, command) => /ObjectWriter|BucketOwnerPreferred/i.test(command)],
  // The CLI rows' backups deleted, destroying runbooks and documents.
  [
    'Edit-(RDS|DOC|NPT)DB(Instance|Cluster)',
    'a database backup retention of 0',
    // Any prefix of -BackupRetentionPeriod (-Backup, -B), its value 0 or filled in.
    args => args.some((word, i) => /^-B(a(c(k(u(p(R\w*)?)?)?)?)?)?(:|$)/i.test(word) && /^["'\s]*([-+]?0|\$|\()/.test(word.includes(':') ? word.slice(word.indexOf(':') + 1) : (args[i + 1] ?? ''))),
  ],
  // Any prefix of the parameter, given $false, 0, or a value the shell fills in.
  [
    'Update-DDBContinuousBackup',
    'point-in-time recovery turned off',
    (_, command) => /-PointInTimeRecovery\w*(?::|\s+)\s*(\$false\b|0\b|\$(?!true\b)\w|\()|PointInTimeRecoveryEnabled["']?\s*[=:]\s*["']?\$?false/i.test(command),
  ],
  ['Start-SSMAutomationExecution|Start-SSMChangeRequestExecution', 'a destroying SSM runbook', has(RUNBOOK)],
  [
    '(New|Update)-SSMAssociation',
    'a destroying SSM runbook',
    (args, command) =>
      namesRunbook(/^-N/i)(args) || filledIn(command, ASSOCIATION_CMDLET, 'N(?:a(?:me?)?)?', QUOTED_RUNBOOK) || remoteFilledIn(command, ASSOCIATION_CMDLET),
  ],
  [
    'New-SSMAssociationFromBatch',
    'a destroying SSM runbook',
    (_, command) => BATCH_RUNBOOK.test(command) || filledIn(command, 'New-SSMAssociationFromBatch', r`E\w*`, READS_FILE),
  ],
  [
    WINDOW_CMDLET,
    'a destroying SSM runbook',
    (args, command) =>
      namesRunbook(/^-TaskA/i)(args) || (!/-TaskT\w*[\s:]+["']?(LAMBDA|STEP_FUNCTIONS)/i.test(command) &&
        (filledIn(command, WINDOW_CMDLET, r`TaskA\w*`, QUOTED_RUNBOOK) || remoteFilledIn(command, WINDOW_CMDLET))),
  ],
  [
    SEND_CMDLET,
    'a remote command, or a package, the guard does not read',
    (args, command) =>
      (args.some(word => PACKAGE_DOCUMENT.test(word.replace(/^["']|["']$/g, ''))) && installsUnread(command)) || !args.some((word, i) => /^-DocumentN\w*$/i.test(args[i - 1] ?? '') && PLAIN_DOCUMENT.test(word.replace(/^["']|["']$/g, ''))) && remoteFilledIn(command, SEND_CMDLET),
  ],
  // The CLI row's launch specifications, as a whole; -SpotFleetRequestConfig_TargetCapacity holds none.
  [
    'Request-EC2SpotFleet',
    'a spot fleet with a configuration the guard does not read',
    (_, command) => filledIn(command, 'Request-EC2SpotFleet', r`Sp(?!\w*_)\w*`, /UserData/i),
  ],
  [
    '(New|Update)-SSMDocument',
    'an SSM document with a denied call',
    (_, command) => deniedIdentifier(command) !== undefined || /-Con\w*[\s:]+[$(]|Get-Content|\bgc\s/i.test(command),
  ],
]

// The command with UNQUOTED put in, quotes read as bash does.
// shortcut: quotes are followed on one line only, and not past a substitution inside double quotes; in a command of several lines,
// or after such a substitution, every $ counts as unquoted, so a quoted global option's value before the operation is denied there.
const markUnquoted = (text: string): string => {
  let out = ''
  let quote = ''
  let isAnsi = false
  let inBackticks = false
  let isLost = text.includes('\n')

  for (let i = 0; i < text.length; i++) {
    const c = text[i] ?? ''

    // A backslash escapes nothing inside '...', but does inside $'...'.
    if (c === '\\' && (quote !== "'" || isAnsi)) {
      out += text.slice(i, i + 2)
      i++
      continue
    }

    const opens = c === '`' && quote !== "'" && !inBackticks

    if (c === '$' || opens) {
      out += quote !== '"' || isLost ? UNQUOTED : ''
      // Its body has quotes of its own, and where it ends is not read.
      isLost ||= quote === '"' && (opens || text[i + 1] === '(')
    }

    if (c === '`' && quote !== "'") {
      inBackticks = !inBackticks
    } else if (quote === '') {
      if (c === '"' || c === "'") {
        quote = c
        isAnsi = c === "'" && text[i - 1] === '$'
      }
    } else if (c === quote) {
      quote = ''
    }

    out += c
  }

  return out
}

// A $ in sed's single-quoted script ('30,$p') is the last line's address: written as a 9 before the marking, which would break the
// script for the parser's sed check. The command as written is read too, so an e command is still refused there.
// Only where the quoting is certain, read from the command's start in tokens bash and PowerShell read alike, up to the first other
// (a heredoc, $'...', an escaped quote, a comment with a quote), and only for a sed that starts its statement in a command that
// reads no text again as code: ssh host sed '$X' and eval sed '$X' fill it in, a { may be ssh's argument, and what $( )
// prints may be run. Only a script that prints, deletes or quits: s and a can write a file of commands, which is then run.
const CERTAIN = /'[^'\u2018-\u201E]*'|"(?:[^"\\`$]|\$\w|\$\{\w+\})*"|\\[^'"]|\$\{\w+\}|\$[?!@*]|\$(?=[\w(])|<(?![<#]|\\\r?\n)|#[^\n'"]*(?=\n|$)|[^'"\\`$<#\u2018-\u201E]+/y
const SED_SCRIPT_NEXT = /^\s*(?:(?:do|then|else)\s+)?sed(?:\s+(?:-[\w.-]+|''))*\s+$/
const READS_AGAIN =
  /(?<![\w-])(eval|iex|Invoke-Expression|alias|(?:New|Set|Import)-Alias|[sn]al|ipal|Import-Module|ipmo|function|filter)(?![\w-])|BASH_COMMAND|(?<![\w-])sed["']?\s*\(|=\s*\(|(?:^|[;|&\n{(])[^\S\n]*(?:source|\.)\s|--%|\|&?\s*(?:[^\s|;&\/]*\/|(?:sudo|env)\s+)*(?:(?:ba|da|z|k)?sh|pwsh|powershell|cmd|wsl|ssh|xargs|parallel|at|batch|crontab|python\d*|node|perl)(?![\w-])/i
const SED_PRINTS = /^'\s*(?:(?:\d+|\$|\/(?:\\.|[^\/\\'])*\/)(?:,(?:\d+|\$|\/(?:\\.|[^\/\\'])*\/))?!?[pdq=][\s;]*)+'$/
const plainSed = (text: string): string => {
  let out = ''
  let statement = ''

  if (!/(?<![\w-])sed\s/.test(text) || READS_AGAIN.test(text)) {
    return text
  }

  CERTAIN.lastIndex = 0

  // A statement longer than any real sed's is not read on, so the work stays linear.
  for (let found = CERTAIN.exec(text); found !== null && statement.length < 2000; found = CERTAIN.exec(text)) {
    const [token] = found
    const isQuoted = /^['"]/.test(token)

    // PowerShell's here-string: the quotes in its body pair with nothing.
    if (isQuoted && statement.endsWith('@')) {
      break
    }

    out += SED_PRINTS.test(token) && SED_SCRIPT_NEXT.test(statement) ? token.replaceAll('$', '9') : token
    statement = (statement + (isQuoted ? "''" : token.startsWith('\\') ? '\\' : token)).replace(/^[^]*[;|&\n]/, '')
  }

  return out + text.slice(out.length)
}

// A filled-in word where the service or the operation may stand: any word up to the second one that no option can take as its
// value, but an option-led word and a known global option's value that is one word. After those two, a filled-in word is an argument.
// An option a substitution is joined to (--x=$(echo 1 rb)) can end in any words too.
const isFilled = (args: readonly string[]): boolean => {
  let positional = 0

  for (const [i, word] of args.entries()) {
    const before = args[i - 1] ?? ''

    if (word.startsWith('-') ? !word.includes(MARK) : VALUE_OPTION.test(before) && !SPLIT.test(word)) {
      continue
    }

    if (FILLED.test(word)) {
      return true
    }

    if ((!before.startsWith('-') || NO_VALUE.test(before)) && ++positional === 2) {
      return false
    }
  }

  return false
}

// Whether the shell or xargs can add --no-dry-run to a dry run: a --no-d... anywhere in the command that a substitution may print
// (NO_DRY_RUN in `valued`) or, for ec2, whose calls take no bare words, a substitution or a variable that is no other option's value.
// shortcut: an option's own unread value (--instance-ids $ID) and s3's paths (s3 rm $URL --dryrun) keep the dry run, though an
// unquoted one may split into more words.
const NO_DRY_RUN = '--no-dry-run'
// Put in `valued` when the command is one plain aws call, its words written out: a ; & or | inside a word is then the word's own
// (--query 'a[].b | [0]'), and no remote shell or wrapper reads it again. What follows the call may hold no quote or escape.
const ONE_CALL = 'one call'
const PLAIN_CALL = /^\s*(?:\w+=[\w./:@-]*[ \t]+)*aws(?:[ \t]+(?:[^\s;&|"'`$()<>\\]|"[^"$`\\]*"|'[^']*')+)+(?:[ \t]*[;&|<>\n][^"'`$\\]*)?$/
// `own` is the call's words up to a separator.
const canTakeBack = (args: readonly string[], own: readonly string[], dryRun: string, valued: ReadonlySet<string>): boolean => {
  const takes = (option: string | undefined) => option !== undefined && option !== dryRun && !NO_VALUE.test(option)
  let option: string | undefined

  if (valued.has(NO_DRY_RUN) && args.some(word => word === DYNAMIC || isShellFilled(word))) {
    return true
  }

  if (dryRun !== DRY_RUN.get('ec2')) {
    return false
  }

  // xargs' input after an option that takes a value (--dry-run --instance-ids), or in place of that value ({}), is the value.
  const [last = '', before] = own.filter(word => word !== DYNAMIC).reverse()
  const isFedValue = last.startsWith('-') ? takes(last) : /^\W{1,3}$/.test(last) && before?.startsWith('-') && takes(before)

  if (args.includes(DYNAMIC) && (valued.has(dryRun) || !(isFedValue || args.some(word => valued.has(word))))) {
    return true
  }

  return args.some(word => {
    if (word !== DYNAMIC && word.startsWith('-')) {
      option = word

      return false
    }

    return word !== DYNAMIC && isShellFilled(word) && !takes(option)
  })
}

// The service and operation are the first two bare words, wherever the global options sit.
// `valued` holds the options the command's text gives a substitution for a value (--region $(...)). `reading` says where the words
// come from: the aws binary or a runner ('cli'), a program the shell names that only may be aws ('named'), or code ('code'), where
// no word is the shell's and a print-only flag (--dry-run, a skeleton, help) may belong to another call or a printed string.
const mutation = (written: readonly string[], valued: ReadonlySet<string>, reading: 'cli' | 'named' | 'code' = 'cli'): string | undefined => {
  const inCode = reading === 'code'
  // A shell drops an escape inside a word: delete\-role (bash), delete`-role (PowerShell), delete^-role (cmd). The CLI decodes a
  // JSON value's \u escapes first, so \u then 0061 then ll is the group all. An SSM document's YAML has \x52 and \U00000052 too.
  const args = written.map(word =>
    word.replace(/\\(?:u([\da-fA-F]{4})|x([\da-fA-F]{2})|U000([\da-fA-F]{5}))/g, (_, short, byte, wide) => String.fromCodePoint(parseInt(short ?? byte ?? wide, 16))).replace(/[\\^`]/g, ''),
  )

  if (!inCode && isFilled(args)) {
    return UNREAD
  }

  // What only prints is read up to the end of the call's own words: past find's ; or +, parallel's ::: or a remote shell's
  // ; & | > or #, a flag is another command's.
  const end = args.findIndex(word => /^(\+|#.*|:::.*)$/.test(word) || (!valued.has(ONE_CALL) && /[;&|]|[<>]$/.test(word)))
  const own = end < 0 ? args : args.slice(0, end)
  const isSkeleton = !inCode && own.includes('--generate-cli-skeleton')
  // A $( ), ` ` or PowerShell ( ) stood among the arguments: the shell can put any word there, the operation or an option.
  const isDynamic = !inCode && args.includes(DYNAMIC)
  // The parser leaves no word where a substitution stood, so an option whose value was one takes no word after it here:
  // in `--region $(...) ec2 describe-instances`, ec2 is the service. The text may show that option in another call, so each
  // reading is still checked: the word after it is a service that may be a value.
  const isValued = isDynamic && args.some(word => valued.has(word))
  const bare = args.flatMap((word, i) => {
    const before = args[i - 1] ?? ''

    return word.startsWith('-') || (VALUE_OPTION.test(before) && !(isDynamic && valued.has(before))) ? [] : [i]
  })
  // With the substitution placed as an option's value, only what a guarded service could be handed is denied: no words at all, a
  // first word that is a denied operation (the service filled in), or a guarded service with no operation written. Otherwise it
  // can stand anywhere, and any call with no operation written is denied.
  const first = args[bare[0] ?? -1]
  let unread = isDynamic && !isValued ? UNREAD : undefined
  let pairs = 0

  // The same for a service with every write denied, by the operation's verb: any word matches its pattern.
  if (isValued && (first === undefined || WRITE_VERB.test(first) || [...DENIED].some(([service, operations]) => !ANY_WRITE.has(service) && operations.test(first)))) {
    return UNREAD
  }

  for (const [nth, serviceAt] of bare.entries()) {
    const service = args[serviceAt] ?? ''
    const dryRun = DRY_RUN.get(service)
    // --no-dry-run after --dry-run takes it back, and the CLI takes it by any unambiguous prefix (--no-dry, --no-d).
    const isDryRun = !inCode && dryRun !== undefined && own.includes(dryRun) && !args.some(arg => arg.startsWith('--no-d')) && !canTakeBack(args, own, dryRun, valued)

    let isWritten = false

    for (const operationAt of bare.slice(nth + 1, nth + 1 + MOST)) {
      if (++pairs > MOST) {
        return TOO_LONG
      }

      const operation = args[operationAt] ?? ''
      const call = `${service} ${operation}`
      const option = DENIED_WITH.get(call)
      const isDenied = option === undefined ? DENIED.get(service)?.test(operation) : option(args, valued, !inCode)

      // `help` right after the operation, a skeleton and a dry run only print: nothing is called. `--role-name help` is a value.
      if (isDenied && (inCode || args[operationAt + 1] !== 'help') && !isSkeleton && !isDryRun) {
        return call
      }

      // A word after an option may be its value and the operation the next one: the CLI takes a global option anywhere, by any
      // unambiguous prefix (iam --prof dev delete-role, iam --endpoint http://x delete-role).
      const before = args[operationAt - 1] ?? ''

      // An operation written out: no word the shell adds can take its place.
      if (!before.startsWith('-') || NO_VALUE.test(before)) {
        unread = undefined
        isWritten = true
        break
      }
    }

    if (isValued && !isWritten && GUARDED.has(service)) {
      return UNREAD
    }

    // The configure wizard, with no subcommand, reads the keys from stdin (a pipe or heredoc) and writes them to disk. The agent
    // has no terminal to type them in, so it is never everyday work. Only for the aws binary: another program a variable names
    // has a configure step of its own ($MAKE -C build configure).
    if (reading === 'cli' && service === 'configure' && !isWritten && !isSkeleton) {
      return service
    }

    // The same before the service: VALUE_OPTION misses abbreviations (--prof x) and new options.
    if (!(args[serviceAt - 1] ?? '').startsWith('-')) {
      return unread
    }
  }

  return unread
}

// The aws calls a runner's arguments start: after the binary or its image, or after -m awscli (python, uv run), also through runpy
// (python -m runpy awscli). A quoted argument is a command line of its own (ssh host "aws ...", docker run image sh -c "aws ...").
const AWSCLI = /^awscli(\.__main__)?$/
const inRunner = (args: readonly string[], depth: number, valued: ReadonlySet<string>, isPrintOnly: boolean): string | undefined => {
  let starts = 0

  for (const [i, written] of args.entries()) {
    const word = written.replace(/^--entrypoint=/, '')
    // Where the module's name stands after -m: joined (-mawscli, -mrunpy) or the next word, and past runpy.
    const module = /^-\w*m$/.test(word) ? i + 1 : /^-\w*m\w/.test(word) ? i : -1
    const name = module === i ? word.replace(/^-\w*?m/, '') : (args[module] ?? '')
    const from =
      BINARY.test(word) || IMAGE.test(word) || PACKAGE.test(word)
        ? i + 1
        : module < 0
          ? -1
          : AWSCLI.test(name)
            ? module + 1
            : name === 'runpy' && AWSCLI.test(args[module + 1] ?? '')
              ? module + 2
              : -1
    // As a container's entrypoint (docker run --entrypoint aws image iam delete-role) the call starts after the image, which is
    // any word: read from each. shortcut: a substitution or variable anywhere after such an entrypoint denies; place the image if that bites.
    const isEntry = word !== written || args[i - 1] === '--entrypoint'
    const isEntrypoint = isEntry && BINARY.test(word)

    // The entrypoint's other forms (podman's JSON list '["aws","iam","delete-role"]') are not read.
    if (isEntry && !isEntrypoint && /aws/i.test(word)) {
      return `aws ${UNREAD}`
    }

    const rest = args.length - from
    const cli =
      from < 0
        ? undefined
        : ++starts > MOST || (isEntrypoint && rest > MOST)
          ? TOO_LONG
          : Array.from({ length: isEntrypoint ? rest : 1 }, (_, n) => mutation(args.slice(from + n), valued)).find(Boolean)
    // A command line an option carries joined to it too: rsync --rsh='aws ...', man --pager='aws ...'; a pattern (--exclude='* x') is none.
    const call = cli === undefined ? (/\s/.test(word) ? denied(word.replace(/^--?[\w-]+=(?=[\w.\/~$])/, ''), depth + 1, isPrintOnly) : undefined) : `aws ${cli}`

    if (call !== undefined) {
      return call
    }
  }

  return undefined
}

// A container whose entrypoint is aws, under any image or compose service name (docker compose run cli iam delete-role): the words
// from a guarded service on, when a denied operation of it follows. More such services than are read is denied unread.
const CONTAINER = /^(.*[\\/])?(docker|podman|podman-remote|nerdctl|finch|docker-compose|podman-compose|devcontainer|kubectl|oc)(\.exe)?$/i
const containerCalls = (text: string): string[][] =>
  invocations(text, CONTAINER).flatMap(args => {
    const at = args.flatMap((word, i) => (GUARDED.has(word) ? [i] : []))

    return at.length > MOST
      ? [[DYNAMIC]]
      : at.flatMap(i => {
          const service = args[i] ?? ''
          const rest = args.slice(i + 1)

          return rest.some(word => DENIED.get(service)?.test(word) || DENIED_WITH.has(`${service} ${word}`)) ? [args.slice(i)] : []
        })
  })

// A copy or link of aws made in the same command (ln -s "$(command -v aws)" x; ./x iam delete-role): each other word the copy is
// given may be its new name, and a program of that name is read as aws. shortcut: one made by an earlier command is not seen.
const COPIER = /^(.*[\\/])?(ln|link|cp|mv|install|rsync|copy|Copy-Item|cpi|Move-Item|mi|New-Item|ni|mklink)(\.exe)?$/i
const LOOKUP = /(?<![\w-])(command\s+-[vV]|which|whence|where(\.exe)?|type|Get-Command|gcm)(\s+-\w+)*\s+["']?aws(v?2)?(\.exe|\.cmd)?(?![\w.-])/i
const copiedAs = (text: string): RegExp | undefined => {
  const isLookup = LOOKUP.test(text)
  const names = invocations(text, COPIER)
    .filter(args => isLookup || args.some(word => BINARY.test(word)))
    .flatMap(args => args.filter(word => !word.startsWith('-') && !BINARY.test(word)))
    .map(word => word.replace(/^.*[\\/]/, '').replace(/\.(exe|cmd)$/i, ''))
    .filter(name => name.trim() !== '')

  // More names than are read: any program may be the copy.
  return names.length === 0 ? undefined : names.length > MOST ? /./ : new RegExp(r`^(.*[\\/])?(${names.map(name => name.replace(/[.*+?^${}()|[\]\\-]/g, '\\$&')).join('|')})(\.exe|\.cmd)?$`, 'i')
}

// -WhatIf only says what the cmdlet would do. After -- or --% every word is a value, and so is one a comma joins to the value before it.
const isWhatIf = (args: readonly string[]) => {
  const end = args.findIndex(arg => /^--%?$/.test(arg))

  return args.slice(0, end < 0 ? args.length : end).some((arg, i) => /^-WhatIf(:\$true)?$/i.test(arg) && !(args[i - 1] ?? '').endsWith(','))
}

// Each call's arguments twice: as the parser hands them, quotes gone, and with a quoted or escaped -Word kept from reading as a
// parameter, since PowerShell passes one as a value (-OutVariable '-WhatIf'). What denies is read from both, what allows from the second.
const cmdletCalls = (command: string, name: RegExp): (readonly [readonly string[], readonly string[]])[] => {
  const read = invocations(command, name)
  const strict = read.length > 0 ? invocations(command.replace(/(["'`])-/g, '$1‐'), name) : []

  return read.map((args, i) => [args, (strict.length === read.length ? strict[i] : undefined) ?? []])
}

const HERE_STRING = /@(["'])[ \t]*\r?\n/y

// Where a block comment or a here-string that starts at `at` ends: neither closes at a quote, bracket or line's end inside it.
const spanEnd = (text: string, at: number): number | undefined => {
  const close = (found: number, length: number) => (found < 0 ? text.length : found + length)

  if (text.startsWith('<#', at)) {
    return close(text.indexOf('#>', at + 2), 2)
  }

  HERE_STRING.lastIndex = at
  const here = text[at] === '@' ? HERE_STRING.exec(text) : null

  return here === null ? undefined : close(text.indexOf(`\n${here[1]}@`, at), 3)
}

// A call's own words from the end of its name, read on where the parser stops: PowerShell carries a call through ( ) and { }, over
// a line's end after a backtick, and through a here-string or block comment. A quote or backtick stays in its word, so a quoted
// -Word is no parameter here either. With `quotes` off a quote is a plain character: the name may itself sit inside quotes
// (pwsh -c "..."), where the pairs are not known.
const ownWords = (text: string, from: number, quotes: boolean): string[] => {
  let words = ''
  let depth = 0
  let quote = ''

  // A quote right after the name closes the name's own: & "Stop-EC2Instance" -Terminate.
  for (let i = from + (/["']/.test(text[from] ?? '') ? 1 : 0); i < text.length; i++) {
    const c = text[i] ?? ''
    const end = quote === '' ? spanEnd(text, i) : undefined
    let own = c

    if (end !== undefined) {
      i = end - 1
      own = " ' "
    } else if (c === '`' && quote !== "'") {
      // It escapes the next character: a line's end carries the call on, anything else is part of a value.
      i += text.startsWith('\r\n', i + 1) ? 2 : 1
      own = quote !== '' ? '' : /\s/.test(text[i] ?? '') ? ' ' : '`'
    } else if (quote !== '') {
      quote = c === quote ? '' : quote
      own = ''
    } else if (quotes && (c === '"' || c === "'")) {
      quote = c
    } else if (c === '(' || c === '{') {
      words += depth++ === 0 ? ' ' : ''
      own = ''
    } else if (c === ')' || c === '}') {
      if (depth-- === 0) {
        break
      }

      own = ''
    } else if (depth === 0 && /[;|&\n]/.test(c)) {
      break
    }

    words += depth === 0 ? own : ''
  }

  return words.split(/\s+/)
}

// pip's aws is a Python script, so python handed its path by a lookup runs it: python3 "$(which aws)" iam delete-role.
const SCRIPT_LOOKUP =
  /(?<![\w.-])(i?python[\d.]*w?|pypy[\d.]*|pyw?)(\.exe)?(\s+-\w+)*\s+["']?(\$\(|`)\s*(command\s+-[vV]|which|whence|type\s+-[pP])\s+aws(v?2)?\s*(\)|`)["']?/gi

const SCRIPT_FILLED = /(?<![\w.-])(i?python[\d.]*w?|pypy[\d.]*|pyw?)(\.exe)?(\s+-[WX]\s+[^\s-]\S*|\s+-[\w-]*)*\s+(?=["']?[$`])/gi

// Services named as another program's argument is ($COMPOSE ecs $SERVICE): after a program the shell names they count only with an
// operation of theirs written out.
const COMMON_WORD = new Set(['ecs', 'bedrock'])

// Whether a whole line hands code to one interpreter that can only read and print: no way to start a program or load another module
// is named, and nothing on the line runs what it prints or writes. A narrow list: any other line is read marked too.
const INTERPRETS = /(?<![\w./-])(?:python[\d.]*|py|node(?:js)?)(?:\.exe)?(?=[ \t]+-)/gi
const PLAIN_MODULES =
  /\b(?:import[ \t]+(?:(?:json|sys|re|csv|math|datetime|collections|itertools|statistics)(?:[ \t]*,[ \t]*)?)+(?=[;\n"']|$)|from[ \t]+(?:collections|datetime|itertools)[ \t]+import[ \t]+[\w, ]+|require\(["'](?:node:)?(?:fs|path)["']\))/g
const MAY_RUN =
  /system|popen|exec|spawn|process(?!\.(?:argv|stdout|stdin)\b)|eval|compile|attr|builtins|globals|locals|vars|modules|ctypes|__|\b(?:import|require|from|run|call|source|xargs|parallel|chmod|tee|function|constructor|fork|pty|iex|sudo|find|command|start|make|awk|sed|vim?|env|write\w*|(?:ba|z|da|k|fi|c|tc)?sh|nu|cmd|pwsh|powershell|wsl|busybox)\b|\|(?![ \t]*(?:(?:python[\d.]*|py|node(?:js)?)(?:\.exe)?[ \t]+-[ce]|jq|head|tail|sort|uniq|wc|cat|grep)\b)|[,=][ \t]*["'][rbt]{0,2}[wax+][bt+]{0,2}["']|(?:^|[;&|\n])[ \t]*\.[ \t]|[$`\\]|\.\/|[<>]\(|(?:^|[^-=<>])>/i
const onlyReads = (source: string) =>
  (source.match(INTERPRETS)?.length ?? 0) === 1 && !MAY_RUN.test(source.replace(/2>(?:&1|[ \t]?\/dev\/null)/g, ' ').replace(PLAIN_MODULES, ' '))

// sed -n "$((L-2)),$((L+4))p" prints lines by number: a script of digits and sums has no mark, which would break it for the parser's
// sed check. A name in it ($n) keeps its mark, as it may hold an e command.
const MARKS = new RegExp(`[${MARK}${UNQUOTED}]`, 'g')
const SED_LINES = new RegExp(
  String.raw`(?<=(?<![\w-])sed[ \t]{1,9}(?:-[nrEsu]{1,5}[ \t]{1,9}){0,3})"?(?:[${MARK}${UNQUOTED}]|\$[${MARK}${UNQUOTED}]?\([${MARK}${UNQUOTED}]?\([\w+*/%-]{1,60}\)\)|[\d,pq]){1,40}"?(?=[\s)]|$)`,
  'g',
)
const withoutLineMarks = (command: string) => command.replace(SED_LINES, script => script.replace(MARKS, ''))
// for n in 49 213; do sed -n ${n}p a; done: where a loop over written numbers alone sets n, and the name stands nowhere else but where its
// value is taken, that script is read with the first of them. Nine loops are read. Not in a line that can set a name it does not show
// (read $m, printf -v, a program the shell names), nor for a loop that a quote, comment or here-document may hold.
const SETS_HIDDEN =
  /(?<![\w-])(?:read|mapfile|readarray|printf|eval|source|declare|typeset|local|export|readonly|let|getopts|wait|coproc|function)(?![\w-])|(?:^|[\s;&|({])\.[ \t]|\$'|\$\{!|\(\)|\(\(|\$\{\w+[:+=-]|(?:^|[;&|\n({]|(?<![\w-])(?:do|then|else))[ \t]*\$/
const withNumbers = (command: string) =>
  !/(?<![\w-])sed[ \t]{1,9}-n[ \t]{1,9}"?\$\{/.test(command) || [command, command.replace(/["'\\]/g, '')].some(text => SETS_HIDDEN.test(text))
    ? command
    : [...command.split(/['"#\\<`]/, 1).join('').matchAll(/(?:^|[;\n&])[ \t]{0,9}for[ \t]{1,9}(\w{1,60})[ \t]{1,9}in[ \t]{1,9}(\d+)(?:[ \t]{1,9}\d+)*[ \t]{0,9}[;\n]/g)].slice(0, 9).reduce(
        (text, [, name = '', first = '']) =>
          [...command.matchAll(new RegExp(String.raw`(?<![\w$-]|\$\{)${name}(?!\w)`, 'g'))].length === 1
            ? text.replace(new RegExp(String.raw`(?<=(?<![\w-])sed[ \t]{1,9}-n[ \t]{1,9}"?)\$\{${name}\}(?=p"?(?:[\s)]|$))`, 'g'), first)
            : text,
        command,
      )
const ASSIGNED_GROUP = new RegExp(String.raw`((?:^|[\n;{])[ \t]*)${UNQUOTED}(\$\w+[ \t]+=[ \t]+)${MARK}(?=\()`, 'g')

// The call to name in the deny: the CLI's service and operation, or the cmdlet as written.
const denied = (written: string, depth = 0, isPrintOnly = onlyReads(written)): string | undefined => {
  const command = written.replace(SCRIPT_LOOKUP, 'aws')
  // Any other script the shell fills in (A=$(which aws); python3 "$A" iam delete-role, python3 "$(realpath "$(which aws)")" ...)
  // is read once more as the program itself, which the shell-named reading below takes for aws when a guarded service follows.
  const scripted = command.replace(SCRIPT_FILLED, '')

  if (depth > 4) {
    return 'a command nested deeper than the guard reads'
  }

  const valued = new Set([...command.matchAll(/(?<![\w-])(--[\w-]+)\s+["']?(?:\$\(|`|\()/g)].map(([, option = '']) => option))

  if (/--no-d/.test(command)) {
    valued.add(NO_DRY_RUN)
  }

  if (PLAIN_CALL.test(command)) {
    valued.add(ONE_CALL)
  }

  // Read as written, and again with each substitution marked (a nested command line comes from a marked one): the second reading
  // only adds denies, since a mark can part a word (PowerShell's delete`-role).
  // PowerShell's $i = (aws ...) sets a variable: neither the target nor the ( ) is a word of a call. bash has a syntax error there.
  const mark = (text: string) =>
    depth > 0
      ? text
      : withoutLineMarks(
          markUnquoted(plainSed(text))
            .replace(/`([^`\n]*)`/g, `${MARK}\`$1\``)
            .replace(/\$?\(/g, `${MARK}$&`)
            .replace(ASSIGNED_GROUP, '$1$2'),
        )
  const marked = mark(command)

  const unread = unreadable(marked)
  // The mark before the ( makes print(d['a']['b']) an indexed program; the line as written has been read whole (refusalOf).
  const isIndex = unread?.includes('give the value a name') === true && isPrintOnly

  // The code itself, which only reads and prints, is no command line.
  if (isIndex && depth > 0) {
    return undefined
  }

  const isNamed = unread !== undefined && !isIndex && (/^sed/.test(unread) || canNameAws(command))

  // A nested one (python -c's code) is no command line: the parser read the whole line, and refused what a shell would run unread.
  if (unread !== undefined && depth > 0 && !isNamed) {
    return undefined
  }

  // A type of .NET ([Math]::Min) in PowerShell's text handed over as a line of its own (cliInCode) is no wildcard.
  if (unread !== undefined && !isNamed && /\[[A-Za-z][\w.]{0,60}\]::/.test(command) && unreadable(command) !== undefined) {
    return denied(command.replace(/\[[A-Za-z][\w.]{0,60}\]::/g, ''))
  }

  if (isNamed) {
    return unread.includes('give the value a name')
      ? 'a command with an index the guard cannot read (in code, give the value a name first: x = rows[0], then print(x))'
      : 'a command with more substitutions than the guard reads'
  }

  // $D/x.py; grep "A\w\|B": with its python gone a line may read as PowerShell's, whose quotes end elsewhere. One that can name no aws
  // and hands python only files with an ending of their own is judged by the other readings.
  const isOnlyFiles = [...command.matchAll(SCRIPT_FILLED)].every(({ 0: all, index }) => /^["']?[^\s;|&"']+\.py["']?(?:[\s;|&)]|$)/.test(command.slice(index + all.length, index + all.length + 300)))
  const asProgram = (unread !== undefined ? [scripted] : [scripted, mark(scripted)]).filter(text => text === command || unreadable(text) === undefined || !isOnlyFiles || canNameAws(command))

  for (const text of new Set([command, ...(unread !== undefined ? [] : [marked]), ...asProgram])) {
    // A program the shell names ($AWS, $(which aws)) is read as aws once a word names a guarded service, or a filled-in word stands
    // before a denied operation ($AWS $SVC delete-role); other programs ($EDITOR "$FILE") pass. PowerShell's array is one word: & $a @('iam','delete-role').
    const named = namedByShell(text)
    const shellNamed = named.filter(args =>
      args.some(
        (word, i) =>
          word.split(',').some(part => GUARDED.has(part) && (!COMMON_WORD.has(part) || args.some(one => DENIED.get(part)?.test(one) || DENIED_WITH.has(`${part} ${one}`)))) ||
          (FILLED.test(args[i - 1] ?? '') && [...DENIED].some(([service, operations]) => !ANY_WRITE.has(service) && operations.test(word))),
      ),
    )
    // The parser drops an unquoted $( ) right after a filled-in program ($(which aws) $(echo iam) delete-role gives delete-role
    // first): a list led by a denied operation is read once with each service that has it, so a dry run or help still runs.
    // shortcut: a service and operation both filled in ($X $(echo iam delete-role)) run; terraform-guard leaves the same open.
    const lost = named.flatMap(args => {
      // The shell's own set -e, first in a written script's text: aws configure set takes no such option.
      if (args[0] === 'set' && /^[-+][a-zA-Z]+$/.test(args[1] ?? '')) {
        return []
      }

      const operation = (args[0] ?? '').replace(/[\\^`]/g, '')

      // Python's import x after a program the shell names: aws configure import takes its file by --csv, or from the shell.
      if (operation === 'import' && !args.some(word => /^--c/.test(word) || word === DYNAMIC || FILLED.test(word) || word.includes('\0'))) {
        return []
      }

      const services = [
        ...[...DENIED].filter(([service, operations]) => !ANY_WRITE.has(service) && operations.test(operation)).map(([service]) => service),
        ...[...DENIED_WITH.keys()].filter(call => call.endsWith(` ${operation}`)).map(call => call.split(' ')[0] ?? ''),
      ]

      return services.map(service => [service, ...args])
    })
    const copied = copiedAs(text)
    const cli = [
      ...invocations(text, BINARY).map(args => mutation(args, valued)),
      // The word xargs or parallel puts in place of its {} may be the operation (echo rb | xargs -I{} aws s3 {} s3://b).
      ...(FEEDS.test(text.replace(/["'\\^`]/g, '')) ? invocations(text, BINARY, true) : []).map(args =>
        isFilled(args.slice(0, args.at(-1) === DYNAMIC ? -1 : undefined).map(word => (word === DYNAMIC ? MARK : word.replaceAll('\0', MARK)))) ? UNREAD : undefined,
      ),
      ...(copied === undefined ? [] : invocations(text, copied)).map(args => mutation(args, valued)),
      ...[...shellNamed, ...lost, ...containerCalls(text)].map(args => mutation(args, valued, 'named')),
    ].find(Boolean)
    if (cli !== undefined) {
      return `aws ${cli}`
    }

    const viaRunner = invocations(text, RUNNER).map(args => inRunner(args, depth, valued, isPrintOnly)).find(Boolean)
    if (viaRunner !== undefined) {
      return viaRunner
    }
  }

  // The parser hands back a call's arguments, not its name, so the name is found in the text.
  // A here-string's body is a value the parser reads as words, so in a command with one a -WhatIf allows nothing.
  const hasHereString = /@["'][ \t]*\r?\n/.test(command)

  if (cmdletCalls(command, CMDLET).some(([, strict]) => hasHereString || !isWhatIf(strict))) {
    return command.match(CMDLET_IN_TEXT)?.[0] ?? 'an AWS Tools for PowerShell call'
  }

  return CMDLET_WITH.find(([name, , isDenied]) => {
    const calls = cmdletCalls(command, named(name))

    if (calls.length === 0) {
      return false
    }

    // The parser ends a call at a parenthesis (-InstanceId ($x) -Terminate), so each call the text starts is read too: every word to
    // the statement's end, and the call's own words with quotes paired and not.
    const statements = [...command.replace(/`\r?\n/g, ' ').matchAll(new RegExp(r`(?<![\w-])(${name})(?![\w-])[^;|\n]*`, 'gi'))].map(
      ([statement]) => statement.split(/[\s(){}]+/),
    )
    const starts = [...command.matchAll(new RegExp(r`(?<![\w-])(${name})(?![\w-])`, 'gi'))].map(match => (match.index ?? 0) + match[0].length)
    const written = [...statements, ...starts.slice(0, MOST).flatMap(from => [true, false].map(quotes => ownWords(command, from, quotes)))]

    // $PSDefaultParameterValues hands any call a parameter by a 'Cmdlet:Parameter' key ('*:Terminate'), so with it in the text
    // the whole command's words count, each key read as its -Parameter.
    if (/PSDefaultParameterValues/i.test(command)) {
      // A parameter's own -Name:value and a scoped variable ($env:X) are not keys.
      written.push(command.split(/[\s;(){}[\]@=,'"]+/).map(word => word.replace(/^([^:$-][^:]*)?:(\w+)$/, '-$2')))
    }

    // A call the text does not show by name (Stop-EC2"Instance"), or more of them than are read, is denied unread.
    return (
      starts.length === 0 ||
      starts.length > MOST ||
      [...calls, ...written.map(words => [words, words] as const)].some(
        ([args, strict]) => !isWhatIf(strict) && (isDenied(args, command) || isDenied(strict, command)),
      )
    )
  })?.[1]
}

// A cmdlet found by a wildcard Get-Command lookup and then called (& (gcm Request-KMSKeyDel*), gcm *KMSKeyDeletion | % { & $_ })
// never shows its name. Such a lookup is denied when the call operator is in the command and the pattern's text before its first
// wildcard could start a cmdlet of an approved verb other than Get (Get-Verb); -Verb and -Noun lookups count as wildcards.
// shortcut: any verb but Get counts, so & (gcm New-It*) is denied too; match the noun prefixes as well if that bites.
const VERBS =
  'Add Approve Assert Backup Block Build Checkpoint Clear Close Compare Complete Compress Confirm Connect Convert ConvertFrom ConvertTo Copy Debug Deny Deploy Disable Disconnect Dismount Edit Enable Enter Exit Expand Export Find Format Grant Group Hide Import Initialize Install Invoke Join Limit Lock Measure Merge Mount Move New Open Optimize Out Ping Pop Protect Publish Push Read Receive Redo Register Remove Rename Repair Request Reset Resize Resolve Restart Restore Resume Revoke Save Search Select Send Set Show Skip Split Start Step Stop Submit Suspend Switch Sync Test Trace Unblock Undo Uninstall Unlock Unprotect Unpublish Unregister Update Use Wait Watch Write'
    .toLowerCase()
    .split(' ')
const WILD_LOOKUP = /(?<![\w-])(?:gcm|Get-Command)(?![\w-])([^;|)\n]*)/gi
// [^\S\n]* after a line break, not \s*: a run of 60,000 breaks was read again from each of them.
const INVOKED = /&|(^|[;{(|\n])[^\S\n]*\.\s|\.Invoke\(|Invoke-(Command|Expression)|(?<![\w-])(iex|icm)(?![\w-])/i
// The call of what a lookup found, told from && and 2>&1: a lookup that names nothing (gcm -Module X | ? Name -like 'Rem*' | % { & $_ })
// is denied only beside one, as its filter stands further on.
const CALLS_FOUND = /(?<![&>])&\s*["']?[$({]|(^|[;{(|\n])[^\S\n]*\.\s+(?:\(\s*)?["']?[$(]|\.Invoke\w*\(|Invoke-(Command|Expression)|(?<![\w-])(iex|icm)(?![\w-])/i
const LOOKUP_SWITCH = /^-(All?|L\w*|Sy\w*|Sh\w*|Use\w*)$/i
const namesNothing = (rest: string) =>
  !rest
    .trim()
    .split(/\s+/)
    .some((word, i, words) => {
      const before = words[i - 1] ?? ''

      return word.startsWith('-') ? /^-N(ame)?:/i.test(word) : word !== '' && !before.endsWith(',') && (!before.startsWith('-') || /^-N(ame)?$/i.test(before) || LOOKUP_SWITCH.test(before))
    })
// A lookup in named modules that are not AWS's, or of applications (one called with a service's name is read as aws by denied), and one
// whose results a filter keeps to Get- cmdlets, find none to deny.
const OTHER_MODULE = /\s-M\w*[\s:]\s{0,20}((?:["']?[\w.]{1,100}["']?)(?:\s{0,20},\s{0,20}["']?[\w.]{1,100}["']?){0,20})(?=\s|$)/i
const findsNone = (rest: string, after: string) => {
  const modules = OTHER_MODULE.exec(rest)?.[1]

  return (
    (modules !== undefined && !/(^|[\s,"'])aws/i.test(modules)) ||
    /\s-(CommandType|Type)[\s:]\s{0,20}["']?Application["']?(?=\s*$)/i.test(rest) ||
    /^\|\s{0,20}(Where-Object|where|\?)\s{1,20}-?Name\s{1,20}-c?like\s{1,20}(["'])Get-[\w*-]{0,100}\2\s{0,20}(?=[;\n]|$)/i.test(after)
  )
}
const wildcardLookup = (command: string): string | undefined => {
  if (!INVOKED.test(command)) {
    return undefined
  }

  const callsFound = CALLS_FOUND.test(command)
  const prefixes = [...command.matchAll(WILD_LOOKUP)].flatMap(({ 0: written, 1: rest = '', index }) =>
    /\s-(V|No)\w*[\s:]/i.test(rest) || (callsFound && namesNothing(rest) && !findsNone(rest, command.slice(index + written.length, index + written.length + 400)))
      ? ['']
      : rest
          .split(/\s+/)
          .map(word => word.replace(/^-Name:/i, '').replace(/^["']|["']$/g, ''))
          .filter(word => !word.startsWith('-') && /[*?[]/.test(word))
          .map(word => word.replace(/[*?[].*$/, '').replace(/^([\w.]+\\)/, '').toLowerCase()),
  )
  const couldDeny = (prefix: string) => VERBS.some(verb => `${verb}-`.startsWith(prefix) || prefix.startsWith(`${verb}-`))

  return prefixes.some(couldDeny) ? 'a cmdlet found by a wildcard Get-Command lookup' : undefined
}

// A call through a variable (& $c, & ($c), . $c) that the same command sets to a name: read again with the name written in its
// place, so a cmdlet denied by its arguments (Stop-EC2Instance -Terminate) is read with them. An assignment's name the parser
// already reads as a call. shortcut: a name only known at run time (& $cmd alone, a name built from parts) is not followed.
const CALL_THROUGH = /&\s*(?:\(\s*)?["']?\$|(^|[;{\n])[^\S\n]*\.\s+(?:\(\s*)?["']?\$/
const ASSIGNED_NAME = /\$\{?([\w:]+)\}?\s*=\s*(["'])([\w.\\-]+)\2/g

const throughVariables = (command: string): string | undefined => {
  if (!CALL_THROUGH.test(command)) {
    return undefined
  }

  const assigned = [...command.matchAll(ASSIGNED_NAME)]

  if (assigned.length > MOST) {
    return `a call through a variable ${TOO_LONG}`
  }

  const text = assigned.reduce(
    // $c, ${c} and $C are one variable: PowerShell's names ignore case.
    (text, [, name = '', , value = '']) => text.replace(new RegExp(r`\$(\{${name}\}|${name}(?![\w:]))(?!\s*=)`, 'gi'), () => value),
    command,
  )
  // A name piped in (gcm Remove-IAMRole | % { & $_ }) needs no assignment: a fully denied cmdlet named anywhere is denied, and
  // each name Get-Command is given is read in place of $_ and $PSItem, so a cmdlet denied by its arguments is read with them.
  const piped = [...new Set([...command.matchAll(/\b(?:gcm|Get-Command)\s+(?:-Name\s+)?(["']?)([\w.\\-]+)\1/gi)].map(([, , name = '']) => name))].slice(0, MOST)

  return (
    command.match(CMDLET_IN_TEXT)?.[0] ??
    (text === command ? undefined : denied(text)) ??
    piped.map(name => denied(text.replace(/\$(\{_\}|_(?![\w:])|PSItem\b)/gi, () => name))).find(Boolean)
  )
}

// pythonw and pyw are Windows' interpreters with no console window.
// uv run - reads a Python script on stdin.
const INTERPRETER = /(?<![\w.-])(uv(?=(?:\.exe)?\s(?:[^;|&\n]{0,400}\s)?run\s)|i?python[\d.]*w?|pypy[\d.]*|pyw?|node(js)?|deno|bun|tsx|ts-node|pwsh|powershell|ruby|perl|php)(\.exe)?(?=[\s"'`]|$)/gi
// An interpreter runs code from the command line: an inline-code flag, clustered or not (python -Ic, node -pe, pwsh -Command),
// deno eval, or stdin (`-`, a heredoc, a pipe into it, a process substitution).
// The code may be attached to the flag (-c"...", -Ic'...', node -pe'...', --eval=...), so only the flag's start is matched.
// python -m timeit runs its argument, and node --import (or --loader) a data: URL's body.
const INLINE_ARGUMENT = /(^|\s)-\w*m\s*["']?timeit(?![\w.])|(^|[\s"'=])data:/i
const INLINE_FLAG = /^(-\w*[cep]|--(eval|print)(=|$)|-$|eval$)/i
// Ruby's Aws:: and PHP's Aws\ namespaces are matched by case, so a path's .aws\ is not one.
const SDK = /boto3|botocore|aws-sdk|AWSSDK|\bAmazon\.\w/i
const isSdk = (code: string) => SDK.test(code) || /\bAws(::|\\+)[A-Z]/.test(code)
// .NET code typed straight into PowerShell, which names no interpreter: an AWS SDK type in any form (New-Object 'Amazon.S3.x',
// using namespace Amazon.S3) or a process started from .NET ([Diagnostics.Process]::Start, New-Object System.Diagnostics.Process).
// The SDK's namespace is matched by case (Amazon.S3), so a mention of amazon.com is not one, but in any case where only a type
// can stand ([amazon.s3.x], New-Object amazon.s3.x, using namespace amazon.s3): PowerShell's type names ignore case.
const isDotnet = (command: string) =>
  /\bAmazon\.[A-Z]/.test(command) ||
  /\[\s*amazon\.\w|New-Object\s+(-TypeName\s+)?["']?amazon\.\w|using\s+namespace\s+amazon\.\w|Diagnostics\.Process|ProcessStartInfo/i.test(command)
// Commands an instance's or a container's shell is handed are read like inline code: SSM Run Command, State Manager associations
// and maintenance-window tasks, Session Manager's interactive command, ECS Exec and an ECS task's command override, and an SSM
// document's content or an Automation's parameters. Also the jobs that run a command line with their service's role: CodeBuild's
// buildspec, a Batch job's command, an EMR step's arguments, a SageMaker job's entrypoint, an ECS task definition's command, and a
// Step Functions state machine's SDK calls (arn:aws:states:::aws-sdk:iam:deleteRole) (Dec 16 pass 3); an EventBridge Scheduler
// universal target (Arn=arn:aws:scheduler:::aws-sdk:...), an EventBridge target's input, and EC2 user-data (Dec 16 pass 4).
const RUN_COMMAND =
  /\b(scheduler\b[^;|&\n]{0,200}?\b(create|update)-schedule|events\b[^;|&\n]{0,200}?\bput-targets|ec2\b[^;|&\n]{0,200}?\brun-instances|autoscaling\b[^;|&\n]{0,200}?\bcreate-launch-configuration|New-ASLaunchConfiguration|New-EC2LaunchTemplate(Version)?|Edit-EC2InstanceAttribute|Request-EC2Spot(Instance|Fleet)|(New|Update)-SCHDSchedule|Write-EVBTarget|New-EC2Instance|codebuild\b[^;|&\n]{0,200}?\b(start-build(-batch)?|(create|update)-project)|batch\b[^;|&\n]{0,200}?\b(submit-job|register-job-definition)|emr\b[^;|&\n]{0,200}?\b(add-steps|create-cluster)|ecs\b[^;|&\n]{0,200}?\bregister-task-definition|stepfunctions\b[^;|&\n]{0,200}?\b(create|update)-state-machine|Container(Entrypoint|Arguments)|Start-CBBuild(Batch)?|(New|Update)-CBProject|Submit-BATJob|Register-BATJobDefinition|Add-EMRJobFlowStep|Start-EMRJobFlow|New-SM\w*Job|Register-ECSTaskDefinition|(New|Update)-SFNStateMachine|send-command|start-session|execute-command|(create|update)-association|(register-task-with|update)-maintenance-window(-task)?|(run|start)-task|Send-SSMCommand|Start-SSMSession|Invoke-ECSCommand|(New|Update)-SSMAssociation|Register-SSMTaskWithMaintenanceWindow|Update-SSMMaintenanceWindowTask|(New|Start)-ECSTask|(create|update)-document|start-automation-execution|(New|Update)-SSMDocument|Start-SSMAutomationExecution)\b/i
// Programs that run code: the code they are handed (an inline-code flag's value, a script's arguments, and the stdin the shell
// parser hands over as their last words) is read for aws calls. Also the Tcl and AppleScript runners, make and just (a recipe from
// --eval or stdin), vim's -c and + commands (!cmd), npm/pnpm/yarn (exec -c), and the other languages' and databases' command-line
// programs that take code or a shell escape (R -e, emacs --eval, psql -c '\! ...', sqlite3 '.shell ...', gdb -ex 'shell ...').
// STDIN_FED are those that read their commands on stdin whatever their arguments (psql db <<EOF, echo '.shell ...' | sqlite3 x.db,
// R --no-save <<EOF, echo 'aws ...' | xonsh): the parser hands over no stdin for them, so with a pipe or a heredoc in the command
// its whole text is read as their code.
const STDIN_FED = 'R|psql|mysql|mariadb|sqlite3|duckdb|gdb|lldb|ed|dc|octave|gnuplot|guile|racket|sbcl|clisp|ecl|erl|iex|ghci|scala|jshell|xonsh|elvish|osh|ysh|oil|ion'
const FED = new RegExp(r`^(.*[\\/])?(${STDIN_FED})(\.exe)?$`, 'i')
const UV = /^(.*[\\/])?uv(\.exe)?$/i
const STDIN = /^(-|\/+dev\/+(stdin|fd\/+\d+)|\/+proc\/+[^/]+\/+fd\/+\d+)$/
const isFed = (command: string) =>
  /\||<</.test(command) &&
  (invocations(command, FED).length > 0 || invocations(command, UV).some(args => args.includes('run') && args.some(word => STDIN.test(word))))
const CODE_RUNNER = new RegExp(
  r`^(.*[\\/])?(i?python[\d.]*w?|pypy[\d.]*|pyw?|node(js)?|deno|bun|tsx|ts-node|ruby|perl|php|[gm]?awk|Rscript|lua|expect|tclsh[\d.]*|wish|osascript|julia|g?make|just|n?vim?|ex|view|npm|pnpm|yarn|${STDIN_FED}|emacs(client)?|elixir|mix|groovy|ghc|runghc|scala-cli|kotlinc?|jbang|matlab|nim|crystal|clojure|clj|bb|luajit|texlua|janet|fennel|hy|raku|perl6|qjs|swipl|ocaml|maxima|sage)(\.exe|\.cmd)?$`,
  'i',
)
// An option's value split from it (python -W ignore, node -r dotenv/config, ruby -r json) is joined to it, so the parser sees only
// flags and hands over the code the program reads on stdin.
const OPTION_VALUE = /(\s-[WXrM]|\s--(require|import|(experimental-)?loader|input-type))[ \t]+(?=[^\s<>|;&-])/g
// A program piped into with flags only, which reads its code on stdin. The parser hands over the piped command's arguments, so a
// string piped on its own ("code" | python in PowerShell, a here-string) is read here: all the text before the pipe.
const PIPED_RUNNER = /\|\s*(i?python[\d.]*w?|pypy[\d.]*|pyw?|node(js)?|deno|bun|tsx|ts-node|ruby|perl|php|Rscript|lua|expect|tclsh[\d.]*|wish|osascript|julia)(\.exe)?((\s+-[^\s;|&)]*)*)(?:\s+\d?>>?[ \t]*(?:&\d|[^\s;|&()<>]+))*\s*(?=[;|&)\n]|$)/gi
// The aws CLI started from code: subprocess.run(['aws','iam','delete-role']), execSync('aws ...'), Process.Start('aws', '...') or
// StartInfo.Arguments, and awscli's own entry points: clidriver's main(args=[...]), or sys.argv set for runpy or main().
// A bare main() (from awscli.clidriver import main) reads the program's own arguments after the code.
// A folder or a parameter's path (/prod/aws/web) names no program.
const CLI_IN_CODE = /(?<![\w.-])aws(v?2)?(\.exe|\.cmd)?(?![\w.-]|\/\w)|\bArguments\s*=|\bmain\s*\(|(?<![\w.-])awscli(?![\w.-])|\bargv(?![\w.-])/gi
const DRIVER = /clidriver|run_module/i
const CODE_WORD = /[^\s'"`,()[\]{};]+/g
// What stands between the aws word and the call's first word: args=, the [1:]= of sys.argv[1:] = [...].
const CODE_GLUE = /^[^\w-]|^\d|^\w+=$/

// Programs that run a command line carried in the command, which is then read whole like code: the schedulers (from stdin or
// /tr), environment variables git, less, man or an editor's caller run (GIT_SSH_COMMAND='aws ...' git fetch), PowerShell's other
// ways to run a string or start a process, scheduled tasks, git config from the environment, and tar's own commands.
const SCHEDULER = /^(.*[\\/])?(at|batch|schtasks|crontab)(\.exe)?$/i
const ENV_RUNNER = /\b(GIT_(SSH_COMMAND|SSH|EDITOR|SEQUENCE_EDITOR|PAGER|EXTERNAL_DIFF|ASKPASS|PROXY_COMMAND)|SSH_ASKPASS|AWS_PAGER|PAGER|MANPAGER|SYSTEMD_PAGER|EDITOR|VISUAL|LESSOPEN|LESSCLOSE|BROWSER)\b/
// Any other variable named for one (RSYNC_RSH, KUBE_EDITOR, GH_PAGER, FZF_DEFAULT_COMMAND) given a value with a blank: a command line.
const NAMED_RUNNER = /\b\w*(PAGER|EDIT|EDITOR|BROWSER|ASKPASS|PASSCOMMAND|_RSH|_SSH|_COMMAND|_CMD|_DIFF|_PROG|_WRAPPER|_RUNNER|_LAUNCHER|_HOOK)["'}]?\s{0,20}[=,\s]\s{0,20}(?:\$?(["'])(?:(?!\2)[^\n])*?\s|[^\s"']*\\\s)/
const RUNNER_TEXT =
  /cli_pager|\[Process\]|Win32_Process|scriptblock\]::Create|NewScriptBlock|InvokeScript|ScheduledTask|GIT_CONFIG_(VALUE_\d+|PARAMETERS)|--config-env|--checkpoint-action|--to-command|--use-compress-program|--info-script|--new-volume-script/i
// make or just reading its recipes from stdin (just --justfile - <<EOF), whose body the parser does not hand on.
const MAKE = /^(.*[\\/])?(g?make|just)(\.exe)?$/i
const readsStdin = (args: readonly string[]) =>
  args.some(
    (word, i) => /^(--file|--makefile|--justfile)=(-|\/dev\/stdin)$/.test(word) || (/^(-f|--file|--makefile|--justfile)$/.test(args[i - 1] ?? '') && /^(-|\/dev\/stdin)$/.test(word)),
  )
const carries = (command: string) =>
  invocations(command, SCHEDULER).length > 0 || ENV_RUNNER.test(command) || NAMED_RUNNER.test(command) || RUNNER_TEXT.test(command) || invocations(command, MAKE, true).some(readsStdin)
const GIT = /^(.*[\\/])?git(\.exe)?$/i
// What git runs: a config value or option (-c alias.x='!aws ...', -c core.editor=..., --exec, -x, --upload-pack, --to-cmd, grep -O),
// joined to its value, in a group (-ix) or by a prefix (--exe) too, and the command lines of git config, submodule foreach, bisect run
// and filter-branch. A commit message (-m "aws iam delete-role") is none of them.
// The subcommand is the first word past git's own options (-C dir, -c x=y take the next word); a word the shell fills in may be any.
// Past -- the words are paths, not code (git grep -e 'aws ...' -- config).
const GIT_VALUED = /^(-C|-c|--git-dir|--work-tree|--namespace|--super-prefix|--config-env|--attr-source)$/
const GIT_RUNS = /^(-c|-[a-zA-Z]*x|--ex(ec?|t|tc\w*)?|--upl[\w-]*|--upload-[\w-]*|--rec(eive[\w-]*)?|--op\w*[\w-]*|--[\w-]*cmd)$/
const gitCode = (args: readonly string[]): string[] => {
  let at = 0

  while (at < args.length && /^-/.test(args[at] ?? '') && args[at] !== DYNAMIC && args[at] !== '--') {
    at += GIT_VALUED.test(args[at] ?? '') ? 2 : 1
  }

  const sub = args[at] === '--' ? (args[at + 1] ?? '') : (args[at] ?? '')

  if (/^(config|submodule|bisect|filter-branch)$/.test(sub) || sub.includes('\0')) {
    return [args.join(' ')]
  }

  const end = args.indexOf('--', at + 1)
  const own = end < 0 ? args : args.slice(0, end)

  const joined = sub === 'grep' ? /^-[a-zA-Z]*?O(?=.)/ : sub === 'clone' ? /^-[a-zA-Z]*?[uxc](?=.)/ : /^-[a-zA-Z]*?x(?=.)/

  // clone's -c is --config by its long name.
  const runs = (option: string) => GIT_RUNS.test(option) || (sub === 'clone' && /^(-[a-zA-Z]*[uc]|--conf\w*)$/.test(option))

  return own.flatMap((word, i) => {
    const before = own[i - 1] ?? ''

    if (runs(before) || /^-c./.test(word) || (word.includes('=') && runs(word.slice(0, word.indexOf('='))))) {
      return [word]
    }

    return joined.test(word) ? [word.replace(joined, '')] : []
  })
}
// GNU sed's e command (1e cmd, /x/e cmd) and s///e flag run a command line.
// shortcut: an s command with another delimiter than / (s|a|b|e) is not read for its e flag.
const SED = /^(.*[\\/])?g?sed(\.exe)?$/i
const SED_EXEC = /(?:^|[\d$/;{}!,])\s*e(?:\s|$)|\/[gpiImMw\d]*e[gpiImM\d]*$/

// The code each program runs, joined to one text: the shell's own words are not code (git commit -m "... python -c ...").
const codeOf = (command: string): string[] => {
  const glued = command.replace(OPTION_VALUE, '$1')
  // The last such pipe's text before it holds every earlier one's: read once, so the work stays linear.
  const piped = [...glued.matchAll(PIPED_RUNNER)].at(-1)

  return [
    ...invocations(glued, CODE_RUNNER).map(args => args.join(' ')),
    // An interpreter behind a runner the shared parser does not place: uvx python -c ..., limactl shell vm python3 -c ...
    ...invocations(glued, RUNNER).flatMap(args => {
      const at = args.findIndex(word => CODE_RUNNER.test(word))

      return at < 0 ? [] : [args.slice(at + 1).join(' ')]
    }),
    ...(piped === undefined ? [] : [glued.slice(0, piped.index)]),
    ...(isDotnet(command) || RUN_COMMAND.test(command) || carries(command) || isFed(command) ? [command] : []),
    ...invocations(command, GIT, true).flatMap(gitCode),
    ...invocations(command, SED, true).flatMap(args => (args.some(word => SED_EXEC.test(word)) ? [args.join(' ')] : [])),
  ]
}

// A file written in the same command (a heredoc, a redirect, tee, Set-Content) can be the script an interpreter then runs
// (cat > d.py <<EOF ... EOF; python d.py), so with one every interpreter call counts as running the command's code.
const WRITES_FILE = /<<|(?<![\d&>])>(?!&)|(?<![\w-])(tee|Set-Content|Add-Content|Out-File|New-Item)(?![\w-])|WriteAll(Text|Lines|Bytes)/i

const runsInlineCode = (command: string): boolean | undefined => {
  let seen = 0
  const writes = WRITES_FILE.test(command)

  // Read as written, and again with the quotes the shell drops gone: "-cimport ...", -"c"..., py""thon. A backslash is dropped
  // per word only (\-c), since a Windows path keeps it (C:\Python\python.exe).
  for (const text of new Set([command, command.replace(/["'`]/g, '')])) {
    for (const match of text.matchAll(INTERPRETER)) {
      // Each one reads to its statement's end, so more than are read is denied, not read on: the work stays linear.
      if (++seen > MOST) {
        return undefined
      }

      const rest = text.slice((match.index ?? 0) + match[0].length)
      const end = rest.search(/[;|&\n]/)
      const statement = end < 0 ? rest : rest.slice(0, end)
      const isPiped = text.slice(0, match.index).trimEnd().endsWith('|')

      // bash's <( ) and zsh's =( ) hand it code written on the command line as a file; php takes its code with -r, or -B, -R and -E.
      const isPhp = /^php/i.test(match[0])

      if (
        writes ||
        isPiped ||
        /<<|<\(|(^|\s)=\(/.test(statement) ||
        INLINE_ARGUMENT.test(statement) ||
        statement.split(/\s+/).some(word => INLINE_FLAG.test(word.replace(/\\/g, '')) || (isPhp && /^["']?-\w*[rRB]/.test(word)))
      ) {
        return true
      }
    }
  }

  return false
}

// The SDKs name a CLI operation delete_role (Python), deleteRole (JavaScript v2), DeleteRoleCommand (v3) or DeleteRoleAsync (.NET);
// a boto3 resource or a client's object deletes with .delete(), .terminate() or .remove(), however the resource was made (an
// aliased import), in Ruby with no parentheses or as a bang method (.delete!, .clear! empties a bucket), or by name (getattr(x,
// 'delete'), send(:terminate)). Any inline SDK code with one is denied, as an ordinary list's .remove() is rare beside the SDK.
const REMOVAL = /\.(delete|terminate|remove)(?![\w-])|\.clear!|[:'"](delete|terminate|remove|clear!?)['"]?\s*[,)]/
// Organizations and Identity Center deny every word, and configure has no SDK call, so they are left out here (see CLIENT_WRITES).
// shortcut: code on the command line or stdin, read whole once an interpreter runs some, by the deny list's operation names; a
// script file, and code built at run time, pass.
// The operations of more than one word with their dashes gone, for PowerShell, whose method and type names ignore case
// (deleteroleasync): a name in one case has no word breaks to read.
const DENIED_FLAT = Object.entries(OPERATIONS)
  .filter(([service]) => !ANY_WRITE.has(service) && service !== 'configure')
  .map(([, operations]) => operations.filter(operation => operation.includes('-')))
  .filter(operations => operations.length > 0)
  .map(operations => new RegExp(`^(${operations.join('|').replace(/-/g, '')})$`, 'i'))
// Python reads identifiers in NFKC form (ｄelete_role is delete_role) and JavaScript reads \u escapes in them (deleteRole). A string
// literal's escapes are decoded too: \x2d, \U0000002d, octal \055 and Python's \N{HYPHEN-MINUS} are all -.
// shortcut: \N{...} is decoded for the letters, digits, hyphen, low line and space only; another name stays as written.
const NAMED_CHARACTER: Readonly<Record<string, string>> = { 'HYPHEN-MINUS': '-', 'LOW LINE': '_', SPACE: ' ', 'FULL STOP': '.', SOLIDUS: '/' }
const DIGITS = ['ZERO', 'ONE', 'TWO', 'THREE', 'FOUR', 'FIVE', 'SIX', 'SEVEN', 'EIGHT', 'NINE']
const namedCharacter = (name: string): string | undefined => {
  const letter = /^LATIN (SMALL|CAPITAL) LETTER ([A-Z])$/.exec(name)
  const digit = name.startsWith('DIGIT ') ? DIGITS.indexOf(name.slice(6)) : -1

  return NAMED_CHARACTER[name] ?? (letter ? (letter[1] === 'SMALL' ? (letter[2] ?? '').toLowerCase() : letter[2]) : digit < 0 ? undefined : String(digit))
}
const asRead = (code: string) =>
  code
    .normalize('NFKC')
    .replace(
      /\\u\{([\da-fA-F]{1,6})\}|\\u([\da-fA-F]{4})|\\U([\da-fA-F]{8})|\\x([\da-fA-F]{2})|\\([0-7]{1,3})|\\N\{([A-Z -]{1,40})\}/g,
      (escape, long?: string, short?: string, wide?: string, byte?: string, octal?: string, name?: string) => {
        if (name !== undefined) {
          return namedCharacter(name) ?? escape
        }

        const point = octal === undefined ? parseInt(long ?? short ?? wide ?? byte ?? '', 16) : parseInt(octal, 8)

        return point > 0x10ffff ? escape : String.fromCodePoint(point)
      },
    )

const sdkCall = (written: string): string | undefined => {
  const command = asRead(written)

  if (!isSdk(command)) {
    return undefined
  }

  const runs = runsInlineCode(command)

  if (runs === undefined) {
    return `inline code ${TOO_LONG}`
  }

  const dotnet = isDotnet(command)

  if (!runs && !dotnet) {
    return undefined
  }

  const removal = command.match(REMOVAL)?.[0]

  if (removal !== undefined) {
    return `the AWS SDK's ${removal}`
  }

  const identifier = deniedIdentifier(command, dotnet) ?? deniedByArguments(command)

  return identifier === undefined ? undefined : `the AWS SDK's ${identifier}`
}

// The options DENIED_WITH reads, by their whole names: it matches a prefix, as the CLI does, and code has names of its own
// (timeout, format, AccountId) that share one.
const READ_OPTION =
  /^(acl|access-control-policy|grant-[a-z-]+|group-names|values-to-add|launch-permission|create-volume-permission|operation-type|attribute|force-delete(-without-recovery)?|terminate-instances|delete-associated-snapshots|user-data|iam-instance-profile|launch-template(-data)?|launch-specification|backup-retention-period|buildspec-override|document-name|name|task-arn|content|status-id|object-ownership)$/
// A name given a value (ACL=, 'ACL':, "ACL" =>), a quoted word, an enum's member (ObjectCannedACL.public_read), a number or false.
const CODE_ARGUMENT =
  /([A-Za-z_]\w{0,80})\\?["']?\s{0,20}(?:=>|:=|[:=])(?![=>:])\s{0,20}|(?<=["'])([\w.+/:-]+)(?=\\?["'])|(?:\.|::)([A-Za-z]\w{2,60})|(?<![\w.])(\d+)(?![\w.])|\b(false)\b/gi
// A call's arguments in code or JSON, in the CLI's spelling: ACL='public-read' is --acl public-read, ForceDelete=False is
// --no-force-delete. Each name is kept as written too (Group=all), as the CLI's own JSON and shorthand values are read by it.
const codeArguments = (code: string): string[] => {
  const words: string[] = []

  for (const match of code.matchAll(CODE_ARGUMENT)) {
    const [written, key, quoted, member, number] = match

    if (key !== undefined) {
      const name = asOperation(key)
      const [, value = ''] = /^[\\"'[{(\s]*([\w.+/:#-]*)/.exec(code.slice(match.index + written.length, match.index + written.length + 200)) ?? []

      words.push(`${key}=${value}`, READ_OPTION.test(name) ? `--${name}` : '--x')
    } else if (/^false$/i.test(written)) {
      words.push((words.pop() ?? '').replace(/^--(?!no-)/, '--no-'))
    } else if (member === undefined || !/^(all|add)$/.test(member)) {
      // Promise.all and set.add are no group and no share.
      words.push(quoted ?? member?.replace(/_/g, '-') ?? number ?? '')
    }
  }

  return words
}

// A boto3 resource's action is named without its resource: User.attach_policy, Policy.create_version, AssumeRolePolicy.update,
// BucketPolicy.put. Read only in code that makes a resource, as other clients have an attach_policy (IoT) or a put.
// An IoT client's attach_policy names its policy by policyName and a target.
const RESOURCE_ACTIONS: readonly (readonly [service: RegExp, action: RegExp, verb?: RegExp])[] = [
  [
    /\biam\b/i,
    /[.'"]((attach|detach)_policy(?!\s*\(\s*(policyName|target)\s*=)|create_version|set_as_default|create_access_key_pair|add_user|add_group|add_role|remove_(user|group|role)|activate|deactivate)\b/,
  ],
  [/\biam\b/i, /\b(User|Group|CurrentUser)\([^)]{0,200}\)\.create_policy\b/],
  [/\biam\b/i, /\b(AssumeRolePolicy|LoginProfile|AccountPasswordPolicy|SamlProvider)\b/, /\.update\b/g],
  [/\biam\b/i, /\bLoginProfile\b/, /\.create\b/g],
  // An inline policy; its document is the one argument.
  [/\biam\b/i, /\b(User|Role|Group)?Policy\b/, /\.put\s*\(\s*(PolicyDocument|\*)/g],
  [/\bs3\b/i, /(\bBucketPolicy|\bBucketAcl|\.Policy|\bBucket\([^)]{0,200}\)\.Acl)\b/, /\.put\b/g],
]
const resourceAction = (code: string): string | undefined => {
  if (!/\bresource\b/.test(code)) {
    return undefined
  }

  // With a verb, the action's name stands before the last one.
  const action = RESOURCE_ACTIONS.filter(([service]) => service.test(code))
    .map(([, actions, verb]) => {
      const found = actions.exec(code)

      return found !== null && (verb === undefined || ([...code.matchAll(verb)].at(-1)?.index ?? -1) > found.index) ? found[0] : undefined
    })
    .find(Boolean)

  return action ?? (/\.put\s*\(/.test(code) && PUBLIC_ACL(codeArguments(code)) ? 'put with a public ACL' : undefined)
}

// The first operation code names that DENIED_WITH denies for its arguments. They may be set before the call, so the whole code's count.
// shortcut: a value only a variable or a function gives is not read, unlike the CLI's --acl $ACL.
const deniedByArguments = (code: string): string | undefined => {
  const action = resourceAction(code)

  if (action !== undefined) {
    return action
  }

  const named = new Map([...code.matchAll(/[A-Za-z]\w*/g)].map(([identifier]) => [asOperation(identifier).replace(/^upload-file(obj)?$/, 'put-object').replace(/^authorize-ingress$/, 'authorize-security-group-ingress'), identifier]))
  const calls = [...DENIED_WITH].filter(([call]) => call.includes('-') && named.has(call.split(' ')[1] ?? ''))

  if (calls.length === 0) {
    return undefined
  }

  const args = codeArguments(code)
  // A security group's rules are told apart by the code's own brackets.
  const [call] = calls.find(([, isDenied]) => (isDenied === opensManagement ? opensToWorld(code) : isDenied(args, new Set()))) ?? []

  return call === undefined ? undefined : named.get(call.split(' ')[1] ?? '')
}

// An SDK's name for an operation in the CLI's spelling: DeleteRoleCommand, deleteRole and delete_role are delete-role.
function asOperation(identifier: string): string {
  return identifier
    .replace(/(Command|Async|Request)$/, '')
    .replace(/_/g, '-')
    .replace(/([a-z\d])([A-Z])/g, '$1-$2')
    .replace(/([A-Z])([A-Z][a-z])/g, '$1-$2')
    .toLowerCase()
}

// The Organizations and Identity Center writes whose name no row of another service covers, read in code that names the client:
// attach_policy is an IoT call too. shortcut: tagging (tag_resource) is left out; list it if a tag there gives access.
const CLIENT_WRITES: readonly (readonly [RegExp, RegExp])[] = [
  [
    /organizations(?![a-z])/i,
    /^((accept|cancel|decline)-handshake|(attach|detach)-policy|close-account|move-account|leave-organization|put-resource-policy|(de)?register-delegated-administrator|(enable|disable)-(aws-service-access|policy-type)|enable-all-features|(invite|remove)-account-(to|from)-organization)$/,
  ],
  [/sso-?admin/i, /^((attach|detach|provision|put)-[\w-]{0,80}permission-set|put-application-[\w-]{1,80})$/],
]
const CLIENT_WRITES_FLAT = new Map(CLIENT_WRITES.map(([, operations]) => [operations, new RegExp(operations.source.replace(/-/g, ''), 'i')]))

// The first name in code that is a denied operation in an SDK's spelling (delete_role, deleteRole, DeleteRoleCommand), or with
// `dotnet` in one case only (deleteroleasync). An SSM Automation step's Api (DeleteRole) is spelled the same way.
function deniedIdentifier(command: string, dotnet = false): string | undefined {
  const clientWrites = CLIENT_WRITES.filter(([client]) => client.test(command)).map(([, operations]) => operations)

  for (const [identifier] of command.matchAll(/[A-Za-z][\w]*/g)) {
    const operation = asOperation(identifier)
    const isDenied = (service: string, operations: RegExp) => !ANY_WRITE.has(service) && service !== 'configure' && operations.test(operation)
    const flat = identifier.replace(/(command|async|request)$/i, '').replace(/_/g, '')

    if (
      (operation.includes('-') && [...DENIED].some(([service, operations]) => isDenied(service, operations))) ||
      clientWrites.some(operations => operations.test(operation) || (dotnet && CLIENT_WRITES_FLAT.get(operations)?.test(flat))) ||
      (dotnet && DENIED_FLAT.some(operations => operations.test(flat)))
    ) {
      return identifier
    }
  }

  return undefined
}

// The aws calls in code an interpreter runs or .NET starts, or that Run Command or ECS Exec sends: the words after each aws word,
// past quotes, commas and brackets, read as the CLI's arguments. A mention in printed text is denied too, as for SDK calls.
// shortcut: code built at run time and a script file's own text pass.
const callInCode = (codes: readonly string[]): string | undefined => {
  // A string literal's escapes are decoded when the code is compiled ('\x2d' is -), so they are read decoded.
  const read = codes.map(asRead)
  // Read again with each long run of blanks and brackets cut, which would push a call's words out of the slice that is read.
  const cut = read.map(code => code.replace(/\s+/g, ' ').replace(/([\s'"`,()[\]{};]{2})[\s'"`,()[\]{};]{14,}/g, '$1'))

  return callIn(read) ?? callIn(cut)
}
// Where the first word that is no glue stands, or the code's end.
const firstWord = (code: string, from: number): number => {
  const word = new RegExp(CODE_WORD)

  word.lastIndex = from

  for (let found = word.exec(code); found !== null; found = word.exec(code)) {
    if (!CODE_GLUE.test(found[0])) {
      return found.index
    }
  }

  return code.length
}
const callIn = (codes: readonly string[]): string | undefined => {
  let seen = 0

  for (const code of codes) {
    const hasDriver = DRIVER.test(code)

    for (const match of code.matchAll(CLI_IN_CODE)) {
      if (/^(awscli|argv|main)/i.test(match[0]) && !hasDriver) {
        continue
      }

      const after = (match.index ?? 0) + match[0].length
      // The partition of an ARN (arn:aws:iam::1:role/x) starts no call, whatever length of code stands behind it. The same text comes
      // here many times over, in each code made of it.
      const isArn = /\barn:$/.test(code.slice(Math.max(0, (match.index ?? 0) - 5), match.index)) && /^:[\w-]+:[\w-]*:\d*:/.test(code.slice(after, after + 80))

      // Each reads a bounded slice, and more than are read is denied, not read on: the work stays linear.
      seen += isArn ? 1 / 8 : 1

      if (seen > MOST) {
        return `inline code ${TOO_LONG}`
      }

      // Numbers and signs before the call's first word are passed over whole: each match stops at the next word, so once.
      const from = firstWord(code, after)
      const words = code.slice(from, from + 4096).match(CODE_WORD) ?? []
      const start = words.findIndex(word => !CODE_GLUE.test(word))
      const slices = [0, 1, 2].map(skip => (start < 0 ? [] : words.slice(start + skip, start + skip + MOST)))
      // A call cut off before its service and operation (flags or blanks in front of them) is denied unread.
      const isCut = !isArn && (code.length > from + 4096 || words.length > start + MOST)
      const isOperationRead = (slice: readonly string[]) =>
        slice.filter((word, i) => !word.startsWith('-') && (!(slice[i - 1] ?? '').startsWith('-') || NO_VALUE.test(slice[i - 1] ?? ''))).length > 1
      // A service and its operation written first, so what is cut off is an argument (a long --user-data or --payload).
      const [service = '', operation = ''] = slices[0] ?? []
      const isNamed =
        /^[a-z][a-z\d-]*$/.test(service) &&
        /^[a-z][a-z\d-]*$/.test(operation) &&
        !GUARDED.has(operation) &&
        (GUARDED.has(service) || /-|^(invoke|deploy|package|publish|query|scan|wait)$/.test(operation))
      // The first word or two may be no part of the call: argv[0] (execvp('aws', ['x', 'iam', ...]), sys.argv = ['x', ...]),
      // run_module's '__main__', or a variable (['aws', d, 'iam', ...]).
      const call = slices.map(slice => mutation(slice, new Set(), 'code')).find(Boolean) ?? (isCut && !isNamed && !slices.every(isOperationRead) ? TOO_LONG : undefined)

      if (call !== undefined) {
        return `aws ${call}`
      }
    }
  }

  return undefined
}

// A Step Functions SDK task or a Scheduler target names its call: a Task's Resource aws-sdk:iam:deleteRole is iam delete-role. JSON's
// \u escapes are read decoded (delete\u0052ole); a Pass state's data that names one is no call.
const sdkTaskIn = (text: string): string | undefined => {
  const decoded = text.replace(/\\u([\da-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
  const tasks = [...decoded.replace(/["'`]/g, '').matchAll(/(Resource|Arn)["']?\s*[:=]\s*["']?[^"'\s,}]{0,200}?aws-sdk:([\w-]+):(\w+)/gi)].map(
    ([, , service = '', operation = '']) => [service.toLowerCase(), operation] as const,
  )

  if (new Set(tasks.map(String)).size > MOST) {
    return TOO_LONG
  }

  // The task's input stands in the same text, its quotes escaped once or twice; a runbook's name found only at run time is not read.
  const input = tasks.length === 0 ? [] : codeArguments(decoded.replace(/\\+/g, ''))
  const isNameFilled = /DocumentName(\.\$|[\\"']{0,8}\s{0,20}:[\s\\"']{0,20}\{%)/.test(decoded)

  return tasks.map(([service, operation]) => callWith(service, operation, input) ?? (isNameFilled && /^startAutomationExecution/i.test(operation) ? 'ssm start-automation-execution' : undefined)).find(Boolean)
}

// An argument list whose program the code looks up: subprocess.run([c[0], 'iam', 'delete-role']).
const LISTED_CALL = /(?:run|popen|call|output|exec\w*|spawn\w*)\([\s[(]{0,9}[\w.]{1,60}(?:\[[^\]\n]{0,40}\])?\s{0,9},[\s[]{0,9}(["'])([\w-]{1,40})\1\s{0,9},\s{0,9}(["'])([\w-]{1,60})\3/gi
// One quoted word with a wildcard ('*node*' in a filter) can carry no aws call: it has no room for the service and the operation.
// Not one that can stand for aws, whose service and operation may be the list's next words ("aw*","iam","delete-role"), and only as
// a whole word where a search or a comparison takes it: elsewhere the shell may join it to a path (/usr/bin/'*ws'\ iam).
const ONE_GLOB = /^(?=.*[*?[])(?!\*\*|\*?(?:$|[a?[]|ws?(?:[*?[.]|$)|s(?:[*?[.]|$))|\*\.(?:ex|e?[*?[]))[\w.:@+*?[\]-]+$/i
const GREP_PATTERN_NEXT = /[;|&\n(]\s*(?:git\s+)?(?:[ef]?grep|rg)(?:\s+[\w./-]+)*\s+$/i
const PATTERN_NEXT = /\s(?:-(?:[ci]?(?:not)?(?:like|match)|i?name|filter|include|exclude)\s+|--(?:include|exclude|glob)=)$/i

const ARN = /\barn:aws[\w-]{0,20}:[\w-]+:[\w-]*:\d*:/g
const ANY_CMDLET = new RegExp([CMDLET_IN_TEXT.source, ...CMDLET_WITH.map(([name]) => String.raw`(?<![\w-])(?:${name})(?![\w-])`)].join('|'), 'i')
// A wildcard, a name or text the shell fills in, an escape, a \uXXXX, or PowerShell's encoded command.
const HIDES_NAME = /[*?[\]{}$`^%\\]|\s[-\/]e/i
// One word alone names no operation of a service, unless a shell makes more of it. {x[0]} of an f-string is one value.
const canHideCall = (text: string) => /\S\s+\S|[$`]|\{[^{}]*,/.test(text) && HIDES_NAME.test(text.replace(/\{[^{},]*\}/g, hole => (hole.includes('..') ? hole : 'x')))
const cliInCode = (command: string): string | undefined => {
  const call = callInCode(codeOf(command))

  if (call !== undefined) {
    return call
  }

  const listed = [...command.matchAll(LISTED_CALL)].find(([, , service = '', , operation = '']) => DENIED.get(service)?.test(operation))

  if (listed !== undefined) {
    return `aws ${listed[2]} ${listed[4]}`
  }

  // A remote shell runs AWS Tools cmdlets too (AWS-RunPowerShellScript), as a scheduled task or a carried command line can: each
  // quoted command is read as a command line.
  if (RUN_COMMAND.test(command) || carries(command)) {
    // The cmdlets take user-data as base64 (or a value computed in the shell), which is not read: denied with a role, or when stored;
    // a splat (@p) hides both, so it is denied too.
    const cmdletBoot = command.match(
      /\b(New-EC2Instance|New-ASLaunchConfiguration)\b(?:(?=[^;|&\n]{0,2000}?\s@\w)|(?=[^;|&\n]{0,2000}?-(IamInstanceProfile|LaunchTemplate))(?=[^;|&\n]{0,2000}?-UserData\b))|\b(New-EC2LaunchTemplate(Version)?|Edit-EC2InstanceAttribute|Request-EC2Spot(?:Instance|Fleet))\b[^;|&\n]{0,2000}?UserData/i,
    )

    if (cmdletBoot) {
      return `${cmdletBoot[1] ?? cmdletBoot[3]} with user-data (or splatted parameters) the guard does not read`
    }

    // YAML joins a double-quoted string over an escaped line break: "Delete\ and Role on the next line are DeleteRole.
    const joined = /SSMDocument|(create|update)-document/i.test(command) ? command.replace(/\\\r?\n[ \t]*/g, '') : command
    const split = joined === command ? undefined : deniedIdentifier(joined)

    if (split !== undefined) {
      return `an SSM document with ${split}`
    }

    const sdkTask = sdkTaskIn(command)

    if (sdkTask !== undefined) {
      return `aws ${sdkTask}`
    }

    // A search's pattern may join such words by | (create-document\|MOST\b.*slice).
    const isOneWord = ({ 0: quoted, 1: text = '', index }: RegExpMatchArray): boolean => {
      const before = `\n${command}`.slice(Math.max(0, index! - 300), index! + 1)
      const isGrep = GREP_PATTERN_NEXT.test(before)

      return (
        (isGrep || PATTERN_NEXT.test(before)) &&
        /^(?:[\s;|)}]|$)/.test(command.slice(index! + quoted.length, index! + quoted.length + 1)) &&
        ONE_GLOB.test(isGrep ? text.replace(/\\[|b.]|\|/g, '.') : text)
      )
    }

    // Each kind of quote on its own, so a list inside the other kind is read: 'commands=["a","b"]'.
    const strings = [
      ...[...command.matchAll(/"((?:[^"\\]|\\.)*)"/g)].filter(found => !isOneWord(found)).map(([, text = '']) => text.replace(/\\(.)/g, '$1')),
      ...[...command.matchAll(/'([^']*)'/g)].filter(found => !isOneWord(found)).map(([, text = '']) => text),
    ]
    // A comma list (command=aws,iam,delete-role, Args=[bash,-c,a""ws iam ...]), whole: what follows its last [ or first = as one
    // command line, its quotes kept for the shell to read. A buildspec's YAML list item (- aws iam ...) is one line too.
    // Each [ ] list on its own too, so a later one (an empty environment list) does not hide a command list before it.
    const lists = [...strings, ...command.split(/\s+/)]
      .filter(text => text.includes(','))
      .flatMap(text => [
        text.slice(text.includes('[') ? text.lastIndexOf('[') + 1 : text.indexOf('=') + 1),
        ...[...text.matchAll(/\[([^[\]]*)\]/g)].map(([, list = '']) => list),
      ])
      .map(text => text.replace(/[\]}]/g, '').replace(/,/g, ' '))
    const items = strings.flatMap(text => text.split(/\r?\n/)).flatMap(line => (/^\s*-\s+/.test(line) ? [line.replace(/^\s*-\s+/, '')] : []))
    const all = [...strings, ...lists, ...items].flatMap(text => jsonStrings(text))
    // Of more than are read, where none names aws, a guarded service or operation or a cmdlet, only those with a sign that can hide one.
    const isNamed = all.length > MOST && all.some(text => canNameAws(text.replace(ARN, ' ')) || ANY_CMDLET.test(text.replace(/["'\\^`]/g, '')))
    const lines = all.length > MOST ? all.filter(canHideCall) : all

    if (isNamed || lines.length > MOST) {
      return `a remote command ${TOO_LONG}`
    }

    // An image whose entrypoint is the CLI (amazon/aws-cli) takes the list without the word aws.
    const quoted = lines.flatMap(text => (/^\s*[a-z][a-z0-9-]*\s+[a-z]+-[a-z0-9-]+(\s|$)/.test(text.replace(/["']/g, '')) ? [text, `aws ${text}`] : [text]))

    return command.match(CMDLET_IN_TEXT)?.[0] ?? quoted.map(text => denied(text)).find(Boolean)
  }

  return undefined
}

// A JSON document ('{"commands":["..."]}') is read as its strings, each a command line, not as one: its brackets are not a glob.
// `isLeftOut` says which keys' values are no command.
const jsonStrings = (text: string, isLeftOut: (key: string, value: unknown) => boolean = () => false): string[] => {
  let value: unknown

  try {
    value = /^\s*[[{]/.test(text) ? JSON.parse(text) : text
  } catch {
    return [text]
  }

  const strings: string[] = []
  const walk = (node: unknown): void => {
    if (typeof node === 'string') {
      strings.push(node)
    } else if (node !== null && typeof node === 'object') {
      for (const [key, child] of Object.entries(node)) {
        if (!Array.isArray(node)) {
          strings.push(key)
        }

        if (!isLeftOut(key, child)) {
          walk(child)
        }
      }
    }
  }

  walk(value)

  return strings
}

// The CLI's alias file (~/.aws/cli/alias) runs any call, or any shell command, under a name the guard does not read (aws nuke).
// A cli/alias path counts only in an .aws context: .aws in the command or the session's folder, or a move to a folder that is not
// a plain written path (cd ~/.a*, cd -, popd), so git log -- cli/alias runs.
// A file tool's write to it is denied by its path (isAliasFile). shortcut: a file already there, or planted under a moved HOME, is
// not read.
const MOVE =
  /(?:^|[\s;&|({])(cd|chdir|pushd|popd|sl|set-location|push-location|pop-location|-C|--chdir|--directory|--cwd|-WorkingDirectory)(?=$|[\s;&|)}=])(?:(?:[ \t]+-\w+)*(?:[ \t]+|=)([^\s;&|)}]+))?/gi
const PLAIN_DIR = /^[\w.~/\\:+-]+$/
const aliasFile = (command: string, cwd: string): string | undefined => {
  // Quotes and escapes are dropped first, as the shell drops them: ~/".a"ws is ~/.aws, $HOME\.a`ws is $HOME\.aws, cli/ali''as is
  // cli/alias. A copy into the cli folder (cp x ~/.aws/cli/) writes it without naming it.
  const bare = command.replace(/["'`^]/g, '')

  // So does a bare alias written from inside the cli folder (Set-Location ~/.aws/cli; ... alias, or a terminal whose cwd is it).
  const inCliFolder = /\.aws[\\/]+cli(?![\w.-])/i.test(`${bare} ${cwd}`) && /(^|[\s=>\\/])alias(?![\w.-])/i.test(bare)

  if (!inCliFolder && !/(^|[^\w.-])cli[\\/]+alias(?![\w.-])|\.aws[\\/]+cli[\\/]*(?=$|[\s;&|)])/i.test(bare)) {
    return undefined
  }

  // A move with no folder goes home (cd), except a pop, which goes back to one the guard has not seen.
  // sh -c is no move: only git's, make's and tar's capital -C is.
  // A folder in one pair of quotes (a terminal's cwd: cd 'C:\repos\app') is read without them; cd '-' is still the last folder, and
  // ~- ~+ ~1 are folders from the stack.
  const isMoveUnknown = [...command.matchAll(MOVE)].some(([, name = '', dir]) => {
    if (name === '-c') {
      return false
    }

    const folder = dir?.replace(/^(['"])(.*)\1$/, '$2')

    return folder === undefined ? /^pop/i.test(name) : folder.startsWith('-') || /^~[-+\d]/.test(folder) || !PLAIN_DIR.test(folder)
  })
  // .aws by its Windows short name (AWS~1) or behind a wildcard (~/.a?s) counts too.
  const isAws = /\.aws(?![\w-])|(^|[\\/\s])aws~\d|[*?[]/i.test(`${bare} ${command} ${cwd}`)

  return isAws || isMoveUnknown ? 'a change to the AWS CLI alias file' : undefined
}

// A path a file tool writes that is the alias file, as Windows reads it too: a trailing dot or space and a :stream are dropped.
// shortcut: a link to the folder is not followed; look it up with $.fs.stat if one is seen.
const isAliasFile = (path: string, cwd: string): boolean => {
  if (!/alias[^\\/]{0,60}$/i.test(path)) {
    return false
  }

  const parts: string[] = []

  for (const written of (/^([\\/~$%]|[a-z]+:)/i.test(path) ? path : `${cwd}/${path}`).split(/[\\/]+/)) {
    const part = written === '.' || written === '..' ? written : written.replace(/:.*$/, '').replace(/(?<![. ])[. ]+$/, '')

    if (part === '..') {
      parts.pop()
    } else if (part !== '.' && part !== '') {
      parts.push(part)
    }
  }

  return /(^|\/)(\.aws|aws~\d+)\/cli\/alias$/i.test(parts.join('/'))
}
const ALIAS_CHANGE = `\`a change to the AWS CLI alias file\` `

// A request signed by hand (curl --aws-sigv4, awscurl) is any API call without the CLI. It runs only when it is plainly a read: every
// method given (-X, --request, -sXDELETE; curl takes the last) a GET or HEAD, no body (-d, -dAction=..., -T, -F, --json, --url-query),
// no file (@), no config file (-K), no JSON API target (X-Amz-Target, whose calls are POSTs), no word the shell fills in but the
// user:secret pair (quoted, or the shell splits it into options), no { } or [ ] that curl expands in a URL, no --variable or
// --expand-..., and every Action= in the URL, percent-decoded, a read (Action=ListRoles).
// A config file (-K) is not read: one on a call that names amazonaws.com counts as signed. shortcut: .curlrc, read with no -K, is
// not read; read it if that comes into use.
const CURL = /^(.*[\\/])?curl(\.exe)?$/i
const AWSCURL = /^(.*[\\/])?awscurl(\.exe)?$/i
const READ_OPERATION = /^(Get|List|Describe|Head|Search|Query|Scan|Lookup|BatchGet|Select|Simulate|Estimate|Preview)([A-Z]|$)/
// curl takes a long option by any unambiguous prefix (--aws-sig, --js, --upl, --conf), so each is matched by its shortest one.
// Some short options are a digit, # or : (-4XDELETE), and curl 8.3 takes a long one as --expand-<name> too.
const SENDS = /^-(?!-)[\w#:]*[dFT]|^--(da|js|for|up|url-q|expand-|var)/
const CONFIG = /^(-(?!-)[\w#:]*K|--(expand-)?conf)/
const SIGNS = /^--(expand-)?aw/
const CREDENTIAL = /^(-\w*[uH]|--us\w*|--proxy-u\w*|--header)$/
const PAIR = /^(-\w*[uH]|--us\w*=|--header=)?[^=&\s/@]*:[^=&\s/@]*$/
// Whether the shell keeps such a word whole: the variables in it stand nowhere in `bare`, the command with
// its quoted text, escapes and comments dropped.
const isQuotedPair = (word: string, before: string, bare: string) =>
  PAIR.test(word) &&
  (CREDENTIAL.test(before) || /^-(-|\w*[uH].)/.test(word)) &&
  [...word.matchAll(/\$\{?((?:env:)?\w+)/g)].every(([, name = '']) => !new RegExp(r`\$\{?${name}(?!\w)`).test(bare))
const isGlob = (word: string, before: string) =>
  // A range or a list in a URL's path only reads more objects; one in its query can spell another Action.
  /[{}[\]]/.test(word.replace(/%\{[^}]*\}|\$\{[^}]*\}/g, '').replace(/^https?:\/\/[^?]*/, path => path.replace(/\[[\w:-]{1,60}\]|\{[\w.,/-]{1,200}\}/g, ''))) && !/^(-\w*[HwAo]|--(header|write-out|user-agent|output))$/.test(before) && !/^-[HwA]/.test(word)
const isSignedRead = (args: readonly string[], bare: string) => {
  const methods = args.flatMap((word, i) => {
    const [, short] = /^-(?!-)[\w#:]*?X(.*)$/.exec(word) ?? []
    const [isLong, long] = /^--req[a-z]*(?:=(.*))?$/.exec(word) ?? []

    return short !== undefined ? [short || (args[i + 1] ?? '')] : isLong !== undefined ? [long ?? args[i + 1] ?? ''] : []
  })
  const decoded = (text: string) => text.replace(/%([\da-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
  const actionsIn = (text: string) => [...text.matchAll(/Action=([^&\s"']*)/gi)].map(([, action = '']) => action)
  // The parameter's name is percent-decoded too (%41ction=DeleteRole is Action=DeleteRole): each word is read as written, its
  // values decoded, and again decoded whole, so an encoded line break in a value (List%0aRoles) still reads as no read.
  const actions = args.flatMap(word => [...actionsIn(word).map(decoded), ...actionsIn(decoded(word))])

  return (
    !args.includes(DYNAMIC) &&
    methods.every(method => /^(GET|HEAD)$/i.test(method)) &&
    actions.every(action => READ_OPERATION.test(action)) &&
    !args.some(
      (word, i) =>
        SENDS.test(word) ||
        CONFIG.test(word) ||
        word.includes('@') ||
        /X-Amz-Target/i.test(word) ||
        isGlob(word, args[i - 1] ?? '') ||
        (isShellFilled(word) && !isQuotedPair(word, args[i - 1] ?? '', bare)),
    )
  )
}
// awscurl as the program a runner starts, not an image, folder or service of that name (docker inspect awscurl, uvx ruff check
// awscurl): the package after uvx or run (pipx run awscurl==0.36, nix run nixpkgs#awscurl), python's module or its installed script.
const UVX = /^(.*[\\/])?uvx(\.exe)?$/i
const AWSCURL_PACKAGE = /^(.*[\\/#])?awscurl(\.exe)?([=<>~!@:[].*)?$/i
const AWSCURL_SCRIPT = /(^|[\\/])(bin|scripts)[\\/]awscurl(\.exe)?$/i
const AWSCURL_MODULE = /^awscurl(\.awscurl|\.__main__)?$/
// The words after the program that starts at `from` or later, when `name` matches it. It is the first word that is no option and no
// option's value; a word after an option may be either, so it is read as both, but for the options that name a package to install.
const afterProgram = (args: readonly string[], from: number, name: RegExp): readonly string[] | undefined => {
  for (let i = from; i < args.length; i++) {
    const word = args[i] ?? ''
    const before = i > from ? (args[i - 1] ?? '') : ''
    const isAfterOption = /^-[^=]*$/.test(before) && before !== '--'

    if (word.startsWith('-') || (isAfterOption && /^(-w|--with.*|--from|--spec)$/.test(before))) {
      continue
    }

    if (name.test(word)) {
      return args.slice(i + 1)
    }

    if (!isAfterOption) {
      return undefined
    }
  }

  return undefined
}
const awscurlAfter = (args: readonly string[]): readonly string[] | undefined => {
  const run = args.findIndex(word => /^(run|exec)$/.test(word))
  // Only the first -m is python's own: python -m pytest -m awscurl.
  const at = args.findIndex(word => /^-\w*m/.test(word))
  const module = [(args[at] ?? '').replace(/^-\w*?m/, ''), ...args.slice(at + 1)].filter((word, i) => i > 0 || word !== '')
  const [name = '', ...rest] = module[0] === 'runpy' ? module.slice(1) : module

  return (
    (at >= 0 && AWSCURL_MODULE.test(name) ? rest : undefined) ??
    (run < 0 ? undefined : afterProgram(args, run + 1, AWSCURL_PACKAGE)) ??
    afterProgram(args, 0, AWSCURL_SCRIPT)
  )
}
// uvx and pipx run with their options, which the parser takes for wrappers: with these gone, what they start is read as a command, and
// awscurl among another program's words (uvx ruff check awscurl) is no call.
// Only at the start of the line and with plain values: elsewhere uvx may be another option's value (awscurl -d uvx -X DELETE).
const PACKAGE_RUN = /^\s*(?:uvx|pipx(?:[ \t]+run)?)(?:[ \t]+(?:-w|-p|--with|--from|--spec|--python)[ \t]+[\w.][\w.=:/@,+-]*(?=[ \t])|[ \t]+-[\w.=:/@,+-]+(?=[ \t]))*(?=[ \t]+[\w./@:=-]+(?:[ \t]|$))/
const signedRequest = (command: string): string | undefined => {
  const signed = [
    ...invocations(command.replace(PACKAGE_RUN, ''), AWSCURL).map(args => ['awscurl', ...args]),
    ...[...invocations(command, UVX).map(args => afterProgram(args, 0, AWSCURL_PACKAGE)), ...invocations(command, RUNNER).map(awscurlAfter)].flatMap(args =>
      args === undefined ? [] : [['awscurl', ...args]],
    ),
    ...invocations(command, CURL)
      .filter(
        args =>
          args.some(word => SIGNS.test(word)) ||
          ((args.includes(DYNAMIC) || args.some(word => CONFIG.test(word))) && /aws-sigv4|amazonaws\.com/i.test(command)),
      )
      .map(args => ['curl', ...args]),
  ]

  const bare = signed.length === 0 ? '' : command.replace(/\\[^]|(?<=^|\s)#[^\n]*|'[^']*'|"(?:[^"\\]|\\[^])*"/g, '""')

  return signed.find(([, ...args]) => !isSignedRead(args, bare))?.join(' ')
}

// Every tool that hands a command line to a shell: Monitor runs it like Bash, the desktop app's terminal tool types it into the user's shell.
const SHELL_TOOLS = ['Bash', 'PowerShell', 'Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']
const ASK_USER = "needs the user's explicit confirmation. Give them the exact command to run themselves with the `!` prefix."

// PowerShell's assignment to a target the parser takes for the program ($h["a"] = aws ..., $a, $b = aws ...), which is dropped so
// that what it runs is read. A plain variable's the parser reads itself, and a quoted value is a string, not a command.
const TARGET =
  /(^|[;{}(\n|&"'])([ \t]*(?:\[[\w.]{1,60}\])?\$(?:[\w:.$\]]|\{[^}\n]{0,100}\}|\[[^\]\n]{0,100}\]|"[^"\n]{0,100}"|'[^'\n]{0,100}'|,[ \t]*){1,60}[ \t]*)(?:[-+*/%]|\?\?)?=(?![=~]|[ \t]*["'@])[ \t]*/g
const PLAIN_TARGET = /^\s*(\[[\w.]+\])?\$[\w:.{}[\]]*\s*$/
// bash's test of a quoted variable ([ "$MODE" = aws ], [ -n "$A" ] || ...), which sets nothing.
const TESTED = /\[[ \t]+(?:(?:!|-[a-zA-Z])[ \t]+)*$/
const withoutTargets = (command: string) =>
  command.replace(TARGET, (all, before: string, target: string, at: number) => (PLAIN_TARGET.test(target) || (/["']/.test(before) && TESTED.test(command.slice(Math.max(0, at - 16), at))) ? all : `${before} `))

// eksctl's and AWS SAM's own deletes: a cluster, a node group, a stack. The verb is the first of the tool's own on the line, past
// its options and their values (eksctl -v 4 delete cluster, eksctl --kubeconfig local delete cluster).
const DEPLOY_TOOL = /^(.*[\\/])?(eksctl(?:-anywhere)?|sam|samdev)(\.exe|\.cmd)?$/i
const DEPLOY_VERB =
  /^(create|get|update|upgrade|set|unset|scale|drain|enable|utils|completion|info|version|(?:de)?register|associate|disassociate|help|init|validate|build|local|remote|package|deploy|logs|publish|traces|sync|list|pipeline|docs|generate|apply|import|exp|install|check-images|copy|download)$/
// The tools' options that take no value.
const DEPLOY_FLAG = /^(-d|--(dumpLogs|debug|beta-features|no-beta-features|wait|approve|force|no-prompts|save-params)|--.*=.*)$/
const PYTHON = /^(.*[\\/])?(python[\d.]*w?|pypy[\d.]*|pyw?)(\.exe)?$/i
const SAM_MODULE = /^samcli(\.__main__|\.cli\.main)?$/
// In code: a list or arguments that start with the tool ('eksctl', ['delete', ...]), or one string of the whole call.
const TOOL_IN_CODE = /(["'`])(?:[^"'`\s]{0,200}[\\/])?(?:eksctl(?:-anywhere)?|sam|samdev)(?:\.exe|\.cmd)?(?:\1[\s,[\]()]{1,40}|[ \t]+)((?:["'`]?[\w./:=@-]+["'`]?[\s,]{0,20}){1,24})/gi
const toolDelete = (command: string): string | undefined => {
  const isDelete = (args: readonly string[]) => {
    const isValue = (i: number) => (args[i - 1] ?? '').startsWith('-') && !DEPLOY_FLAG.test(args[i - 1] ?? '')
    const verb = args.findIndex((word, i) => word === 'delete' || (!isValue(i) && (DEPLOY_VERB.test(word) || FILLED.test(word))))
    const end = args.indexOf('--')

    return verb >= 0 && !DEPLOY_VERB.test(args[verb] ?? '') && !args.slice(0, end < 0 ? undefined : end).some(word => /^(-h|--help)$/.test(word))
  }
  const calls = [
    ...invocations(command, DEPLOY_TOOL),
    ...invocations(command, PYTHON).flatMap(args => {
      const at = args.findIndex((word, i) => SAM_MODULE.test(word.replace(/^-\w*?m/, '')) && /^-\w*?m/.test(word.startsWith('-') ? word : (args[i - 1] ?? '')))

      return at < 0 ? [] : [args.slice(at + 1)]
    }),
    ...(runsInlineCode(command) === false ? [] : [...command.matchAll(TOOL_IN_CODE)].map(([, , words = '']) => words.match(/[\w./:=@-]+/g) ?? [])),
  ]

  return calls.some(isDelete) ? 'an eksctl or sam delete' : undefined
}

// A variable the line sets to one plain word and only uses after that (P=dev; aws --profile $P ..., for R in us-east-1 us-west-2; do ...).
const SET_ONCE =
  /(?:^|[;&\n])[ \t]*(?:for[ \t]+(\w+)[ \t]+in[ \t]+(\w[\w./:@-]*)(?:[ \t]+\w[\w./:@-]*)*|(?:export[ \t]+)?\$?(?:env:)?(\w+)[ \t]*=[ \t]*(["']?)(\w[\w./:@-]*)\4)(?=[ \t]*(?:[;\n]|&&|$))/g
// What else may set one, or change where bash splits it.
const SETS_OTHERWISE = /(?<![\w-])(?:IFS|eval|source|read|iex|invoke-expression|set|declare|typeset|local|readarray|mapfile|printf|sv|nv|getopts|coproc)(?![\w-])|(?:^|[\s;&|({])\.[ \t]|variable\b|\[ref\]/i
// The shell sets these itself: a parameter, a pipeline's item, what a function is given.
const SHELL_SET = /^(?:\d.*|_|args|input|psitem|matches|foreach|switch|this|error|pwd|oldpwd|reply|opt(?:arg|ind)|mapfile|dirstack|funcname|pipestatus|bash\w*)$/
// bash sets both of P=dev R=us-east-1; where no command follows them.
const SET_TOGETHER =
  /(?=\w)(?<=(?:^|[;&\n])[ \t]*)\w+=(?:\w[\w./:@-]*|"\w[\w./:@-]*"|'\w[\w./:@-]*')(?:[ \t]+\w+=(?:\w[\w./:@-]*|"\w[\w./:@-]*"|'\w[\w./:@-]*'))+(?=[ \t]*(?:[;\n]|&&|$))/g
// An echo of its own, of plain words and strings with no substitution and no option: it names no variable but to show it.
const SHOWN =
  /(?=echo|write-)(?<=(?:^|[;\n]|&&|(?<!\w)do(?=[ \t]))[ \t]*)(?:echo|write-host|write-output)[ \t]+(?:-[neE]+[ \t]+)?(?:[\w.,:=/ \t]|(?<=\w)-|\$\w|\$\{\w+\}|'[^'\n]*'|"(?:[^"`\\$\n]|\$(?![({])|\$\{\w+\})*"){0,400}(?=[;\n]|&&|$)/gi
// A use that reads the variable: not one that sets it ($P =, $P +=, $P, $b =, foreach ($P in), a parameter ($P)) or takes a reference.
const READ_ONLY = /(?=\$)(?<!\][ \t]*)(?:\$(?:env:)?\w+|\$\{(?:env:)?\w+\})(?=\s*(?:[;|&"':]|$)|\/(?!=)|-(?![=-])|\s+(?!in\b)[\w$"'-](?!=))/gi
const VALUE_USE = /(--(?:region|profile|output)[ \t=]+)\$(?:(?:env:)?(\w+)|\{(?:env:)?(\w+)\})(?=[\s;|&)]|$)/g
// xargs puts its input in place of {} as one word, so as a region, profile or output it is no operation. Not through a shell.
const FED_VALUE = new RegExp(
  String.raw`(?<=(?<![\w-])g?xargs(?:[ \t]+(?:-[0rt]+|-[nPL][ \t]?\d+|-I[ \t]?(?:\{\}|'\{\}'|"\{\}")|-d[ \t]?'[^'\n]{0,8}')){1,8}[ \t]+aws(?:[ \t]+[\w:/.={}-]+){0,40}?[ \t]+--(?:region|profile|output)[ \t=])\{\}(?=[ \t;|&\n]|$)`,
  'g',
)
// The line with each such value as written, then with it gone, as the other shell leaves a variable this one sets.
const withGivenValues = (command: string): string[] => {
  // The lookbehind is slow on a long line in the engine: only where there is a {} to fill in, and nothing more without a use.
  const given = command.includes('{}') ? command.replace(FED_VALUE, 'x') : command

  if (given.search(VALUE_USE) < 0) {
    return [given]
  }

  const fed = given.replace(SET_TOGETHER, all => all.replace(/[ \t]+/g, '; '))
  // PowerShell's names have no case: P and p are one.
  const values = new Map(SETS_OTHERWISE.test(fed) ? [] : [...fed.matchAll(SET_ONCE)].slice(0, 16).map(([, looped, first = '', name, , value = '']) => [(looped ?? name ?? '').toLowerCase(), first || value] as const))
  // Named anywhere else, it may be set some other way.
  const rest = values.size === 0 ? '' : fed.replace(SET_ONCE, ';').replace(SHOWN, ' ').replace(VALUE_USE, ' ').replace(READ_ONLY, ' ')

  for (const name of values.keys()) {
    if (SHELL_SET.test(name) || new RegExp(String.raw`(?<!\w)${name}(?!\w)`, 'i').test(rest)) {
      values.delete(name)
    }
  }

  const filled = (isGone: boolean) =>
    fed.replace(VALUE_USE, (whole, option: string, plain?: string, braced?: string) => {
      const value = values.get((plain ?? braced ?? '').toLowerCase())

      return value === undefined ? whole : isGone ? option : `${option}${value}`
    })

  return values.size === 0 ? [fed] : [...new Set([filled(false), filled(true)])]
}

// Why a command line is denied: its rule id and the reason, or undefined when it runs.
const refusal = (written: string, cwd: string): [rule: string, reason: string] | undefined => {
  const [command = written, emptied] = withGivenValues(written)
  const assigned = withoutTargets(command)

  try {
    if (emptied !== undefined) {
      const found = refusalOf(emptied, cwd)

      if (found !== undefined) {
        return found
      }
    }

    return refusalOf(command, cwd) ?? (assigned === command ? undefined : refusalOf(assigned, cwd))
  } catch (error) {
    // Another reading of the command that the parser could not read: denied with its reason, under the rule of a guard
    // that failed, which observe mode does not let run.
    if (!(error instanceof Unreadable)) throw error

    return notRead(error.message, 'guard-failed')
  }
}

// ${P:+--profile "$P"} is that option or nothing: it is read as the option, whose quoted value stays one word.
const GIVEN_OPTION = /\$\{(\w+):?\+(--(?:profile|region))[ =]"\$\{?\1\}?"\}/g
// ${R:+--dryrun} is that option or nothing: read as nothing, so a delete that needs the dry run is still denied. Even beside R=1:
// PowerShell sets no $R by it. Only among the words after `aws s3 rm`: there ${global:+--dryrun} is a variable, which may hold the operation.
const GIVEN_DRY_RUN =
  /(?=\$\{)(?<=(?:^|[\n;&|]|[\s;](?:do|then|else)[ \t])[ \t]*aws[ \t]+(?:--(?:profile|region)[ \t=]+[\w-]+[ \t]+){0,2}s3[ \t]+(?:--(?:profile|region)[ \t=]+[\w-]+[ \t]+){0,2}rm[ \t]+(?:[^\s;&|<>()#]+[ \t]+){0,4})\$\{\w+:?\+--dryrun\}(?=[\s;&|]|$)/g
const notRead = (why: string, rule = 'unreadable'): [rule: string, reason: string] => [rule, `${why}, so it is not run unread. Write it more simply, or give the user the exact command to run themselves with the \`!\` prefix.`]
const refusalOf = (written: string, cwd: string): [rule: string, reason: string] | undefined => {
  const command = written.replace(GIVEN_OPTION, '$2 "$$$1"').replace(GIVEN_DRY_RUN, '')
  // Too long or too nested to read: denied with the parser's reason, not as a guard that failed.
  const why = unreadable(command)

  if (why !== undefined) {
    return notRead(why)
  }

  // Each check in turn, named by its rule id; the first that finds a call denies it.
  const checks: [string, () => string | undefined][] = [
    ['alias-file', () => aliasFile(command, cwd)],
    ['denied-call', () => denied(command) ?? toolDelete(command)],
    ['through-variable', () => throughVariables(command)],
    ['wildcard-lookup', () => wildcardLookup(command)],
    ['sdk-call', () => sdkCall(command)],
    ['cli-in-code', () => cliInCode(command)],
    ['signed-request', () => signedRequest(command)],
  ]

  for (const [id, check] of checks) {
    const call = check()

    if (call !== undefined) {
      return [id, `\`${call}\` ${ASK_USER}`]
    }
  }

  return undefined
}

// A task, job, build project or state machine defined by a file, an ordinary deploy step: each file the command names by file:// or
// hands to a program that prints it (--cli-input-json "$(cat td.json)", cat td.json | aws ..., gc td.json) is read for the calls it
// carries. The call is looked for with quotes and escapes gone, anywhere in the command, as it only decides whether files are read.
// shortcut: a file that cannot be read, one changed by the same command, and a definition from the environment or another program
// (--cli-input-json "$TD") run unread, as CI deploys are often written so.
const DEFINES_SERVICE = /(?<![\w-])(ecs|batch|codebuild|stepfunctions)(?![\w-])/
const DEFINES_CALL = /(?<![\w-])(register-task-definition|register-job-definition|(create|update)-project|(create|update)-state-machine)(?![\w-])/
const DEFINES_CMDLET = /(?<![\w-])(Register-ECSTaskDefinition|Register-BATJobDefinition|(New|Update)-CBProject|(New|Update)-SFNStateMachine)(?![\w-])/i
// A file:// value up to its blank or quote, and one in quotes whole, blanks in it too.
const FILE_VALUE = /fileb?:\/\/["']?([^\s"'`;|&<>()]+)/gi
const QUOTED_FILE = /(?:["'][\w@=]{0,60}fileb?:\/\/|fileb?:\/\/["'])([^"'\n]+)/gi
// The words of a program that prints a file, and of a redirect from one.
const PRINTS_FILE =
  /(?<![\w.\/-])(?:cat|bat|tac|gc|Get-Content|type|jq|yq|sed|g?awk|envsubst|head|tail|tr|\w{0,20}ReadAll(?:Text|Lines|Bytes))(?![\w-])([^;|&\n]{0,2000})|<\s{0,20}([^\s<>;|&()]+)/gi
const FOLDER = /(?:^|[\s;&|({])(?:cd|chdir|pushd|sl|Set-Location|Push-Location)\s{1,20}(?:--?\w*\s{1,20})?(?:"([^"\n]+)"|'([^'\n]+)'|([^\s;&|)}"']+))/gi
const WRITTEN_VARIABLE = /(?:^|[\s;&|({$])(\w{1,100})\s{0,20}=\s{0,20}(?:"([^"$`\n]{1,300})"|'([^'\n]{1,300})'|([\w.\/\\:~-]{1,300}))/g
const MOST_BYTES = 1_000_000
const MOST_FOLDERS = 8

// The path with . and .. gone, so that one file under many spellings is read once.
const plainPath = (path: string): string => {
  const parts: string[] = []

  for (const part of path.replace(/\\/g, '/').split('/')) {
    if (part === '..' && parts.length > 1) {
      parts.pop()
    } else if (part !== '.' && (part !== '' || parts.length === 0)) {
      parts.push(part)
    }
  }

  return `${/^[\\/]{2}/.test(path) ? '/' : ''}${parts.join('/')}`
}

// The files a defining command names, each in every folder it may be in: the session's, and each the command moves to.
// shortcut: files named only to a printing program past the first 256 are not read.
const definitionFiles = (command: string, cwd: string): { paths: string[]; isTooMany: boolean } => {
  const here = command.replace(/\$\{?PWD\}?(?!\w)|\$\(pwd\)|`pwd`|%CD%/gi, '.')
  const variables = [...here.matchAll(WRITTEN_VARIABLE)].map(([, name = '', double, single, bare]) => [name, double ?? single ?? bare ?? ''] as const)
  // A name set twice is read as its first value and as its last.
  const texts = new Set([variables, [...variables].reverse()].map(set => new Map(set)).map(set => here.replace(/\$\{?(?:env:)?(\w+)\}?/gi, (all, name: string) => set.get(name) ?? all)))
  const isAbsolute = (path: string) => /^([\\/]|[a-z]:)/i.test(path)
  const folders = new Set([cwd])
  const named = new Set<string>()
  const printed = new Set<string>()

  for (const text of texts) {
    let last = cwd

    for (const [, double, single, bare] of text.matchAll(FOLDER)) {
      const folder = double ?? single ?? bare ?? ''

      folders.add(isAbsolute(folder) ? folder : `${cwd}/${folder}`)
      last = isAbsolute(folder) ? folder : `${last}/${folder}`
      folders.add(last)
    }

    for (const [, path = ''] of [...text.matchAll(FILE_VALUE), ...text.matchAll(QUOTED_FILE)]) {
      named.add(path)
      named.add(path.replace(/\\(?=[^\w\\])/g, ''))
    }

    for (const [, words = '', redirected] of text.matchAll(PRINTS_FILE)) {
      for (const word of redirected === undefined
        ? [...words.split(/[\s"'`()<>,=]+/), ...[...words.matchAll(/"([^"]+)"|'([^']+)'/g)].map(([, double, single]) => double ?? single ?? '')]
        : [redirected.replace(/["']/g, '')]) {
        if (/^[^-$][^*?{}[\]|\n]{0,300}$/.test(word) && printed.size < 4 * MOST) {
          printed.add(word)
        }
      }
    }
  }

  // A device or a pipe can hold the read for good.
  const paths = [...new Set([...named, ...printed])]
    .flatMap(path => (isAbsolute(path) ? [path] : [...folders].slice(0, MOST_FOLDERS).map(folder => `${folder}/${path}`)))
    .map(plainPath)
    .filter(path => !/^\/+(dev|proc|sys)(\/|$)|^\/\/[.?]\//.test(path))

  return { paths: [...new Set(paths)], isTooMany: named.size > MOST || folders.size > MOST_FOLDERS }
}

// Text in a definition that starts nothing: labels, tags, a comment, and a secret's name and place, in the shapes those have.
const isLabel = (key: string, value: unknown): boolean => {
  const isMade = (one: unknown, keys: RegExp) => one !== null && typeof one === 'object' && Object.entries(one).every(([name, held]) => keys.test(name) && typeof held === 'string')

  return /^comment$/i.test(key)
    ? typeof value === 'string'
    : /^(dockerLabels|tags)$/i.test(key)
      ? isMade(value, /^/) || (Array.isArray(value) && value.every(one => isMade(one, /^(key|value)$/i)))
      : /^secrets$/i.test(key) && Array.isArray(value) && value.every(one => isMade(one, /^(name|valueFrom)$/i))
}
// A shell's or YAML's comment line, and an s3 dry run alone on its line.
const COMMENT_LINE = /^[ \t]*#[^\r\n\x85\u2028\u2029]*/gm
const DRY_RUN_LINE = /^[ \t]{0,100}(?:-[ \t]{1,20})?["']?aws[ \t]{1,20}s3[ \t][\w \t.:/=*-]{0,2000}[ \t]--dryrun[ \t]{0,20}["']?$/gm

const definitionCall = (text: string): string | undefined => {
  // Its strings one under another, so an escaped line break ends a word. An ARN's aws is no call, and a definition can hold many.
  const strings = jsonStrings(text.replace(/^\uFEFF/, ''), isLabel).map(one => one.replace(COMMENT_LINE, '').replace(DRY_RUN_LINE, '').replace(/\barn:aws[\w-]*:/g, 'arn:'))

  return callInCode([strings.join('\n')]) ?? sdkTaskIn(text)
}

const fileRefusal = async (command: string, cwd: string, read: (path: string) => Promise<unknown>): Promise<[rule: string, reason: string] | undefined> => {
  const bare = command.replace(/["'\\^`]/g, '')

  if (!(DEFINES_SERVICE.test(bare) && DEFINES_CALL.test(bare)) && !DEFINES_CMDLET.test(bare)) {
    return undefined
  }

  const { paths, isTooMany } = definitionFiles(command, cwd)
  let bytes = 0

  for (const path of paths) {
    const text = isTooMany ? '' : await read(path).then(String, () => '')

    bytes += text.length

    // More than AWS takes in one definition: a guard that reads past its hook's time limit lets the call run.
    if (isTooMany || bytes > MOST_BYTES) {
      return ['unreadable', `the definition files are more than the guard reads. ${ASK_USER}`]
    }

    const call = definitionCall(text)

    if (call !== undefined) {
      return ['cli-in-code', `\`${call.startsWith('aws ') ? call : `aws ${call}`}\` in ${path} ${ASK_USER}`]
    }
  }

  return undefined
}

// The command lines in an MCP tool's input: each string or list under a command-like key (command, cmd, commands, cli_command,
// shell_command, bashCommand, python_code, command_string, script, code, input, keys, a notebook cell's source, a program or
// executable), with the arguments beside it (args, arguments, argv), and each item of a list alone too; the arguments alone
// (argv: ['aws', ...]) and after any value beside them that names the CLI (file: 'aws'). `code` holds the ones under a key that
// names code (code, script, source), which a kernel or an interpreter runs. Read to 8 levels: `isDeep` says more lay below.
// shortcut: a list of key names, so a command under another (text, data, run) passes; add the key when a server is seen to use it.
const COMMAND_KEY = /^(((\w+_|cli|shell|bash)?(command|cmd|script|code)|input|keys|program|executable|(cell_?)?source)s?(_?(line|string))?)$/i
const CODE_KEY = /code|script|source/i
const ARGS_KEY = /^(args|arguments|argv)$/i
const MOST_LINES = 64
const asText = (value: unknown): string =>
  Array.isArray(value) ? value.map(asText).join(' ') : typeof value === 'string' ? value : value === null || typeof value === 'object' ? '' : String(value)
const commandLines = (input: unknown): { lines: string[]; code: string[]; isDeep: boolean } => {
  const lines: string[] = []
  const code: string[] = []
  let isDeep = false
  const walk = (node: unknown, depth: number): void => {
    if (node === null || typeof node !== 'object') {
      return
    }

    if (depth > 8) {
      isDeep = true

      return
    }

    const entries = Object.entries(node)
    const args = Array.isArray(node) ? undefined : entries.find(([key]) => ARGS_KEY.test(key))?.[1]

    // A camel-case key is read as its snake-case one: bashCommand, pythonCode.
    const isCommand = (key: string) => !Array.isArray(node) && COMMAND_KEY.test(key.replace(/([a-z\d])([A-Z])/g, '$1_$2'))

    if (args !== undefined) {
      lines.push(
        // Beside a command the arguments are its own, not a command line: echo with args aws iam delete-role.
        ...(entries.some(([key]) => isCommand(key)) ? [] : [asText(args)]),
        ...entries.flatMap(([, value]) => (typeof value === 'string' && BINARY.test(value) ? [`${value} ${asText(args)}`] : [])),
      )
    }

    for (const [key, value] of entries) {
      if (isCommand(key)) {
        lines.push(`${asText(value)} ${asText(args ?? '')}`.trim(), ...(Array.isArray(value) ? value.filter((one): one is string => typeof one === 'string') : []))

        if (CODE_KEY.test(key)) {
          code.push(asText(value))
        }
      }

      walk(value, depth + 1)
    }
  }

  walk(input, 0)

  // The same line many times over (padding, a batch of one command) is read once.
  return { lines: [...new Set(lines)], code, isDeep }
}

// MCP tools: any server's tool handed a command line (an AWS API server's call_aws cli_command, a shell server's command and args,
// a script) is read as a shell command and as SDK code; one handed a guarded service and an operation (service iam or IAM, operation
// DeleteRole) is read as that call, and so is an AWS server's tool named for a denied operation (delete_user, delete_resource).
// shortcut: an AWS server is known by aws or amazon at a word's start in its name; the tool names of one under another name (a
// claude.ai connector's id) are not read, as delete_user is any product's. Input too large to read is denied: more than MOST_LINES different command lines on any
// server (a text search for aws there would miss a\ws and python -m awscli), or on an AWS server more than 8 levels; elsewhere
// a command line stands in the first levels, which are read.
// The SDKs' names of services the CLI spells another way (JavaScript's and .NET's too).
// shortcut: a list, so an operation of a service named another way runs; add the name when one is seen.
const CLI_SERVICES: Readonly<Record<string, readonly string[]>> = {
  s3: ['s3api', 's3control'],
  config: ['configservice'],
  cloudwatchlogs: ['logs'],
  cognitoidentityserviceprovider: ['cognito-idp'],
  cognitoidentityprovider: ['cognito-idp'],
  elasticsearchservice: ['es'],
  elasticfilesystem: ['efs'],
  identitymanagement: ['iam'],
  identitymanagementservice: ['iam'],
  keymanagementservice: ['kms'],
  simplesystemsmanagement: ['ssm'],
}
// The CLI call an SDK's service and operation name, with `input` as its options where they decide: GroupNames ['all'] is a public share.
const callWith = (name: string, operation: string, input: readonly string[]) =>
  [name, ...(CLI_SERVICES[name] ?? [])]
    .map(one => [one, asOperation(operation)])
    .map(call => mutation([...call, ...(DENIED_WITH.has(call.join(' ')) ? input : [])], new Set(), 'code'))
    .find(Boolean)
// The keys that name a service and an operation, in snake case: service, aws_service, service_id, client; operation, sdk_method, api_name.
const SERVICE_KEY = /^((aws|sdk|api)_?)?(service|svc|client)s?(_?(name|id))?$/i
const OPERATION_KEY = /^((aws|sdk|api)_?)?(op|operation|api|method|action|command|cmd|verb)s?(_?(name|id))?$/i
// The real AWS names behind a row that takes any word, for a server not known to be AWS's: another product has an organizations, a
// config, a backup and an iam of its own (update_settings, delete_job, deleteServiceAccount).
// shortcut: a list, so a newer AWS delete on such a server runs; add the name when AWS adds one.
const AWS_NAMES: Readonly<Record<string, RegExp>> = {
  organizations:
    /^((accept|cancel|decline)-handshake|(attach|detach|create|delete|update)-policy|(close|move)-account|create-(gov-cloud-)?account|(create|delete|leave)-organization|(create|delete|update)-organizational-unit|(put|delete)-resource-policy|(de)?register-delegated-administrator|(enable|disable)-(aws-service-access|policy-type)|enable-all-features|(invite|remove)-account-(to|from)-organization|(un)?tag-resource|[a-z-]{1,40}-responsibility-transfer|invite-organization-to-transfer-responsibility)$/,
  configservice:
    /^delete-(aggregation-authorization|config-rule|configuration-(aggregator|recorder)|conformance-pack|delivery-channel|evaluation-results|organization-(config-rule|conformance-pack)|pending-aggregation-request|remediation-(configuration|exceptions)|resource-config|retention-configuration|service-linked-configuration-recorder|stored-query)$/,
  backup:
    /^delete-(backup-(plan|selection|vault|vault-access-policy|vault-lock-configuration|vault-notifications)|framework|recovery-point|report-plan|restore-testing-(plan|selection)|tiering-configuration)$/,
  iam: /^(delete-(access-key|account-alias|account-password-policy|(user|group|role)(-policy|-permissions-boundary)?|instance-profile|login-profile|open-id-connect-provider|saml-provider|policy(-version)?|server-certificate|service-linked-role|service-specific-credential|signing-certificate|ssh-public-key|virtual-mfa-device)|remove-(client-id-from-open-id-connect-provider|role-from-instance-profile|user-from-group))$/,
}
// Each guarded service with each operation an MCP tool's input names, as which key the server reads is not known (method POST beside
// operation DeleteRole). In a list whose items name both (a batch of calls), an item's service goes with its own operations and those
// outside the list, not with another item's.
// Where every word but a read is denied (organizations), only a write in AWS's form counts, but for an AWS server's first pair.
const namedCalls = (input: unknown, isAws: boolean, guarded: (spelled: string) => string | undefined): { calls: (readonly [string, string])[]; isTooMany: boolean } => {
  type Names = { services: Set<string>; operations: Set<string> }
  const calls = new Map<string, readonly [string, string]>()
  let first: string | undefined
  const pair = (service: string, written: string) => {
    const operation = written.replace(/^[\w-]{1,60}[.:/](?=\w)/, '')
    const name = asOperation(operation)
    const names = AWS_NAMES[service === 'config' ? 'configservice' : service]

    if (service !== '' && calls.size <= MOST) {
      const isOther = !isAws && names !== undefined && (service === 'organizations' || /^(delete|remove)-/.test(name)) && !names.test(name)

      if (!isOther && ((isAws && `${service} ${written}` === first) || !ANY_WRITE.has(service) || WRITE_VERB.test(name))) {
        calls.set(`${service} ${operation}`, [service, operation])
      }
    }
  }
  const firstOf = { service: undefined as string | undefined, operation: undefined as string | undefined }
  const walk = (node: unknown, key: string, depth: number): Names => {
    const all: Names = { services: new Set(), operations: new Set() }

    if (typeof node === 'string') {
      if (SERVICE_KEY.test(key)) {
        // '' for a service the guard has no row for, so its item still names both.
        const service = guarded(node) ?? ''

        firstOf.service ??= service
        all.services.add(service)
      }

      if (OPERATION_KEY.test(key)) {
        firstOf.operation ??= node.trim()
        all.operations.add(node.trim())
      }

      return all
    }

    if (depth >= 8 || node === null || typeof node !== 'object') {
      return all
    }

    const isList = Array.isArray(node)
    // A policy statement's Action is what it allows, not what is called.
    const isStatement = !isList && 'Effect' in node
    // Those of the children that go with every other child's: all but a list's items that name both.
    const loose: Names = { services: new Set(), operations: new Set() }

    for (const [name, child] of Object.entries(node)) {
      if (isStatement && /^(Not)?Action$/.test(name)) {
        continue
      }

      // operation: { name: 'DeleteRole' } is operation: 'DeleteRole'.
      const own = walk(child, isList || /^(name|id|value)$/i.test(name) ? key : name.replace(/([a-z\d])([A-Z])/g, '$1_$2').replace(/-/g, '_'), depth + 1)
      const isCall = isList && child !== null && typeof child === 'object' && own.services.size > 0 && own.operations.size > 0
      const { services, operations } = isCall ? loose : all

      first ??= firstOf.service === undefined || firstOf.operation === undefined ? undefined : `${firstOf.service} ${firstOf.operation}`

      // Each new name with the names before it, so no pair is made twice.
      for (const service of own.services) {
        if (!(isCall ? all : loose).services.has(service)) {
          operations.forEach(operation => pair(service, operation))
        }
      }

      for (const operation of own.operations) {
        if (!(isCall ? all : loose).operations.has(operation)) {
          services.forEach(service => pair(service, operation))
        }
      }

      for (const target of isCall ? [all] : [all, loose]) {
        own.services.forEach(service => target.services.add(service))
        own.operations.forEach(operation => target.operations.add(operation))
      }
    }

    return all
  }

  walk(input, '', 0)

  return { calls: [...calls.values()], isTooMany: calls.size > MOST }
}
// An MCP tool named for a read, with no word that writes (read_and_replace), and the keys of the text a tool writes or sends: the alias
// file's path there changes nothing.
const MCP_READ = /^(get|list|read|search|fetch|query|describe|show|find|view|stat)(_|$)/i
const MCP_WRITE = /_(write|edit|create|replace|move|rename|set|update|put|patch|save|append|copy|upload|insert|make|new|modify|overwrite|add|rewrite|restore|download|apply)(_|$)/i
const TEXT_KEY = /^(contents?|text|body|data|new_?string|old_?string|new_?text|old_?text|message|query|prompt|patch|diff|title|description|summary|comment|note|reason)$/i
const mcpRefusal = (server: string, name: string, input: unknown, cwd: string): [rule: string, reason: string] | undefined => {
  const isAws = /(?<![a-z])(aws|amazon)/i.test(server)
  const { lines, code: codes, isDeep } = commandLines(input)

  if (lines.length > MOST_LINES || (isAws && isDeep)) {
    return ['unreadable', `the tool's input is ${TOO_LONG}. ${ASK_USER}`]
  }

  for (const line of lines) {
    const found = refusal(line, cwd)
    const code = isSdk(line) ? (line.match(REMOVAL)?.[0] ?? deniedIdentifier(line) ?? deniedByArguments(line)) : undefined

    if (found !== undefined || code !== undefined) {
      return found ?? ['mcp-call', `the AWS SDK's \`${code}\` ${ASK_USER}`]
    }
  }

  // Code a kernel or an interpreter is handed (a notebook cell, a sandbox's script) starts the CLI as inline code does:
  // os.system('aws ...'), subprocess.run(['aws', ...]), a notebook's !aws ...
  const started = callInCode(codes)

  if (started !== undefined) {
    return ['mcp-call', `\`${started}\` ${ASK_USER}`]
  }

  const strings: [string, string][] = []
  // An object's keys can be paths too ({ files: { '~/.aws/cli/alias': '...' } }).
  const keys: string[] = []
  const walk = (node: unknown, key: string, depth: number): void => {
    if (typeof node === 'string') {
      strings.push([key, node])
    } else if (depth < 8 && node !== null && typeof node === 'object') {
      for (const [child, value] of Object.entries(node)) {
        if (!Array.isArray(node)) {
          keys.push(child)
        }

        walk(value, Array.isArray(node) ? key : child, depth + 1)
      }
    }
  }

  walk(input, '', 0)

  const verb = name.replace(/^.*___/, '').replace(/([a-z\d])([A-Z])/g, '$1_$2').replace(/-/g, '_')

  if (!MCP_READ.test(verb) || MCP_WRITE.test(verb)) {
    const paths = [...strings.filter(([key]) => !TEXT_KEY.test(key)).map(([, path]) => path), ...keys]
    // A folder and a file name handed apart are read joined, split after .aws or after cli.
    const isNamed = (part: RegExp) => paths.some(path => part.test(path))
    const tails = [
      '',
      ...(isNamed(/^[.\\/]*alias[. ]*$/i) ? ['/alias'] : []),
      ...(isNamed(/^[.\\/]*cli[\\/]+alias[. ]*$/i) || (isNamed(/^[.\\/]*cli[\\/]*$/i) && isNamed(/^alias$/i)) ? ['/cli/alias'] : []),
    ]

    if (paths.some(path => tails.some(tail => isAliasFile(`${path}${tail}`, cwd)))) {
      return ['alias-file', `${ALIAS_CHANGE}${ASK_USER}`]
    }
  }

  // A service in the SDK's or a person's spelling (IAM, SSOAdmin, SSO Admin) is the CLI's, past the maker's name in front, the
  // client class's end and an endpoint's domain (aws-iam, IAMClient, iam.amazonaws.com).
  const guarded = (spelled: string) => {
    const bare = spelled
      .trim()
      .toLowerCase()
      .replace(/^([\w-]+)\..{0,100}amazonaws\.com.*$/, '$1')
      .replace(/[\s_.:/-]/g, '')
      .replace(/^(aws|amazon)|client$/g, '')

    return [...GUARDED, ...Object.keys(CLI_SERVICES)].find(one => one.replace(/-/g, '') === bare)
  }
  const refused = (call: string | undefined): [rule: string, reason: string] | undefined =>
    call === undefined ? undefined : ['mcp-call', `\`${call}\` ${ASK_USER}`]
  const { calls, isTooMany } = namedCalls(input, isAws, guarded)

  if (isTooMany) {
    return ['unreadable', `the tool's input is ${TOO_LONG}. ${ASK_USER}`]
  }

  const given = isAws || calls.length > 0 ? codeArguments(JSON.stringify(input)) : []
  const judged = (service: string, operation: string) => callWith(service, operation, given)
  const named = calls.map(([service, operation]) => judged(service, operation)).find(Boolean)

  if (named !== undefined || !isAws) {
    return refused(named)
  }

  // A tool named for a service and its operation (iam_DeleteRole, iam-delete-role, s3_delete_bucket, aws_iam_delete_role,
  // sso_admin_delete_permission_set) is read as that call, and by the operation alone, as s3api's delete-bucket is not s3's:
  // the service is the name's first part or two, past a leading aws_ or call_.
  const tool = name.replace(/^.*___/, '').replace(/-/g, '_')
  const parts = tool.replace(/^((aws|amazon|call|invoke|run|execute|api)_)+/i, '').split('_')
  const call =
    [1, 2]
      .map(size => [guarded(parts.slice(0, size).join('')), parts.slice(size).join('_')] as const)
      .map(([prefixed, rest]) => (prefixed === undefined || rest === '' ? undefined : (judged(prefixed, rest) ?? deniedIdentifier(rest))))
      .find(Boolean) ??
    deniedIdentifier(tool)

  return refused(call)
}

export const register: Register = on => {
  // The alias file written by a file tool, which no command names.
  on('tool.call', { tool: ['Write', 'Edit', 'MultiEdit', 'NotebookEdit'] }, async ($, e, next) => {
    const input = e as { file_path?: unknown; notebook_path?: unknown }
    const file = String((e.tool === 'NotebookEdit' ? input.notebook_path : input.file_path) ?? '')

    if (!isAliasFile(file, await $.session.cwd())) {
      return next(e)
    }

    const reason = `${ALIAS_CHANGE}needs the user's explicit confirmation. Give them the exact change to make themselves.`
    const out = await settle($, { tool: e.tool, rule: 'alias-file', decision: 'deny', reason, input: file })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // A deny, not an ask: in auto mode an ask normally still waits for a person, and in `claude -p` whatever answers prompts decides it; a deny is final.
  on('tool.call', { tool: SHELL_TOOLS }, async ($, e, next) => {
    // A Monitor that opens a WebSocket has no command. A terminal's own folder (run_in_terminal's cwd) goes before it as a cd.
    const input = e as Parameters<typeof commandOf>[0]
    const command = input.command === undefined || input.command === null ? '' : commandOf(input)
    // A reused terminal tab (tab_id) is in a folder the guard has not seen: it counts as one that may be ~/.aws.
    const cwd = inUnknownFolder(input) ? '~/.aws (a reused terminal, folder unknown)' : await $.session.cwd()
    // A line proven only to read needs no full parse, which can take the text it handles for commands.
    const [rule, reason] = (isPlainRead(e.tool, input.command) ? undefined : (refusal(withNumbers(command), cwd) ?? refusal(insideOf(withNumbers(command)) ?? '', cwd) ?? (await fileRefusal(command, cwd, path => $.fs.read(path))))) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason: reason && `${reason}${outsideSandbox(e)}`, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.', input: String((e as { command?: unknown }).command ?? '') })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  // A Claude_Browser preview_start runs .claude/launch.json's named configuration: that command line is checked like a shell's. A url
  // alone runs nothing; a launch.json that cannot be read denies (launchCommandOf throws).
  on('tool.call', { tool: PREVIEW }, async ($, e, next) => {
    const cwd = await $.session.cwd()
    const command = launchCommandOf(e as { name?: unknown; url?: unknown }, await $.fs.read(`${cwd}/.claude/launch.json`).then(String, () => undefined))

    if (command === '') {
      return next(e)
    }

    const [rule, reason] = refusal(command, cwd) ?? ['allow', '']

    const out = await settle($, { tool: e.tool, rule, decision: reason ? 'deny' : 'allow', reason, input: command })

    return out.decision === 'deny' ? { deny: `${$.plugin.name}: ${out.reason}` } : next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })

  on('tool.call', async ($, e, next) => {
    const { tool, ...input } = e as unknown as { tool: string; [key: string]: unknown }
    const [, server = '', name = ''] = /^mcp__(.+?)__(.+)$/.exec(tool) ?? []

    if (server === '' || SHELL_TOOLS.includes(tool)) {
      return next(e)
    }

    const [rule, reason] = mcpRefusal(server, name, input, await $.session.cwd()) ?? ['allow', '']

    if (reason) {
      const out = await settle($, { tool, rule, decision: 'deny', reason, input: JSON.stringify(input) })

      if (out.decision === 'deny') {
        return { deny: `${$.plugin.name}: ${out.reason}` }
      }
    }

    // The organization's deny rules match command text, so each command line the tool carries is settled as a shell's is.
    for (const line of commandLines(input).lines) {
      const out = await settle($, { tool, rule: 'allow', decision: 'allow', reason: '', input: line })

      if (out.decision === 'deny') {
        return { deny: `${$.plugin.name}: ${out.reason}` }
      }
    }

    return next(e)
  }).catch(async ($, e, next) => {
    if (next.called) {
      return next(e)
    }

    await logDecision($, { tool: e.tool, rule: 'guard-failed', decision: 'deny', reason: 'its guard failed.' })

    return { deny: `${$.plugin.name}: its guard failed.` }
  })
}
