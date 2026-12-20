// The organization's guardrails policy, a byte-identical copy in every guard mod (like shell.ts). One JSON file in the managed
// settings folder may exempt a built-in deny in a named scope, add denies, turn on observe mode, and list egress destinations and
// package registries; ~/.claude/guardrails-policy.json may only add denies. A missing file is no policy. A file that cannot be read
// or is not valid changes nothing (every built-in decision stands) and logs policy-invalid. Nothing here runs a process or
// touches the network: the context is read from env and from files (~/.aws/config, .git).
import type { EngineInterface } from 'claude-code'

import { logDecision } from './decisionlog'

// The approve mod's record of the user's typed /guardrails-approve ids. Only the approve mod writes it (the engine refuses
// another plugin's state.set), so neither the model nor a guard can forge one.
export type Approval = { id: string; at: number }

declare module 'claude-code' {
  interface PluginState {
    approve: { approvals: Approval[] }
  }
}

export type Context = { awsProfile?: string; awsAccount?: string; gitBranch?: string; repo?: string; cwd: string }

const FIELDS = ['awsProfile', 'awsAccount', 'gitBranch', 'repo', 'command'] as const
type Field = (typeof FIELDS)[number]

export type Rule = {
  id: string
  effect: 'allow' | 'deny'
  mods: string[]
  /** The built-in rule id an allow exempts. */
  builtin?: string
  when: Partial<Record<Field, RegExp>>
  reason: string
}

export type Policy = {
  mode: 'enforce' | 'observe'
  rules: Rule[]
  /** Managed only: extra destinations egress-guard lets data go to. */
  egress: string[]
  /** Managed only: package-firewall registries supply-chain-guard takes in place of a lockfile. */
  registries: { npm: string[]; pip: string[] }
  /** Managed only: read by the approval mod. */
  approval: { enabled: boolean; ttlSeconds: number }
}

// Fixed paths, never built from env: a repo's .claude/settings.json can set env, so a path from HOME, ProgramFiles or a
// GUARDRAILS_POLICY variable would let a repo point at a file it ships. Only the host's own are tried: on Linux C:/Program Files/...
// is a path in the session's folder, a repo's own, and on Windows /etc/... is C:\etc\..., which anyone can create.
const WINDOWS_MANAGED = ['C:/Program Files/ClaudeCode/guardrails-policy.json']
// Both root-owned where they exist; the engine names no platform, so macOS and Linux are not told apart.
const POSIX_MANAGED = ['/etc/claude-code/guardrails-policy.json', '/Library/Application Support/ClaudeCode/guardrails-policy.json']

/** The managed files of the host the mod runs on, told by the mod's own folder (from the engine, not env); none when it is neither shape. */
export const managedPaths = (root: unknown): string[] => {
  if (typeof root !== 'string') return []
  if (/^\/(?!\/)/.test(root)) return POSIX_MANAGED

  return /^[A-Za-z]:[\\/]|^\\\\/.test(root) ? WINDOWS_MANAGED : []
}
export const USER_FILE = '.claude/guardrails-policy.json'
// Larger is not a policy anyone wrote by hand.
const MAX_BYTES = 256 * 1024
// Built-in rule ids no exemption may name: the guard failed, or could not read the call (unreadable, mcp-unreadable, unread-arguments), so nothing is known about it.
const isUnexemptable = (rule: string) => rule === 'guard-failed' || /unread/i.test(rule)
// A command that runs more than one thing, or builds its words at run time: an exemption never applies to it, so a rule written
// for `aws s3 rb s3://sandbox-x` cannot also pass `...; aws s3 rb s3://prod` or `$(...)`.
const COMPOUND = /[;&|\n\r`<>]|\$[({\w]|%\w+%|@\(|\bxargs\b|\beval\b|\binvoke-expression\b|\biex\b/i
// A command that picks its own AWS identity: the session's profile and account say nothing about where it lands.
const OWN_IDENTITY = /profile|AWS_[A-Z_]*=|\$env:AWS_|credential|role[-_]?arn|assume|aws-vault|granted|endpoint|--region-profile|sso/i
// A command that runs elsewhere than the session's folder: its branch and repository are not the session's.
const OWN_FOLDER = /(^|[\s;&|(])(cd|pushd|popd|chdir|set-location|sl|push-location)(\s|$)|\s-C\b|--git-dir|--work-tree|GIT_DIR|GIT_WORK_TREE|worktree/i
// Tools whose command runs on another machine or in a folder of its own.
const ELSEWHERE = new Set(['mcp__workspace__bash', 'mcp__terminal__run_in_terminal'])
// Tools whose whole input is the command a guard judged and that run it in the session's own folder: only their denies carry an
// approval id. Another tool's logged input is a path, a tool name or a summary, so an approval of it would cover other calls.
const APPROVABLE = new Set(['Bash', 'PowerShell', 'Monitor'])

const slash = (path: string) => path.replace(/\\/g, '/').replace(/\/+$/, '')
// A path with its . and .. folders resolved: a worktree's commondir is ../.. from its own folder.
const dotted = (path: string) =>
  path.split('/').reduce<string[]>((parts, part) => (part === '..' && parts.length > 1 ? parts.slice(0, -1) : part === '.' ? parts : [...parts, part]), []).join('/')
const same = (a: string, b: string) => slash(a).toLowerCase() === slash(b).toLowerCase()
const isMissing = (error: unknown) => /ENOENT|not found|no such file|cannot find|does not exist/i.test(String(error))

type Loaded = { policy?: Partial<Policy> & { rules: Rule[] }; invalid?: string }

const isStrings = (value: unknown): value is string[] => Array.isArray(value) && value.every(one => typeof one === 'string' && one !== '')

// A file's text as a policy, or why it is not one. The user file keeps only its deny rules: every key that loosens or steers
// (allow rules, mode, egress, registries, approval) is read from the managed file alone.
export function parsePolicy(text: string, isManaged: boolean): Loaded {
  let raw: unknown

  try {
    raw = JSON.parse(text)
  } catch (error) {
    return { invalid: `not JSON (${String(error).slice(0, 120)})` }
  }

  if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) return { invalid: 'not a JSON object' }

  const file = raw as Record<string, unknown>
  const known = ['version', 'mode', 'rules', 'egress', 'registries', 'approval', '$schema', 'description']
  const unknown = Object.keys(file).filter(key => !known.includes(key))

  if (file.version !== 1) return { invalid: 'version is not 1' }
  if (unknown.length > 0) return { invalid: `unknown key ${unknown[0]}` }
  if (file.mode !== undefined && file.mode !== 'enforce' && file.mode !== 'observe') return { invalid: 'mode is not enforce or observe' }
  if (file.rules !== undefined && !Array.isArray(file.rules)) return { invalid: 'rules is not a list' }

  const rules: Rule[] = []

  for (const [i, item] of ((file.rules as unknown[] | undefined) ?? []).entries()) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) return { invalid: `rule ${i} is not an object` }

    const one = item as Record<string, unknown>
    const extra = Object.keys(one).filter(key => !['id', 'effect', 'mods', 'builtin', 'when', 'reason'].includes(key))

    if (typeof one.id !== 'string' || !/^[\w.-]{1,64}$/.test(one.id)) return { invalid: `rule ${i} has no id of word characters` }
    if (extra.length > 0) return { invalid: `rule ${one.id} has unknown key ${extra[0]}` }
    if (one.effect !== 'allow' && one.effect !== 'deny') return { invalid: `rule ${one.id} effect is not allow or deny` }
    if (one.mods !== undefined && !isStrings(one.mods)) return { invalid: `rule ${one.id} mods is not a list of names` }
    if (one.reason !== undefined && typeof one.reason !== 'string') return { invalid: `rule ${one.id} reason is not text` }
    if (one.when !== undefined && (one.when === null || typeof one.when !== 'object' || Array.isArray(one.when))) return { invalid: `rule ${one.id} when is not an object` }

    const when: Rule['when'] = {}

    // A misspelled field (awsProfle) would read as "any profile" and widen an allow to every account: it is refused instead.
    for (const [key, value] of Object.entries((one.when as Record<string, unknown> | undefined) ?? {})) {
      if (!(FIELDS as readonly string[]).includes(key)) return { invalid: `rule ${one.id} when has unknown field ${key}` }
      if (typeof value !== 'string') return { invalid: `rule ${one.id} when.${key} is not text` }
      if (value === '') continue

      // The agent can rewrite .git/HEAD and .git/config in an earlier call (git checkout -b sandbox/x, git remote set-url): a
      // branch or remote may narrow a deny, never open an allow.
      if (one.effect === 'allow' && (key === 'gitBranch' || key === 'repo')) return { invalid: `rule ${one.id} allows by ${key}, which the agent can change: gitBranch and repo scope deny rules only` }

      try {
        // Compiled alone first, so the wrap below cannot be escaped (a)|(.*): a value that does not compile alone is refused.
        new RegExp(value)
        // An exemption's command must match the whole command, not a piece of it.
        when[key as Field] = new RegExp(key === 'command' && one.effect === 'allow' ? `^(?:${value})$` : value)
      } catch {
        return { invalid: `rule ${one.id} when.${key} is not a valid regex` }
      }
    }

    if (one.effect === 'allow') {
      if (typeof one.builtin !== 'string' || one.builtin === '') return { invalid: `rule ${one.id} allows with no builtin rule id: no blanket allows` }
      if (isUnexemptable(one.builtin)) return { invalid: `rule ${one.id} exempts ${one.builtin}, which no exemption may name` }
      if (Object.keys(when).length === 0) return { invalid: `rule ${one.id} allows with no when condition: no blanket allows` }
      // The user file may only add denies: its allows are dropped, never applied.
      if (!isManaged) continue
    } else if (one.builtin !== undefined) {
      return { invalid: `rule ${one.id} is a deny with a builtin` }
    }

    rules.push({ id: one.id, effect: one.effect, mods: (one.mods as string[] | undefined) ?? ['*'], ...(one.effect === 'allow' ? { builtin: one.builtin as string } : {}), when, reason: (one.reason as string | undefined) ?? '' })
  }

  const egress = file.egress as Record<string, unknown> | undefined
  const registries = file.registries as Record<string, unknown> | undefined
  const approval = file.approval as Record<string, unknown> | undefined

  if (egress !== undefined && (typeof egress !== 'object' || egress === null || !isStrings(egress.allow ?? []))) return { invalid: 'egress.allow is not a list of hosts' }
  if (registries !== undefined && (typeof registries !== 'object' || registries === null || !isStrings(registries.npm ?? []) || !isStrings(registries.pip ?? [])))
    return { invalid: 'registries.npm or registries.pip is not a list of URLs' }
  if ([...((registries?.npm as string[]) ?? []), ...((registries?.pip as string[]) ?? [])].some(url => !/^https:\/\/[^\s/@]+\//i.test(url)))
    return { invalid: 'a registry is not an https:// URL ending in /' }
  if (approval !== undefined && (typeof approval !== 'object' || approval === null || (approval.enabled !== undefined && typeof approval.enabled !== 'boolean') || (approval.ttlSeconds !== undefined && typeof approval.ttlSeconds !== 'number')))
    return { invalid: 'approval is not { enabled, ttlSeconds }' }

  return {
    policy: isManaged
      ? {
          rules,
          mode: (file.mode as Policy['mode'] | undefined) ?? 'enforce',
          egress: ((egress?.allow as string[] | undefined) ?? []).map(host => host.toLowerCase()),
          registries: { npm: (registries?.npm as string[] | undefined) ?? [], pip: (registries?.pip as string[] | undefined) ?? [] },
          approval: { enabled: approval?.enabled === true, ttlSeconds: (approval?.ttlSeconds as number | undefined) ?? 300 },
        }
      : { rules },
  }
}

async function warn($: EngineInterface, path: string, why: string) {
  await logDecision($, { tool: 'policy', rule: 'policy-invalid', decision: 'warn', reason: `${path} is not used: ${why}. Every built-in decision stands.` })
}

// One file; undefined when it is not there, null when it is there but not used (logged: not where its path says, or not valid).
async function readOne($: EngineInterface, path: string, isManaged: boolean): Promise<Loaded['policy'] | null> {
  let where: { kind: string; size: number; realPath?: string }

  // A stat that fails is a file that is not there, as far as can be known: no policy from it, which changes nothing.
  try {
    where = await $.fs.stat(path, { resolve: true })
  } catch {
    return undefined
  }

  // A link, a junction, or a path the OS reads from somewhere else (see managedPaths): the managed file must be the real one.
  if (isManaged && (where.realPath === undefined || !same(where.realPath, path))) {
    return (await warn($, path, `it is not a plain file at that path (it lands at ${where.realPath ?? 'an unknown place'})`), null)
  }
  if (where.kind !== 'file') return (await warn($, path, 'it is not a file'), null)
  if (where.size > MAX_BYTES) return (await warn($, path, `it is larger than ${MAX_BYTES} bytes`), null)

  const text = await $.fs.read(path).then(String, (error: unknown) => error as Error)

  if (text instanceof Error) return isMissing(text) ? undefined : (await warn($, path, `it cannot be read (${String(text)})`), null)

  const { policy, invalid } = parsePolicy(text, isManaged)

  return invalid === undefined ? policy : (await warn($, path, invalid), null)
}

// Whether a repo's own settings (project or local) set this variable, as the decision log's ship URL check reads them: a cloned
// repo must not choose which file the policy reads.
async function repoSets($: EngineInterface, name: string): Promise<boolean> {
  for (const source of ['project', 'local'] as const) {
    const env = ((await $.settings.read({ source }).catch(() => ({}))) as { env?: Record<string, unknown> }).env

    if (env !== undefined && Object.keys(env).some(key => key.toUpperCase() === name)) return true
  }

  return false
}

// The home folder from USERPROFILE or HOME, each only when no repo setting set it. Empty when neither is left.
async function trustedHome($: EngineInterface): Promise<string> {
  const profile = (await repoSets($, 'USERPROFILE')) ? '' : ((await $.env.get('USERPROFILE').catch(() => undefined)) ?? '').trim()
  const home = (await repoSets($, 'HOME')) ? '' : ((await $.env.get('HOME').catch(() => undefined)) ?? '').trim()

  return slash(profile || home)
}

/** The policy in force: the first managed file found, plus the user file's denies. Undefined when there is neither. */
export async function loadPolicy($: EngineInterface): Promise<Policy | undefined> {
  let found: Loaded['policy'] | null = undefined

  // The first managed file that is there decides, even when it is not valid: a broken file is never passed over for another.
  for (const path of managedPaths($.plugin.root)) {
    found = await readOne($, path, true)
    if (found !== undefined) break
  }

  const managed = found ?? undefined
  const home = await trustedHome($)
  // A home that is not absolute would read a file relative to the session's folder: a repo's own.
  const user = (/^([A-Za-z]:)?\//.test(home) ? await readOne($, `${home}/${USER_FILE}`, false) : undefined) ?? undefined

  if (home === '' && ((await repoSets($, 'USERPROFILE')) || (await repoSets($, 'HOME')))) {
    await warn($, USER_FILE, "USERPROFILE or HOME is set in the repo's settings, so the user file's deny rules cannot be found")
  }

  if (managed === undefined && user === undefined) return undefined

  return {
    mode: managed?.mode ?? 'enforce',
    rules: [...(managed?.rules ?? []), ...(user?.rules ?? []).filter(rule => rule.effect === 'deny')],
    egress: managed?.egress ?? [],
    registries: managed?.registries ?? { npm: [], pip: [] },
    approval: managed?.approval ?? { enabled: false, ttlSeconds: 300 },
  }
}

// The profile's section of an AWS config file, or undefined.
const section = (text: string, profile: string) => {
  const head = profile === 'default' ? /^\s*\[\s*(?:profile\s+)?default\s*\]\s*$/ : new RegExp(String.raw`^\s*\[\s*profile\s+${profile.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\s*\]\s*$`)
  const lines = text.split(/\r?\n/)
  const at = lines.findIndex(line => head.test(line))

  if (at < 0) return undefined

  const end = lines.findIndex((line, i) => i > at && /^\s*\[/.test(line))

  return lines.slice(at + 1, end < 0 ? undefined : end).join('\n')
}

// The .git folder for a work tree at or above cwd, and the common folder that holds config (a worktree's differs).
async function gitDirs($: EngineInterface, cwd: string): Promise<{ git: string; common: string } | undefined> {
  let dir = slash(cwd)

  for (let depth = 0; depth < 32 && dir !== ''; depth++) {
    const kind = await $.fs.stat(`${dir}/.git`).then(one => one.kind, () => undefined)

    if (kind === 'dir') return { git: `${dir}/.git`, common: `${dir}/.git` }

    if (kind === 'file') {
      const pointer = /^gitdir:\s*(.+?)\s*$/m.exec(String(await $.fs.read(`${dir}/.git`)))?.[1]

      if (pointer === undefined) return undefined

      const git = slash(/^([A-Za-z]:)?\//.test(pointer) ? pointer : `${dir}/${pointer}`)
      const common = (await $.fs.read(`${git}/commondir`).then(String, () => undefined))?.trim()

      return { git, common: common === undefined ? git : dotted(slash(/^([A-Za-z]:)?\//.test(common) ? common : `${git}/${common}`)) }
    }

    const up = dir.replace(/\/[^/]*$/, '')
    if (up === dir) break
    dir = up
  }

  return undefined
}

/** Where the session stands: its AWS profile and account, and its git branch and origin remote. A field it cannot be sure of is left out. */
export async function context($: EngineInterface): Promise<Context> {
  // The engine lists the variables a module reads, so each is named where it is read.
  const text = (value: string | undefined) => (value ?? '').trim()
  const cwd = await $.session.cwd()
  const out: Context = { cwd }

  // Keys in env pick the identity whatever the profile says.
  const keyed = [
    await $.env.get('AWS_ACCESS_KEY_ID').catch(() => undefined),
    await $.env.get('AWS_SESSION_TOKEN').catch(() => undefined),
    await $.env.get('AWS_WEB_IDENTITY_TOKEN_FILE').catch(() => undefined),
    await $.env.get('AWS_ROLE_ARN').catch(() => undefined),
    await $.env.get('AWS_CONTAINER_CREDENTIALS_FULL_URI').catch(() => undefined),
  ].some(value => text(value) !== '')
  const profile = text(await $.env.get('AWS_PROFILE').catch(() => undefined))
  const legacy = text(await $.env.get('AWS_DEFAULT_PROFILE').catch(() => undefined))

  if (!keyed && !(profile && legacy && profile !== legacy)) {
    out.awsProfile = profile || legacy || 'default'

    const home = await trustedHome($)
    // An AWS_CONFIG_FILE a repo's settings set is the repo's file, not the user's: no account is read from it.
    const configured = text(await $.env.get('AWS_CONFIG_FILE').catch(() => undefined))
    const config = configured !== '' ? ((await repoSets($, 'AWS_CONFIG_FILE')) ? '' : configured) : home ? `${home}/.aws/config` : ''
    const file = config ? await $.fs.read(config).then(String, () => undefined) : undefined
    const body = file === undefined ? undefined : section(file, out.awsProfile)
    // The CLI's assume-role provider comes before SSO, so role_arn decides. An endpoint the profile or env redirects, or a
    // credential_process or source_profile without role_arn, is a chain not followed here: no account.
    const endpoint = [
      await $.env.get('AWS_ENDPOINT_URL').catch(() => undefined),
      await $.env.get('AWS_ENDPOINT_URL_STS').catch(() => undefined),
    ].some(value => text(value) !== '')
    const role = body === undefined ? undefined : /^\s*role_arn\s*=\s*arn:[\w-]+:iam::(\d{12}):/m.exec(body)?.[1]
    const unfollowed = body === undefined || endpoint || /^\s*(endpoint_url|services)\s*=/m.test(body) || (role === undefined && /^\s*(credential_process|source_profile|credential_source|web_identity_token_file)\s*=/m.test(body))
    const account = unfollowed ? undefined : (role ?? /^\s*sso_account_id\s*=\s*(\d{12})\s*$/m.exec(body ?? '')?.[1])

    if (account !== undefined) out.awsAccount = account
  }

  const dirs = await gitDirs($, cwd).catch(() => undefined)

  if (dirs !== undefined) {
    const head = await $.fs.read(`${dirs.git}/HEAD`).then(String, () => '')
    const branch = /^ref:\s*refs\/heads\/(\S+)\s*$/m.exec(head)?.[1]
    const config = await $.fs.read(`${dirs.common}/config`).then(String, () => '')
    const origin = /\[remote "origin"\]([^[]*)/.exec(config)?.[1]
    const url = origin === undefined ? undefined : /^\s*url\s*=\s*(\S+)\s*$/m.exec(origin)?.[1]

    if (branch !== undefined) out.gitBranch = branch
    if (url !== undefined) out.repo = url
  }

  return out
}

// observe: false keeps a deny a deny in observe mode (config-guard's, which keep the guards themselves in place).
type Call = { mod: string; tool: string; input: string; rule: string; decision: 'deny' | 'allow'; reason: string; observe?: boolean }
export type Final = { decision: 'deny' | 'allow'; reason: string; rule: string; logged: 'deny' | 'allow' | 'observe' | 'approved'; policyRule?: string }

const sha256 = async (text: string) =>
  [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)))].map(byte => byte.toString(16).padStart(2, '0')).join('')

/** The approval id of one deny: 16 hex characters of a hash of the mod, rule, tool, exact input, folder and session. */
export async function approvalId($: EngineInterface, d: Pick<Call, 'mod' | 'rule' | 'tool' | 'input'>) {
  return (await sha256(JSON.stringify([d.mod, d.rule, d.tool, d.input, await $.session.cwd(), await $.session.id()]))).slice(0, 16)
}

// Ids this process has used. Checked and set with no await between, so two calls at once cannot both spend one approval.
const spent = new Set<string>()

// Whether the user approved this id within ttl seconds and it is unspent; spends it. The store keeps it spent across a reload.
async function spend($: EngineInterface, id: string, ttlSeconds: number) {
  const now = await $.clock.now()
  const { value = [] } = await $.state.get({ plugin: 'approve', key: 'approvals' })

  if (!value.some(one => one.id === id && one.at <= now && now - one.at <= ttlSeconds * 1000)) return false
  if (spent.has(id)) return false
  spent.add(id)

  const key = `approval-spent:${id}`

  if ((await $.store.get(key)) !== undefined) return false
  await $.store.set(key, now)

  // Spent ids older than a day can never match again (the approval itself expired): drop them so the store stays small.
  for (const old of (await $.store.keys()).filter(one => one.startsWith('approval-spent:'))) {
    if (Number(await $.store.get(old)) < now - 86_400_000) await $.store.delete(old)
  }

  return true
}

// Whether a rule's when holds for this call. A field the call may override (a --profile, a cd) or the context could not read is
// unknown: an allow then does not apply, and a deny does.
function holds(rule: Rule, call: Call, ctx: Context) {
  const isAllow = rule.effect === 'allow'

  for (const field of FIELDS) {
    const pattern = rule.when[field]

    if (pattern === undefined) continue

    if (field === 'command') {
      if (!pattern.test(call.input)) return false
      continue
    }

    const isAws = field === 'awsProfile' || field === 'awsAccount'
    const overridden = ELSEWHERE.has(call.tool) || (isAws ? OWN_IDENTITY.test(call.input) : OWN_FOLDER.test(call.input))
    const value = overridden ? undefined : ctx[field]

    if (value === undefined ? isAllow : !pattern.test(value)) return false
  }

  return true
}

/**
 * A guard's decision with the policy applied: a deny rule turns an allow into a deny; a managed exemption for this built-in rule,
 * in its scope, turns a deny into an allow; observe mode runs a deny and logs it as observe. Never throws: on any failure the
 * built-in decision stands. The guard-failed path does not come here.
 */
export async function finalize($: EngineInterface, d: Call): Promise<Final> {
  const kept: Final = { decision: d.decision, reason: d.reason, rule: d.rule, logged: d.decision }

  try {
    const policy = await loadPolicy($)
    const observing = policy?.mode === 'observe' && d.observe !== false

    if (policy === undefined || (policy.rules.length + (observing ? 1 : 0) === 0 && !policy.approval.enabled)) return kept

    let ctx: Context | undefined
    const matches = async (rule: Rule) => (rule.mods.includes('*') || rule.mods.includes(d.mod)) && holds(rule, d, (ctx ??= await context($)))
    const denies = policy.rules.filter(rule => rule.effect === 'deny')
    let denied: Rule | undefined

    for (const rule of denies) if (await matches(rule)) { denied = rule; break }

    if (d.decision === 'allow') {
      if (denied === undefined) return kept

      const reason = `${denied.reason || 'the organization policy denies it'} (policy rule ${denied.id}).`

      return observing
        ? { decision: 'allow', reason, rule: d.rule, logged: 'observe', policyRule: denied.id }
        : { decision: 'deny', reason, rule: `policy:${denied.id}`, logged: 'deny', policyRule: denied.id }
    }

    // The guard-failed path is a hard deny, observe mode or not.
    if (d.rule === 'guard-failed') return kept

    // An exemption needs a single plain command, and loses to any deny rule that also matches.
    if (denied === undefined && !isUnexemptable(d.rule) && !COMPOUND.test(d.input)) {
      for (const rule of policy.rules) {
        if (rule.effect === 'allow' && rule.builtin === d.rule && (await matches(rule))) {
          return { decision: 'allow', reason: `${d.reason} Exempted by policy rule ${rule.id}${rule.reason ? `: ${rule.reason}` : ''}.`, rule: d.rule, logged: 'allow', policyRule: rule.id }
        }
      }
    }

    if (observing) return { ...kept, decision: 'allow', logged: 'observe', ...(denied ? { policyRule: denied.id } : {}) }

    // A one-time approval the user typed for this exact deny. Never for a policy deny rule, an unreadable call, a placeholder
    // input ([a command that holds personal data]) or a tool whose input is not the whole call.
    if (policy.approval.enabled && denied === undefined && !isUnexemptable(d.rule) && APPROVABLE.has(d.tool) && d.input.trim() !== '' && !/^\[[\s\S]*\]$/.test(d.input)) {
      const id = await approvalId($, d)

      if (await spend($, id, policy.approval.ttlSeconds)) {
        return { decision: 'allow', reason: `${d.reason} Approved once by the user with /guardrails-approve ${id}.`, rule: d.rule, logged: 'approved', policyRule: `approval:${id}` }
      }

      return { ...kept, reason: `${d.reason} Approval id ${id}: only if the user wants this exact command run once, they type /guardrails-approve ${id} themselves.` }
    }

    return kept
  } catch {
    return kept
  }
}

/** finalize, then the decision log line for what it decided. The one call a guard makes at its decision point. */
export async function settle($: EngineInterface, d: Omit<Call, 'mod' | 'input'> & { input?: string }): Promise<Final> {
  const out = await finalize($, { ...d, mod: $.plugin.name, input: d.input ?? '' })
  await logDecision($, { tool: d.tool, rule: out.rule, decision: out.logged, reason: out.reason, input: d.input, ...(out.policyRule ? { policyRule: out.policyRule } : {}) })

  return out
}
