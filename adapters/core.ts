// What every adapter shares: read the agent's hook payload, run it through the guardrails engine, and fail closed.
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { existsSync, realpathSync } from 'node:fs'
import { resolve } from 'node:path'
import { allMods, evaluate, liveEnv, type ToolEvent as EngineEvent, type Verdict } from '../engine/evaluate.ts'
import { readRegular } from '../engine/host.ts'
import { stateDir, withSession } from '../engine/session.ts'
import { earlierFor, joined, startsShell, withText, type Earlier, type Open, type Typed } from './shells.ts'

/**
 * canAnswer: the agent can type into what this command starts, and so answer a prompt that is meant for the user. shell: the command is
 * read by this one, started before. isTyped: it is typed there, line by line, and is no command of its own.
 */
export type ToolEvent = EngineEvent & { canAnswer?: boolean; shell?: string; isTyped?: boolean }
export type { Verdict }

// The most the mods read of a file.
const MAX_FILE = 4 * 1024 * 1024

// Set when the check itself was stopped: every answer after that is this deny, in the agent's own format.
let stopped: string | undefined

// secret-read-guard denies a search, or a read by a pattern, of a folder it cannot list. For one that is not there the deny stands (a call beside this one may
// make it), but the agent is told what is wrong.
const missingFolder = ({ tool, input, cwd }: ToolEvent, reason = ''): string => {
  if (!reason.includes('could not be listed')) return ''
  // A pattern's folder is what stands before its first wildcard.
  const globs = (str(tool === 'Read' ? input.file_path : input.glob) ?? '').split(/\s+/).map(glob => {
    const head = glob.split(/[*?[{]/, 1)[0]
    return head.slice(0, Math.max(head.lastIndexOf('/'), head.lastIndexOf('\\')) + 1)
  })
  const missing = globs.map(folder => resolve(cwd, str(input.path) ?? '.', folder)).find(folder => !existsSync(folder))
  return missing === undefined ? '' : ` (${missing} does not exist: search a folder that does.)`
}

// One plain call that only prints help or a preview, and so waits for no yes. No other flag may stand in it: one that takes a value would
// take the --help (pulumi destroy -m --help destroys).
const ONLY_SHOWS = /^[ \t]*(?:(?:terraform|tofu|terragrunt|cdktf|pulumi|cdk|azd)(?:[ \t]+[a-z][\w-]*)+[ \t]+(?:--help|-h)|pulumi[ \t]+(?:up|update|destroy|refresh)(?:[ \t]+(?:-s|--stack|-C|--cwd)[ \t=][\w./][\w./-]*)*[ \t]+--preview-only)[ \t]*\n?$/

// What a call also does that the mods do not see in it, each with the one mod that judges it.
const alsoDone = ({ tool, also, input, cwd, env, canAnswer }: ToolEvent): { event: EngineEvent; mod: string; why: string }[] => {
  const file = tool === 'Write' || tool === 'Edit' ? str(input.file_path) : undefined
  const why = ' (You could answer its prompt yourself here: give the user the command to run.)'
  // terraform-guard leaves a destroy that waits for its yes to a shell only the user can answer, and to no tool that keeps it open;
  // cloud-guard knows a Pulumi or CDK that asks nothing by these variables, and an azd down, or a git checkout -p, by what is piped into it.
  const command = canAnswer && typeof input.command === 'string' && !ONLY_SHOWS.test(input.command) ? input.command : ''
  const answered = command.replace(/(?<![\w./-])azd(?=(?:\.exe)?["']?\s)|(["'])(?:[^"'\n]{0,200}[\\/])?git(?:\.exe)?\1(?=\s)|(?<![\w./\\:~-])(?:[\w.~:-]{0,99}[\\/]){0,20}git(?=(?:\.exe)?\s)/g, 'yes | $&')

  return [
    ...(command === '' ? [] : [
      { event: { tool: 'mcp__agent__shell', input: { command }, cwd, env }, mod: 'terraform-guard', why },
      { event: { tool, also, input: { command: answered }, cwd, env: { ...env, PULUMI_SKIP_CONFIRMATIONS: 'true', CDK_YES: 'true' } }, mod: 'cloud-guard', why },
    ]),
    ...(answered === command ? [] : [{ event: { tool, also, input: { command: answered }, cwd, env }, mod: 'destructive-guard', why }]),
    ...(file === undefined ? [] : overwritten(file, cwd)).map(one => ({ event: { ...one, cwd, env }, mod: 'destructive-guard', why: '' })),
  ]
}

// Runs `use` on what this session's record holds under `key`, and keeps the list it gives.
const recorded = <T>(event: ToolEvent, env: Record<string, string>, key: string, use: (kept: Typed[]) => { kept: Typed[]; result: T }): Promise<T> =>
  withSession(stateDir(env), event.sessionId!, async ({ state }) => {
    const { kept, result } = use((state.get(key)?.value as Typed[] | undefined) ?? [])
    state.set(key, { value: kept, version: 0 })
    return result
  })

// injection-guard only marks a session, which each text did on its own. egress-guard judges by what the session read before this call.
const JOINED_WITHOUT = ['egress-guard', 'injection-guard']
const STARTED = 'adapters\0started'
const MOST_STARTED = 100

/**
 * Judges a text typed into a shell together with what the session typed there before, when it can use some of it. It is recorded before it is judged, as an agent
 * may ask about several calls at once, and taken out again when it is denied.
 */
const withRecord = async (event: ToolEvent, env: Record<string, string>, judge: (event: ToolEvent, mods?: string[]) => Promise<Verdict>): Promise<Verdict> => {
  const text = str(event.input.command) ?? ''
  if (!event.sessionId || !event.canAnswer || text.trim() === '') return judge(event)
  const verdict = event.shell === undefined ? await judge(event) : await withShell(event, event.shell, text, env, judge)
  // shortcut: past the last hundred such commands the oldest is forgotten; keep them by shell once an agent names the one a command starts.
  if (!event.isTyped && verdict.decision === 'allow' && startsShell(text)) await recorded(event, env, STARTED, kept => ({ kept: [...kept, { id: '', text }].slice(-MOST_STARTED), result: undefined }))
  return verdict
}

const withShell = async (event: ToolEvent, shell: string, text: string, env: Record<string, string>, judge: (event: ToolEvent, mods?: string[]) => Promise<Verdict>): Promise<Verdict> => {
  const key = `adapters\0typed\0${shell}`
  const id = randomUUID()
  const isPowerShell = event.tool === 'PowerShell' ? true : event.also?.includes('PowerShell') ? undefined : false
  // A command that is no typed text is whole.
  const leftOpen = event.isTyped ? leftOpenIn(isPowerShell) : () => undefined
  const started = await recorded(event, env, STARTED, kept => ({ kept, result: kept.map(one => one.text) }))
  const earlier = await recorded(event, env, key, kept => ({
    kept: withText(kept, id, text.endsWith('\n') ? text : `${text}\n`, { cwd: event.cwd, isPowerShell, leftOpen, started }),
    result: earlierFor(started, kept, text, event.cwd),
  }))
  const trial = async (parts: readonly Earlier[]) => (parts.length === 0 ? undefined : evaluate({ ...event, env, input: { command: joined(parts, text) }, isTrial: true }, { mods: ['egress-guard'] }))

  // A push from another folder of the same repository goes to the remotes the session started with.
  const elsewhere = earlier.filter(one => !one.isInRepo)
  // Before the text is judged alone, which marks the session for a send of its own.
  let together = await trial(elsewhere)
  if (together?.decision === 'deny') {
    // What stands for every program and was sent before the session read anything (export T=$(curl ...)) is no send of this text.
    const own: Earlier[] = []
    for (const one of elsewhere) if (one.isUsed || (await evaluate({ ...event, env, input: { command: one.text }, isTrial: true }, { mods: ['egress-guard'] })).decision === 'allow') own.push(one)
    if (own.length < elsewhere.length) together = await trial(own)
  }
  let verdict = await judge(event)
  if (verdict.decision === 'allow' && earlier.length > 0) {
    if (together?.decision !== 'deny') together = await judge({ ...event, sessionId: undefined, input: { command: joined(earlier, text) } }, allMods().filter(mod => !JOINED_WITHOUT.includes(mod)))
    if (together.decision !== 'allow') verdict = { ...together, reason: `${together.reason} (Read together with what you typed into this shell before. Type the whole command in one call, cd to a full path first if it is the folder that cannot be told, or start a new shell.)` }
  }
  if (verdict.decision !== 'allow') await recorded(event, env, key, kept => ({ kept: kept.filter(one => one.id !== id), result: undefined }))
  return verdict
}

// An engine that throws, or an event that cannot be built, is a deny, the same as a mod guard that throws.
export async function check(event: ToolEvent | (() => ToolEvent)): Promise<Verdict> {
  if (stopped !== undefined) return { decision: 'deny', reason: stopped }
  try {
    const built = typeof event === 'function' ? event() : event
    // With no session named, nothing an earlier call brought in is on record: the call is judged as one that came after untrusted text.
    const env = built.env ?? liveEnv()
    const verdict = await withRecord(built, env, async (one, mods) => {
      const own = await evaluate({ ...one, env, ...(one.sessionId ? {} : { isResumed: true }) }, mods && { mods })
      if (own?.decision !== 'allow') return own
      for (const { event, mod, why } of alsoDone({ ...one, env })) {
        const more = await evaluate(event, { mods: [mod] })
        if (more?.decision !== 'allow') return { ...more, decision: 'deny', reason: `${more?.reason ?? 'guardrails denied this call.'}${why}` }
      }
      return own
    })
    if (verdict?.decision === 'allow') return verdict
    // The slash commands egress-guard's deny names exist only in Claude Code.
    const release = /\/(egress|injection)-release/.test(verdict?.reason ?? '') ? ' (That command exists only in Claude Code: here, the user starts a new session.)' : ''
    return { ...verdict, decision: 'deny', reason: `${verdict?.reason ?? 'guardrails denied this call.'}${release}${missingFolder(built, verdict?.reason)}` }
  } catch (error) {
    return { decision: 'deny', reason: `guardrails: the check failed (${error instanceof Error ? error.message : String(error)}), so the call is denied.` }
  }
}

// Below the 30 s hook timeout the adapters install, past which Codex and Copilot let the call run.
const CHECK_ALL_MS = 12_000

// A call that stands for several (a patch over many files): the first deny decides.
export async function checkAll(build: () => ToolEvent[]): Promise<Verdict> {
  const start = performance.now()
  let events: ToolEvent[] = []
  let verdict = await check(() => (events = build())[0])
  for (const event of events.slice(1)) {
    if (verdict.decision !== 'allow') break
    if (performance.now() - start > CHECK_ALL_MS) return { decision: 'deny', reason: `guardrails: this call stands for ${events.length} changes or reads, too many to check in time. Split it.` }
    verdict = await check(event)
  }
  return verdict
}

export async function readStdin(): Promise<string> {
  let text = ''
  // Not chunk by chunk: a character cut in two would name another path than the agent's.
  process.stdin.setEncoding('utf8')
  for await (const chunk of process.stdin) text += chunk
  return text
}

// The JSON object an agent sends, or a throw (which check() turns into a deny).
export function parseObject(text: string): Record<string, unknown> {
  const value = JSON.parse(text)
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('hook payload is not a JSON object')
  return value
}

/**
 * A command an agent hands to "the shell": on Windows most agents run it in PowerShell while the hook says shell or Bash, and the two
 * read quotes and programs differently. There it is judged as both.
 */
export const shellEvent = (base: Omit<ToolEvent, 'tool' | 'input'>, input: Record<string, unknown>, platform: string = process.platform): ToolEvent =>
  ({ ...base, tool: 'Bash', input, ...(platform === 'win32' ? { also: ['PowerShell'] } : {}) })

const MOST_TYPED = 64 * 1024

// Nothing but keys: arrows (not up), Home, End, Insert, Delete, Page Down, Shift-Tab, F10 and control characters. Page Up and other
// function keys fetch an earlier line in some shells, and a lone Escape makes a key of what the next call types ([A is then an up arrow).
const KEYS = /^(?:\x1b(?:O[B-DFH]|\[[\d;]*[B-DFHZ]|\[(?:[1-4678]|21)(?:;\d+)?~)|[\x00-\x1a\x1c-\x1f\x7f])*$/

// A ! that an interactive bash or zsh fills in from its history: not one before a blank or =, in ${!x}, $! or [!a], and not
// PowerShell's !$x or Python's {x!r}.
// shortcut: a line fetched as data (eval "$(history -p '!!')") is not followed; read history's -p and -s if one turns up.
const EVENT = /(?<!\$\{|\$|\[(?!!!))!(?![rsa]\})(?=[\w!?#*^%:/.~{-]|\$(?![\w{(]))/
const QUOTED = /\\.|"(?:\\.|[^"\\])*"|'[^']*'/g

// What reads as an event and changes no command. A tag closed at the end of its line or before another: were it filled in, its last >
// names no file, and a shell runs nothing of such a line. SQL's !~ in a line that starts as a clause. PowerShell's (!$?).
const TAG = /<!(?:doctype [\w ]+|--[^\n<#"'`\\$]*--)>(?=\s*(?:<|$))/gi
const CLAUSE = /^\s*(?:select|from|where|and|or|on|having|update|delete|with)\s[^;|&$`<>]*/i
const NOT_OK = /\(\s*!\$\?(?=\s*\)|\s+-(?:and|or)\s)/g
const unmarked = (line: string): string => line.replace(TAG, '').replace(CLAUSE, clause => clause.replace(/(\s)!~\*?(?=\s)/g, '$1')).replace(NOT_OK, '')
// PowerShell fills no !! in: "Done!!" is text and (!!$x) a cast. The other shapes stay denied there, for a bash started in it.
const POWERSHELL = /(?<=\w)!!+(?=["'])|(?<=[=(,]\s?)!!(?=\$[\w{(]|\()/g

// Words that may stand before a command: keywords, !, assignments, flags and redirects.
const BEFORE = /^(?:if|then|elif|else|while|until|do|!|eval|command|builtin|exec|time|coproc|trap|noglob|nocorrect|-.*|\w+\+?=.*|\d*[<>].*)$/

// A command that runs an earlier line changed, or makes a key do it. fc, and zsh's r, replace a part of it or open it in an editor of
// the caller's choice: only fc -l just lists, with no -s or -e behind it. A key bound to a function or to keys, and vi's keys, make a
// plain letter fetch a line. Python's fc = 1 and r = 1, PowerShell's fc -Depth 2, gdb's r <arguments>, tmux's bind and a server's
// bind *:80 are none of these.
const RERUNS: Record<string, (rest: string) => boolean> = {
  fc: rest => !/^(?:-[lnrdfiDE]*l[lnrdfiDE]*(?:\s|$)|[-+*/]?=|-[A-Z][a-z])/.test(rest),
  r: rest => /^(?:--\s+)?[\w./][^\s=]*=(?!=)/.test(rest),
  bind: rest => /^(?:-m\s*\S+\s+)?(?:-[xf]|\S+:\s*[a-z(])/i.test(rest),
  bindkey: rest => !/^(?:-[eLlM]+)?$/.test(rest),
  set: rest => /^(?:\S+\s+)?-o\s+vi\b/.test(rest),
  ihy: () => true,
}
const isRerun = (line: string, isPowerShell: boolean): boolean => {
  const bare = line.replace(/["'\\]/g, '')
  if (!isPowerShell && /(?<![\w./$-])fc(?:\s+-[lnr]+)*\s+-[lnr]*[se]/.test(bare)) return true
  if (/\bbind\s+(?:-m\s*\S+\s+)?["'\\]+ ["'\\]*:/.test(line) || /\bediting-mode\s+vi\b|(?<![\w-])set-psreadlinekeyhandler\s/i.test(bare)) return true
  // Quoted text is a command of its own to eval and trap, and one word anywhere else.
  const joined = line.replace(QUOTED, part => (part[0] === '\\' ? part.slice(1) : part.slice(1, -1).replace(/\s/g, '_'))).replace(/["'\\]/g, '')

  return [bare, joined].some(view =>
    // print(fc) is no command.
    view.replace(/\b(?!(?:if|then|elif|else|while|until|do|time)\()\w+\(fc\)/g, '').replace(/[<>][&|]|&>/g, '>').replace(/\balias\s+[^\s=]+=/g, ';').split(/[;&|(){}`]/).some(command => {
      const words = command.trim().split(/\s+/)
      let at = 0
      while (at < words.length && BEFORE.test(words[at])) at += /^\d*[<>]+$/.test(words[at]) ? 2 : 1
      const name = words[at] ?? ''
      if (/^(?:invoke-history|ihy)$/i.test(name)) return true
      return !(isPowerShell && (name === 'fc' || name === 'r')) && Object.hasOwn(RERUNS, name) && RERUNS[name](words.slice(at + 1).join(' '))
    }))
}

// Whether a shell would put text of an earlier line into one of these. Single quotes and a \ hold a ! off, but only while each line
// closes its own quotes: behind an apostrophe in a heredoc, what is quoted is not known.
const isRecalled = (text: string, isPowerShell: boolean): boolean => {
  const lines = text.split('\n').map(line => line.replace(/^#!(?=\s*\/)/, ''))
  const isKnown = lines.every(line => !line.includes("$'") && !/["']/.test(line.replace(QUOTED, '')))
  const events = (isPowerShell ? lines.map(line => line.replace(POWERSHELL, '')) : lines).map(unmarked)
  const views = isKnown ? events.map(line => line.replace(QUOTED, part => (part[0] === "'" ? "''" : part.replace(/\\./g, '_')))) : events

  return views.some(line => line.startsWith('^') || EVENT.test(line)) || lines.some(line => isRerun(line, isPowerShell))
}

// The word that ends a heredoc: <<E, <<'E', <<"E", <<\E, and with <<- behind tabs. Groups: the -, the quote, the word.
const HEREDOC = String.raw`<<(-?)[ \t]*(?:(["'])|\\)?([\w.-]+)\2(?=[\s;&|<>)])`
// Where the line ends that closes the heredoc whose body starts behind the first newline from here.
const bodyEnd = (text: string, word: string, hasTabs: boolean, from: number): number => {
  if (from < 0) return -1
  if (!hasTabs) {
    const at = text.indexOf(`\n${word}\n`, from)
    return at < 0 ? -1 : at + 1 + word.length
  }
  const line = new RegExp(`\\n\\t*${word.replaceAll('.', '\\.')}(?=\\n)`, 'g')
  line.lastIndex = from
  return line.test(text) ? line.lastIndex : -1
}

const OPEN_HEREDOC = '\0'
// A shell's text without what it only carries: comments, quoted text and the bodies of its heredocs, in the order they stand there.
// closeOf: where a " that starts before the given place ends, or -1, when `quoted` matches only the mark.
const structureOf = (typed: string, quoted: string, closeOf?: (start: number) => number): string => {
  const carried = new RegExp(String.raw`(?<![^\s;&|()])#[^\n]*|\\[^]|\$'(?:\\[^]|[^'\\])*'|${quoted}|(?<!(?<!\\)\$)'[^']*'|(?<!<)${HEREDOC}|\n`, 'g')
  let [out, from, lineStart] = ['', 0, 0]
  // The bodies of this line's heredocs, one behind the other: from the line's end up to the end of the line that closes the last.
  let body: { at: number; to: number } | undefined
  const missing = new Set<string>()

  for (let found = carried.exec(typed); found; found = carried.exec(typed)) {
    const { 0: part, 1: dash, 3: end, index } = found
    if (closeOf && part === '"') {
      const close = closeOf(carried.lastIndex)
      if (close < 0) return `${out}"`
      carried.lastIndex = close
    }
    out += typed.slice(from, index) + (part === '\n' ? '\n' : part[0] === '#' ? '' : '_')
    if (part === '\n') {
      if (body?.at === index) carried.lastIndex = body.to
      body = undefined
      lineStart = carried.lastIndex
    } else if (end !== undefined && !missing.has(dash + end) && !typed.slice(lineStart, index).includes('((')) {
      // In (( )) a << is a shift.
      const at = body?.at ?? typed.indexOf('\n', index)
      const to = bodyEnd(typed, end, dash !== '', body?.to ?? at)
      if (to >= 0) body = { at, to }
      else {
        missing.add(dash + end)
        out += OPEN_HEREDOC
      }
    }
    from = carried.lastIndex
  }
  return out + typed.slice(from)
}

const CLOSES: Record<string, string> = { ')': '(', '}': '{', fi: 'if', done: 'do', esac: 'case' }
const OPENS: Record<string, string> = { '(': '(', '<(': '(', '{': '{', if: 'if', while: 'do', until: 'do', for: 'do', select: 'do', case: 'case' }
const BRACKETS = ['(', '<(', '{']
// PowerShell's words that run what a bracket holds: one right behind them, or one anywhere in their command (iex -Command ().
const CALLS = /^[&.]$/
const RUNS = /^(?:iex|invoke-expression|\[scriptblock\]::create|(?:pwsh|powershell|cmd|bash|sh|wsl)(?:\.exe)?)$/i
const KEEPS = /^(?:then|else|elif|do|!|time)$/
const TOKENS = /[<>]&|&>|>\||<\(|<<<|\|[|&]?|&&?|[;\n(){}"']|[^\s;&|(){}<>"']+/g

// Whether a pipe goes into a loop, bracket or quote that is not closed here, or comes out of one that was not opened here, or a $( ),
// <( ) or iex ( ) is not closed. quote: one is left open, and all behind it is unknown. bracket: any other ( or { is left open.
const pipeEnd = (structure: string): 'half' | 'quote' | 'bracket' | undefined => {
  // isRead: the command before the bracket takes what stands in it.
  const open: { word: string; isPiped: boolean; isRead: boolean; isRun: boolean }[] = []
  // isPiped: behind a pipe of the same pipeline. isTail: behind a closing word that nothing here opened. isFirst: where a command starts.
  // isRun: behind one of RUNS in the same command.
  let [isPiped, isTail, isFirst, isRun, last] = [false, false, true, false, '']

  for (const { 0: token, index } of structure.matchAll(TOKENS)) {
    const isPipe = token === '|' || token === '|&'
    if (isTail && (isPipe || token === '<(' || token === '<<<')) return 'half'
    if (token === '"' || token === "'") return isPiped || /^[^\n|]*\|/.test(structure.slice(index)) ? 'quote' : undefined

    if (token === ')' || token === '}' || (isFirst && Object.hasOwn(CLOSES, token))) {
      const at = open.findLastIndex(({ word }) => word === CLOSES[token] || (token === ')' && word === 'case'))
      if (at < 0) isTail = true
      // The ) behind a pattern of a case closes nothing.
      else if (open[at].word === CLOSES[token]) {
        isPiped = open[at].isPiped
        isRun = open[at].isRun
        open.length = at
      }
      isFirst = token === ')'
    } else if (BRACKETS.includes(token) || (isFirst && Object.hasOwn(OPENS, token))) {
      open.push({ word: OPENS[token], isPiped, isRead: token === '<(' || (token === '(' && (/[$>]/.test(structure[index - 1] ?? '') || isRun || CALLS.test(last))), isRun })
      isPiped = false
      isFirst = !['for', 'select', 'case'].includes(token)
    } else if (isPipe) {
      isPiped = isFirst = true
      isRun = false
    } else if (/^(?:;|&&?|\|\||\n)$/.test(token)) {
      // A line that ends in a pipe goes on in the next one.
      if (token !== '\n' || (last !== '|' && last !== '|&')) isPiped = isTail = false
      isFirst = true
      isRun = false
    } else {
      isFirst &&= KEEPS.test(token)
      // PowerShell reads i`ex as iex.
      isRun ||= RUNS.test(token.replaceAll('`', ''))
    }
    if (token !== '\n') last = token
  }
  if (open.some(({ isPiped, isRead }) => isPiped || isRead)) return 'half'
  return open.some(({ word }) => word === '(' || word === '{') ? 'bracket' : undefined
}

const BASH_QUOTED = String.raw`"(?:\\[^]|[^"\\])*"`

// How PowerShell reads a text. open: where a quote, here-string or <# #> starts that is not closed. code: the text without its closed
// <# #>, and with the curly quotes, which it takes for plain ones, made plain.
const readPowerShell = (typed: string): { open?: number; code: string } => {
  const text = typed.replace(/[\u201c-\u201e]/g, '"').replace(/[\u2018-\u201b]/g, "'")
  const marks = /`[^]|<#|#|@(["'])[^\S\n]*\n|["']/g
  // wordAt: behind a quoted text that was a word of its own, where a comment may start as it may behind a blank.
  let [code, from, wordAt] = ['', 0, 0]

  for (let found = marks.exec(text); found; found = marks.exec(text)) {
    const { 0: mark, 1: hereString, index } = found
    if (mark[0] === '`') continue
    const isStart = index === wordAt || /[\s;|(){},&]/.test(text[index - 1])
    const isQuote = mark === '"' || mark === "'"
    if (!isStart && !isQuote) {
      // Inside a word, # and <# are text, and the quote behind an @ is a plain one.
      marks.lastIndex = index + (hereString === undefined ? mark.length : 1)
      continue
    }
    if (mark === '#') {
      const end = text.indexOf('\n', index)
      marks.lastIndex = end < 0 ? text.length : end
      continue
    }
    const close = isQuote ? mark : mark === '<#' ? '#>' : `\n${hereString}@`
    let end = text.indexOf(close, marks.lastIndex - (hereString === undefined ? 0 : 1))
    // In "..." a backtick keeps the quote behind it.
    while (mark === '"' && end > 0 && (/`*$/.exec(text.slice(Math.max(marks.lastIndex, end - 100), end))?.[0].length ?? 0) % 2 === 1) end = text.indexOf(mark, end + 1)
    if (end < 0) return { open: index, code: code + text.slice(from) }
    marks.lastIndex = end + close.length
    if (isStart) wordAt = marks.lastIndex
    if (mark === '<#') {
      code += `${text.slice(from, index)} `
      from = marks.lastIndex
    }
  }
  return { code: code + text.slice(from) }
}

// Whether bash waits for a quote or a backtick to close. A "..." is read by hand: its $( ) and ` ` hold quotes of their own, and "$(ls " is open.
const isOpenInBash = (text: string): boolean => {
  const heredoc = new RegExp(HEREDOC, 'y')

  const structure = structureOf(text, '"', start => {
    const open = ['"']
    for (let i = start; i < text.length; i++) {
      const inside = open.at(-1)
      const char = text[i]
      heredoc.lastIndex = i
      const word = inside === ')' && char === '<' && text[i - 1] !== '<' ? heredoc.exec(text) : null
      // A number is what $(( )) shifts by.
      if (word && !/^\d/.test(word[3])) {
        // Its body holds no quotes.
        const last = bodyEnd(text, word[3], word[1] !== '', i)
        if (last < 0) return -1
        i = last - 1
      } else if (char === '\\') i++
      else if (char === inside) {
        open.pop()
        if (open.length === 0) return i + 1
      } else if (char === '"' || char === '`') open.push(char)
      else if (char === '(' && (inside === ')' || text[i - 1] === '$')) open.push(')')
      else if (char === '{' && text[i - 1] === '$') open.push('}')
      else if (char === "'" && (inside === ')' || inside === '`')) {
        i = text.indexOf(char, i + 1)
        if (i < 0) return -1
      }
    }
    return -1
  })
  return /["']/.test(structure) || structure.split('`').length % 2 === 0
}

// Whether a quote or comment is left open: the next call's text would then be read as a command of its own, and be the end of this one's
// (terraform destroy ", then " -auto-approve). An answer in words (it's fine) is no exception: typed into a shell it opens a quote like
// any other, and '; rm x; ' behind it reads as one quoted word. isPowerShell undefined: either shell may read it.
// There, a quote only one of the two leaves open passes, apart from what is a mark in PowerShell alone (<#, a curly quote, @") and stands
// behind no <<: withRecord judges the next call together with this one.
const isQuoteOpen = (text: string, isPowerShell: boolean | undefined): boolean => {
  if (isPowerShell === false) return isOpenInBash(text)
  const { open } = readPowerShell(text)
  if (isPowerShell || open === undefined) return open !== undefined
  return (!/["']/.test(text[open]) && !text.slice(0, open).includes('<<')) || isOpenInBash(text)
}

// Whether a pipe is left open for the next call's line (curl ... |, then sh), or starts behind what an earlier call left open. Read with
// \ as an escape in double quotes and, as PowerShell does ("C:\dir\"), without: a quote is open only when both leave it so.
const isHalfPipe = (text: string): boolean => {
  if (/^\s*(?:[)}]|(?:fi|done|esac)\b)?\s*\|/.test(text) || [text, text.replace(/(?<!\S)#[^\n]*/g, '')].some(view => /\|&?[\s({]*$/.test(view))) return true
  const structures = [BASH_QUOTED, '"[^"]*"'].map(quoted => structureOf(text, quoted))
  // A backtick left open behind the last pipe.
  if (structures.some(structure => /\|[^|`\n]*`[^|`\n]*\n$/.test(structure))) return true
  const ends = structures.map(pipeEnd)
  return ends.includes('half') || ends.every(end => end === 'quote')
}

// The name of a function whose body comes behind it (g(), or function g), and PowerShell's $x = with no value yet.
const HEADER = /(?:^|[\s;&|(){}])(?:[^\s;&|(){}"'`$=]+\s{0,20}\(\s{0,20}\)|(?:function|filter)\s{1,20}[^\s;&|(){}]+\s{0,20}(?:\([^()]{0,400}\))?)\s*$/i
const NO_VALUE = /(?:^|[;\n{(])\s{0,9}(?:\[[^\]\n]{0,99}\]\s{0,9})?\$[^;\n]{0,400}[=,+]\s*$/

// What a text that typedText took leaves open for the next one, by either shell that may read it.
export const leftOpenIn = (isPowerShell: boolean | undefined) => (text: string): Open | undefined => {
  const isIn = (view: string, quoted: string, unfinished: RegExp[]) => {
    const structure = structureOf(view, quoted)
    return structure.includes(OPEN_HEREDOC) || ['bracket', 'half'].includes(pipeEnd(structure) ?? '') || unfinished.some(form => form.test(structure))
  }
  const shell = readPowerShell(text)
  if (isPowerShell === undefined && (shell.open !== undefined || isOpenInBash(text))) return 'quote'
  return (isPowerShell !== true && isIn(text, BASH_QUOTED, [HEADER])) || (isPowerShell !== false && isIn(shell.code, '"[^"]*"', [HEADER, NO_VALUE])) ? 'bracket' : undefined
}

/**
 * What a call types into a program started before, as a command; undefined when it only presses keys. Only text whose line is known
 * is taken, any other is a throw: whole lines of plain characters. A key among them edits the line or fetches one from the shell's
 * history, a Tab behind a word completes it (two at the start ask a question that takes the next letter), and a line left open is
 * finished by a later call.
 */
export const typedText = (chars: string, { isPowerShell, platform = process.platform }: { isPowerShell?: boolean; platform?: string } = {}): string | undefined => {
  // Up, Ctrl-P, Ctrl-R and Ctrl-O bring an earlier line back, which Enter then runs unseen, in this call or the next.
  if (/\x1b[[O][\d;]*A|[\x0f\x10\x12]/.test(chars)) throw new Error('a key that recalls an earlier line: type the whole command instead')
  if (KEYS.test(chars)) return undefined
  // The guards refuse a longer command too, unread.
  if (chars.length > MOST_TYPED) throw new Error('typed text of more than 64 KB: write it to a file instead')
  if (/^[\x00-\x1f]*\x1b$/.test(chars)) throw new Error('an Escape at the end, which makes a key of what the next call types: send it with the rest (Escape, :wq and Enter), or send Ctrl-C')
  // Leaving vim, and the one-key answers that begin no command: a pager's q, a menu's number.
  if (/^(?:\x1b*:[wqax]{1,3}!?[\r\n]+|[q\d ])$/.test(chars)) return chars.replace(/\x1b/g, '')
  // Ctrl-C drops the line and Ctrl-U empties it; Ctrl-D ends the input only where a line starts.
  const text = chars.replace(/^[\x03\x15]+/, '').replace(/\r\n?|\x03/g, '\n').replace(/^\x04+/gm, '\n')
  if (/[^\P{Cc}\n\t]/u.test(text)) throw new Error('typed text with keys that edit the line in one call: send the keys on their own')
  if (/[^\n]\t/.test(text)) throw new Error('typed text with a Tab behind other characters: write names out, and indent with spaces')
  if (!text.endsWith('\n')) throw new Error('typed text with no Enter behind it: type a whole line in one call')
  if (/[\\`^]\n$/.test(text)) throw new Error('typed text whose last line goes on in the next call: type the whole command in one call')
  // On Windows, Codex does not say which shell reads it. PowerShell goes on with a pipe past a <# #> behind it.
  const reader = isPowerShell ?? (platform === 'win32' ? undefined : false)
  if ((reader !== true && isHalfPipe(text)) || (reader !== false && isHalfPipe(readPowerShell(text).code))) throw new Error('typed text that pipes into the next call or out of an earlier one, or leaves a $( or <( open: type the whole command in one call')
  if (isQuoteOpen(text, reader)) throw new Error('typed text that leaves a quote or comment open for the next call: type the whole command in one call, and an answer without its apostrophe (it is)')
  if (isRecalled(text, isPowerShell === true)) throw new Error('typed text that a shell fills in from its history (!x, ^a^b, fc other than fc -l), or that binds a key which can (bind, set -o vi): write the whole command out, and put any other ! in single quotes or before a blank')
  return text
}

export const str = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined)

export const obj = (value: unknown): Record<string, unknown> =>
  value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {}

// The file a tool changes, which agents name file_path or path. Two that differ are a throw: which one the agent uses is not known.
export const fileOf = (input: Record<string, unknown>): string | undefined => {
  const [file, path] = [str(input.file_path), str(input.path)]
  if (file !== undefined && path !== undefined && file !== path) throw new Error('file_path and path name different files')
  return file ?? path
}

/**
 * A repository's .git, or a file of it, that an agent's own tool changes or removes, as the shell command that removes it: which of
 * them hold history is judged only there. Any other file is left to the Write rules, which let an agent change its project's skills.
 */
const overwritten = (file: string, cwd: string): Pick<ToolEvent, 'tool' | 'input'>[] => {
  const path = resolve(cwd, file)
  // Windows takes .git. for .git.
  const names = [process.platform === 'win32' ? path.replace(/[. ]+(?=[\\/]|$)/g, '') : path]
  // The name on disk: a link may lead there, and GIT~1 is .git too.
  try {
    names.push(realpathSync.native(names[0]))
  } catch {
    // Not there: judged by the name it was given.
  }
  return names.filter(name => /\.git(?:[\\/]|$)/i.test(name)).map(name => ({ tool: 'Bash', input: { command: `rm -r -- '${name.replaceAll("'", `'\\''`)}'` } }))
}

/** The text of a file a tool is about to change, or undefined when it is not there. One that cannot be read is a throw. */
export const textOf = (path: string): string | undefined => {
  try {
    return readRegular(path, MAX_FILE).toString('utf8')
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return undefined
    throw error
  }
}

/**
 * The one Edit that turns `before` into `after`: the changed lines with a line around them, which is what a guard needs to see a
 * value beside its name, and from the top of the file when they stand in it more than once.
 */
export const edited = (file_path: string, before: string, after: string): Pick<ToolEvent, 'tool' | 'input'> => {
  const [old, put] = [before.split('\n'), after.split('\n')]
  const most = Math.min(old.length, put.length)
  let top = 0
  while (top < most && old[top] === put[top]) top++
  let end = 0
  while (end < most - top && old.at(-1 - end) === put.at(-1 - end)) end++
  top = Math.max(0, top - 1)
  end = Math.max(0, end - 1)
  // Both end in the same line; half of its CRLF would match nothing once a guard reads the file's line breaks as LF.
  const part = (lines: string[], from: number) => lines.slice(from, lines.length - end).join('\n').replace(/\r$/, '')
  const at = old.slice(0, top).reduce((sum, line) => sum + line.length + 1, 0)
  if (before.indexOf(part(old, top)) !== at) top = 0

  return { tool: 'Edit', input: { file_path, old_string: part(old, top), new_string: part(put, top) } }
}

// Payloads that carry a tool's arguments as a JSON string (Copilot's toolArgs) are parsed; one that does not parse is a throw.
export const args = (value: unknown): Record<string, unknown> => (typeof value === 'string' ? obj(JSON.parse(value)) : obj(value))

export type HookResult = { stdout?: string; stderr?: string; exitCode: number }

// Below the 30 s hook timeout the adapters install, past which Codex, Copilot and (likely) Gemini let the call run.
const DEADLINE_MS = 20_000

// The entry point of each adapters/<agent>/hook.ts. Tests import adapter.ts instead, so nothing here is skipped by a path check.
// The check runs in a process of its own, which a timer here can end whatever it is stuck in: a slow regex blocks its thread, and
// a blocked read keeps its process from exiting. One that is ended, or that dies with no answer, is a deny.
export function run(handle: (stdin: string) => Promise<HookResult>, deadlineMs = DEADLINE_MS): void {
  if (process.argv.includes('--check')) return answer(handle)
  let stdin = ''
  let isDone = false
  const child = spawn(process.execPath, [...process.execArgv, process.argv[1], '--check'], { stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true })
  const out: Buffer[] = []
  const err: Buffer[] = []
  const finish = (result: HookResult) => {
    process.stderr.write(result.stderr ?? '', () => process.stdout.write(result.stdout ?? '', () => process.exit(result.exitCode)))
  }
  const stop = (why: string) => {
    if (isDone) return
    isDone = true
    child.kill('SIGKILL')
    stopped = `guardrails: the check ${why}, so the call is denied.`
    handle(stdin).then(finish, () => finish({ stderr: `${stopped}\n`, exitCode: 2 }))
  }
  const timer = setTimeout(() => stop('did not finish in time'), deadlineMs)
  child.stdout.on('data', chunk => out.push(chunk))
  child.stderr.on('data', chunk => err.push(chunk))
  // A check that ends before it has read its input closes the pipe: its exit says the rest.
  child.stdin.on('error', () => undefined)
  child.on('error', error => stop(`could not start (${error.message})`))
  child.on('close', code => {
    // 0 and 2 are the only codes an adapter answers with.
    if (code !== 0 && code !== 2) return stop('ended without an answer')
    if (isDone) return
    isDone = true
    clearTimeout(timer)
    finish({ stdout: Buffer.concat(out).toString('utf8'), stderr: Buffer.concat(err).toString('utf8'), exitCode: code })
  })
  readStdin().then(text => {
    stdin = text
    child.stdin.end(text)
  }, error => stop(`could not read the call (${error})`))
}

function answer(handle: (stdin: string) => Promise<HookResult>): void {
  // Until there is an answer: a check left waiting on nothing ends the process, and a 0 with no output reads as an allow.
  process.exitCode = 1
  readStdin().then(handle).then(result => {
    if (result.stdout) process.stdout.write(result.stdout)
    if (result.stderr) process.stderr.write(result.stderr)
    process.exitCode = result.exitCode
  }, error => {
    process.stderr.write(`guardrails adapter failed: ${error}\n`)
    process.exitCode = 2
  })
}
