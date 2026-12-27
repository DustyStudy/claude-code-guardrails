// What an agent typed into a shell it keeps open, so a text is judged with the variable, alias, function, folder or open bracket that an
// earlier call left there. Only what the new text can use is read with it: a whole session read as one command would be denied for the
// mix, and each text was judged on its own when it was typed.

import { resolve } from 'node:path'
import { cdsIn, isSameRepo, startsIn, whereAfter, whereStarted, type Where } from './folders.ts'

/** What a text leaves open for the next one. quote: only one of the two shells it may be typed into leaves it so. */
export type Open = 'bracket' | 'quote'
/** open: what the shell still waits for behind this text. where: the folders it may be in then, on a text that can change it. */
export type Typed = { id: string; text: string; open?: Open; where?: Where }

// A shell that sets more than this is refused rather than forgotten: old entries dropped would be a way round.
const MOST_TEXT = 128 * 1024
const MOST_TEXTS = 1000
// shortcut: of the texts that go to a folder not known, only the last with this many cds in all are read, the new one's included; raise it
// with config-guard's limit (16 in a line).
const MOST_CDS = 14

const BREAKS = /[\s;&|(){}<>"'`$=,]+/
const tokensOf = (text: string): string[] =>
  [
    ...text.split(BREAKS),
    ...text.replace(/["'`\\]/g, '').split(BREAKS),
    ...(text.match(/[\p{L}\d_]+/gu) ?? []),
    // "${@#x}", and a for with no list, which goes through the arguments.
    ...(/\$\{[@*]|(?<![\w-])for\s+\w+\s*(?:;|\n|do(?!\w))/.test(text) ? ['@'] : []),
  ].filter(Boolean).map(word => word.toLowerCase())

// x=1, x[0]+=1, ${x:=1}.
const ASSIGNS = /(?:^|[\s;&|({"'`])(?:\$(?:\w+:)?)?\{?([\p{L}\w]+)\}?(?:\[[^\]\n]{0,200}\])?\s{0,20}[-+*/%.|&^?:]{0,2}=(?!=)/gu
// PowerShell's variables before an =: [string]$x = 1, $x,$y = 1,2, ($x) = 1, $x.y = 1, ${a-b} = 1.
const VARIABLE = /\$(?:(?:\w+:)?([\p{L}\w]+)|\{([^{}\n]{1,100})\})/gu
const FUNCTIONS = /(?<![^\s;&|(){}<>"'`$=])([^\s;&|(){}<>"'`$=]+)\s{0,20}\(\s{0,20}\)/g
// Commands whose words are the names they set, options that name a variable, and PowerShell's drives. A ; in quotes ends none of these.
const SETS = /(?<![\w-])(?:alias|function|filter|read|readarray|mapfile|for|foreach|select|let|hash|printf|declare|typeset|local|export|readonly|getopts|coproc|sal|nal|sv|nv|set-alias|new-alias|set-variable|new-variable|(?<=(?:^|[\n;&|({])\s{0,9})set|tee(?:-object)?(?=\s[^\n;|&]{0,200}-va)|-(?:\w{0,20}variable|[opeiw]v))(?![\w-])((?:"[^"\n]{0,200}"|'[^'\n]{0,200}'|[^\n;|&]){0,400})/gi
const DRIVES = /(?:alias|function|variable|env):[\\/]?([\w-]+)/gi
const ARGUMENTS = /(?<![\w-])set\s+(?:[-+]\w+\s+)*(?:--?\s|[^-+\s])/
// Read with every later text, which need not name them: what every program is given, and what a shell runs by itself.
const AMBIENT = /(?<![\w-])(?:export|setx|shopt|trap|declare\s+-\w*x|typeset\s+-\w*x|set\s+-\w*a|(?:IFS|PATH|PROMPT_COMMAND|PS[0-4])\+?=|(?:function\s+)?(?:prompt|precmd|preexec|chpwd)\s*[({])|env:|setenvironmentvariable|PSDefaultParameterValues/i
const PLAIN_EXPORT = /^[ \t]*export[ \t]+(\w+)=([\w.\/:@,+-]*)[ \t]*\n?$/
// What can close a quote that was left open, or a <# #>.
const CLOSER = /["'`#\u2018-\u201e]/

const namesOf = (text: string): Set<string> => {
  // F""=x and eval F\=x set F too.
  const views = [text, text.replace(/["'`\\]/g, '')]
  const names = views.flatMap(view => [ASSIGNS, FUNCTIONS, DRIVES].flatMap(form => [...view.matchAll(form)].map(found => found[1].toLowerCase())))
  for (const side of text.split('=').slice(0, -1)) {
    for (const [, name, braced] of side.slice(Math.max(side.lastIndexOf(';') + 1, side.length - 400)).matchAll(VARIABLE)) names.push((name ?? braced).toLowerCase())
  }
  // The value behind a = is no name.
  for (const [, rest] of text.matchAll(SETS)) names.push(...tokensOf(rest.replace(/=(?:"[^"]*"|'[^']*'|\$\([^)]*\)|[^\s"']*)/g, ' ')))
  if (ARGUMENTS.test(text)) names.push(...'@*123456789')
  return new Set(names)
}
const isSetting = (text: string): boolean => namesOf(text).size > 0 || AMBIENT.test(text)

type Group = { texts: Typed[]; text: string; open?: Open; where?: Where }

// The texts in order, one that was left open together with those behind it up to the one that closes it.
const groupsOf = (typed: readonly Typed[]): Group[] => {
  const groups: Group[] = []
  for (const one of typed) {
    const last = groups.at(-1)
    if (last?.open === undefined) groups.push({ texts: [one], text: one.text, open: one.open, where: one.where })
    else {
      last.texts.push(one)
      last.text += one.text
      last.open = one.open
      last.where = one.where ?? last.where
    }
  }
  return groups
}

/** The texts to keep with a new one, typed in `cwd`, behind them. started: as for withEarlier. Throws when that is too much. */
export const withText = (typed: readonly Typed[], id: string, text: string, { cwd, isPowerShell, leftOpen, started = [] }: { cwd: string; isPowerShell: boolean | undefined; leftOpen: (text: string) => Open | undefined; started?: readonly string[] }): Typed[] => {
  const groups = groupsOf(typed)
  const last = groups.at(-1)
  const isGoingOn = last?.open !== undefined
  const whole = isGoingOn ? last.text + text : text
  const before = isGoingOn ? groups.slice(0, -1) : groups
  const from = before.findLast(group => group.where !== undefined)?.where ?? whereStarted(started, cwd)
  const one: Typed = { id, text, open: leftOpen(whole), where: whereAfter(from, before.map(group => group.text), whole, isPowerShell) }
  const kept = groups.flatMap(({ texts, text, open, where }) => {
    if (open === 'bracket' || (open === undefined && (where !== undefined || isSetting(text)))) return texts
    // A shell that left no quote open goes on as before: only what sets something, or could close the quote, is kept.
    return open === 'quote' ? texts.filter(({ text, where }) => CLOSER.test(text) || where !== undefined || isSetting(text)) : []
  })
  if (kept.length >= MOST_TEXTS || kept.reduce((sum, { text }) => sum + text.length, one.text.length) > MOST_TEXT) throw new Error('this shell was given more variables, functions and open brackets than the check keeps: start a new shell')
  return [...kept, one]
}

/**
 * A text to read before the new one. isUsed: the new one names it, or is typed where it left the shell; else it only stands for every
 * program. isInRepo: cds that stay in the repository the session is in.
 */
export type Earlier = { text: string; isUsed: boolean; isInRepo?: boolean }

/**
 * The earlier texts that `text` can use. started: the commands that started a shell, whose exported variables and folder it has. typed: what
 * was typed into this one before, in order. cwd: the folder the text is judged in.
 */
export const earlierFor = (started: readonly string[], typed: readonly Typed[], text: string, cwd: string): Earlier[] => {
  const here = resolve(cwd).replaceAll('\\', '/')
  const typedGroups = groupsOf(typed)
  const last = typedGroups.at(-1)
  const start: Group = { texts: [], text: '', where: whereStarted(started, cwd) }
  const moves = [start, ...typedGroups.filter(group => group.where !== undefined)]
  // From a folder that is known on, as a cd to each it may be: the guards judge a command in every folder a line goes to.
  const known = moves.findLastIndex(({ where }) => where!.now !== null)
  const now = moves[known]?.where?.now ?? []
  const cds = now.length === 1 && now[0] === here ? '' : now.map(folder => `cd '${folder}'\n`).join('')
  let left = MOST_CDS - now.length - cdsIn(text)
  // The last few always: a text full of cds must not push them out.
  const unknown = new Set(moves.slice(known + 1).reverse().filter((group, i) => (left -= Math.max(1, cdsIn(group.text))) >= 0 || i < 4))

  const isGoingOn = last?.open === 'bracket' || (last?.open === 'quote' && CLOSER.test(text)) || /\$\{?_(?!\w)/.test(text)
  const groups = [
    ...started.map(one => ({ text: one, cds: '', isUsed: known < 0 && startsIn(one), isAmbient: false })),
    ...[start, ...typedGroups].map(group => ({
      text: group.text,
      cds: group === moves[known] ? cds : '',
      isUsed: unknown.has(group) || (group === last && isGoingOn),
      isAmbient: AMBIENT.test(group.text),
    })),
  ].map(group => ({ ...group, names: namesOf(group.text) }))

  const needed = new Set(tokensOf(text))
  const use = (first: typeof groups) => {
    let added = first
    // A function may use a variable that is set behind it, so this goes on until nothing is added.
    do {
      for (const group of added) for (const word of tokensOf(group.text.replace(PLAIN_EXPORT, '$2'))) needed.add(word)
      added = groups.filter(group => !group.isUsed && [...group.names].some(name => needed.has(name)))
      for (const group of added) group.isUsed = true
    } while (added.length > 0)
  }
  use(groups.filter(group => group.isUsed))
  const isNamed = new Set(groups.filter(group => group.isUsed))
  use(groups.filter(group => group.isAmbient))
  // An export that nothing here names and a later one sets again: config-guard reads no more than 64 variables.
  const exported = groups.map(group => PLAIN_EXPORT.exec(group.text)?.[1])
  return groups.flatMap((group, i) => [
    ...(group.isUsed || (group.isAmbient && (exported[i] === undefined || exported.lastIndexOf(exported[i]) === i)) ? [{ text: group.text, isUsed: isNamed.has(group) }] : []),
    { text: group.cds, isUsed: true, isInRepo: group.cds !== '' && isSameRepo(now, here) },
  ]).filter(({ text }) => text !== '')
}

/** `text` behind earlier ones, as one command. */
export const joined = (earlier: readonly Earlier[], text: string): string => [...earlier.map(({ text }) => (text.endsWith('\n') ? text : `${text}\n`)), text].join('')

const SHELLS = /(?<![\w-])(?:(?:ba|z|da|k|fi|tc|c)?sh|pwsh|powershell|tmux|screen|script|su|sudo|newgrp|nix-shell|wsl)(?![\w-])/i
/** Whether a command starts a shell with something set, or in a folder, that a text typed into that shell could use. */
export const startsShell = (command: string): boolean => (SHELLS.test(command) && namesOf(command).size > 0) || startsIn(command)
