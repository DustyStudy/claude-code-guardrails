// The folder a shell an agent types into may be in. Where a cd may or may not have run, both folders are kept: the guards judge a
// command in each. A cd that is not certain to be read right makes the folder unknown, and its text is then read with the next one.

import { existsSync, statSync } from 'node:fs'
import { homedir } from 'node:os'
import { dirname, isAbsolute, join, resolve } from 'node:path'

/** now: each folder the shell may be in. seen: each it was in, which cd -, popd and leaving a shell go back to. null: not known. */
export type Where = { now: string[] | null; seen: string[] | null; isNested?: boolean }

// config-guard refuses a command with more than 16 cds.
const MOST_NOW = 6
const MOST_SEEN = 12
const MOST_CDS = 16

const COMMANDS = 'cd|chdir|pushd|popd|sl|set-location|push-location|pop-location'
const FOLDER = new RegExp(String.raw`(?<![\w-])(?:${COMMANDS})(?![\w-])`, 'i')
const withoutQuotes = (text: string): string => text.replace(/["'`\\]/g, '')
const hasFolder = (text: string): boolean => FOLDER.test(text) || FOLDER.test(withoutQuotes(text))
export const cdsIn = (text: string): number => (text.match(CDS) ?? []).length

// A shell that goes on reading what is typed, so that leaving it brings the folder before it back. Not one that runs a script or a -c.
const SHELL = String.raw`(?:(?:ba|z|da|k|fi|tc|c)?sh|pwsh|powershell)(?:\.exe)?`
const INTERACTIVE = new RegExp(
  [
    String.raw`(?<![\w.-])${SHELL}(?:\s+(?:[-+]O|--rcfile|--init-file)\s+\S+|\s+[-+](?!\w*c\b|O\s|-rcfile\s|-init-file\s)\S*){0,20}\s*(?=$|[;&|()"'\`\n<>#}])`,
    String.raw`(?<![\w.-])(?:pwsh|powershell)(?:\.exe)?\s[^\n;|&]{0,400}?-noe`,
    String.raw`(?<![\w.-])cmd(?:\.exe)?(?:\s+\/k|\s*$)`,
    String.raw`(?:^|[;&|({\n]|\bsudo|\bexec)\s{0,9}(?:tmux|screen|script|su|newgrp|login|nix-shell|wsl)(?![\w-])`,
    String.raw`(?<![\w.-])sudo\s+-\w*[si]`,
  ].join('|'), 'i')

// Settings under which a cd goes somewhere else than it says.
const REDIRECTS = /CDPATH|(?<!\w)HOME\s*=|OLDPWD\s*=|cdable_vars|cdspell/i
// The names a text may give to a cd: an alias, a function or a variable.
const NAMED = [
  /(?<![\w-])(?:alias|function|filter|set-alias|new-alias|sal|nal)\s+(?:-\w+\s+)*["']?(?:\w+:)?([^\s=(){}"']+)/gi,
  /(?<![^\s;&|(){}<>"'`$=])([^\s;&|(){}<>"'`$=]+)\s{0,20}\(\s{0,20}\)/g,
  new RegExp(String.raw`(?<![\w-])([\w-]+)\s{0,20}=\s{0,20}["'{]{0,2}\s{0,20}(?:${COMMANDS})(?![\w-])`, 'gi'),
]
const namesOfCd = (text: string): string[] => (hasFolder(text) ? NAMED.flatMap(form => [...text.matchAll(form)].map(found => found[1].toLowerCase())) : [])
const wordsOf = (text: string): Set<string> => new Set(withoutQuotes(text).toLowerCase().split(/[\s;&|(){}<>$=]+/))

// One cat or tee with a heredoc and nothing behind it: what stands in it is data.
const isData = (text: string): boolean => {
  const [first, ...lines] = text.split('\n')
  const word = /^\s*(?:cat|tee)\s[^|;&`$()]*<<-?[ \t]*(["']?)([\w.-]+)\1(?:\s[^|;&`$()]*)?$/.exec(first)?.[2]
  const end = lines.findIndex(line => line.replace(/^\t+/, '') === word)
  return end >= 0 && lines.slice(end + 1).every(line => line.trim() === '')
}

// The repository git finds from a folder; undefined for none, and for one that is a bare repository itself.
const repoOf = (folder: string): string | undefined => {
  for (let at = folder; ; at = dirname(at)) {
    if (existsSync(join(at, '.git'))) return at
    if (existsSync(join(at, 'HEAD')) || dirname(at) === at) return undefined
  }
}
export const isSameRepo = (folders: readonly string[], here: string): boolean => {
  const repo = repoOf(here)
  return repo !== undefined && folders.every(folder => repoOf(folder) === repo)
}

const isFolder = (path: string): boolean => statSync(path, { throwIfNoEntry: false })?.isDirectory() === true
const unknown = ({ isNested }: Where): Where => ({ now: null, seen: null, ...(isNested ? { isNested } : {}) })
const enter = (at: Where, now: string[]): Where => {
  const all = at.seen && [...new Set([...at.seen, ...now])]
  const seen = all && all.length <= MOST_SEEN ? all : null
  // Which shell reads the text is not known once one was started in another: a Ctrl-D that leaves it is not seen.
  const places = at.isNested ? seen : [...new Set(now)]
  return { ...at, now: places && places.length <= (at.isNested ? MOST_SEEN : MOST_NOW) ? places : null, seen }
}
const back = (at: Where): Where => (at.seen === null ? unknown(at) : enter(at, at.seen))

// Behind a cd to `path`. isSure: it ran, whatever else did. isMade: the text makes that folder first.
const step = (at: Where, path: string, isSure: boolean, isMade = false): Where => {
  const to = path.replace(/^~(?=[\\/]|$)/, () => homedir())
  // Git Bash's /c/x is no path to Windows, and a look at \\host\x would go out to that host.
  if (to.startsWith('~') || (process.platform === 'win32' && /^[\\/]/.test(to))) return unknown(at)
  const from = at.now ?? (isAbsolute(to) && isSure ? ['/'] : [])
  const reached = from.map(base => resolve(base, to).replaceAll('\\', '/')).map(folder => (!folder.includes("'") && (isMade || isFolder(folder)) ? folder : undefined))
  if (reached.every(folder => folder === undefined)) return unknown(at)
  // A cd that fails leaves the shell where it was.
  const stayed = (at.now ?? []).filter((_, i) => !isSure || isMade || reached[i] === undefined)
  return enter(at, [...stayed, ...reached.filter(folder => folder !== undefined)])
}

// A cd to a folder written out, and nothing else. A \ that bash would read as more than itself is left to PowerShell.
const cdTo = (quoted: string, bare: string) => new RegExp(`^\\s*(?:cd|chdir|sl|set-location|pushd|push-location)[ \\t]+(?:-(?:literal)?path[ \\t]+)?(?:"((?:[^"$\`\\\\'\\n]|${quoted})+)"|'((?:[^'\\\\\\n]|${quoted})+)'|((?!-)[\\w./:~${bare}-]+))\\s*$`, 'i')
const PLAIN_CD = cdTo(String.raw`\\(?=[\w. ])`, '')
const PLAIN_CD_POWERSHELL = cdTo(String.raw`\\`, String.raw`\\`)
const pathOf = (statement: string, isPowerShell: boolean): string | undefined => {
  const [, double, single, bare] = (isPowerShell ? PLAIN_CD_POWERSHELL : PLAIN_CD).exec(statement) ?? []
  return double ?? single ?? bare ?? (/^\s*(?:cd|chdir)\s*$/i.test(statement) ? '~' : undefined)
}
const BACK = /^\s*(?:(?:cd|chdir|sl|set-location)\s+[-+]|popd|pop-location|pushd|push-location)\s*$/i
const KEYWORDS = /^(?:if|then|elif|else|fi|while|until|do|done|for|foreach|case|esac|select|function|filter|trap|alias|switch|try|catch|time)$/i
// Commands that move no shell, whatever their words are.
const MENTIONS = /^(?:echo|printf|man|which|type|help|grep|rg|git|gh|ls|cat|npm)\s/
const QUIET =/\s{1,9}[12&]?>\s?(?:\/dev\/null|\$null)\s{0,9}$/i

// Behind commands that stand one after the other (cd a && npm test && cd ..); undefined when the text is anything more.
const afterChain = (from: Where, text: string, isPowerShell: boolean): Where | undefined => {
  const whole = pathOf(text, isPowerShell)
  if (whole !== undefined) return step(from, whole, true)
  const plain = text.replace(isPowerShell ? /'[^'\n]*'|"[^"$`\n]*"/g : /'[^'\n]*'|"[^"$`\\\n]*"/g, part => '_'.repeat(part.length))
  if (/[`#(){}"']|<</.test(plain) || (!isPowerShell && text.includes('\\'))) return undefined
  let [at, start, before, isSure, made] = [from, 0, '', true, '']

  for (const { 0: sign, index } of [...plain.matchAll(/&&|\|\||[;\n|&]/g), { 0: '', index: plain.length }]) {
    const statement = text.slice(start, start + plain.slice(start, index).replace(QUIET, '').length).trim()
    start = index + sign.length
    if (hasFolder(statement) && !MENTIONS.test(statement)) {
      // In a pipeline or behind an &, it is another shell that moves, in some shells.
      if (/^[|&]$/.test(sign) || /^[|&]$/.test(before)) return undefined
      const path = pathOf(statement, isPowerShell)
      if (path !== undefined) at = step(at, path, isSure && !/^(?:&&|\|\|)$/.test(before), path === made)
      else if (BACK.test(statement)) at = back(at)
      else return undefined
    } else if (statement !== '') {
      const word = /^(?:\w+=[^\s"'$]*\s+)*([\w./:-]+)(?=\s|$)/.exec(statement)?.[1]
      if ((word === undefined && !/^(?:\w+|\$[\w:]+\s*)=/.test(statement)) || KEYWORDS.test(word ?? '')) return undefined
      // It may remove the folder the next cd goes to.
      isSure = false
      made = /^mkdir\s+(?:-p\s+)?([\w./-]+)$/.exec(statement)?.[1] ?? ''
    }
    before = sign
  }
  return at
}

const RUNS_TEXT = new RegExp(String.raw`(?<![\w-])(?:eval|iex|invoke-expression|source|trap|xargs|su|${SHELL})(?![\w-])`, 'i')
const LOOPS = /(?<![\w-])(?:for|foreach|foreach-object|while|until|xargs)(?![\w-])|%\s{0,9}\{/i
const CDS = new RegExp(String.raw`(?<![\w-])(${COMMANDS})(?![\w-])([^\n;&|(){}]*)`, 'gi')

// Behind any other text: also each folder a cd in it names, whether or not it runs. undefined: it holds none.
const afterAny = (from: Where, text: string): Where | undefined => {
  // A sentence in quotes (git commit -m "fix cd x") is no command, unless something here runs text or the quotes may stand otherwise.
  const isSpoken = !/[\\`#\u2018-\u201e]|<</.test(text) && !RUNS_TEXT.test(text)
  const code = isSpoken ? text.replace(/'[^']*'|"[^"$]*"/g, part => (/\s/.test(part) ? '_' : part)) : text
  if (!hasFolder(code)) return undefined
  // Written in pieces (c""d).
  if (!FOLDER.test(code)) return unknown(from)

  let at = from
  for (const { 1: command, 2: rest, index } of code.matchAll(CDS)) {
    // The value of an alias or a variable moves nothing until it is used.
    if (/(?:=\s{0,20}["']?|(?<![\w-])(?:alias|sal|nal)\s[^\n;&|]{0,200})$/i.test(code.slice(Math.max(0, index - 220), index))) continue
    const path = rest.replace(QUIET, '').trim().replace(/^-(?:literal)?path\s+/i, '').replace(/^["']+|["']+$/g, '').trim()
    if (code[index + command.length] === '(' || !/^[\w./:~\\ -]*$/.test(path)) return unknown(from)
    if (/^pop/i.test(command) || path === '-' || (path === '' && /^push/i.test(command))) at = back(at)
    // How often a loop runs it is not known.
    else if (LOOPS.test(code) && !isAbsolute(path)) return unknown(from)
    else {
      // As PowerShell reads a \, and as bash does.
      const ends = [...new Set([path || '~', path.replace(/\\(.)/g, '$1') || '~'])].map(one => step(at, one, false)).filter(({ now }) => now !== null)
      if (ends.length === 0) return unknown(from)
      at = ends.reduce((all, one) => enter(all, [...(all.now ?? []), ...one.now!]))
    }
    if (at.now === null) return unknown(from)
  }
  return at
}

/** Where a shell is once `text` is typed into it; undefined when the text moves nothing. earlier: the texts typed before. */
export const whereAfter = (from: Where, earlier: readonly string[], text: string, isPowerShell: boolean | undefined): Where | undefined => {
  if (/^\s*(?:exit|logout)\s*;?\s*$/i.test(text)) return back(from)
  // To PowerShell each line of a heredoc is a command.
  if (isPowerShell === false && isData(text)) return undefined
  const words = wordsOf(NAMED.reduce((rest, form) => rest.replace(form, ' '), text))
  const isCalled = [...earlier, text].some(one => namesOfCd(one).some(name => words.has(name)))
  const isNested = INTERACTIVE.test(text)
  if (!isCalled && !isNested && !hasFolder(text)) return undefined

  // "$OLDPWD" is where cd - goes.
  const command = text.replace(/"\$(?:OLDPWD|\{OLDPWD\})"|\$(?:OLDPWD(?!\w)|\{OLDPWD\})/g, '-')
  const isUnsure = isCalled || cdsIn(command) > MOST_CDS || [...earlier, text].some(one => REDIRECTS.test(one))
  const to = isUnsure ? unknown(from) : hasFolder(command) ? (afterChain(from, command, isPowerShell === true) ?? afterAny(from, command)) : undefined
  if (!isNested) return to === from ? undefined : to
  const at = { ...(to ?? from), isNested }
  return at.now === null ? at : enter(at, at.now)
}

const CHDIR = /(?<!\S)(?:--chdir[= ]|(?<=(?<![\w-])env\s[^\n;&|]{0,200})-C)[ \t]*([^\s;&|(){}]+)/g

/** Where a shell may be that one of these commands started in `cwd`. */
export const whereStarted = (commands: readonly string[], cwd: string): Where => {
  const here = resolve(cwd).replaceAll('\\', '/')
  let at: Where = { now: [here], seen: [here] }
  for (const command of commands) {
    if (!startsIn(command)) continue
    const moved = command.replace(CHDIR, ' ; cd $1 ; ')
    const to = REDIRECTS.test(moved) || cdsIn(moved) > MOST_CDS ? unknown(at) : (afterAny(at, moved) ?? at)
    if (to.now === null) return to
    at = to
  }
  return at
}

/** Whether a command starts a shell, to be typed into, in a folder of its own. */
export const startsIn = (command: string): boolean => INTERACTIVE.test(command.replace(CHDIR, ' ; cd $1 ; ')) && (hasFolder(command) || command.search(CHDIR) >= 0)
