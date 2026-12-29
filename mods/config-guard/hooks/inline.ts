import { DYNAMIC, invocations, unreadable } from './shell'

// Code handed to an interpreter on the command line or on stdin (python -c, node -e, a heredoc, a pipe): the command lines it runs,
// the texts it joins from pieces, and whether the interpreter may get its code from a decoder instead.

const program = (names: string) => new RegExp(String.raw`^(.*[\\/])?(${names})(@[\w.^~-]+)?(\.exe|\.cmd)?$`, 'i')
const PHP = program('php')
const TICKS_RUN = program('ruby|perl|php')
const TCL = program('tclsh[\\d.]*|wish[\\d.]*|expect')
const OTHERS = program('perl|ruby|i?python[\\d.]*[tw]?|pypy[\\d.]*|pyw?|node(?:js)?|deno|bun|tsx|ts-node|lua(?:jit|[\\d.]*)|[gmn]?awk|r|rscript|osascript|expect|tclsh[\\d.]*|julia|elixir|groovy')

// A decoder is not looked behind where every interpreter plainly gets its code elsewhere: a module, code written out, or a script file.
const FLAG = /^-[uBbdEIisSOqvPnl]+$|^--(no-warnings|enable-source-maps|(trace|experimental|allow)-[\w-]+)$|^-A$/
const READS_STDIN = /^-$|^[\\/]+(dev|proc)[\\/]|\0/
const isQuiet = (args: readonly string[], command: string, isPhp: boolean) => {
  let at = args[0] === 'run' ? 1 : 0

  for (; at < args.length; at++) {
    const word = args[at] ?? ''
    const next = args[at + 1] ?? DYNAMIC

    // python -m code, pdb and the like read what to run from stdin.
    if (word === '-m') return /^[\w.]+$/.test(next) && !/^(code|pdb|asyncio|runpy|idlelib|ipython)/i.test(next)
    if ((isPhp ? /^-\w*r$/ : /^(-\w*[cepE]|--(eval|print))$/).test(word) && !next.startsWith('-')) return !READS_STDIN.test(next) && !/[$`]|^\s*@?\(/.test(next)
    // A file the same line names twice may be one it writes.
    if (!FLAG.test(word)) return /^[\w@.~:/\\+-]+\.(py|pyw|[cm]?[jt]sx?|rb|pl|php|lua|r)$/i.test(word) && !READS_STDIN.test(word) && command.split(word.replace(/^.*[\\/]/, '')).length === 2
  }

  return false
}
// uv run - reads its script on stdin, which the parser does not hand on.
const UV_STDIN = /\buv(?:\.exe)?\s+run\s(?:[^|;&\n]*\s)?-(?=[\s;|&<]|$)/
// A script started without its interpreter's name: uv run --with x t.py, pipx run t.py, ./t.py, & .\t.js.
const OPTIONS = String.raw`(?:-[\w-]*(?:=\S+)?[^\S\n]+(?:(?:"[^"\n]*"|'[^'\n]*'|[^\s"';|&-][^\s;|&]*)[^\S\n]+)?){0,12}`
const A_SCRIPT = String.raw`["']?[\w./\\~:$-]*\.(?:pyw?|[cm]?[jt]sx?|rb|pl|php)["']?(?=[\s;|&)<>]|$)`
const RUNS_SCRIPT = new RegExp(String.raw`\b(?:uv|pipx|pdm|rye|poetry|hatch)(?:\.exe)?[^\S\n]+${OPTIONS}run[^\S\n]+${OPTIONS}(?=${A_SCRIPT})`, 'gi')
const STARTS_SCRIPT = new RegExp(String.raw`((?:^|[;&|(\n])[^\S\n]*(?:(?:sudo|env|time|nohup|exec|command|start|saps|start-process|ii|invoke-item)[^\S\n]+)*)(?=${A_SCRIPT})`, 'gi')
/** The line with each such script as python's: the parser hands an interpreter the text the line writes to its script. */
const withInterpreters = (command: string) => command.replace(RUNS_SCRIPT, 'python ').replace(STARTS_SCRIPT, '$1python ')
export const mayRunDecoded = (written: string) => {
  const command = withInterpreters(written)

  return UV_STDIN.test(command) || invocations(command, PHP, true).some(args => !isQuiet(args, command, true)) || invocations(command, OTHERS, true).some(args => !isQuiet(args, command, false))
}

const LITERAL = String.raw`(?:'(?:\\[^]|[^'\\\n])*'|"(?:\\[^]|[^"\\\n])*"|\x60(?:\\[^]|[^\x60\\])*\x60)`
const LIST = String.raw`${LITERAL}(?:\s*,\s*${LITERAL})*`
const literals = (text: string) => (text.match(new RegExp(LITERAL, 'g')) ?? []).map(one => one.slice(1, -1))
const quote = (text: string) => (text.includes("'") ? `"${text}"` : `'${text}'`)
const LIST_JOINS: readonly (readonly [RegExp, (...groups: string[]) => string])[] = [
  // ['a', 'b'].join(''), ''.join(['a', 'b']), ('a', 'b') -join '' and '{0}{1}' -f 'a', 'b'.
  [new RegExp(String.raw`\[\s*(${LIST})\s*,?\s*\]\s*\.\s*join\(\s*(${LITERAL})\s*\)`, 'g'), (_, list = '', by = '') => quote(literals(list).join(by.slice(1, -1)))],
  [new RegExp(String.raw`(${LITERAL})\s*\.\s*join\(\s*[[(]\s*(${LIST})\s*,?\s*[\])]\s*\)`, 'g'), (_, by = '', list = '') => quote(literals(list).join(by.slice(1, -1)))],
  [new RegExp(String.raw`\(\s*(${LIST})\s*\)\s*-join\s*(${LITERAL})`, 'gi'), (_, list = '', by = '') => quote(literals(list).join(by.slice(1, -1)))],
  [new RegExp(String.raw`(${LITERAL})\s*-f\s*(${LIST})`, 'gi'), (_, format = '', list = '') => quote(format.slice(1, -1).replace(/\{(\d+)\}/g, (whole, at: string) => literals(list)[Number(at)] ?? whole))],
]
// What a program joins from strings written out: 'a' + "b", 'a'.concat('b'), Python's 'a' 'b', and a list joined.
const PLUS = /^\s*(?:\+|\.\s*concat\s*\()\s*[rRbBuUfF]{0,2}$/
const BESIDE = /^\s*(?:\\\n\s*)?[rRbBuUfF]{0,2}$/
export const joinedText = (text: string, isCode: boolean) => {
  let out = ''
  // As written, until another is joined to it.
  let held = ''
  let from = 0

  for (const { 0: literal, index } of text.matchAll(new RegExp(LITERAL, 'g'))) {
    const gap = text.slice(from, index)

    if (held !== '' && (PLUS.test(gap) || (isCode && BESIDE.test(gap)))) {
      held = quote(held.slice(1, -1) + literal.slice(1, -1))
    } else {
      out += held + gap
      held = literal
    }

    from = index + literal.length
  }

  return LIST_JOINS.reduce((all, [shape, join]) => all.replace(shape, (...groups) => join(...groups.map(String))), out + held + text.slice(from))
}

// A list of arguments put together in inline code, read as one written out: a variable, +=, .append(), *[...], .concat() and .split().
const ITEMS = String.raw`[rRbBuU]?${LITERAL}(?:\s*,\s*[rRbBuU]?${LITERAL})*\s*(?:,\s*)?`
const WHOLE_LIST = String.raw`(?:\[\s*(?:${ITEMS})?\]|\(\s*${ITEMS}\))`
const SPLIT = new RegExp(String.raw`(${LITERAL})\s*\.\s*split\(\s*(${LITERAL})?\s*\)`, 'g')
// Ruby's and Perl's lists of bare words: *%w[mcp add x], qw(mcp add x).
const BARE_WORDS = /\*?(?:%[wW]|\bqw)\s*(?:\(([^()]*)\)|\[([^\][]*)\]|\{([^{}]*)\}|<([^<>]*)>|\/([^/\n]*)\/|!([^!\n]*)!|\|([^|\n]*)\|)/g
const listOf = (words: readonly string[]) => `[${words.filter(Boolean).map(quote).join(',')}]`
const SPREAD = new RegExp(String.raw`(?:\*|\.{3})\s*(${WHOLE_LIST})`, 'g')
const ADDED = new RegExp(String.raw`${WHOLE_LIST}(?:\s*\+\s*${WHOLE_LIST}|\s*\.\s*concat\(\s*(?:${WHOLE_LIST}|${ITEMS})\s*\))+`, 'g')
const NAMED_VALUE = new RegExp(
  String.raw`${LITERAL}|(?<![\w$]|(?<!\.\.)\.)([A-Za-z_]\w*)(?!\w)(?:\s*(\+?=)(?!=)\s*(${WHOLE_LIST}|[rRbBuU]?${LITERAL})|\s*\.\s*(?:extend|append|push)\(\s*(${WHOLE_LIST}|${ITEMS})\s*\)|(?!\s*(?:[(:]|=(?!=))))`,
  'g',
)
const itemsOf = (text: string) => (text.match(new RegExp(LITERAL, 'g')) ?? []).join(',')
const MOST_LISTED = 65_536
const listedText = (code: string) => {
  let text = code

  // shortcut: four variables deep, and up to 64 KB put in; what a loop or a function builds is builtLines'.
  for (let round = 0; round < 4; round++) {
    const values = new Map<string, string>()
    let size = text.length
    const next = text
      .replace(BARE_WORDS, (_, ...groups: (string | undefined)[]) => listOf((groups.slice(0, 7).find(one => one !== undefined) ?? '').split(/\s+/)))
      .replace(SPLIT, (_, words: string, by?: string) => listOf(words.slice(1, -1).split((by ?? '').slice(1, -1).trim() === '' ? /\s+/ : (by ?? '').slice(1, -1))))
      .replace(SPREAD, (_, list: string) => itemsOf(list))
      .replace(ADDED, all => `[${itemsOf(all)}]`)
      // Left to right, as the program sets and uses them.
      .replace(NAMED_VALUE, (all, name?: string, sets?: string, value?: string, more?: string) => {
        if (name === undefined) return all

        const known = values.get(name)
        const added = value ?? more

        if (sets === '=') values.set(name, added ?? '')
        if (sets === '=' || known === undefined || (size += known.length) > MOST_LISTED) return all
        if (added === undefined) return known

        const isText = sets === '+=' && !/^[[(]/.test(known) && !/^[[(]/.test(added)

        values.set(name, isText ? quote(literals(`${known},${added}`).join('')) : `[${itemsOf(`${known},${added}`)}]`)

        return all
      })

    if (next === text) break

    text = next
  }

  return joinedText(text, true)
}

const HERE_STRING = /@(["'])[^\S\n]*\n([^]*?)\n\1@/g
// What stands before or after one that is only text: the message of a commit or a pull request, or a file of prose.
const IS_MESSAGE = /(?:^|[;&|({\n])[^\S\n]*(?:git|gh|glab)(?:\.exe)?[^\S\n](?:[^;|&\n]|\x60\r?\n)*\s(?:-a?m|-b|-n|-d|--(?:message|body|notes|title|description))(?:=|[^\S\n]+)$/i
const TO_MESSAGE = /^[^\S\n]*\|[^\S\n]*(?:git[^\S\n]+(?:commit|tag)|gh)[^\S\n]/i
const PROSE = String.raw`["']?[\w./\\~:-]+\.(?:md|txt)["']?`
const IS_PROSE = new RegExp(String.raw`(?:^|[;&|({\n])[^\S\n]*(?:set-content|add-content|sc|ac)[^\S\n]+(?:-(?:literal)?path[^\S\n]+)?${PROSE}[^\S\n]+(?:-value[^\S\n]+)?$`, 'i')
const TO_PROSE = new RegExp(String.raw`^[^\S\n]*(?:>>?|\|[^\S\n]*(?:set-content|add-content|out-file|sc|ac)[^\S\n]+(?:-(?:literal|file)?path[^\S\n]+)?)[^\S\n]*${PROSE}(?=[\s;|&)}]|$)`, 'i')
/** PowerShell's here-strings, which it pipes to an interpreter or writes to a script the line then runs: @'...'@ | python -. */
const hereStringsOf = (command: string) => {
  if (!/@["'][^\S\n]*\n/.test(command) || ![OTHERS, PHP].some(one => invocations(command, one, true).length > 0)) return []

  // Where an interpreter may get its code from the line, any of them may be it.
  const isAnyCode = mayRunDecoded(command)

  return [...command.matchAll(HERE_STRING)].flatMap(({ 0: all, 2: body = '', index }) => {
    const before = (index > 1000 ? '-' : '') + command.slice(Math.max(0, index - 1000), index)
    const after = command.slice(index + all.length, index + all.length + 300)

    return !isAnyCode && (IS_MESSAGE.test(before) || TO_MESSAGE.test(after) || IS_PROSE.test(before) || TO_PROSE.test(after)) ? [] : [body]
  })
}
// Tcl's exec takes its words as they stand, in quotes or braces or by a variable, and open runs what follows a |:
// exec {claude} mcp add x, open "|claude mcp add x", set c claude; exec $c mcp add x.
const tclLines = (code: string) => {
  const values = new Map([...code.matchAll(/\bset\s+(\w+)\s+["'{]?([^\s;"'{}\]]+)/g)].map(([, name = '', value = '']) => [name, value] as const))

  return [...code.matchAll(/\b(?:exec|spawn)\s+(?:-[\w-]+\s+)*([^\n;\]]+)|\bopen\s+["'{\\]{0,2}\|\s*([^\n;\]]+)/g)].map(match =>
    (match[1] ?? match[2] ?? '').replace(/\$\{?(\w+)\}?/g, (all, name: string) => values.get(name) ?? all).replace(/["'{}\\]/g, ''),
  )
}
/** The code each interpreter of a line is handed. Ruby's, Perl's and PHP's backticks run a command: read as system(...). */
export const codesOf = (written: string): string[] => {
  const command = withInterpreters(written)
  const isCode = (word: string) => /["'\x60({<[!|]/.test(word)
  // A script the line writes comes back once for each reading of the call that runs it: in a text longer than the
  // line, eight words that stood there before are left out.
  const once = (text: string) => {
    const seen = new Set<string>()

    if (text.length <= written.length + 200) return text

    const pieces = text.split(/(?<=\s)(?=\S)/)

    return pieces.filter((_, i) => i + 8 > pieces.length || ((eight: string) => !seen.has(eight) && seen.add(eight))(pieces.slice(i, i + 8).join(''))).join('')
  }
  // A long code word is read by itself: joined with the others in every reading of its call, it would be read many times over.
  const words = (one: RegExp) => invocations(command, one).flatMap(args => [...args.map(once), once(args.filter(word => word.length < 200 || !isCode(word)).join(' '))]).filter(isCode)

  // Tcl's code may stand anywhere in the line, as the parser does not know every name it is started by (tclsh8.6 <<< ...).
  const tcl = /tclsh|wish|expect/i.test(command) ? [command, ...invocations(command, TCL).map(args => args.join(' '))].flatMap(tclLines).map(line => `system(${quote(line)})`) : []

  return [...new Set([...(UV_STDIN.test(command) ? [command] : []), ...tcl, ...hereStringsOf(command), ...words(OTHERS), ...words(PHP), ...words(TICKS_RUN).map(word => word.replace(/\x60([^\x60]*)\x60/g, (_, line: string) => `system(${quote(line)})`))])]
}

// Code that starts a program or a shell's line.
const STARTS =
  /\b(?:system2?|passthru|popen\w*|proc_open|shell_exec|exec\w*|spawn\w*|posix_spawn\w*|getoutput|getstatusoutput|check_(?:call|output)|startfile|create_subprocess\w*|subprocess|child_process|open3|execa|pexpect|Deno\.Command|shelljs|zx|do shell script)\b|\bBun\.|\$\x60|\bqx|%x/i
const WORDS = String.raw`(?:\bq[xw]|%[xwW])\s*(?:\([^()]*\)|\{[^{}]*\}|\[[^\][]*\]|<[^<>]*>|/[^/\n]*/|![^!\n]*!|\|[^|\n]*\|)`
// A program and its arguments: 'claude', ['mcp', 'add'], ['claude', 'mcp', r'add'] and ['claude'] + ['mcp', 'add'].
const STRINGS = String.raw`${LITERAL}(?:(?:[\s,[\]]|(?<=\]\s{0,4})\+(?=\s*\[)|\{\s*(?:args|cmd):)*[rRbBuUfF]{0,2}${LITERAL})*`
const RUN = new RegExp(`${WORDS}|${STRINGS}`, 'g')
const PRINTED = /\b(?:print|puts|console\.(?:log|info|warn|error)|log(?:ger|ging)?\.\w+)\s*\(?\s*[fF]?$/
const LOOKED_UP = new RegExp(String.raw`\bwhich\w*(?:\.sync)?\(\s*(${LITERAL})\s*\)`, 'g')
// A shell's lines in a string over more than one, only where it is handed to the call.
const LONG = /\b(?:system|popen|run|call|check_\w+|getoutput|exec\w*|spawn\w*)\s*\(\s*[rRfF]{0,2}("""|'''|\x60)([^]*?)\1/gi
// A string's own escapes ('\x63laude', '\"'), and what a template fills in.
const readString = (text: string) =>
  text
    .replace(/\\x([\da-f]{2})|\\u\{?([\da-f]{4})\}?/gi, (_, two: string | undefined, four: string | undefined) => String.fromCharCode(parseInt(two ?? four ?? '', 16)))
    .replace(/\\(["'\x60\\])/g, '$1')
    .replace(/\\n/g, '\n')
    .replace(/\$\{[^{}]*\}/g, '$_')
// A call by its own name whose program and arguments are all written out. Where code starts programs in no other way, its other strings
// (a text it replaces in a file) are no command lines.
const PLAIN_CALL = new RegExp(
  String.raw`(?:\bos\.|\bsubprocess\.|\bchild_process\.|(?<![\w.$]))(?:system|popen|Popen|run|call|check_call|check_output|getoutput|execSync|execFileSync|spawnSync|execFile|spawn|passthru|shell_exec)\(\s*[\[(]?\s*[rRbBuU]?${STRINGS}\s*[\])]?\s*(?=\)|,\s*(?:\w+\s*=|\{)|$)`,
  'g',
)
const startsOf = (code: string) => {
  const named = code.replace(/\brequire\(\s*["'](?:node:)?child_process["']\s*\)/g, 'child_process').replace(/\bimport\s+\w+(?:\s*,\s*\w+)*\s*(?=[;\n]|$)/g, '')
  const rest = named.replace(PLAIN_CALL, '')

  return STARTS.test(rest) || /\b(?:input|executable|stdin|argv0?)\b/.test(rest) ? code : (named.match(PLAIN_CALL) ?? []).join('\n')
}
const asWord = (word: string) => (/^[\w./:@%+=~*,-]+$/.test(word) ? word : `'${word.replaceAll("'", String.raw`'\''`)}'`)
// Code that may put its arguments in order as it runs: a loop, a comprehension, a function, a sort, an item set or taken by its place or
// its name, and a string filled in.
const BUILDS =
  /\b(?:for|while|def|lambda|function|map|filter|reduce|forEach|reversed?|sort(?:ed)?|zip|insert|unshift|splice|each|times|format)\b|=>|::-1|\]\s*=(?!=)|[\w\])]\[\s*-?(?:\d|["'])|\b[fF][rR]?["']|\$\{|["']\s*%/
const AREA = /^(?:plugins?|mcp|config)$/
const CHANGES = /^(?:install|i|uninstall|remove|rm|add|add-json|add-from-claude-desktop|enable|disable|update|upgrade|set|unset|reset|import|reset-project-choices)$/
const IS_CLAUDE = /^(?:.*[\\/])?claude(?:-code)?(?:@[\w.^~-]+)?(?:\.exe|\.cmd)?$/i
// What a string leaves to be filled in: {x} and {}, %s, and ${x}, which readString leaves as $_.
const BLANK = /\{[^{}]*\}|%s|\$_/g
// Another program's list, handed to the call as it stands: subprocess.run(['git', 'config', 'set', x]).
const OTHER_CALL = new RegExp(
  String.raw`(?:\bsubprocess\.(?:run|call|check_call|check_output|Popen)|\bexecFile(?:Sync)?|\bspawn(?:Sync)?|\bsystem)\(\s*(?:\[\s*)?(["'])(?:git|gh|aws|gcloud|helm|docker|kubectl|pip3?)\1(?:\s*,\s*\[?\s*(?:${LITERAL}|\w+))*\s*\]?`,
  'g',
)
/**
 * claude's calls whose arguments such code builds: each of its areas with a verb that changes it, where both stand near each other among
 * the code's words, in either order. A word is a string of its own, or one of a string that names claude, or nothing yet, and is then filled in:
 * a text the code prints, or another program's message, is none.
 * shortcut: words spelled a letter at a time or read from elsewhere are not known; no reading of the text can tell them.
 */
const NEAR = 10
const builtLines = (code: string): string[] => {
  if (!BUILDS.test(code) || !STARTS.test(code) || !/claude/i.test(code)) return []

  const texts = literals(code.replace(OTHER_CALL, '')).map(readString)
  // 'claude mcp ' + x: what stands first in another string may be the rest of its line.
  const isOpen = texts.some(text => /^\S*claude\S*(?:\s+\S+)?\s+$/i.test(text) && IS_CLAUDE.test(text.trim().split(/\s/)[0] ?? ''))
  const words = texts
    .flatMap(text => {
      const all = text.split(/\s+/).filter(Boolean)

      return (isOpen && (AREA.test(all[0] ?? '') || CHANGES.test(all[0] ?? ''))) || all.length < 2 || (text.search(BLANK) >= 0 && (all[0] ?? '').replace(BLANK, '') === '') || (IS_CLAUDE.test(all[0] ?? '') && (/\s$/.test(text) || text.search(BLANK) >= 0)) ? all : []
    })

  if (!words.some(word => IS_CLAUDE.test(word))) return []

  return words.flatMap((area, at) => (AREA.test(area) ? words.slice(Math.max(0, at - NEAR), at + NEAR + 1).filter(word => CHANGES.test(word)).map(verb => `claude ${area} ${verb} x`) : []))
}
const linesIn = (code: string): string[] => {
  // A regular expression's own exec starts nothing.
  if (!STARTS.test(code.replace(/\/[dgimsuvy]*\.exec\b/g, '/'))) return []

  const lines = builtLines(code)
  const read = startsOf(code.replace(LOOKED_UP, '$1'))

  for (const { 0: run, index } of read.matchAll(RUN)) {
    if (PRINTED.test(read.slice(Math.max(index - 40, 0), index)) && /^\s*(?:[),;}]|$)/.test(read.slice(index + run.length, index + run.length + 20))) continue

    if (/^[q%]/.test(run)) {
      lines.push(run.replace(/^[q%]\w?\s*./, '').slice(0, -1))
      continue
    }

    const words = literals(run).map(readString)

    // The first alone too, where the rest may be the call's own options: execSync('claude mcp add x', 'utf8').
    lines.push(...(words.length > 1 ? [words.map(asWord).join(' ')] : []), ...(words.length === 1 || /\s/.test(words[0] ?? '') ? [words[0] ?? ''] : []))
  }

  return [...lines, ...[...read.matchAll(LONG)].map(match => readString(match[2] ?? ''))]
}
// The programs whose call config-guard reads by name, and the shells that may start one: any other string is no line it has a rule for.
const WATCHED =
  /claude|(?<![\w-])(?:codex|copilot|gemini|cursor-agent|grok|git|gh|aws|reg|regedit|regedt32|regini|schtasks|at|batch|crontab|systemd-run|sc|wmic|systemctl|launchctl|update-rc\.d|chkconfig|rc-update|rc-service|mofcomp|mpcmdrun|mdatp|netsh|ufw|ip6?tables[\w-]*|nft|wevtutil|auditpol|auditctl|fsutil|setenforce|spctl|csrutil|defaults|plutil|plistbuddy|profiles|journalctl|sysmon\w*|fltmc|p?kill|killall|taskkill|net1?|service|svcadm|setx|(?:ba|z|da|k)?sh|pwsh|powershell|cmd|python[\d.]*|node|perl|ruby|php)(?![\w-])|\b(?:add|set|new|remove|register|enable|disable|clear|limit|stop|suspend|copy|move|rename|start|invoke)-[a-z]{2,}/i
const MOST_LINES = 100
/** The command lines inline code runs, those of code in such a line too. `texts`: decoded texts, which may be code themselves. */
export const inlineLines = (command: string, texts: readonly string[]): string[] => {
  const found = new Set<string>()
  let codes = [...codesOf(command), ...texts, ...texts.filter(text => unreadable(text) === undefined).flatMap(codesOf)]

  for (let level = 0; level < 4 && codes.length > 0; level++) {
    const lines = [...new Set([...codes, ...codes.map(code => joinedText(code, true)), ...codes.map(code => listedText(joinedText(code, true)))].flatMap(linesIn))].filter(line => !found.has(line) && WATCHED.test(line.replace(/["'\\^]/g, '')))

    for (const line of lines) found.add(line)
    codes = lines.filter(line => unreadable(line) === undefined).flatMap(codesOf)
  }

  const all = [...found]

  // shortcut: past 100 lines the rest are read as one text, where a heredoc in one could hide the next; deny such a line if that is seen.
  return all.length > MOST_LINES ? [...all.slice(0, MOST_LINES), all.slice(MOST_LINES).join('\n')] : all
}
