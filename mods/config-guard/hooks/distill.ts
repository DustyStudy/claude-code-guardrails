// A Bash line cut to what in it may change something. Where the strict reader (plain.ts) knows every word of a line, each call it
// proves only to read, print or run a project's script goes, with its words: a grep's pattern, an echo's text and a sed script name
// no path to change, though the guard reads the words of a line without asking whose they are. What is left is judged as any line is.
// A line it cannot cut for certain is undefined, and judged whole.

import { type Call, plainCalls, readsOnly, type Word } from './plain'

// Programs a line may hold beside readers. No builtin of bash or zsh: one (alias, hash, set, trap, eval, source, unset) could change
// what the calls behind it are. FILERS start no file of the project's that the line does not name.
const FILERS = String.raw`git|gh|curl|wget|mkdir|rmdir|rm|cp|mv|touch|ln|chmod|tar|unzip|zip|gzip|gunzip|tee|sed|find|sort|uniq|awk|date|file|cmp|cygpath|kill|pkill|tasklist|taskkill`
const FILER = new RegExp(`^(?:${FILERS})$`)
const KEPT = new RegExp(
  String.raw`^(?:${FILERS}|python(?:3(?:\.\d+)?)?|node|npm|npx|pnpm|yarn|bun|uv|uvx|pip3?|ruff|mypy|pytest|black|make|cargo|go|terraform|tofu|docker|podman|aws|xargs|bash|sh|timeout|nice|nohup|ffmpeg|ffprobe|actionlint|shellcheck|zizmor|claude|codex|patch|rsync)$`,
)
// Of the FILERS, those that may start a program or read settings from a file that their words do not name: find -exec, awk's system(),
// tar -I, zip -TT, sort --compress-program, .curlrc. Git and gh by the verbs that start none, and no option that names a program.
const STARTERS = /^(?:awk|curl|wget|sort|tar|zip|find)$/
const GIT_STARTS_NONE = /^(?:-C \S+ )?(?:add|am|apply|archive|branch|checkout|cherry-pick|clean|clone|commit|diff|fetch|init|log|merge(?:-file)?|mv|pull|push|remote|reset|restore|revert|rm|show|stash|status|switch|tag|worktree)(?= |$)/
const GIT_NAMES_PROGRAM = /^(?:-[cxu]|--(?:ex|up|rec|conf|temp|textc).*)$/
const GH_STARTS_NONE = /^(?:(?:-R|--repo) \S+ )?(?:api|auth|issue|label|pr|release|repo|run|search|workflow)(?= |$)/
const mayStart = (name: string, texts: readonly string[], lines: readonly string[]) =>
  !FILER.test(name) ||
  STARTERS.test(name) ||
  (name === 'git' && (lines.some(line => !GIT_STARTS_NONE.test(line)) || texts.some(text => GIT_NAMES_PROGRAM.test(text)))) ||
  (name === 'gh' && lines.some(line => !GH_STARTS_NONE.test(line)))
// Each word of these is a path whole, or none: no two of them make one together, as curl's --output-dir and -o do.
const WHOLE_PATHS = /^(?:git|cp|mv|mkdir|rmdir|touch|rm|ln|chmod)$/
export const RUNS_FILE = /^(?:python(?:3(?:\.\d+)?)?|node|bash|sh|timeout)$/
// Readers that print what a file or a program holds, not a text of their own words.
const PASSES_ON = /^(?:grep|egrep|fgrep|cat|head|tail|cut|wc|ls|sort|uniq|diff|cmp|nl|tac|du|md5sum|sha256sum|python(?:3(?:\.\d+)?)?|node)$/
const MOST_CALLS = 200
const MOST_SHAPES = 32

const SIMPLE = /^[\w./~:@%+,-][\w./~:@%+=,-]*$/
const WILD = /^[\w./~:@%+=,*?[\]{}-]+$/
const quoted = (text: string) => (text.includes("'") ? `"${text.replace(/["$`\\]/g, '\\$&')}"` : `'${text}'`)
// A word as a shell reads it back, or undefined for one that cannot be written with its wildcards.
const written = (text: string, isGlob: boolean) => (isGlob ? (WILD.test(text) ? text : undefined) : SIMPLE.test(text) ? text : quoted(text))

// Every way a call's words can come out, each word written back; one not known is `hole`, or refuses the call where there is none.
const shapes = (words: readonly Word[], hole?: string): string[] | undefined => {
  let all: string[] = ['']

  for (const { values, isGlob, isLoose, isDigits } of words) {
    // A number that is nothing, in no quotes, is no word: git -C $n x pull takes x for the folder.
    const texts = values !== undefined && (!isLoose || isDigits) ? values.map(value => (value === '' && isLoose ? '' : written(value, isGlob))) : [isLoose || hole === undefined ? hole : `"${hole}"`]

    if (texts.includes(undefined) || all.length * texts.length > MOST_SHAPES) return undefined
    all = all.flatMap(one => texts.map(text => (text === '' ? one : `${one} ${text}`)))
  }

  return all
}

// A copy only reads what it copies: of a file in a .claude folder its name is left, which counts where it lands. Not where an option may
// link it (cp -l) or name the place it goes to, nor where the last word may be none ({,} or an unset number: the one before it is the
// target then) or a wildcard may stand for an option ({-t,x}).
export const COPIES = /^-[rRapfnvuT]+$/
const MAY_BE_OPTION = /^[*?[]|\{/
const sourcesOf = ({ name, words }: Call): readonly Word[] => {
  const options = words.filter(({ values }) => values?.some(value => value.startsWith('-')) !== false)
  const isOption = new Set(options)
  const named = words.filter(word => !isOption.has(word))

  const isOpen = named.at(-1)?.isGlob || named.at(-1)?.isLoose || named.some(({ values, isGlob }) => isGlob && values?.some(value => MAY_BE_OPTION.test(value)))

  return name !== 'cp' || named.length < 2 || isOpen || !options.every(({ values }) => values?.every(value => COPIES.test(value))) ? [] : named.slice(0, -1)
}
const withoutSources = (call: Call): readonly Word[] => {
  const sources = new Set(sourcesOf(call))

  return call.words.map(word => (sources.has(word) ? { ...word, values: word.values?.map(value => value.replace(/^(?:.*[\\/])?\.claude[\\/](?:.*[\\/])?(?=[^\\/]+[\\/]?$)(?!\.\.)/, 'x/')) } : word))
}

// Names at the end of a script's words: node probe.mjs guards PowerShell. With no word behind them they are no command line either.
const LABEL = /^(?:PowerShell|Bash|claude-code)$/
// Not below a home folder, but for its Temp, nor where PowerShell is installed: there it is the folder that holds the profiles. Nor
// where npm installs: claude-code is the program's folder there.
const HOLDS_PROFILES = /^[a-z]:[\\/]*$|~|\.\.|(?:^|[\\/])(?:root|node_modules|@anthropic-ai|program files[^\\/]*|windows|system32|etc|opt|usr|(?:users|home)(?![\\/][^\\/]+[\\/]appdata[\\/]local[\\/]temp[\\/]))(?:[\\/]|$)/i
const withoutLabels = (call: Cut): Cut => {
  // Another word may be that folder: node rm.mjs ~/Documents PowerShell. A ../a.txt alone names none.
  if (call.words.slice(1).some(({ values }) => values?.some(value => /documents|\.config/i.test(value) || HOLDS_PROFILES.test(value.replaceAll('..', ''))))) return call

  const script = call.words[call.name === 'node' && call.words[0]?.values?.join('\n') === '--no-warnings' ? 1 : 0]
  const last = call.words.findLastIndex(({ values, isGlob, isLoose }) => isGlob || isLoose || values?.every(value => LABEL.test(value)) !== true)

  return /^(?:python3?|node)$/.test(call.name) && script?.values?.every(value => /^[^-].*\.(?:py|[cm]?js)$/.test(value)) === true ? { ...call, words: call.words.map((word, i) => (i > last ? { ...word, values: ['x'] } : word)) } : call
}

const baseOf = (path: string) => path.replace(/[\\/]+$/, '').replace(/^.*[\\/]/, '').toLowerCase()
// Where a call that is fed may get it from more than the one call before it, and a loop or branch whose calls are all fed.
const MANY_FEED = /\$\(|<\(|(?<!\w)(?:done|fi)(?!\w)/
const FED_BLOCK = /\|[\s\\&]*(?:while|until|for|if)(?!\w)/
// The line's signs as a shell reads them: a quoted text or an escaped sign is "", a comment nothing. A "$( )" starts calls of its own, so
// from there on the line stays as written.
const SPOKEN = /(^|[\s;&|()<>](?:\\\n)*)#[^\n]*|'[^']*'|"(?:[^"\\$]|\\[\s\S]|\$(?!\())*"|\\[\s\S]|("[\s\S]*)/g
const signsOf = (line: string) => line.replace(SPOKEN, (all: string, before?: string, open?: string) => before ?? open ?? (all === '\\\n' ? ' ' : '""'))
// A list sent to the background (cd x && ls & ...): what its cd changes stays there, and it runs beside what stands behind it.
const hasBackground = (line: string) => /(?<![&>|])&(?![&>])/.test(signsOf(line))
// The line starts with this cd and goes on where it is, but for one in the background or in a pipe. The blanks before a separator hold no
// line end: read as either, a run of empty lines took hours.
const STARTS_IN = /^\s*(?:\w+=(?:[\w./:@,+-]+|"[\w./:@,+ -]*")[ \t]*(?:;|&&|\n)\s*)*cd[ \t]+(?:"[^"`\\]+"|'[^']+'|[^\s;&|<>()'"`\\]+)[ \t]*(?:&&|\|\||;|\n)/

// A heredoc whose body no shell fills in, taken out of the line: `< ccgdocN` stands for it, and `"$(cat <<'E' ... E )"` is the word
// "ccgtextN", its quotes kept: in single quotes they are part of the word. isHeld then shows whether a shell reads a heredoc there.
type Doc = { tag: string; body: string }
// A line that holds one of these words itself is not cut.
const OWN_MARK = /ccg(?:doc|text|temp)/
const DOC = /<<(-?)[ \t]*(?:(['"])(\w+)\2|(\w+))(?=[\s;&|)<>])/
const TEXT_WORD = /(?<=(?:^|\s)(?:-*\w[\w-]*=)?)"\$\(cat[ \t]*$/
const withoutDocs = (line: string): { line: string; docs: Doc[] } | undefined => {
  const docs: Doc[] = []
  let done = ''
  let rest = line

  for (let match = DOC.exec(rest); match !== null; match = DOC.exec(rest)) {
    const [operator, dash, , quotedTag, bareTag] = match
    const tag = quotedTag ?? bareTag ?? ''
    const end = rest.indexOf('\n', match.index)
    const after = rest.slice(match.index + operator.length, end)
    const from = end + 1
    // A line that only starts with the tag ends it for some shells (E) inside a $( )).
    const close = new RegExp(`^${dash ? '\\t*' : ''}${tag}$`, 'm').exec(rest.slice(from))
    const body = close === null ? '' : rest.slice(from, from + close.index)

    if (
      docs.length > 20 ||
      end < 0 ||
      close === null ||
      new RegExp(`^[^\\S\\n]*${tag}`, 'm').test(body) ||
      (bareTag !== undefined && /[$`\\]/.test(body)) ||
      // The body starts on the next line only where no quote or \ takes the line further, and it is the line's one heredoc.
      /["'`\\]|<</.test(after.replace(/'[^'\n]*'|"[^"$`\\\n]*"/g, ''))
    ) return undefined

    const before = rest.slice(0, match.index)
    const behind = rest.slice(from + close.index + close[0].length)
    const closing = /^\n[ \t]*\)"/.exec(behind)?.[0]

    if (TEXT_WORD.test(before) && after.trim() === '' && closing !== undefined) {
      done += `${before.replace(TEXT_WORD, '')}"ccgtext${docs.length}"`
      rest = behind.slice(closing.length)
    } else {
      done += `${before}< ccgdoc${docs.length}`
      rest = after + behind
    }
    docs.push({ tag, body })
  }

  return { line: done + rest, docs }
}
const isDoc = (word: Word) => word.values?.length === 1 && /^ccgdoc\d+$/.test(word.values[0]!)
// Each heredoc is one call's input, or a word (-m, --body=) of some call and nowhere less than the whole of it. In a comment or between
// two quotes it is neither: what was taken for its body are commands. That of a loop or an if feeds every call in it.
const isHeld = (calls: readonly Call[], line: string, docs: readonly Doc[]) => {
  const textsOf = (all: readonly Call[]) => all.flatMap(({ words, writes, reads }) => [...words, ...writes, ...reads]).flatMap(({ values = [] }) => values)
  const texts = textsOf(calls)

  // cc""gdoc0 is no mark of ours: with ours renamed, none is left. The heredoc it stands for may be in a comment, its body commands.
  if (docs.length > 0 && textsOf(plainCalls(line.replace(/ccg(?=(?:doc|text)\d)/g, 'ccgx')) ?? calls).some(text => /ccg(?:doc|text)\d/.test(text))) return false

  return docs.every((_, i) => {
    if (line.includes(`< ccgdoc${i}`)) return calls.filter(({ name, reads }) => name !== ':' && reads.some(word => word.values?.join() === `ccgdoc${i}`)).length === 1

    const holding = texts.filter(text => new RegExp(`ccgtext${i}(?!\\d)`).test(text))

    return holding.length > 0 && holding.every(text => text.replace(/^--?[\w-]+=/, '') === `ccgtext${i}`)
  })
}
// $TEMP filled in, but on a line where it may be no more than the text: '$TEMP' and \$TEMP are a folder of that name. A mark in its place
// shows how a shell reads each: \"x\" is "x" but in single quotes.
const TEMP_NAME = /\$(?:TE?MP(?!\w)|\{TE?MP\})/g
export const withTemp = (line: string, temp: string) => {
  const cut = OWN_MARK.test(line) ? undefined : withoutDocs(line.replace(TEMP_NAME, 'ccgtemp'))
  const textsWith = (mark: string) => {
    const calls = plainCalls(cut!.line.replaceAll('ccgtemp', mark))

    return calls === undefined || !isHeld(calls, cut!.line, cut!.docs)
      ? undefined
      : calls
          .flatMap(({ words, reads, writes }) => [...words, ...reads, ...writes])
          .flatMap(({ values = ['\0'] }) => values)
          .join('\n')
  }
  const marked = cut === undefined || cut.docs.some(({ body }) => body.includes('ccgtemp')) ? undefined : textsWith('\\"ccgtemp\\"')
  const isFilled = marked !== undefined && marked.replaceAll('"ccgtemp"', temp) === textsWith(temp)

  return isFilled ? line.replace(TEMP_NAME, () => temp) : line
}
// $PWD, where a script is told it, is the folder the line stands in there. On a line with a .., and in a .claude folder, the full reader judges it.
const TOLD_PWD = /(?<=(?:^|[;&|\n])[ \t]*(?:node|python3?)[ \t](?:[^;&|\n]*[ \t])?["']?)\$(?:PWD|\{PWD\})(?=\/\.?\w|["']?(?:[\s;&|]|$))/g
const withPwd = (line: string, session: string) => {
  const read = line.replace(TOLD_PWD, '.')

  return /PWD|\.\./.test(read) || /\.claude/i.test(read + session) ? line : read
}
// A call with a text of its own taken out: a program behind it may still run what it saved, so the line keeps the text for that one.
type Cut = Call & { dropped?: string[] }
// What git and gh take as prose: a message, a title, a body. Not gh repo clone, whose options have other values.
const PROSE = { git: /^(?:-[a-zA-Z]*m|--message)$/, gh: /^--(?:body|title|notes|message|comment|subject)$/ }
const GH_WRITES_PROSE = /^(?:(?:-R|--repo) \S+ )?(?:issue|label|pr|release) (?:close|comment|create|edit|merge|reopen|review)(?= |$)/
const GLUED = /^--(?:body|title|notes|message|comment|subject)=/
const withoutProse = (call: Call): Cut => {
  const verb = call.words[call.words[0]?.values?.[0] === '-C' ? 2 : 0]?.values
  const flag = call.name === 'gh' ? (GH_WRITES_PROSE.test(call.words.slice(0, 4).map(({ values }) => values?.join('\n')).join(' ')) ? PROSE.gh : undefined) : call.name === 'git' && /^(?:commit|tag|merge)$/.test(verb?.join() ?? '') ? PROSE.git : undefined

  if (flag === undefined) return call

  const words = call.words.map((word, i, all) => (word.values !== undefined && !word.isGlob && !word.isLoose && all[i - 1]?.values?.length === 1 && flag.test(all[i - 1]!.values![0]!) ? { ...word, values: ['x'] } : !word.isGlob && !word.isLoose && word.values?.length === 1 && GLUED.test(word.values[0]!) ? { ...word, values: ['--x'] } : word))

  return { ...call, words, dropped: call.words.flatMap((word, i) => (word === words[i] ? [] : word.values!)) }
}

// The code or a test of a mod, by the folders it lies in. Whether it is one that a session loads is asked where its path is judged.
const MOD_CODE = /(?:^|[\\/])mods[\\/][\w-]+[\\/]hooks[\\/][\w-][\w.-]*\.[jt]sx?$/
const IN_GIT = /\.git|husky/i
const HOOKED = /\.git|hooks|lefthook|husky|overcommit|lint-?staged|(?:pre|post)-(?:push|commit|merge|rebase|checkout|rewrite|applypatch)|(?:commit|applypatch)-msg/i
// Where git keeps the message it was told, for any program to read: .git/COMMIT_EDITMSG, .git/logs/HEAD.
const KEEPS_TOLD = /\.(?:git(?![\w-])|\w*[*?[{])|EDITMSG|MERGE_MSG|git~\d|[,}]git[\\/]|(?:^|[\\/])logs[\\/]HEAD/i
// Git or gh behind another program: timeout 5 git log, python -c "... git log ...".
const NAMES_GIT = /(?<![\w.-])g(?:it|h)(?![\w-])/
// The words of a timeout, nice or nohup that starts git as it stands.
const WRAPS_GIT = /^(?:[\d.]+[smhd]? )?(g(?:it|h)) /
// A command that changes something, anywhere in a text.
const ACTS = /(?<![\w.-])(?:(?:rm|rmdir|cp|mv|ln|tee|sed|dd|rsync|curl|wget|(?<!=)tar|unzip|chmod)\s+[-\w~./"'$]|(?:bash|sh|python3?|node)\s+(?:-\w|\S*[./])|git\s+(?:-C\s+\S+\s+)?(?:pull|checkout|switch|reset|merge|rebase|restore|clean|apply|am|stash|rm|mv|config|worktree|clone)(?![\w-]))|>\s*["']?[\w~./$]/
// Code on the line itself that starts a program by a name it may put together.
const STARTS_CODE = /subprocess|child_process|popen|\bos\.(?:system|exec|spawn)/i
const runsGit = ({ name, words }: Call) =>
  /^g(?:it|h)$/.test(name) || (KEPT.test(name) && (!FILER.test(name) || STARTERS.test(name)) && words.some(({ values }) => values?.some(value => NAMES_GIT.test(value))))
// What a shell may read as more than one plain word: {a,b} is two.
const SIGNS = /[\s$`;&|<>{]/
// The short options of a grep, but for what may be another's value: a count or names alone, and a number before each line.
const flagsOf = (texts: readonly string[]) => texts.slice(0, texts.includes('--') ? texts.indexOf('--') : undefined).filter((text, i, all) => /^-\w/.test(text) && !/^-\w*[efmABCdD]$|^--/.test(all[i - 1] ?? '')).join(' ')
const QUIET_GREP = /(?:^| )-(?:(?![efmABCdD])\w)*[clLq]/
const NUMBERED_GREP = /(?:^| )-(?:(?![efmABCdD])\w)*n/
// Behind one of these each line still starts with its number.
const KEEPS_NUMBER = /^(?:cat|head|wc|uniq|tail(?!.* -(?:\w*c|-b)))(?= |$)/
// What goes through all files below a folder finds it there unnamed.
const SEARCHES = /^(?:find |[ef]?grep (?:.* )?(?:-\w*[rR]|--(?:rec|der|dir)))/
// Neither runs nor copies a file it is given.
const LEAVES_AS_IS = /^(?:git (?:add|commit|push|rm|diff)$|(?:rm|mkdir|touch) )/
// Git's own settings: what they name (core.fsmonitor, diff.external, a filter) even git status starts. A wildcard may spell .git.
// A bare repository (.bare/config), or a session in one, has them under no other name.
const GITS_OWN = /\.git(?:[\\/]|$|config|attributes|modules)|(?<!\w)git~\d|(?:^|[\\/{,}])\.\w*[*?[{,}]|(?:^|[\\/])(?:config(?:\.worktree)?|attributes)$/i
// Of the FILERS, those that print or save a text of their own words or of what feeds them.
const PRINTS = /^(?:awk|sed|find|sort|uniq|tee)$/
const PLAIN_EDIT = 's/a/b/'
// What an edit looks for is not what it writes, unless it puts the text it found back (& or \1).
const SOUGHT = /^(\s*\d*s([/|#,:@!~]))(?:\\[\s\S]|(?!\2)[^\\])*(?=\2)/
// The text it puts back was in the file: of the pattern only the wildcards go.
const writtenBy = (script: string) => script.replace(SOUGHT, (all: string, start: string) => (/&|\\\d/.test(script) ? all.replace(/[*?[]/g, '_') : start))
// sed -i 's|/x/.*|y|' file: where the strict reader knows the scripts only edit text, what is left of it is the files.
const withoutScripts = (call: Cut): Cut => {
  const at = call.words.findIndex(({ values }) => values?.join('\n') === '-i')
  const rest = call.words.filter((_, i) => i !== at)

  if (call.name !== 'sed' || at < 0 || shapes(rest)?.every(one => readsOnly(`sed${one}`) !== undefined) !== true) return call

  const isScript = (i: number) => rest[i - 1]?.values?.join('\n') === '-e'
  const hasOption = rest.some(({ values }) => values?.join('\n') === '-e')
  const first = rest.findIndex(({ values }) => values?.every(value => value.startsWith('-')) !== true)

  const isDropped = (i: number) => (hasOption ? isScript(i) : i === first)

  return {
    ...call,
    words: [call.words[at]!, ...rest.map((word, i) => (isDropped(i) ? { ...word, values: [PLAIN_EDIT], isGlob: false, isLoose: false } : word))],
    dropped: rest.flatMap((word, i) => (isDropped(i) ? word.values!.map(writtenBy) : [])),
  }
}

// What a grep or a sed looks for names no file: its wildcards and a PowerShell in it are text. The full reader takes each word of a line
// for a path, so in such a pattern these go, and all else in it stays. Only where a shell surely hands the pattern to that program: a line
// this cannot follow (a $( ) in quotes, a backtick, a case) or that may give grep another meaning is left as it is.
const PIECE =
  /((?<=[ \t])\\\n|\\\n(?=[ \t])|[ \t]+)|(<<-?)(?!<)[ \t]*(?:(['"])(\w+)\3|(\w+))(?=[\s;&|)<>])|(&>>?|<<<|\d*(?:<>|<&|>&|>\||>>|<(?!<)|>)(?!\())|(&&|\|\||\|&?|;(?!;)|[&\n()])|((?:[^\s;&|()<>'"\\`$]|\\[^\n]|'[^']*'|"(?:[^"\\$`]|\\[^]|\$(?![({[])|\$\{[\w#%*@:/.,+=?!^~-]*\})*"|\$(?!['"({[])|\$\{[\w#%*@:/.,+=?!^~-]*\})+|\$(?=\((?!\()))/y
const MAY_RENAME = /^(?:alias|autoload|builtin|case|command|coproc|declare|emulate|enable|eval|exec|function|hash|local|nocorrect|noglob|select|set|setopt|shopt|source|trap|typeset|zmodload|\.|\[\[)$/
// A program written out: {alias,grep=eval} and aliases[grep]=eval are none, nor the -p of a time -p.
const PLAIN_PROGRAM = /^(?:(?!-)[\w./:@%+,~-]+|\[|\})$/
// The line itself as a text that may be read back: a job's command, the history, the shell's own arguments, the last word ($_).
const OWN_LINE = /(?<!\w)_(?!\w)|\$\{!|@[a-z]\}|(?:BA|Z)SH_|\/proc\/|cmdline|(?<![\w./-])(?:fc|history|jobs|jobtexts|pgrep|ps|pstree|wmic)(?![\w./-])/i
// Builtins that set a name (PATH, or that of a program): only with names and options written out.
const SETS = /^(?:export|getopts|mapfile|read|readarray|readonly|unset)$/
const PLAIN_NAME = /^(?:''|-r?[a-z]|\w+(?:=[^]*)?)$/
const PLAIN_FORMAT = /^(?:["'][^-$"']|[\w%])/
const LEADS = /^(?:!|do|elif|else|if|then|time|until|while|\{)$/
const OPENS_BLOCK = /^(?:for|if|until|while|\{)$/
const ENDS_BLOCK = /^(?:done|fi|\})$/
const NAMES_PATH = /^(?:-[a-zA-Z]*?)?(?:PATH|path|BASH_ENV|ENV|IFS)(?:\+?=|$)/
const RUNNER_PATH = /^(["']?)[\w./:-]*(?<![\w.-])(?:python[\d.]*|node)(?:\.exe)?\1$/
const WHOLLY_QUOTED = /^(?:'[^']*'|"(?:[^"\\$]|\\[^"\\$`\n]|\$(?=["|)\\/ ]))*")$/
const SED_EDIT = /(^\s*|;\s*)s\/((?:[^\\/\n]|\\[^\n])+)\/((?:[^\\/\n]|\\[^\n])*)\/(?=[gpIi\d]*\s*(?:;|$))/g
// A script of such edits alone. Behind any other, what looks like one may be what it writes: s|^x|;s/rm .m*/y/;|.
const SED_EDITS = /^(?:\s*s(?:\/(?:[^\\/\n]|\\[^\n])*){2}\/[gpIi\d]*\s*(?:;|$))+$/
type Piece = { from: number; to: number; text: string }
type Said = { words: Piece[]; isInBlock: boolean; isSaved: boolean; next?: Said }
const saidOn = (line: string): Said[] | undefined => {
  const all: Said[] = []
  const tags: { tag: string; isDashed: boolean }[] = []
  const names = new Map<string, string>()
  // The calls whose $( ) is still open, undefined for a plain bracket.
  const open: (Said | undefined)[] = []
  let one: Said = { words: [], isInBlock: false, isSaved: false }
  let blocks = 0
  // The names this statement sets: for good where it is a statement of its own. Behind one, or a redirection, a { or done is no sign.
  let given: [string, string][] = []
  let isBegun = false
  let isOwn = true
  let into: 'read' | 'write' | undefined
  // Where the last word or $( ) ended: what stands right behind it is more of the same word.
  let end = -1

  for (let at = 0; at < line.length; ) {
    if (line[at] === '#' && end !== at) {
      while (at < line.length && line[at] !== '\n') at++
      continue
    }
    PIECE.lastIndex = at
    const [text, blank, heredoc, , quotedTag, bareTag, redirect, sign] = PIECE.exec(line) ?? []

    if (text === undefined) return undefined

    const from = at

    at += text.length
    if (blank !== undefined) continue
    if (heredoc !== undefined) tags.push({ tag: quotedTag ?? bareTag ?? '', isDashed: heredoc === '<<-' })
    else if (redirect !== undefined) {
      if (into !== undefined) return undefined
      into = redirect.includes('>') ? 'write' : 'read'
      isBegun = true
    } else if (sign === '(') {
      const isValue = line[from - 1] === '$'

      // f() { ...; } names a function: grep may be one. In a=(...) and ((...)) stand no calls.
      if (into !== undefined || (!isValue && (one.words.length > 0 || end === from || line[at] === '('))) return undefined
      open.push(isValue ? one : undefined)
      one = { words: [], isInBlock: true, isSaved: false }
      given = []
      isBegun = isOwn = false
    } else if (sign === ')') {
      if (into !== undefined || open.length === 0) return undefined
      all.push(one)
      const outer = open.pop()

      if (outer !== undefined) end = at
      one = outer ?? { words: [], isInBlock: blocks > 0 || open.length > 0, isSaved: false }
      given = []
      isBegun = true
      isOwn = false
    } else if (sign !== undefined) {
      if (into !== undefined) return undefined
      const isEnd = sign === ';' || sign === '\n'

      if (isOwn && isEnd && one.words.length === 0 && !one.isInBlock) for (const [name, value] of given) names.set(name, value)
      given = []
      isBegun = false
      isOwn = isEnd
      const next: Said = { words: [], isInBlock: blocks > 0 || open.length > 0, isSaved: false }

      if (sign === '|' || sign === '|&') one.next = next
      all.push(one)
      one = next
      if (sign === '\n') {
        for (const { tag, isDashed } of tags.splice(0)) {
          const close = new RegExp(`^${isDashed ? '\\t*' : ''}${tag}(?:\\n|$)`, 'm').exec(line.slice(at))

          if (close === null) return undefined
          at += close.index + close[0].length
        }
      }
    } else {
      const isMore = end === from

      end = at
      if (isMore) continue
      if (into !== undefined) {
        one.isSaved ||= into === 'write' && !/^(?:&?\d|-|\/dev\/null)$/.test(text)
        into = undefined
        continue
      }
      if (NAMES_PATH.test(text)) return undefined
      if (one.words.length === 0) {
        const [, name = '', value = ''] = /^(\w+)=([^]*)$/.exec(text) ?? []

        if (name !== '') {
          given.push([name, value])
          isBegun = true
          continue
        }
        if (isBegun && (LEADS.test(text) || OPENS_BLOCK.test(text) || ENDS_BLOCK.test(text))) return undefined
        blocks += OPENS_BLOCK.test(text) ? 1 : ENDS_BLOCK.test(text) ? -1 : 0
        if (LEADS.test(text)) {
          one.isInBlock ||= blocks > 0
          continue
        }

        const [, its = ''] = /^\$\{?(\w+)\}?$/.exec(text.replace(/^"(.*)"$/, '$1')) ?? []
        const isRunner = its !== '' && RUNNER_PATH.test(names.get(its) ?? '') && line.match(new RegExp(`(?<![\\w$\{])${its}(?!\\w)`, 'g'))?.length === 1

        if (MAY_RENAME.test(text) || !(PLAIN_PROGRAM.test(text) || isRunner)) return undefined
      } else if (one.words[0]!.text === 'printf' ? /^-\w*v/.test(text) || (one.words.length === 1 && !PLAIN_FORMAT.test(text)) : SETS.test(one.words[0]!.text) && !PLAIN_NAME.test(text)) return undefined
      one.words.push({ from, to: at, text })
    }
  }
  all.push(one)

  return into === undefined && tags.length === 0 && open.length === 0 && blocks === 0 ? all : undefined
}
// Its first word that is no option, or what stands behind each -e. None where another option may take a file, or a name to print, or the
// pattern itself.
const patternsOf = ([program, ...words]: readonly Piece[]): readonly Piece[] => {
  const options = words.filter(({ text }) => text.startsWith('-'))
  const isPlain = program!.text === 'sed' ? /^-[nErsiu]*e?$/ : /^-(?:(?:(?![ef])[a-zA-Z\d])*e?|-(?:(?:include|exclude|exclude-dir|colou?r)=\S*|count|line-number|only-matching|quiet|ignore-case))$/

  if (words.some(({ text }) => /^['"]-/.test(text)) || !options.every(({ text }) => isPlain.test(text))) return []

  const isBehindE = options.some(({ text }) => /^-(?!-)\w*e$/.test(text))
  const first = words.findIndex(({ text }) => !text.startsWith('-'))

  return words.filter(({ text }, i) => WHOLLY_QUOTED.test(text) && (isBehindE ? /^-(?!-)\w*e$/.test(words[i - 1]?.text ?? '') : i === first))
}
// What it prints goes to the screen: no file keeps it, nor a name (zsh runs the last read of a pipe itself), and only readers get it on the way.
const isShownOnly = ({ next, isInBlock, isSaved }: Said): boolean =>
  !isInBlock && !isSaved && (next === undefined || (!SETS.test(next.words[0]?.text ?? '') && readsOnly(next.words.map(({ text }) => text).join(' ')) !== undefined && isShownOnly(next)))
const withPlainSought = (script: string) => {
  // With a / between them, a wildcard that starts a part would read as a path.
  const mark = script.includes(',') ? '/' : ','

  return !SED_EDITS.test(script) || readsOnly(`sed ${quoted(script.replace(/ {2,}/g, ' '))}`) === undefined ? script : script.replace(SED_EDIT, (_, lead: string, sought: string, put: string) => `${lead}s${mark}${sought.replace(/[*?[]/g, '_')}${mark}${put}${mark}`)
}
/** A Bash line, its patterns with no wildcard and no PowerShell left in them. */
export const withPlainPatterns = (line: string) => {
  const said = line.length <= 20_000 && !/[\r\u2028\u2029]/.test(line) && /(?<![\w./-])(?:[ef]?grep|sed)[ \t]/.test(line) && /[*?[]|powershell/i.test(line) && !OWN_LINE.test(line) ? (saidOn(line) ?? []) : []
  const patterns = said
    .filter(one => /^(?:[ef]?grep|sed)$/.test(one.words[0]?.text ?? '') && (one.words[0]!.text === 'sed' && one.words.some(({ text }) => /^-\w*i/.test(text)) ? one.next === undefined : isShownOnly(one)))
    .flatMap(({ words }) => patternsOf(words).map(word => ({ ...word, isSed: words[0]!.text === 'sed' })))
    .sort((one, two) => two.from - one.from)

  return patterns.reduce((read, { from, to, text, isSed }) => {
    const inside = text.slice(1, -1)

    return read.slice(0, from) + text[0]! + (isSed ? withPlainSought(inside) : inside.replace(/[*?[]/g, '_').replace(/powershell/gi, 'x')) + text[0]! + read.slice(to)
  }, line)
}

// A list or pipe that goes on over the end of its line, which the strict reader takes for a new one.
const GOES_ON = /(?:\|&?|&&)(?:[ \t]|\\\n)*(?:#[^\n]*)?\n/
// A folder really named ~ ('~/../x', \~): the words are written back without their quotes, and would name home.
const QUOTED_TILDE = /(?<![\w./~-])(?:(["'])~(?=[\\/"'])|\\~(?=[\\/\s]|$)|~(?=["'\\]))/g
const hasNamedTilde = (line: string) => line.includes('..') && line.search(QUOTED_TILDE) >= 0
/** The line with each such folder written ./~, where it goes up from one. */
export const withNamedTilde = (line: string) => (hasNamedTilde(line) ? line.replace(QUOTED_TILDE, (_, quote = '') => `${quote}./~`) : line)
// C:\x in no quotes, which a shell reads without its \: whoever wrote it meant the path.
const WINDOWS_PATH = /(?<!\w)[A-Za-z]:\\\w|~\d\\\w/
// Calls joined by && alone, no cd among them in a pipe: each runs only where every cd before it went where it says. In a pipe each
// program stands as itself: "cd" and $x may be cd too.
const isAllAnd = (line: string) => {
  const bare = signsOf(line).trim().replace(/\d?>&\d|&>/g, '>').replaceAll('&&', '\0')

  return (
    !/[;\n&()!{}]|\|\||\|\s*cd(?!\w)|(?<!\w)cd(?!\w)[^\0]*\|/.test(bare) &&
    bare.split('\0').every(one => !one.includes('|') || one.split('|').every(part => /^\s*(?!time\b)[a-z][\w.-]*(?:\s|$)/.test(part)))
  )
}
// Before the last cd, only what makes a folder of its own, no link to another.
const MAKES_NO_LINK = /^(?:cd|mkdir|git|gh|echo|ls|pwd|test|cat|head|tail|grep|wc|rm|export|curl)$/
// Git that leaves the files of the work tree alone.
const KEEPS_TREE = /^(?:-C \S+ )?(?:add|branch|commit|fetch|init|push|remote|tag)(?= |$)/

// The url and folder of a `git clone url [folder]`: undefined where an option may be another than these. Read in order, as git does: the
// -b of clone -o -b url is a remote's name.
const CLONE_PLAIN = /^(-q|-v|-n|-l|-s|--quiet|--verbose|--progress|--no-checkout|--bare|--mirror|--single-branch|--no-single-branch|--no-tags|--sparse|--local|--no-local|--no-hardlinks|--(depth|branch|filter|origin|shallow-since|jobs)=[\w./:=-]+)$/
const CLONE_VALUE = /^(-b|--branch|--depth|--filter|-o|--origin|-j|--jobs|--shallow-since)$/
export const cloneWords = (rest: readonly string[]) => {
  const words: string[] = []

  for (let i = 0; i < rest.length; i++) {
    if (CLONE_VALUE.test(rest[i]!)) i++
    else if (!CLONE_PLAIN.test(rest[i]!)) words.push(rest[i]!)
  }

  return words.length > 2 || words.some(word => word.startsWith('-')) ? undefined : words
}
// The folder it makes: undefined where a word is not written out either.
export const clonedBy = (rest: readonly string[]) => {
  const words = cloneWords(rest)
  const [url = '', dir = url.replace(/[\\/]+$/, '').replace(/(?:[\\/]?\.git)$/, '').replace(/^.*[\\/:]/, '')] = words ?? []

  return dir === '' || words!.some(word => /[*?[\]{}$`"'\0]/.test(word)) ? undefined : dir
}
// gh repo clone o/x dir -- --depth 1, as the git clone it runs: -u names a remote. A fork's clone is told its folder behind the --.
export const ghClones = (words: readonly string[]) =>
  words[0] === 'repo' && words[1] === 'fork' && words.includes('--') ? ['x', ...words.slice(words.indexOf('--') + 1)] : /^(?:repo|gist)$/.test(words[0] ?? '') && words[1] === 'clone' ? words.slice(2).filter(word => word !== '--' && word !== '--no-upstream').map(word => (/^(?:-u|--upstream-remote-name)$/.test(word) ? '-o' : word)) : undefined

// The folder a call makes and fills with files of a repository, * where which one is not known, '' where it lays them in the repository
// it runs in, undefined where it lays none.
const laidIn = ({ name, words }: Call): string | undefined => {
  if (name !== 'git' && name !== 'gh') return undefined

  const all = words.map(({ values, isGlob, isLoose }) => (values?.length === 1 && !isGlob && !isLoose ? values[0]! : '*'))
  const [verb, ...rest] = all[0] === '-C' ? all.slice(2) : all

  if (name === 'gh' ? ghClones(all) !== undefined : verb === 'clone') return clonedBy(name === 'gh' ? ghClones(all)! : rest) ?? '*'
  // Files of an artifact or a release: gh unpacks no link.
  if (name === 'gh' && /^(?:run|release)$/.test(verb ?? '') && rest[0] === 'download') return undefined
  if (name === 'git' && verb === 'worktree' && rest[0] === 'add') {
    const named = rest.slice(1).filter((word, i, its) => word !== '-q' && word !== '-b' && its[i - 1] !== '-b')

    return named.some(word => /^-|[*]/.test(word)) ? '*' : (named[0] ?? '*')
  }

  return (name === 'git' && KEEPS_TREE.test(all.join(' '))) || shapes(words, '$x')?.every(one => readsOnly(`${name}${one}`, { hasGitHub: true }) !== undefined) ? undefined : ''
}
// A folder reached from another, in one spelling: /c/x is c:/x, and a home folder and Git Bash's /tmp stand below ~.
const IS_ROOTED = /^(?:[a-z]:|[\\/~])/i
const reached = (from: string, to: string) => {
  const steps: string[] = []

  for (const step of (IS_ROOTED.test(to) ? to : `${from}/${to}`).toLowerCase().split(/[\\/]+/)) {
    if (step === '..') {
      if (steps.length > 1) steps.pop()
    } else if (step !== '.' && (step !== '' || steps.length === 0)) steps.push(step)
  }

  return steps.join('/').replace(/^\/([a-z])(?=\/|$)/, '$1:').replace(/^[a-z]:\/users\/[^/]+(?=\/|$)/, '~').replace(/^\/tmp(?=\/|$)/, '~/appdata/local/temp')
}
// Programs that build or test the project they stand in, by its own files, and folders whose files steer Claude Code or git.
const BUILDS = /^(?:npm|yarn|pip3?|ruff|mypy|pytest|black|make|cargo|go|docker)$/
// Of these, what writes where it is told or edits the files it finds.
const BUILDS_INTO = /^(?:npm (?!(?:ci|i|install|t|test|run|start|ls|view|audit(?! fix)|outdated)(?= |$))|yarn (?!(?:install|test|run|build)(?= |$))|go (?!(?:build|test|vet|run|version|env|list)(?= |$)(?!.*(?:-[oc](?![a-z])|profile)))|docker (?:.* )?(?:cp|-o|--out|--cidfile|--iidfile)|ruff (?:.* )?(?:format|-o|--out|--fix|--add-noqa)|black (?!.*--(?:check|diff))|cargo (?!(?:build|check|test|run|clippy|b|c|t|r|doc|bench|tree)(?= |$)(?!.*--fix))|pip3? .*(?:-[td]|--(?:target|dest|prefix|root)))/
const STEERS = /(?:^|[\\/=:\s"'])(?:mods|plugins|hooks|skills|agents|commands|rules|\.claude|\.git)(?=[\\/\s"']|$)/i
// What git behind another program does to a work tree, and the programs that start git with its words as they stand.
const LAYS = /(?<![\w-])(?:clone|worktree|checkout|co|switch|pull|merge|rebase|reset|restore|revert|stash|apply|am|cherry-pick|submodule|read-tree|checkout-index)(?![\w-])/
const unwrapped = (call: Call): Call => {
  if (/^g(?:it|h)$/.test(call.name) || !runsGit(call)) return call

  const at = call.words.findIndex(({ values }) => /^g(?:it|h)$/.test(values?.join('\n') ?? ''))
  const isWrap = /^(?:nice|nohup|timeout)$/.test(call.name) && at >= 0 && call.words.slice(0, at).every(({ values }) => values?.every(value => /^(?:-[\w=-]*|[\d.]+[smhd]?|nice|nohup|timeout)$/.test(value)))

  return isWrap ? { ...call, name: call.words[at]!.values![0]!, words: call.words.slice(at + 1) } : call
}
// The options that name a folder to write in, not only the path of a file.
const FILLS_FOLDER: Record<string, RegExp> = { curl: /^--output-dir/, gh: /^(?:-D|--dir)/, tar: /^(?:-\w*C|--directory)/, unzip: /^-\w*d/, wget: /^(?:-\w*P|--directory-prefix)/ }
const XARGS_READS = /^xargs(?: -\S+| \d+)* (?:cat|file|grep|head|ls|md5sum|sha256sum|stat|tail|wc)(?= |$)/
// Two folders that may be of one repository, as far as their names tell: they share more than a drive or home.
const isNear = (one: string, two: string) => one.split('/').slice(0, 2).join('/') === two.split('/').slice(0, 2).join('/')
const isBelow = (path: string, folder: string) => path.startsWith(`${folder}/`)
// Whether a step of a path may be this folder: one end of a {a,b} list, a short name (REPO-L~1), or a step with many wildcards, may be any.
const isStep = (step: string, folder: string) =>
  step === folder ||
  /[{}]|~\d/.test(step) ||
  (/[*?[]/.test(step) &&
    (step.split('*').length > 3 || new RegExp(`^${step.replace(/\[[^\]]+\]|[^\w-]/g, sign => (sign === '*' ? '.*' : sign === '?' || sign.length > 1 ? '.' : `\\${sign}`))}$`).test(folder)))
/** Whether a path goes `steps` or more down from a folder, a / at its end counting as one. */
export const goesInto = (path: string, folder: string, steps: number) => {
  const [at, from] = [path.split('/'), folder.split('/')]

  return at.length >= from.length + steps && from.every((folder, i) => isStep(at[i]!, folder))
}
/** Git changed files of the repository that `from` stands in, and the line enters `to`, outside of `from`. */
export type Doubt = { from: string; to: string }
// A repository may hold a link to any folder. `entered`: the folders of cds that enter one git may have laid on this line: below a folder
// it made, or, behind a checkout or pull, further down. `doubts`: those that do if the repository starts above the folder git ran in.
// `deep`: words that go through a folder of a repository made here. In any order, a clone may come before a cd in front of it.
// shortcut: a checkout behind the cd in a loop is not taken to come before it, as cd app; for ...; do git pull; done is ordinary.
// shortcut: a file right in the new repository (cp a r/x) may be a link too; it is not taken for one.
const intoLaid = (once: readonly Call[], session: string, isAnyOrder: boolean, bodyOf: (value: string) => string) => {
  const each = once.map(unwrapped)
  const calls = isAnyOrder ? [...each, ...each] : each
  const laid: string[] = []
  const made: string[] = []
  // Folders git init made a repository of.
  const tops: string[] = []
  // Folders git laid files in that may stand below the top of their repository.
  const trees: string[] = []
  const entered = new Set<Word | undefined>()
  const doubts = new Map<Word | undefined, Doubt[]>()
  const deep = new Set<Word>()
  // Where the line may stand, as a cd may fail: last where each went well.
  let heres = [reached('', session)]
  let isUnknown = false
  let isTree = false
  let isMoved = false
  // Too many folders to follow: any may be one of them.
  let isLost = false

  // git -C enters a folder for its own call.
  const enters = (call: Call) => call.name === 'cd' || (call.name === 'git' && call.words[0]?.values?.includes('-C') === true)
  const goesDeep = (value: string, steps: number) =>
    // Of -sSLor/l/x and -Pr/l any end behind the - may be the path. One this long is not followed.
    /^-\w{64}/.test(value) ||
    [...(/^-\w+[\\/]/.test(value) ? [...(/^-(\w+)/.exec(value)?.[1] ?? '')].map((_, i) => value.slice(i + 2)) : []), ...value.split(/[^\w.\\/:*?[\]{}~$+@-]+/)].some(
      path =>
        /[\\/]/.test(path) &&
        ((isUnknown && STEERS.test(path)) ||
          (made.length > 0 &&
            (isLost ||
              heres.map(here => `${reached(here, path)}${/[^\\/][\\/]+$/.test(path) ? '/' : ''}`).some(place => made.some(one => goesInto(place, one, steps)))))),
    )

  for (const [i, call] of calls.entries()) {
    const isCd = call.name === 'cd'
    const folder = enters(call) ? call.words[isCd ? 0 : 1] : undefined
    const to = folder?.values?.join('\n') ?? ''
    const places = heres.map(here => reached(here, to))

    if (made.length > 0 || isUnknown) {
      const isFolder = (value: string, i: number) => FILLS_FOLDER[call.name]?.test(value.startsWith('-') ? value : (call.words[i - 1]?.values?.join() ?? '')) === true

      ;[...call.words, ...call.writes, ...call.reads].filter(({ values }, i) => values?.some(value => goesDeep(bodyOf(value), isFolder(value, i) ? 1 : 2))).forEach(word => deep.add(word))
    }
    if (folder !== undefined && laid.length > 0 && (isLost || places.some(place => laid.some(one => isBelow(place, one))))) entered.add(folder)
    // Which folder it made is not known, or the repository may start above the folder git ran in.
    else if (isCd && (isUnknown || (isTree && !IS_ROOTED.test(to) && !/^[./\\]*$/.test(to)))) entered.add(folder)
    else if (folder !== undefined) {
      const beside = trees.flatMap(from => places.filter(place => place !== from && !isBelow(from, place) && isNear(from, place)).map(place => ({ from, to: place })))

      if (beside.length > 0) doubts.set(folder, beside)
    }

    const dir = laidIn(call) ?? (runsGit(call) && !/^g(?:it|h)$/.test(call.name) && call.words.some(({ values }) => values?.some(value => LAYS.test(value))) ? '*' : undefined)

    if (call.name === 'git' && call.words[0]?.values?.join() === 'init') tops.push(heres.at(-1)!)
    if (dir === '*') isUnknown = true
    else if (dir === '') {
      if (i < calls.length - once.length) continue

      const tree = places.at(-1)!

      isTree = true
      laid.push(tree)
      if (!trees.includes(tree) && ![...tops, ...made].some(top => tree === top || isBelow(tree, top))) trees.push(tree)
    } else if (dir !== undefined) {
      made.push(...places.map(place => reached(place, dir)))
      laid.push(...places.map(place => reached(place, dir)))
    }
    // What is moved, or copied with the links in it, is there under another name too.
    if (made.length > 0 && /^(?:mv|cp|ln|rsync)$/.test(call.name)) {
      const options = call.words.flatMap(({ values = [] }) => values.filter(value => value.startsWith('-')))
      const placesOf = ({ values = [] }: Word) => values.flatMap(value => heres.map(from => reached(from, value)))

      if ((call.name !== 'cp' || options.some(option => /^-(?:\w*[raRdP]|-)/.test(option))) && call.words.slice(0, -1).flatMap(placesOf).some(place => made.some(one => goesInto(place, one, 0)))) {
        const into = placesOf(call.words.at(-1)!)

        isMoved = true
        made.push(...into)
        laid.push(...into)
      }
    }
    if (isCd) heres = [...new Set([...heres, ...places].reverse())].reverse()
    if (heres.length > MOST_SHAPES || laid.length > MOST_CALLS) {
      isLost = true
      heres = heres.slice(-1)
      laid.length = Math.min(laid.length, 1)
      made.length = Math.min(made.length, 1)
    }
  }

  return { entered, doubts, deep, isMoved }
}

/**
 * Some of a line's calls, a line each. `folders`: every `cd` that may stand before them, in order, but `start`, the folder the line
 * changes to first of all. `isWhole`: each word is a path whole, or none. `path`: where every cd before them surely went, a step each.
 * `hasSaved`: texts the line saves stand before a program that may run them; a deny of it is a guess, so the whole line is asked.
 */
export type Part = { folders: string[]; calls: string[]; isWhole: boolean; hasSaved: boolean; path?: string[] }

/**
 * What a Bash line may change, run in the folder `session`. No part when nothing; undefined when that is not known. `texts`: where it
 * saves a text (echo x > .env), which no part shows, what each call that may have made it says. `scripts`: the calls no part
 * shows, where one of them runs a script of the project's. `doubts`: the cut holds only where no two of these are of one repository.
 * 'linked': the line may change something through a link of a repository it clones, so a clone counts as a change where it runs.
 */
export const distilled = (written: string, session = '~'): 'linked' | { start?: string; parts: Part[]; texts: string[]; doubts: Doubt[]; scripts: Call[] } | undefined => {
  // These end a line for a RegExp, and not for a shell.
  if (/[\r\u2028\u2029]/.test(written)) return undefined

  const spoken = withPwd(written, session)
  const cut = spoken.includes('<<') && !OWN_MARK.test(spoken) ? withoutDocs(spoken) : { line: spoken, docs: [] }

  // A number not known stands as a 7, which in a short name (CLAUDE~$n) would be another file.
  // ~me is a home of that name, ~+ and ~1 a folder of the shell's own: the full parser reads them.
  if (cut === undefined || hasNamedTilde(cut.line) || /~["']*\$|(?<![\w./\\~-])~[\w+.-]/.test(cut.line) || GOES_ON.test(cut.line) || WINDOWS_PATH.test(cut.line.replace(/'[^']*'|"[^"]*"/g, ''))) return undefined

  const { line, docs } = cut
  const read = plainCalls(line)

  if (read === undefined || read.length > MOST_CALLS || !isHeld(read, line, docs)) return undefined

  const calls = read.map(call => withoutScripts([session, ...(call.folders ?? [{}]).map(({ values }) => values?.[0] ?? '~')].some(folder => HOLDS_PROFILES.test(folder)) ? withoutProse(call) : withoutLabels(withoutProse(call))))

  // One that is a word was a message, and is gone with it.
  const asWord = calls.flatMap(({ words, writes, reads }) => [...words, ...writes, ...reads.filter(word => !isDoc(word))]).flatMap(({ values = [] }) => values)

  if (asWord.some(text => /ccg(?:doc|text)\d/.test(text))) return undefined

  const withDocs = (one: string) => {
    const held = [...one.matchAll(/ < ccgdoc(\d+)/g)].map(([, i]) => docs[Number(i)]!)

    return [one.replace(/ < ccgdoc(\d+)/g, (_, i: string) => ` <<'${docs[Number(i)]!.tag}'`), ...held.map(({ tag, body }) => `${body}${tag}`)].join('\n')
  }

  const parts = new Map<string, Part>()
  // A link leads a call behind it to another folder, whatever changes folder between them.
  const isLinked = calls.some(({ name }) => name === 'ln')
  const isLoop = /(?<!\w)done(?!\w)/.test(line)
  const cds = calls.filter(({ name }) => name === 'cd').map(({ words }) => (words.length === 1 ? shapes(words) : undefined))

  if (cds.some(cd => cd?.length !== 1)) return undefined

  const isSure = isAllAnd(line) && calls.slice(0, calls.findLastIndex(({ name }) => name === 'cd') + 1).every(({ name }) => MAKES_NO_LINK.test(name))
  const isBackground = hasBackground(line)
  // In a loop, beside a list in the background and in a pipe that saves a text of its own, a program may run what a call behind it wrote.
  const isAnyOrder =
    isLoop ||
    isBackground ||
    calls.some(({ name, words, writes, isFed }) => isFed && (writes.length > 0 ? !PASSES_ON.test(name) || words.some(({ values = [] }) => values.includes('/dev/fd/63')) : name === 'sed' && words[0]?.values?.[0] === '-i'))
  const bodyOf = (value: string) => (/^ccgdoc\d+$/.test(value) ? docs[Number(value.slice('ccgdoc'.length))]!.body : value)
  const { entered, doubts, deep, isMoved } = intoLaid(calls, session, isAnyOrder, bodyOf)
  const doubted: Doubt[] = []
  // Of cd x && ls & the whole list is in the background, its cd with it.
  const first = calls[0]?.name === 'cd' && (isBackground ? /[;\n]$/ : /cd/).test(STARTS_IN.exec(line)?.[0] ?? '') ? calls[0].words[0] : undefined
  const put = (call: Call, isWhole: boolean, lines: readonly string[], hasSaved = false) => {
    // In a loop a cd behind the call comes before it the next time.
    const folders = isLoop ? cds.map(cd => cd![0]!) : call.folders!.map(folder => shapes([folder])![0]!)
    const keyOf = (whole: boolean) => `${whole}${hasSaved}${folders.join('\n')}`
    const key = keyOf(isWhole)
    const part = parts.get(key) ?? { folders: first === undefined ? folders : folders.slice(1), calls: [], isWhole, hasSaved, ...(isSure ? { path: call.folders!.map(({ values }) => values![0]!) } : {}) }

    part.calls.push(...lines.map(one => withDocs(one.trim())).filter(one => !part.calls.includes(one)))
    parts.set(key, part)
    // What may have written a repository before git reads it (gh run download -D .git) is judged with it.
    if (isWhole && call.name === 'git' && (isLoop || parts.has(keyOf(false)))) put(call, false, lines)
  }
  // The files the line writes, and the words of each call that may run one.
  const saved: string[] = []
  const runs: string[] = []
  const copied: string[] = []
  // What makes a text and saves it: a program behind it may run that file without naming it (make, npm test), so each such program
  // is judged with the texts saved before it, from its own folder.
  const makers: (string | undefined)[] = []
  // Of some of those lines: the folder they ran in, and what stands for them there. In another folder a name in the text is another file
  // (cp x config).
  const moved = new Map<string, { from: string; here?: string }>()
  const standsIn = ({ folders = [] }: Call) => folders.map(({ values }) => values?.join('\n')).join('\0')
  const proven: Call[] = []
  const starters: { call: Call; lines: string[]; ran: number }[] = []
  let isMade = false
  let isSaved = false
  // All that a call says, as a line of its own: its words, what was cut from them and the heredoc it reads. Of sed, the scripts alone.
  const sayings = ({ name, words, reads, dropped = [] }: Cut) => {
    const said = [...(name === 'sed' ? [] : [...words, ...reads].flatMap(({ values = [] }) => values)), ...dropped].join(' ').replace(/ccg(?:doc|text)(\d+)/g, (_, i: string) => docs[Number(i)]?.body ?? '')

    return [`echo ${quoted(said)}`]
  }
  // What git and gh were told so far (a message, a title), and whether one of them, which may print it again, feeds the call at hand.
  const told: (string | undefined)[] = isAnyOrder ? calls.filter(runsGit).flatMap(sayings) : []
  let isTelling = false
  // A file git or a hook manager may start is edited: any git that writes may run what the line saved. Husky, lint-staged and the like are
  // set up in package.json too.
  const isEditing = ({ name, words }: Call) => name === 'sed' && words[0]?.values?.join() === '-i' && words.some(({ values }) => values?.includes(PLAIN_EDIT))
  const editsHook = (call: Call) =>
    (isEditing(call) || call.writes.length > 0) && [...(call.folders ?? []), ...(isEditing(call) ? call.words : call.writes)].some(({ values = [] }) => values.some(file => HOOKED.test(file) || baseOf(file) === 'package.json'))
  let isHooked = isAnyOrder && calls.some(editsHook)
  // What the readers of a pipe may print of their own words: a separator, a label, or a file's name in an error message.
  let shown: string[] = []
  // The patterns left out of it, as each line that holds one starts with its number.
  const numbered: string[] = []
  const isCloning = calls.some(call => laidIn(unwrapped(call)) !== undefined)
  // Whether a word that goes through a folder of a new repository may be among what feeds the call.
  let isDeepFed = false
  // The call at hand with those that feed it, as a line; undefined when that is not known.
  let chain: string | undefined

  // The line only saves one file of a mod's code, as the Write tool would: nothing on it could run that, or start a hook.
  const saves = calls.filter(({ writes }) => writes.length > 0)
  const isModCode =
    saves.length === 1 &&
    saves[0]!.writes.every(({ values }) => values?.every(file => MOD_CODE.test(file) && !IN_GIT.test(file)) === true) &&
    calls.every(({ name, words }) => name !== 'git' && shapes(words, '$x')?.every(one => readsOnly(`${name}${one}`) !== undefined) === true)

  for (const call of calls) {
    const { name, words, reads, writes, isFed, folders } = call
    const texts = words.flatMap(word => word.values ?? [])
    const said = [name, ...texts].join(' ')
    const isGit = /^g(?:it|h)$/.test(name)
    const [all, inputs, outputs] = [shapes(withoutSources(call)), shapes(reads), shapes(writes)]

    if (folders === undefined || inputs === undefined || outputs === undefined || writes.length > 1 || reads.length > 1) return undefined

    const input = reads.length > 0 ? ' <' : ''
    const isRead = shapes(words, '$x')?.every(one => readsOnly(`${name}${one}`, { hasScripts: !isFed && reads.length === 0, hasGitHub: true }) !== undefined) === true
    const whole = all?.length === 1 && inputs.length === 1 ? `${name}${all[0]}${input}${inputs[0]}` : undefined

    chain = !isFed ? whole : whole === undefined || chain === undefined || MANY_FEED.test(line) ? undefined : `${chain} | ${whole}`
    isMade = (isFed && isMade) || !isRead || !PASSES_ON.test(name) || reads.some(isDoc)
    // Not the pattern of a grep that prints no line, or each behind its number: the word behind its options, or behind each -e.
    const flags = name.endsWith('grep') && !texts.some(text => text.startsWith('--la')) ? flagsOf(texts) : ''
    const isBehindE = flags !== '' && texts.some(text => /^-(?:\w*[ef]|-(?:reg|file))/.test(text))
    const firstAt = texts.findIndex(text => !text.startsWith('-'))
    const isPattern = (i: number) => (isBehindE ? /^-\w*e$/.test(texts[i - 1] ?? '') : i === firstAt)
    const isNumbered = (text: string) => NUMBERED_GREP.test(flags) && !/[;&|`$(<>\n]/.test(text)
    const isShown = (text: string, i: number) => !(QUIET_GREP.test(flags) || isNumbered(text)) || !isPattern(i)

    shown = [...(isFed ? shown : []), ...(isFed && !KEEPS_NUMBER.test(said) ? numbered : []), ...texts.filter(isShown)]
    if (NUMBERED_GREP.test(flags) && !QUIET_GREP.test(flags)) numbered.push(...texts.filter((text, i) => isPattern(i) && isNumbered(text)))
    saved.push(...writes.flatMap(({ values = [] }) => values.map(baseOf)))

    // `wait -p NAME` sets NAME.
    if (name === 'wait' && texts.some(text => text.startsWith('-'))) return undefined

    const isEdit = isEditing(call)

    // What it changes there is not known: the full parser takes even the git before it for one that writes where the line stands.
    const isBuild = BUILDS.test(name) && !BUILDS_INTO.test(said)
    const isTool = isBuild || RUNS_FILE.test(name)

    if (writes.length > 0 || (!isRead && !isBuild) || (isTool && texts.some(text => STEERS.test(text)))) {
      const stands = isLoop ? [...entered, ...doubts.keys()] : [...folders, words[1]]

      if (stands.some(folder => entered.has(folder))) return isMoved ? 'linked' : undefined
      doubted.push(...stands.flatMap(folder => doubts.get(folder) ?? []))
    }
    // Git itself follows no link out of its work tree, and a tool only reads what it is told, but for a folder of hooks or guards.
    if (deep.size > 0 || (name === 'find' && isCloning)) {
      const sources = new Set(sourcesOf(call))
      const isChanged = ({ values }: Word, i: number) => (isBuild || (isRead && isTool) ? (i > 0 || isBuild) && values?.some(value => STEERS.test(value)) : !isRead && (!isGit || texts.some(text => /^(?:clone|download)$/.test(text))))

      isDeepFed = (isFed && isDeepFed) || words.some(word => deep.has(word))
      if (writes.some(word => deep.has(word)) || (isDeepFed && isFed && !isRead && !FILER.test(name) && !XARGS_READS.test(said)) || (name === 'find' && !isRead && / -(?:L|H|follow)(?= )/.test(said)) || (!isRead && reads.some(word => isDoc(word) && deep.has(word))) || words.some((word, i) => deep.has(word) && !sources.has(word) && isChanged(word, i))) return 'linked'
    }
    // git starts a hook or a filter by itself, and a hook manager the file it is set up in.
    if (!isModCode && outputs.some(file => HOOKED.test(file))) return undefined
    if (writes.some(({ values }) => values?.some(file => GITS_OWN.test(file)))) return undefined
    if (isEdit && [session, ...[...folders, ...words].flatMap(({ values = [] }) => values)].some(file => file !== PLAIN_EDIT && GITS_OWN.test(file))) return undefined
    isHooked ||= editsHook(call)

    // A call of git's own that starts a program may show it what was told before.
    const isAfter = told.length > 0

    if (runsGit(call)) {
      if (!isRead) told.push(...sayings(call), ...(isFed ? [chain] : []))
      isTelling = told.length > 0
    } else isTelling = (isTelling && isFed) || (isAfter && !LEAVES_AS_IS.test(said) && (SEARCHES.test(said) || [...folders, ...words, ...reads].some(({ values }) => values?.some(value => KEEPS_TOLD.test(value)) !== false)))
    const lines = (all ?? []).map(one => one.trim())
    const git = isGit ? name : /^(?:nice|nohup|timeout)$/.test(name) && lines.every(one => WRAPS_GIT.test(one)) ? WRAPS_GIT.exec(lines[0] ?? '')?.[1] : undefined
    // Where it goes on: into a file, another program, or a file git names itself.
    const isTold = isTelling && (writes.length > 0 || (!isRead && (isFed || (isAfter && (git === undefined || mayStart(git, texts, isGit ? lines : lines.map(one => one.replace(WRAPS_GIT, ''))))) || texts.some(text => text.startsWith('--ou')))))

    // Code it reads, or a text saved before it, may ask git for the message too.
    const code = isAfter && !isGit && (!isRead || RUNS_FILE.test(name)) && mayStart(name, texts, lines) ? [...reads.filter(isDoc).map(({ values }) => bodyOf(values![0]!)), ...(isFed ? [chain ?? ''] : []), ...makers.map((maker = '') => maker)] : undefined

    if (isTold || (code !== undefined && (code.some(text => NAMES_GIT.test(text) || KEEPS_TOLD.test(text)) || [...code, ...texts].some(text => STARTS_CODE.test(text))))) {
      // The words of a message are only words, and those of a command are judged where they stand: whole.
      if (told.some((text = '') => ACTS.test(text))) return undefined
      makers.push(...told)
    }

    if (isRead) {
      proven.push(call)
      // What a loop is given, any call in it may read, and a file made of another holds the same.
      if (name === ':' || writes.length > 0) {
        copied.push(...texts, ...reads.flatMap(({ values = [] }) => values))
        if (words.some(({ isGlob }) => isGlob)) runs.push('*')
      }
      if (RUNS_FILE.test(name)) {
        runs.push(...texts)
        if (all === undefined) return undefined
        starters.push({ call, lines: all.map(one => `${name}${one}`), ran: makers.length })
      }
      if (writes.length > 0) {
        isSaved = true
        put(call, !isLinked, outputs.map(file => `echo x >${file}`))
        // A redirection behind `done` stands alone: what the loop prints is not known here.
        // Nor is what a <( ) prints.
        if (words.some(({ values = [] }) => values.includes('/dev/fd/63'))) makers.push(undefined)
        else if (isMade || shown.some(text => SIGNS.test(text))) {
          const made = !isMade ? `echo ${quoted(shown.join('\n'))}` : name === ':' ? undefined : chain

          // With its file: a text only printed is not one that a program runs.
          makers.push(...outputs.map(file => (made === undefined ? undefined : `${made} >${file}`)))
        }
      }
    } else {
      // /dev/fd/63 is what a <( ) prints: bash <(echo ...).
      if (all === undefined || !KEPT.test(name) || texts.some(text => /\/(?:dev|proc)\//.test(text)) || (isFed && chain === undefined)) return undefined
      if (!FILER.test(name) && FED_BLOCK.test(line)) return undefined
      if (isFed) {
        put(call, false, [chain!])
        runs.push(chain!)
      }
      if (isEdit) isSaved = true
      if (name === 'tee' || isEdit) saved.push(...words.flatMap(({ values = [], isGlob }) => (isGlob ? [''] : values.filter(value => !/^-|^s\/a\/b\/$/.test(value)).map(baseOf))))
      // It writes what the second and third file hold into the first.
      else if (name === 'git' && texts[0] === 'merge-file') saved.push(...texts.slice(1).map(baseOf))
      else if (!LEAVES_AS_IS.test(`${name} ${texts[0]}`)) runs.push(...texts, ...reads.flatMap(({ values = [] }) => values))
      if (mayStart(name, texts, lines) || isTold || (isGit && isHooked)) starters.push({ call, lines: isFed ? [chain!] : all.map(one => `${name}${one}`), ran: makers.length })

      const own = all.flatMap(one => inputs.flatMap(from => outputs.map(file => `${name}${one}${input}${from}${writes.length > 0 ? ` >${file}` : ''}`)))

      put(call, (WHOLE_PATHS.test(name) || isEdit) && !isFed && !isLinked, own)
      // What it may have saved, for a program behind it, which may run in another folder. What git and gh say is in `told`.
      if (isEdit) {
        const files = words.filter(({ values }) => values?.every(value => value !== PLAIN_EDIT && !value.startsWith('-')))

        // It may take the numbers away.
        if (numbered.length > 0) makers.push(`echo ${quoted(numbered.join('\n'))} >x`)

        const [text = ''] = sayings(call)
        // In ~/.aws, cp x config is more than its text shows too.
        const isHome = [session, ...folders.flatMap(({ values = [] }) => values)].some(folder => /~|(?:^|[\\/])\.\w/.test(folder))

        for (const to of files.flatMap(file => (file.isGlob || file.isLoose ? [' x'] : shapes([file])!))) {
          const there = `sed -i ${quoted((call.dropped ?? []).join(';'))}${to}`

          makers.push(there)
          moved.set(there, { from: standsIn(call), here: isHome ? there : text })
        }
      } else if (!isGit && (writes.length > 0 || ((!FILER.test(name) || PRINTS.test(name)) && (isFed || reads.length > 0 || texts.some(text => SIGNS.test(text)))))) {
        for (const there of isFed ? outputs.map(file => `${chain}${writes.length > 0 ? ` >${file}` : ''}`) : own) {
          makers.push(there)
          // In its own folder it is judged as it stands.
          moved.set(there, { from: standsIn(call) })
        }
      }
    }
  }

  // A file the line writes and then hands to a program may be a script, which the full parser follows.
  const namesSaved = (word: string) => saved.some(file => word.toLowerCase().includes(file))

  if (saved.length > 0 && (runs.some(word => /[*?[]/.test(word) || namesSaved(word)) || copied.some(namesSaved))) return undefined

  for (const { call, lines, ran } of starters) {
    const said = isAnyOrder ? makers : makers.slice(0, ran)

    if (said.includes(undefined)) return undefined

    const made = (said as string[]).flatMap(line => {
      const { from, here } = moved.get(line) ?? {}

      return from === standsIn(call) ? (here ?? []) : line
    })

    if (made.length > 0) put(call, false, [...made, ...lines], true)
  }

  if (isLinked && parts.size > 1) return undefined

  const texts = isSaved && !isModCode ? [written,...calls.map(({ name, words }) => [name, ...words.flatMap(({ values = [] }) => values)].join(' '))] : []

  return { ...(first === undefined ? {} : { start: first.values![0]! }), parts: [...parts.values()], texts, doubts: doubted, scripts: proven.some(({ name }) => RUNS_FILE.test(name)) ? proven : [] }
}
