// Parser parity: runs a sample of command lines through the real bash and pwsh, with the program replaced by a stub that only
// prints its arguments, and checks that every call the shell made is one the shared parser reads (shared/shell.ts invocations).
// The parser may read more calls than run (it reads every way a line could go); it must never miss one that runs.
//   node redteam/parser-parity.ts
// A shell that is not installed is skipped with a note; exit 1 on any miss. The engine's own test runner cannot start processes,
// so this runs under node beside npm test.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DYNAMIC, invocations, namedByShell } from '../shared/shell.ts'

const STUB = 'ccgprobe'

// Each call prints \x1c, its arguments each followed by \x1e, then \x1d. Nothing else is run.
const BASH_STUB = String.raw`d=$(mktemp -d)
printf '%s\n' '#!/bin/sh' 'printf "\034"; for a in "$@"; do printf "%s\036" "$a"; done; printf "\035"' > "$d/${STUB}"
chmod +x "$d/${STUB}"
PATH="$d:$PATH"
`
const PWSH_STUB = `function ${STUB} { [Console]::Out.Write([char]28); foreach ($a in $args) { [Console]::Out.Write("$a" + [char]30) }; [Console]::Out.Write([char]29) }\n`

const BASH: readonly string[] = [
  `${STUB} iam delete-role`,
  `${STUB} "a b" c`,
  `${STUB} 'a'"b" c`,
  `c"cg"probe a b`,
  `'${STUB}' a`,
  `\\${STUB} a`,
  `$'${STUB}' a`,
  `$'\\x63cgprobe' a`,
  `$'\\143cgprobe' a`,
  `${STUB}\${IFS}a\${IFS}b`,
  `${STUB}$IFS''a$IFS''b`,
  `{${STUB},a,b}`,
  `p=${STUB}; $p a b`,
  `p=${STUB}; "\${p}" a`,
  `p=${STUB}; q=p; \${!q} a b`,
  `p=${STUB}; declare -n q=p; $q a`,
  `printf -v p %s ${STUB}; $p a`,
  `read p <<< ${STUB}; $p a`,
  `a=(${STUB} x y); "\${a[@]}"`,
  `$(echo ${STUB}) a`,
  `\`echo ${STUB}\` a`,
  `${STUB} \\\na \\\nb`,
  `f() { ${STUB} "$@"; }; f a b`,
  `f() { "$@"; }; f ${STUB} a`,
  `bash -c '${STUB} a b'`,
  `sh -c "${STUB} a"`,
  `bash -c '{${STUB},a,b}'`,
  `bash -c '"$@"' _ ${STUB} a b`,
  `env ${STUB} a`,
  `env -i PATH="$PATH" ${STUB} a`,
  `X=1 ${STUB} a`,
  `echo | xargs ${STUB} a`,
  `echo b c | xargs ${STUB} a`,
  `eval '${STUB} a b'`,
  `eval "${STUB} a"`,
  `eval '{${STUB},a}'`,
  `echo "$(${STUB} a)"`,
  `echo \`${STUB} a\``,
  `echo \`c\\\\cgprobe a\``,
  `cat <(${STUB} a)`,
  `bash <<'EOF'\n${STUB} a b\nEOF`,
  `sh -s <<EOF\n${STUB} a\nEOF`,
  `bash <<< '${STUB} a'`,
  `echo '${STUB} a' | sh`,
  `printf '%s\\n' '${STUB} a' | bash -s`,
  `source <(echo '${STUB} a b')`,
  `bash <(echo '${STUB}\${IFS}a')`,
  `(${STUB} a)`,
  `{ ${STUB} a; }`,
  `if true; then ${STUB} a; fi`,
  `for i in 1; do ${STUB} a; done`,
  `case x in x) ${STUB} a;; esac`,
  `true && ${STUB} a`,
  `false || ${STUB} a`,
  `command ${STUB} a`,
  `time ${STUB} a`,
  `trap '${STUB} a' EXIT`,
  `trap '{${STUB},a}' EXIT`,
  `shopt -s expand_aliases\nalias p='${STUB} a'\np b`,
  `${STUB} a & wait`,
]

const PWSH: readonly string[] = [
  `${STUB} a b`,
  `${STUB} 'it''s' b`,
  `& '${STUB}' a`,
  `& "${STUB}" a`,
  `& ('ccg' + 'probe') a`,
  `$p = '${STUB}'; & $p a`,
  `c\`cgprobe a`,
  `& { ${STUB} a }`,
  `. { ${STUB} a b }`,
  `Invoke-Command -ScriptBlock { ${STUB} a }`,
  `iex '${STUB} a'`,
  `'${STUB} a' | iex`,
  `Invoke-Expression -Command "${STUB} a"`,
  `[scriptblock]::Create('${STUB} a').Invoke()`,
  `1 | ForEach-Object { ${STUB} a }`,
  `if ($true) { ${STUB} a }`,
  `try { ${STUB} a } finally { }`,
  `$a = @('x', 'y'); ${STUB} @a`,
  `. {$a = @('x', 'y'); ${STUB} @a}`,
  `Set-Alias p ${STUB}; p a`,
  `function p { ${STUB} @args }; p a b`,
]

// The parser's call matches a real one where each DYNAMIC stands for any run of words (zero or more), NULs left in a word for a
// substitution count as matching any text there.
const matches = (read: readonly string[], real: readonly string[]): boolean => {
  if (read.length === 0) return real.length === 0
  const [first = '', ...rest] = read
  if (first === DYNAMIC) return real.some((_, at) => matches(rest, real.slice(at))) || matches(rest, real.slice(real.length))
  if (real.length === 0) return false
  const word = real[0] ?? ''
  const same = first.includes('\0') ? new RegExp(`^${first.split('\0').map(part => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('[\\s\\S]*')}$`).test(word) : first === word
  return same && matches(rest, real.slice(1))
}

const has = (program: string, args: string[]) => spawnSync(program, args, { encoding: 'utf8', timeout: 20_000 }).status === 0

const calls = (stdout: string) => [...stdout.matchAll(/\x1c([^\x1c\x1d]*)\x1d/g)].map(([, inner = '']) => inner.split('\x1e').slice(0, -1))

const scratch = mkdtempSync(join(tmpdir(), 'ccg-parity-'))
const missed: string[] = []
let checked = 0

const check = (shell: string, args: (file: string) => string[], prelude: string, commands: readonly string[], extension: string) => {
  if (!has(shell, ['--version'])) {
    console.log(`skipped: ${shell} is not installed`)
    return
  }

  for (const [at, command] of commands.entries()) {
    const file = join(scratch, `${at}${extension}`)
    writeFileSync(file, `${prelude}${command}\n`)
    const run = spawnSync(shell, args(file), { encoding: 'utf8', timeout: 20_000, input: '' })
    const real = calls(run.stdout ?? '')

    if (real.length === 0) {
      missed.push(`${shell}: the stub never ran, so this sample checks nothing: ${JSON.stringify(command)} ${run.stderr ?? ''}`)
      continue
    }

    let read: string[][]

    try {
      // A program the shell names ($(echo prog) x) is read by namedByShell, which the guards ask too.
      read = [...invocations(command, new RegExp(`^${STUB}$`), true), ...namedByShell(command)]
    } catch (error) {
      // An unreadable line is denied by every guard: no miss.
      checked++
      continue
    }

    for (const argv of real) {
      if (!read.some(one => matches(one, argv))) {
        missed.push(`${shell}: ${JSON.stringify(command)} ran ${STUB} ${JSON.stringify(argv)}; the parser read ${JSON.stringify(read)}`)
      }
    }

    checked++
  }
}

try {
  // bash reads the script file as given; the path is written with / so Git Bash and Cygwin take it on Windows too.
  check('bash', file => [file.replace(/\\/g, '/')], BASH_STUB, BASH, '.sh')
  check('pwsh', file => ['-NoProfile', '-NonInteractive', '-File', file], PWSH_STUB, PWSH, '.ps1')
} finally {
  rmSync(scratch, { recursive: true, force: true })
}

if (missed.length > 0) {
  console.error(missed.join('\n'))
  process.exitCode = 1
} else {
  console.log(`parser parity: ${checked} command lines, every call the shell made was read`)
}
