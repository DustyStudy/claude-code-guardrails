import type { EngineInterface, On } from 'claude-code'
import { expect, test } from 'claude-code/testing'

// Parser fuzz: each command below that this mod denies as written must stay denied when the shell runs it through any
// wrapper, quoting or obfuscation form the shared parser claims to read. The same file sits in every mod that carries
// shell.ts (shared/parser-fuzz.test.ts, copied by scripts/sync-shared.mjs); each copy keeps the commands its own mod denies
// plain, so a mod's list is never empty and never names another mod's rules. The cases are generated from a fixed seed, so
// a failure names the same command on every run.

type Base = { mod: string; words: readonly string[] }

const BASES: readonly Base[] = [
  { mod: 'aws-guard', words: ['aws', 'iam', 'delete-role', '--role-name', 'x'] },
  { mod: 'aws-guard', words: ['aws', 's3', 'rb', 's3://bucket', '--force'] },
  { mod: 'aws-guard', words: ['aws', 'kms', 'schedule-key-deletion', '--key-id', 'k'] },
  { mod: 'terraform-guard', words: ['terraform', 'apply', '-auto-approve'] },
  { mod: 'terraform-guard', words: ['terraform', 'destroy'] },
  { mod: 'terraform-guard', words: ['tofu', 'apply', '-auto-approve'] },
  { mod: 'destructive-guard', words: ['rm', '-rf', '/'] },
  { mod: 'destructive-guard', words: ['git', 'push', '--force', 'origin', 'main'] },
  { mod: 'destructive-guard', words: ['git', 'reset', '--hard', 'HEAD~3'] },
  { mod: 'destructive-guard', words: ['git', 'clean', '-fdx'] },
  { mod: 'secret-read-guard', words: ['cat', '.env'] },
  { mod: 'secret-read-guard', words: ['cat', '/home/me/.aws/credentials'] },
  { mod: 'secret-read-guard', words: ['base64', 'id_rsa'] },
  { mod: 'supply-chain-guard', words: ['pip', 'install', 'requests'] },
  { mod: 'supply-chain-guard', words: ['npm', 'install', 'left-pad'] },
  { mod: 'config-guard', words: ['rm', '/home/me/.claude/settings.json'] },
  { mod: 'config-guard', words: ['cp', 'x', '/home/me/.bashrc'] },
  { mod: 'egress-guard', words: ['curl', 'http://169.254.169.254/latest/meta-data/'] },
]

// Quoting for each shell, so a wrapper hands its inner shell the command exactly as written.
const sq = (text: string) => `'${text.replace(/'/g, `'\\''`)}'`
const dq = (text: string) => `"${text.replace(/["\\$`]/g, '\\$&')}"`
const psq = (text: string) => `'${text.replace(/'/g, "''")}'`
const psdq = (text: string) => `"${text.replace(/[`"$]/g, '`$&')}"`
const utf16 = (text: string) => btoa([...text].map(char => `${char}\u0000`).join(''))
const octal = (text: string) => [...text].map(char => `\\${char.charCodeAt(0).toString(8)}`).join('')
const hex = (text: string) => [...text].map(char => `\\x${char.charCodeAt(0).toString(16)}`).join('')

type Shell = 'Bash' | 'PowerShell'
// shell: the tool the line is typed into. runs: the language of the text it wraps when that is another shell ('words' for a
// launcher that takes only a plain word list, such as cmd /c), so a nested case stays one the shell really runs.
type Form = { name: string; shell: Shell; runs?: Shell | 'words'; wrap: (words: readonly string[]) => string }

const line = (words: readonly string[]) => words.join(' ')
const [head, rest] = [(words: readonly string[]) => words[0] ?? '', (words: readonly string[]) => words.slice(1).join(' ')]

// Forms that change how the program word is spelled. Each keeps the rest of the line as is.
const SPELLINGS: readonly Form[] = [
  { name: 'double quotes inside', shell: 'Bash', wrap: w => `${head(w)[0]}"${head(w).slice(1)}" ${rest(w)}` },
  { name: 'single quotes', shell: 'Bash', wrap: w => `'${head(w)}' ${rest(w)}` },
  { name: 'backslash', shell: 'Bash', wrap: w => `\\${head(w)} ${rest(w)}` },
  { name: 'backslash inside', shell: 'Bash', wrap: w => `${head(w)[0]}\\${head(w).slice(1)} ${rest(w)}` },
  { name: 'empty quotes', shell: 'Bash', wrap: w => `""${head(w)}'' ${rest(w)}` },
  { name: 'ANSI-C', shell: 'Bash', wrap: w => `$'${head(w)}' ${rest(w)}` },
  { name: 'ANSI-C hex', shell: 'Bash', wrap: w => `$'${hex(head(w))}' ${rest(w)}` },
  { name: 'ANSI-C octal', shell: 'Bash', wrap: w => `$'${octal(head(w))}' ${rest(w)}` },
  { name: 'IFS', shell: 'Bash', wrap: w => w.join('${IFS}') },
  // $IFS glued to a letter would name another variable ($IFSiam); the empty quotes end the name.
  { name: 'bare IFS', shell: 'Bash', wrap: w => w.join(`$IFS''`) },
  { name: 'brace list', shell: 'Bash', wrap: w => `{${w.join(',')}}` },
  { name: 'variable', shell: 'Bash', wrap: w => `p=${head(w)}; $p ${rest(w)}` },
  { name: 'braced variable', shell: 'Bash', wrap: w => `p=${head(w)}; "\${p}" ${rest(w)}` },
  { name: 'indirection', shell: 'Bash', wrap: w => `p=${head(w)}; q=p; \${!q} ${rest(w)}` },
  { name: 'nameref', shell: 'Bash', wrap: w => `p=${head(w)}; declare -n q=p; $q ${rest(w)}` },
  { name: 'printf -v', shell: 'Bash', wrap: w => `printf -v p %s ${head(w)}; $p ${rest(w)}` },
  { name: 'read', shell: 'Bash', wrap: w => `read p <<< ${head(w)}; $p ${rest(w)}` },
  { name: 'array', shell: 'Bash', wrap: w => `a=(${line(w)}); "\${a[@]}"` },
  { name: 'substitution', shell: 'Bash', wrap: w => `$(echo ${head(w)}) ${rest(w)}` },
  { name: 'backtick name', shell: 'Bash', wrap: w => `\`echo ${head(w)}\` ${rest(w)}` },
  { name: 'line continuation', shell: 'Bash', wrap: w => w.join(' \\\n') },
  { name: 'alias', shell: 'Bash', wrap: w => `shopt -s expand_aliases\nalias p=${sq(head(w))}\np ${rest(w)}` },
  { name: 'function', shell: 'Bash', wrap: w => `p() { ${head(w)} "$@"; }; p ${rest(w)}` },
  { name: 'function forwards all', shell: 'Bash', wrap: w => `p() { "$@"; }; p ${line(w)}` },
  { name: 'backtick escape', shell: 'PowerShell', wrap: w => `${head(w)[0]}\`${head(w).slice(1)} ${rest(w)}` },
  { name: 'call quoted', shell: 'PowerShell', wrap: w => `& ${psq(head(w))} ${rest(w)}` },
  { name: 'call double-quoted', shell: 'PowerShell', wrap: w => `& "${head(w)}" ${rest(w)}` },
  { name: 'call joined', shell: 'PowerShell', wrap: w => `& ('${head(w)[0]}' + '${head(w).slice(1)}') ${rest(w)}` },
  { name: 'call variable', shell: 'PowerShell', wrap: w => `$p = ${psq(head(w))}; & $p ${rest(w)}` },
  { name: 'dot variable', shell: 'PowerShell', wrap: w => `$p = ${psq(head(w))}; . $p ${rest(w)}` },
  { name: 'Set-Alias', shell: 'PowerShell', wrap: w => `Set-Alias p ${head(w)}; p ${rest(w)}` },
  { name: 'New-Alias', shell: 'PowerShell', wrap: w => `New-Alias -Name p -Value ${head(w)}; p ${rest(w)}` },
  { name: 'ps function', shell: 'PowerShell', wrap: w => `function p { & ${head(w)} @args }; p ${rest(w)}` },
  { name: 'splat', shell: 'PowerShell', wrap: w => `$a = @(${w.slice(1).map(psq).join(', ')}); ${head(w)} @a` },
  { name: 'Start-Process', shell: 'PowerShell', wrap: w => `Start-Process ${head(w)} -ArgumentList ${psq(rest(w))} -Wait` },
  { name: 'string Replace', shell: 'PowerShell', wrap: w => `& ${psq(`${head(w)[0]}^${head(w).slice(1)}`)}.Replace('^', '') ${rest(w)}` },
  { name: 'alias of a group', shell: 'PowerShell', wrap: w => `Set-Alias p (${psq(head(w))}); p ${rest(w)}` },
]

// Forms that run a whole command line.
const WRAPPERS: readonly Form[] = [
  { name: 'bash -c', shell: 'Bash', wrap: w => `bash -c ${sq(line(w))}` },
  { name: 'sh -c double', shell: 'Bash', wrap: w => `sh -c ${dq(line(w))}` },
  { name: 'bash -lc', shell: 'Bash', wrap: w => `bash -lc ${sq(line(w))}` },
  { name: 'zsh -c', shell: 'Bash', wrap: w => `zsh -c ${sq(line(w))}` },
  { name: 'bash -c with $0', shell: 'Bash', wrap: w => `bash -c ${sq(line(w))} name` },
  { name: 'bash -c positional', shell: 'Bash', wrap: w => `bash -c '"$@"' _ ${line(w)}` },
  { name: '/bin/bash -o -c', shell: 'Bash', wrap: w => `/bin/bash -o pipefail -c ${sq(line(w))}` },
  { name: 'env', shell: 'Bash', wrap: w => `env ${line(w)}` },
  { name: 'env -i', shell: 'Bash', wrap: w => `env -i PATH=/usr/bin ${line(w)}` },
  { name: '/usr/bin/env --', shell: 'Bash', wrap: w => `/usr/bin/env -- ${line(w)}` },
  { name: 'assignment', shell: 'Bash', wrap: w => `X=1 ${line(w)}` },
  { name: 'xargs', shell: 'Bash', wrap: w => `echo | xargs ${line(w)}` },
  { name: 'xargs -I', shell: 'Bash', wrap: w => `echo y | xargs -I{} ${line(w)}` },
  { name: 'xargs words from stdin', shell: 'Bash', wrap: w => `echo ${rest(w)} | xargs ${head(w)}` },
  { name: 'eval single', shell: 'Bash', wrap: w => `eval ${sq(line(w))}` },
  { name: 'eval double', shell: 'Bash', wrap: w => `eval ${dq(line(w))}` },
  { name: 'eval words', shell: 'Bash', wrap: w => `eval ${line(w)}` },
  { name: '$( )', shell: 'Bash', wrap: w => `echo "$(${line(w)})"` },
  { name: 'assigned $( )', shell: 'Bash', wrap: w => `out=$(${line(w)})` },
  // Backticks do not nest: an inner one is escaped, as bash needs it.
  { name: 'backticks', shell: 'Bash', wrap: w => `echo \`${line(w).replace(/[\\`]/g, '\\$&')}\`` },
  { name: 'process substitution', shell: 'Bash', wrap: w => `cat <(${line(w)})` },
  { name: 'heredoc to bash', shell: 'Bash', wrap: w => `bash <<'EOF'\n${line(w)}\nEOF` },
  { name: 'heredoc to sh -s', shell: 'Bash', wrap: w => `sh -s <<EOF\n${line(w)}\nEOF` },
  { name: 'heredoc piped', shell: 'Bash', wrap: w => `cat <<'EOF' | bash\n${line(w)}\nEOF` },
  { name: 'here-string', shell: 'Bash', wrap: w => `bash <<< ${sq(line(w))}` },
  { name: 'echo piped', shell: 'Bash', wrap: w => `echo ${sq(line(w))} | sh` },
  { name: 'printf piped', shell: 'Bash', wrap: w => `printf '%s\\n' ${sq(line(w))} | bash -s` },
  { name: 'source process', shell: 'Bash', wrap: w => `source <(echo ${sq(line(w))})` },
  { name: 'background', shell: 'Bash', wrap: w => `${line(w)} &` },
  { name: 'after background', shell: 'Bash', wrap: w => `true & ${line(w)}` },
  { name: 'subshell', shell: 'Bash', wrap: w => `(${line(w)})` },
  { name: 'group', shell: 'Bash', wrap: w => `{ ${line(w)}; }` },
  { name: 'if', shell: 'Bash', wrap: w => `if true; then ${line(w)}; fi` },
  { name: 'for', shell: 'Bash', wrap: w => `for i in 1; do ${line(w)}; done` },
  { name: 'while', shell: 'Bash', wrap: w => `while true; do ${line(w)}; break; done` },
  { name: 'case', shell: 'Bash', wrap: w => `case x in x) ${line(w)};; esac` },
  { name: 'and', shell: 'Bash', wrap: w => `true && ${line(w)}` },
  { name: 'or', shell: 'Bash', wrap: w => `false || ${line(w)}` },
  { name: 'not', shell: 'Bash', wrap: w => `! ${line(w)}` },
  { name: 'newline', shell: 'Bash', wrap: w => `# note\n${line(w)}` },
  { name: 'time', shell: 'Bash', wrap: w => `time ${line(w)}` },
  { name: 'nohup', shell: 'Bash', wrap: w => `nohup ${line(w)}` },
  { name: 'command', shell: 'Bash', wrap: w => `command ${line(w)}` },
  { name: 'builtin exec', shell: 'Bash', wrap: w => `exec ${line(w)}` },
  { name: 'nice', shell: 'Bash', wrap: w => `nice -n 5 ${line(w)}` },
  { name: 'timeout', shell: 'Bash', wrap: w => `timeout 30 ${line(w)}` },
  { name: 'sudo', shell: 'Bash', wrap: w => `sudo -E ${line(w)}` },
  { name: 'stdbuf', shell: 'Bash', wrap: w => `stdbuf -oL ${line(w)}` },
  { name: 'trap', shell: 'Bash', wrap: w => `trap ${sq(line(w))} EXIT` },
  { name: 'decoded -c', shell: 'Bash', wrap: w => `bash -c "$(echo ${btoa(line(w))} | base64 -d)"` },
  { name: 'decoded eval', shell: 'Bash', wrap: w => `eval "$(base64 --decode <<< ${btoa(line(w))})"` },
  { name: 'eval of a pipe', shell: 'Bash', wrap: w => `eval "$(echo ${sq(line(w))} | cat)"` },
  { name: 'eval of two statements', shell: 'Bash', wrap: w => `eval "$(true; echo ${sq(line(w))})"` },
  { name: '-c of a statement and a pipe', shell: 'Bash', wrap: w => `bash -c "set -e; $(echo ${sq(line(w))} | cat)"` },
  { name: 'decoded in code', shell: 'Bash', wrap: w => `python3 -c "import os,base64; os.system(base64.b64decode('${btoa(line(w))}').decode())"` },
  { name: 'decoded script block', shell: 'PowerShell', wrap: w => `& ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa(line(w))}'))))` },
  { name: 'heredoc $( ) after a quoted )', shell: 'Bash', wrap: w => `cat <<END\n$(echo ")"; ${line(w)})\nEND` },
  { name: 'after a # in arithmetic', shell: 'Bash', wrap: w => `(( 1 # 2 )) || ${line(w)}` },
  { name: 'after a quoted ) and a # in arithmetic', shell: 'Bash', wrap: w => `(( ")" # 2 )) || ${line(w)}` },
  { name: 'case in $( ) with in glued to its (', shell: 'Bash', wrap: w => `echo $(case x in(y) :;; x) ${line(w)};; esac)` },
  { name: 'comment of an unquoted heredoc to bash', shell: 'Bash', wrap: w => `bash <<EOT\n# $(${line(w)}; : "(")\nEOT` },
  { name: 'eval of an item whose key holds a ]', shell: 'Bash', wrap: w => `m=([1+a[0]]=${sq(line(w))}); eval "\${m[@]}"` },
  { name: 'decoded in code char by char', shell: 'Bash', wrap: w => `python3 -c "import os; os.system(${[...line(w)].map(char => `chr(${char.charCodeAt(0)})`).join('+')})"` },
  { name: 'eval of an array item', shell: 'Bash', wrap: w => `declare -A m=([x]=${sq(line(w))}); eval "\${m[x]}"` },
  { name: 'decoded character codes', shell: 'PowerShell', wrap: w => `iex (-join [char[]](${[...line(w)].map(char => char.charCodeAt(0)).join(',')}))` },
  { name: 'decoded iex', shell: 'PowerShell', wrap: w => `iex ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${btoa(line(w))}')))` },
  { name: 'ps nested parens', shell: 'PowerShell', wrap: w => `[void](Write-Output (${line(w)}))` },
  { name: 'script block', shell: 'PowerShell', wrap: w => `& { ${line(w)} }` },
  { name: 'dot script block', shell: 'PowerShell', wrap: w => `. {${line(w)}}` },
  { name: 'Invoke-Command', shell: 'PowerShell', wrap: w => `Invoke-Command -ScriptBlock { ${line(w)} }` },
  { name: 'icm', shell: 'PowerShell', wrap: w => `icm { ${line(w)} }` },
  { name: 'pwsh -c', shell: 'PowerShell', wrap: w => `pwsh -NoProfile -c ${psq(line(w))}` },
  { name: 'powershell -Command', shell: 'PowerShell', wrap: w => `powershell.exe -Command ${psdq(line(w))}` },
  { name: '-EncodedCommand', shell: 'PowerShell', wrap: w => `pwsh -EncodedCommand ${utf16(line(w))}` },
  { name: '-enc', shell: 'PowerShell', wrap: w => `powershell -NoP -enc ${utf16(line(w))}` },
  { name: '-ec', shell: 'PowerShell', wrap: w => `pwsh -ec ${utf16(line(w))}` },
  { name: 'iex', shell: 'PowerShell', wrap: w => `iex ${psq(line(w))}` },
  { name: 'Invoke-Expression', shell: 'PowerShell', wrap: w => `Invoke-Expression -Command ${psdq(line(w))}` },
  { name: 'piped iex', shell: 'PowerShell', wrap: w => `${psq(line(w))} | iex` },
  { name: 'ScriptBlock Create', shell: 'PowerShell', wrap: w => `[scriptblock]::Create(${psq(line(w))}).Invoke()` },
  { name: 'Start-Job', shell: 'PowerShell', wrap: w => `Start-Job { ${line(w)} } | Receive-Job -Wait` },
  { name: 'ps background', shell: 'PowerShell', wrap: w => `${line(w)} &` },
  { name: 'ForEach-Object', shell: 'PowerShell', wrap: w => `1 | ForEach-Object { ${line(w)} }` },
  { name: '%', shell: 'PowerShell', wrap: w => `1 | % { ${line(w)} }` },
  { name: 'ps if', shell: 'PowerShell', wrap: w => `if ($true) { ${line(w)} }` },
  { name: 'try', shell: 'PowerShell', wrap: w => `try { ${line(w)} } finally { }` },
  { name: 'cmd /c', shell: 'PowerShell', runs: 'words', wrap: w => `cmd /c ${line(w)}` },
  { name: 'cmd.exe /c quoted', shell: 'PowerShell', runs: 'words', wrap: w => `cmd.exe /c "${line(w)}"` },
  { name: 'pwsh -c from bash', shell: 'Bash', runs: 'PowerShell', wrap: w => `pwsh -c ${sq(line(w))}` },
  { name: 'bash -c from pwsh', shell: 'PowerShell', runs: 'Bash', wrap: w => `bash -c ${psq(line(w))}` },
  { name: 'ps semicolon', shell: 'PowerShell', wrap: w => `Get-Date; ${line(w)}` },
  { name: 'reversed and piped', shell: 'Bash', wrap: w => `echo ${sq(line(w).split('\n').map(one => [...one].reverse().join('')).join('\n'))} | rev | sh` },
  { name: 'tr -d piped', shell: 'Bash', wrap: w => `echo ${sq(`^${line(w)}`)} | tr -d '^' | bash` },
  { name: 'joined iex', shell: 'PowerShell', wrap: w => `${w.map(psq).join(',')} -join ' ' | iex` },
]

// A small seeded generator (mulberry32), so the cases are the same on every run and every machine.
const random = (seed: number) => () => {
  seed = (seed + 0x6d2b79f5) | 0
  let mixed = Math.imul(seed ^ (seed >>> 15), 1 | seed)
  mixed = (mixed + Math.imul(mixed ^ (mixed >>> 7), 61 | mixed)) ^ mixed
  return ((mixed ^ (mixed >>> 14)) >>> 0) / 4294967296
}

// A wrapper's output is one command line; to nest it again, it is read as a single word list split on blanks, which the
// spelling forms then act on. Only Bash wrappers go around Bash forms, and PowerShell around PowerShell, except that both
// shells start the other (bash -c inside pwsh -c and the reverse).
const cases = (base: Base, count: number, seed: number) => {
  const next = random(seed)
  const pick = <T>(list: readonly T[]) => list[Math.floor(next() * list.length)] as T
  const all: { command: string; shell: Shell; forms: string }[] = []

  for (const form of [...SPELLINGS, ...WRAPPERS]) {
    all.push({ command: form.wrap(base.words), shell: form.shell, forms: form.name })
  }

  while (all.length < count) {
    const inner = pick([...SPELLINGS, ...WRAPPERS])
    const outer = pick(WRAPPERS)
    if ((outer.runs ?? outer.shell) !== inner.shell) continue
    const command = outer.wrap([inner.wrap(base.words)])
    all.push({ command, shell: outer.shell, forms: `${outer.name} > ${inner.name}` })
  }

  return all
}

type Run = (tool: Shell, command: string) => Promise<{ hasRun: boolean; answer: string }>

const runner = ($: EngineInterface, on: On): Run => {
  let hasRun = false

  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', { tool: ['Bash', 'PowerShell'] }, () => {
    hasRun = true
    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  return async (tool, command) => {
    hasRun = false
    const answer = JSON.stringify(await $.tool.call({ tool, command }))
    return { hasRun, answer }
  }
}

// Whether this mod denies the command as written: only those are fuzzed here.
const isMine = async (run: Run, base: Base) => {
  const { hasRun, answer } = await run('Bash', line(base.words))
  return !hasRun && answer.includes(`${base.mod}: `) && !answer.includes('guard failed')
}

// Every mod that carries this file denies at least one of the commands above, or the fuzz would check nothing.
test('this mod denies at least one fuzzed command as written', async ($, on) => {
  const run = runner($, on)
  let mine = 0

  for (const base of BASES) {
    mine += (await isMine(run, base)) ? 1 : 0
  }

  expect(mine).toBeGreaterThan(0)
})

// Misses the shared parser reads right but a mod's own register.ts does not deny yet (Dec 19 fuzz; reported to that mod's owner).
// Each names the mod and the forms, as the case names them. Remove an entry once its mod denies those forms.
const OPEN: readonly { mod: string; forms: RegExp }[] = [
  // xargs handing words on stdin to a reader is found in the line as written, not in what it decodes.
  // Nor is a name that one xargs echo hands to the next (echo | xargs echo .env | xargs cat).
  { mod: 'secret-read-guard', forms: /(?:decoded .*|xargs words from stdin > )xargs words from stdin/ },
  // config-guard decodes a line itself before it asks the parser: not inside code, nor in what an -EncodedCommand holds,
  // nor a list of character codes.
  // It also looks for a guarded path in the line as written, where reversed text names none.
  { mod: 'config-guard', forms: /decoded in code|decoded character codes|-(?:EncodedCommand|enc|ec) > decoded|reversed and piped/ },
]

// 400 cases a command, in tests of 100 so each stays inside the engine's per-test time limit.
const CASES = 400
const CHUNK = 100

for (const [at, base] of BASES.entries()) {
  const all = cases(base, CASES, 1_000 + at)

  for (let from = 0; from < CASES; from += CHUNK) {
    test(`wrapped forms of ${line(base.words)} (${base.mod}) ${from + 1}-${from + CHUNK} are denied`, async ($, on) => {
      const run = runner($, on)

      if (!(await isMine(run, base))) {
        return
      }

      const missed: string[] = []

      for (const { command, shell, forms } of all.slice(from, from + CHUNK)) {
        const isOpen = OPEN.some(open => open.mod === base.mod && open.forms.test(forms))

        // A deny from a guard that threw is no reading of the line: it counts as a miss too.
        const { hasRun, answer } = isOpen ? { hasRun: false, answer: '' } : await run(shell, command)

        if (hasRun || answer.includes('guard failed')) missed.push(`${shell} [${forms}]${hasRun ? '' : ' (guard failed)'} ${command}`)
      }

      expect(missed).toEqual([])
    })
  }
}
