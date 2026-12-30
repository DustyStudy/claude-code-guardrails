// Finds where a command line really runs a given program. The same file sits in aws-guard, secret-read-guard, supply-chain-guard
// and terraform-guard: keep the copies identical.
//
// What a guard gets:
// - invocations(source, binary): the argument list of every call to `binary`. It THROWS Unreadable when the line cannot be read
//   (over 64 KB, nested too deeply, too costly to read), so a guard that does not catch it denies through its own .catch. A
//   wrapper's call (sudo, uv run, ssh host) gives the program it runs; the wrapper's own call too when `binary` names the wrapper.
//   An interpreter's call (python, node, ruby, perl, php, deno, bun, expect, tclsh, lua, osascript; first or after a wrapper)
//   ends with the code it reads on stdin, one word per source, after its written arguments: each heredoc body (python - <<EOF),
//   each here-string's text (python <<< "..."), and for a pipe into it (echo "..." | python) the piped command's arguments joined
//   by spaces, then that command's own heredoc bodies and here-strings (cat <<EOF | ruby). After a wrapper (sudo python - <<EOF)
//   these words are split on whitespace like the wrapper's other arguments. Input from a file or a program (python < f, cat f | python) is not read.
// - unreadable(source): the reason invocations would throw, or undefined; for a guard that wants to say why it denies.
// - DYNAMIC: the last argument of a call whose arguments are not all written out: a $( ), ` `, PowerShell ( ) or brace sequence
//   stood among them, so the shell can add any word there. A guard that reads flags or positions must deny a call it would deny
//   with any word added.
// - invocations(source, binary, true): the same calls with DYNAMIC where each such word stood, not at the end, and a NUL left in a
//   word a quoted substitution is part of ("$(x)" is one word), for a guard that must know what stands before the unread word. A
//   DYNAMIC at the end is one that stood before the program (sudo $(x) prog).
// - namedByShell(source): the argument list of every call whose program the shell names, which invocations cannot match by name:
//   a word with a variable in it ($NPM, ${NPM}, $env:NPM, "$NPM", $NPM.exe, $A$B) or a substitution ($(which npm), "$(x)", ` `),
//   first or as the first such word after a wrapper (sudo $NPM install x, env $(x) prog, env PATH=$P prog). Each list is in invocations(source, binary, true)'s form, the program
//   word itself left out: `$NPM install x` gives ['install', 'x'], `sudo $(x) terraform plan` ['terraform', 'plan']. Throws Unreadable.
//   invocations is unchanged: it still passes over a variable first and takes the next word as the program.

// What `ask` says of a word, kept: Claude Code's engine takes several times as long for a pattern's test as for a look in a Map, and a
// 64 KB line asks the same few words the same questions hundreds of thousands of times. `ask` must depend on the word alone.
const MOST_WORDS = 4096
export const remembered = <Answer>(ask: (word: string) => Answer) => {
  const answers = new Map<string, Answer>()

  return (word: string): Answer => {
    let answer = answers.get(word)

    if (answer === undefined) {
      answer = ask(word)

      // A long word is a line of its own, seldom seen twice.
      if (word.length <= 100) {
        if (answers.size >= MOST_WORDS) {
          answers.clear()
        }

        answers.set(word, answer)
      }
    }

    return answer
  }
}
// The same for a pattern asked of single words. Never one with a g or y flag: its answer depends on lastIndex.
const wordTest = (pattern: RegExp) => ({ source: pattern.source, test: remembered(word => pattern.test(word)) })

// The names of a program's own stdin, as a file it reads its code from.
const STDIN_FILE = /^(-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)$/
// A sed's script, as GNU sed puts it together: its -e/--expression values joined by newlines, or else its first word that is
// no option. A -f file's script is not read, but for one on stdin (-f -), which `stdin` gives.
const sedScript = (args: readonly string[], stdin: () => readonly string[]) => {
  const scripts: string[] = []
  let hasFile = false
  let hasStdin = false
  let plain: string | undefined
  const takeFile = (name = '') => {
    // Read once: a second -f - finds it empty.
    if (STDIN_FILE.test(name) && !hasStdin) {
      hasStdin = true
      scripts.push(...stdin())
    }

    hasFile = true
  }

  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? ''
    const long = /^--([a-z-]+)(=([\s\S]*))?$/.exec(arg)

    if (arg === '--') {
      plain ??= args[i + 1]
      break
    } else if (long !== null) {
      // --expression, --file and --line-length (and their prefixes) take a value, after = or as the next word.
      const value = long[2] === undefined && /^(e|fi|l)/.test(long[1] ?? '') ? args[++i] : long[3]

      if (/^e/.test(long[1] ?? '')) {
        scripts.push(value ?? '')
      }

      if (/^fi/.test(long[1] ?? '')) {
        takeFile(value)
      }
    } else if (/^-./.test(arg)) {
      // Short options group (-nE); -e, -f and -l take the rest of the word or the next word, -i the rest as a suffix.
      for (let at = 1; at < arg.length; at++) {
        const letter = arg[at] ?? ''

        if (/[efl]/.test(letter)) {
          const value = arg.slice(at + 1) || args[++i]

          if (letter === 'e') {
            scripts.push(value ?? '')
          }

          if (letter === 'f') {
            takeFile(value)
          }

          break
        } else if (letter === 'i') {
          break
        }
      }
    } else {
      plain ??= arg
    }
  }

  return scripts.length > 0 || hasFile ? scripts.join('\n') : (plain ?? '')
}

// A sum, or a line number cut out of what grep -n prints for one named file: digits in every shell. A name and a dash and a name
// ($((get-clipboard))), or a name on its own, is a command in PowerShell.
const SUM_PART = String.raw`(?:\d+|\$[A-Za-z]\w*|\$\{[A-Za-z]\w*\})`
const NUMBER_MADE = String.raw`\$\((?:\((?:(?![^()]*[A-Za-z_]\w*-[A-Za-z_])\w+(?:[-+*/%]\w+)+|[ \t]*${SUM_PART}(?:[ \t]*[-+*/%][ \t]*${SUM_PART})+[ \t]*)\)|grep[ \t]+-[EFPiw]*n[EFPiw]*(?:[ \t]*-?m[ \t]*\d+)?[ \t]+(?:'[^'\n-][^'\n]*'|"[^"$\x60\\\n-][^"$\x60\\\n]*"|\w+)[ \t]+(?:[\w./~][\w./:~-]*|"(?:\$\w+/)?[\w./~][\w ./:~-]*")(?:[ \t]*\|[ \t]*(?:head|tail)[ \t]+(?:-n[ \t]*)?-?\d+)?[ \t]*\|[ \t]*cut[ \t]+-d[ \t]?(?::|':'|":")[ \t]+-f[ \t]?1(?:[ \t]*\|[ \t]*(?:head|tail)[ \t]+(?:-n[ \t]*)?-?\d+)?[ \t]*)\)`
const LINE = String.raw`(?:${NUMBER_MADE}|\d+|\\?\$(?:\w+|\{\w+\})?|/[^/"'\n\\\x60$]*/)`
const NUMBERED = new RegExp(String.raw`(?<![\w.-])sed(?:[ \t]{1,9}-[nEru]{1,9}){0,4}[ \t]{1,9}(?:-e[ \t]{0,9})?"?${LINE}(?:,[+~]?${LINE})?(?=[ \t]*[pdq=])`, 'g')
const EACH_NUMBER = new RegExp(String.raw`${NUMBER_MADE}|\$(?:\w+|\{\w+\})(?=,)|\$\{\w+\}(?=[ \t]*[pdq=]|$)`, 'g')
// The names the line sets to nothing but such numbers: every other mention is a use.
const SET_NUMBER = new RegExp(String.raw`(?<![\w$.-])([A-Za-z_]\w*)(?:=(?:${NUMBER_MADE}|\d+)(?=[\s;]|$)| in (?:${NUMBER_MADE}|\d+)(?=[ \t]*(?:[;\n]|$)))`, 'g')
const SETS_NAME = /\b(?:printf|read|readarray|mapfile|declare|typeset|local|export|readonly|unset|getopts|let|wait)\b/
// A name set without being written out: a program or a name out of a variable, an escape ($'\x6e') or an indirect ${!x}.
const HIDES_NAME = /(?:^|[;&|({\n]|\b(?:then|do|else|builtin|command|env|sudo)\s)[ \t]*\$|\$'[^'\n]*\\|\$\{!/
const numbersOf = (text: string): ReadonlySet<string> => {
  const names = new Set([...text.matchAll(SET_NUMBER)].map(([, name = '']) => name))
  const rest = text.replace(SET_NUMBER, ' ').replace(new RegExp(NUMBER_MADE, 'g'), ' ')

  return new Set([...(SETS_NAME.test(rest.replace(/["'\\]/g, '')) || HIDES_NAME.test(rest.replace(/"/g, '')) ? [] : names)].filter(name => !new RegExp(String.raw`(?<![\w$-]|\$\{)${name}(?!\w)`).test(rest)))
}
// Where the line may give those programs or names another meaning.
const RENAMES = /\b(?:function|filter)\s+[^\s(){}'"]+\s*[({]|\$args\b|\bparam\s*\(|\b(?:(?:set-|new-|un)?alias|sal|nal|enable|hash|eval|import-module|ipmo|source|(?:set-|new-)?variable|[sn]v|PATH|BASH_ENV|LD_PRELOAD|GREP_OPTIONS)\b|\([ \t]*\)|\$\{?\w+\}?[ \t]*[-+*/%:]?=(?!=)|\$\w+[ \t]+in\b|-(?:[oepwi]v|\w*variable)\b|(?:^|[;&|({\n])[ \t]*\.[ \t]/i
// The line with a digit for each such number that is the line number of a sed, its body handed on.
const withNumbers = (text: string, names: ReadonlySet<string>, nested: (body: string) => void) => {
  const bodies: string[] = []
  const out = text.replace(NUMBERED, all =>
    all.replace(EACH_NUMBER, one => {
      if (one.endsWith(')')) {
        bodies.push(one.slice(2, -1))
      } else if (!names.has(one.replace(/[${}]/g, ''))) {
        return one
      }

      return '1'
    }),
  )

  // After the replacement: reading a body uses the same patterns.
  bodies.forEach(body => nested(body))

  return out
}

// Whether a sed script runs a command line: GNU sed's e command (e, 1e prog, /x/Ie, 0~1e, 1{e}) or an s command with the e
// flag (s/a/b/e, s|a|b|ge). The script is read command by command as GNU sed reads it; one it cannot read counts as one that
// runs, as sed refuses it anyway, unless isLenient: the same command is judged whole beside this reading of it. onFile is told of
// each command that names a file (r, w).
const isSedExec = (script: string, isLenient = false, onFile = () => {}) => {
  let at = 0
  const peek = () => script[at] ?? ''
  const skip = (pattern: RegExp) => {
    while (at < script.length && pattern.test(peek())) {
      at++
    }
  }
  const fail = () => {
    throw new Error('sed')
  }
  // A /regex/ or an s or y part, up to its closing delimiter; a backslash escapes the next character.
  const delimited = (delimiter: string) => {
    if (delimiter === '' || delimiter === '\n' || delimiter === '\\') {
      fail()
    }

    for (; at < script.length; at++) {
      if (peek() === '\\') {
        at++
      } else if (peek() === delimiter) {
        at++
        return
      }
    }

    fail()
  }
  const address = () => {
    if (/\d/.test(peek())) {
      skip(/\d/)
      skip(/[ \t]/)

      if (peek() === '~') {
        at++
        skip(/[ \t]/)
        skip(/\d/)
      }
    } else if (peek() === '$') {
      at++
    } else if (peek() === '/' || peek() === '\\') {
      at += peek() === '\\' ? 1 : 0
      delimited(script[at++] ?? '')
      skip(/[IM \t]/)
    } else {
      return false
    }

    return true
  }
  const toLineEnd = () => {
    const end = script.indexOf('\n', at)
    at = end === -1 ? script.length : end
  }
  const label = () => {
    skip(/[ \t]/)
    skip(/[^\s;}]/)
  }
  const end = () => {
    skip(/[ \t]/)

    if (at < script.length && !/[;\n}#]/.test(peek())) {
      fail()
    }
  }

  try {
    for (;;) {
      skip(/[\s;]/)

      if (at >= script.length) {
        return false
      }

      // A guard may ask with a name it does not know left out (,9p for $a,9p): sed refuses that, and what follows is read as before.
      // Only at the script's start: behind ${n} a comma is what is left of an address nobody read.
      if (address() || (at === 0 && peek() === ',')) {
        skip(/[ \t]/)

        if (peek() === ',') {
          at++
          skip(/[ \t]/)

          if (/[+~]/.test(peek())) {
            at++
            skip(/[ \t]/)
            skip(/\d/)
          } else if (!address() && !/[pdq=]/.test(peek())) {
            fail()
          }
        }
      }

      skip(/[ \t!]/)
      const command = script[at++] ?? ''

      if (command === 'e') {
        return true
      } else if (command === 's') {
        const delimiter = script[at++] ?? ''
        delimited(delimiter)
        delimited(delimiter)
        skip(/[gpiImM\d \t]/)

        if (peek() === 'e') {
          return true
        } else if (peek() === 'w') {
          onFile()
          toLineEnd()
        }

        end()
      } else if (command === 'y') {
        const delimiter = script[at++] ?? ''
        delimited(delimiter)
        delimited(delimiter)
        end()
      } else if (/[aic]/.test(command)) {
        // Text to the line's end; a backslash escapes the next character, a newline too (a\ then lines).
        for (; at < script.length && peek() !== '\n'; at++) {
          at += peek() === '\\' ? 1 : 0
        }
      } else if (/[rRwW#]/.test(command)) {
        command === '#' || onFile()
        toLineEnd()
      } else if (/[btT:v]/.test(command)) {
        label()
        end()
      } else if (/[qQlL]/.test(command)) {
        skip(/[ \t]/)
        skip(/\d/)
        end()
      } else if (/[=dDgGhHnNpPxzF]/.test(command)) {
        end()
      } else if (!/[{}]/.test(command)) {
        fail()
      }
    }
  } catch {
    return !isLenient
  }
}

// A word that sed refuses as a script before it runs anything: an address with no command, a letter that is no command, or letters
// behind a command that takes none. Such a sed is a word of another program (grep -n "sed" a/b.ts).
const NO_SCRIPT = /^(?:\d+|[A-CEI-KMOSU-VX-Zfjkmou][\w.:/-]*|[=dDgGhHnNpPxzFlLqQ][a-df-z][\w-]*)$/
// A value the shell fills in may be another by then (n=5; read n < x; sed "$n" f), so NO_SCRIPT is asked of written words only.
// One that goes on past what looks like its end (sed 1,5e f, cut at the , by PowerShell) is not written out either.
const FILLS_SED = /\$|%\w+%|sed(?:\.exe)?[ \t]+[\w.:/-]+(?![\w.:/-])[^\s;&|)]/i
// A path's folder may be filled in before the first sed only (node $S/run.mjs sed 80): behind one it may be sed's script (sed <y $r/p).
const isSedWrittenOut = (source: string): boolean => {
  const text = source.replace(/["'\\]/g, '')
  const at = text.search(/sed/i)

  return !FILLS_SED.test(text.slice(0, at).replace(/\$(?:\w+|\{\w+\})(?=\/)/g, '') + text.slice(at))
}

// A command that runs another: its target can sit anywhere after it.
const WRAPPER =
  /^(builtin|npx|pnpx|bunx|bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|busybox|eval|env|g?xargs|find|g?nice|ionice|g?stdbuf|doas|watch|parallel|chroot|setsid|unbuffer|script|flock|firejail|systemd-run|cmd|powershell|pwsh|wsl|sudo|run0|g?time|g?timeout|g?nohup|genv|winpty|exec|command|call|start|start-process|saps|invoke-expression|iex|invoke-command|icm|coproc|trap|su|runuser|pkexec|runas|sg|unshare|nsenter|taskset|chrt|numactl|strace|ltrace|torsocks|proxychains4?|caffeinate|xvfb-run|dbus-run-session|ssh-agent|fakeroot|tmux|screen|nocorrect|noglob|repeat|aws-vault|op|doppler|direnv|mise|asdf|dotenv|envchain|nix-shell|nix|devbox|saml2aws|aws-okta|awsume|assume|granted|chamber|infisical|dotenvx|teller|sops|aws-sso|aws2-wrap|cross-env|env-cmd|pkgx|hyperfine|watchexec|prlimit|setpriv|nu|aws-runas|envconsul|summon|uvx?|pipx|snap|volta|fnm|nvm|flatpak-spawn|poetry|conda|mamba|micromamba|pixi|pipenv|hatch|pdm|rye|gsudo|ssh|sshpass|wt|conhost|mintty|xterm|konsole|gnome-terminal|alacritty|kitty|wezterm|bwrap|pueue|tsp|dtach|zellij|gosu|su-exec|tini|dumb-init|chpst|rtx|aqua|socat|forfiles|wmic|vagrant|gcloud|az|distrobox|toolbox|lxc|incus|machinectl|systemd-nspawn|schroot|proot|rlwrap|sem|retry|entr|chronic|ifne|faketime|eatmydata|nsjail|valgrind|gdb|lldb|psexec(64)?|paexec|cpulimit|trickle|catchsegv|ld\.so|ld-(linux|musl)[\w.-]*|setarch|linux32|linux64|i386|x86_64|arch|perf|cgexec|toybox|pcalua|s?ccache|rr|daemonize|start-stop-daemon|runcon|systemd-cat|systemd-inhibit|with-contenv|s6-[\w-]+|setuidgid|envuidgid|envdir|softlimit|setlock|srun|salloc|sbatch|mpirun|mpiexec|wine(64)?|qemu-[\w-]+|box64|guix|scl|sandbox-exec|torify|tsocks|concurrently|nodemon|heaptrack|minijail0|grc|pee|multipass|limactl|lima|mosh|buildah|crictl|lxc-attach|flox|corepack|vault-env|vaultenv|envwarden|berglas|bws|phase|secrethub|vlt|hcp|gopass|pass-env|godotenv|kubie|aws-export-credentials|with-secrets)(\.exe)?$/i
// A tool with many verbs of its own, one of which runs the words after it as a command (bundle exec prog, npm exec -- prog, ip netns
// exec NAME prog, cmake -E env A=1 prog, git bisect run prog, git submodule foreach 'prog ...'): that verb, a word that must stand
// before it, and how many words stand between it and the program. Only what follows the verb is a command, so npm install x is none.
const LAUNCHER = /^(?:.*[\\/])?(bundle|npm|pnpm|yarn|bun|rbenv|pyenv|nodenv|goenv|rustup|ip|cmake|git|pulumi|esc|lerna|nx|turbo|gum|just|rtk)(?:\.(?:exe|cmd))?$/i
const LAUNCHES: Record<string, readonly [verb: RegExp, after?: RegExp, names?: number, valued?: RegExp]> = {
  npm: [/^(exec|x)$/],
  pnpm: [/^(exec|dlx)$/],
  yarn: [/^(exec|dlx)$/],
  bun: [/^x$/],
  rustup: [/^run$/, undefined, 1],
  ip: [/^exec$/, /^(netns|vrf)$/, 1],
  cmake: [/^(env|time|chdir)$/, /^-E$/],
  git: [/^(run|foreach)$/, /^(bisect|submodule)$/],
  pulumi: [/^run$/, /^env$/, 1, /^(-l|--lifetime|-C|--cwd|--color|-v|--verbose|--tracing|--profiling|--memprofilerate)$/],
  esc: [/^run$/, undefined, 1, /^(-l|--lifetime|--env)$/],
  just: [/^(-c|--command)$/],
  rtk: [/^(proxy|err|test|summary)$/],
  lerna: [/^exec$/, undefined, 0, /^(--scope|--ignore|--concurrency|--since|--loglevel|--max-buffer|--profile-location|--include-dependents|--exclude-dependents)$/],
  nx: [/^exec$/, undefined, 0, /^(-p|--projects?|-t|--targets?|-c|--configuration|--exclude|--parallel|--base|--head|--files|--runner|--output-?style)$/i],
  turbo: [/^exec$/, undefined, 0, /^(-F|--filter|--cwd|--concurrency|--cache-dir|--log-order|--output-logs|--team|--token|--api)$/],
  gum: [/^spin$/, undefined, 0, /^(-s|--spinner|--title|-a|--align|--timeout|--padding|--margin|--spinner\.\S+|--title\.\S+)$/],
}
const LAUNCH_GROUP = /^(workspaces?|foreach|submodule|bisect|netns|vrf|env)$/
const LAUNCH_VALUED = /^(-p|--package|-w|--workspace|-C|--dir|--prefix|--filter)$/
// A program word that is nothing, or a wrapper, where its variable is not set as the line hopes (${DRY_RUN:+echo} prog verb,
// ${SUDO:-env} prog verb, "${RUNNER[@]}" prog verb): the words after it are the command.
// shortcut: another default (${TOOL:-docker} rm x) is taken for the program itself; the words after it are not read as a call.
const MAYBE_PREFIX = wordTest(/^\$\{\w+(?:\[[@*]\](?::?[-+][^{}]*)?|:?\+[^{}]*|:?[-=](?:|echo|env|command|builtin|exec|sudo|doas|time|nohup|nice)(?:[ \t][^{}]*)?)\}$/)
const launcherName = remembered(word => LAUNCHER.exec(word)?.[1]?.toLowerCase() ?? '')
// rtk runs the words after it and shortens what they print (rtk git push), or those after one of its own verbs (rtk proxy git push).
const RTK = /^(?:.*[\\/])?rtk(?:\.exe)?$/i
const RTK_VERB = /^(proxy|err|test|summary)$/
// Where what rtk runs starts, past rtk's own options, none of which takes a value (rtk -v git push), or `at` for one of its verbs.
const rtkEnd = (words: readonly string[], at: number) => {
  let end = at + 1

  while (/^-/.test(words[end] ?? '')) {
    end++
  }

  return RTK_VERB.test(words[end] ?? '') ? at : end
}
// The command with such a launch gone, its program in the tool's place (sudo bundle exec prog a is sudo prog a too), or undefined.
const launched = (command: Command): Command | undefined => {
  const { raw, words } = command
  const dynamic = [...command.dynamic]
  let first = 0

  while (first < raw.length && isLead(raw, first)) {
    first += /^\d*[<>]+[&|]?$/.test(raw[first] ?? '') ? 2 : 1
  }

  const isWrapped = WRAPPER_NAME.test(words[first] ?? '')

  for (let at = first; at < (isWrapped ? words.length : first + 1); at++) {
    const end = at !== first ? at : MAYBE_PREFIX.test(words[at] ?? '') ? at + 1 : RTK.test(words[at] ?? '') ? rtkEnd(words, at) : at

    if (end > at && end < words.length) {
      const moved = (list: readonly number[]) => list.flatMap(one => (one < at ? [one] : one >= end ? [one - end + at] : []))
      const without = (list: readonly string[]) => list.filter((_, i) => i < at || i >= end)

      return { ...command, raw: without(raw), words: without(words), dynamic: moved(command.dynamic), glued: moved(command.glued), joins: moved(command.joins), targets: moved(command.targets) }
    }

    const name = launcherName(words[at] ?? '')

    if (name === '') {
      continue
    }

    const [verb, after, count = 0, valued = LAUNCH_VALUED] = LAUNCHES[name] ?? [/^exec$/]
    let to = at + 1

    // Up to the verb only the tool's options, their values and its groups may stand.
    while (to < Math.min(words.length, at + 24) && !(verb.test(words[to] ?? '') && (after === undefined || words.slice(at + 1, to).some(word => after.test(word)))) && (/^-/.test(words[to] ?? '') || LAUNCH_GROUP.test(words[to] ?? '') || /^(-.*|workspace)$/.test(words[to - 1] ?? '') || words[to - 2] === '--set')) {
      to++
    }

    if (!verb.test(words[to] ?? '')) {
      continue
    }

    const isForeach = words[to] === 'foreach'
    let names = words[to] === 'chdir' ? 1 : /^ip$/.test(name) && words.slice(at + 1, to).some(word => /^-a(ll)?$/.test(word)) ? 0 : count

    for (to++; to < words.length; to++) {
      const word = words[to] ?? ''

      if (/^-/.test(word)) {
        to += valued.test(word) ? 1 : 0

        if (word === '--' && names === 0) {
          to++
          break
        }
      } else if (names > 0 && dynamic.includes(to)) {
        // The name is a substitution, which is no word here.
        names = 0
        dynamic.splice(dynamic.indexOf(to--), 1)
      } else if (names-- <= 0) {
        break
      }
    }

    if (to >= words.length && !dynamic.includes(to)) {
      continue
    }

    // foreach hands its words to a shell, and so do lerna, nx and turbo.
    const instead = (isForeach || /^(lerna|nx|turbo)$/.test(name)) && words.slice(to).some(word => /\s/.test(word)) ? ['eval'] : []
    const moved = (list: readonly number[]) => list.flatMap(one => (one <= at ? [one] : one >= to ? [one - to + at + instead.length] : []))
    const spliced = (list: readonly string[]) => [...list.slice(0, at), ...instead, ...list.slice(to)]

    return { ...command, raw: spliced(raw), words: spliced(words), dynamic: moved(dynamic), glued: moved(command.glued), joins: moved(command.joins), targets: moved(command.targets) }
  }

  return undefined
}
// What can stand before a command's first word: VAR=x (its value may hold a line break), !, a keyword, a redirection, PowerShell's
// dot call and `$out =`.
const LEAD = wordTest(/^(\w+(\[[^\]]*\])?\+?=.*|!|-|\.|if|then|else|elif|do|while|until|\d*[<>].*|(\[[^\]]*\])*\$[\w:.{}[\]]*|[-+*/%]?=)$/s)
// PowerShell's return, throw and exit run a command given after them (return terraform destroy); a value there ($x, 'x', 1) is none.
// So does the in of foreach ($x in prog verb), and return $x = prog verb sets $x first.
const RETURNS = wordTest(/^(return|throw|exit)$/i)
const IN = wordTest(/^in$/i)
const isLead = (raw: readonly string[], at: number) =>
  LEAD.test(raw[at] ?? '') ||
  (RETURNS.test(raw[at] ?? '') && (/^[A-Za-z.~\\/]/.test(raw[at + 1] ?? '') || (/^(\[[^\]]*\])*\$\w/.test(raw[at + 1] ?? '') && /^[-+*/%]?=$/.test(raw[at + 2] ?? '')))) ||
  (IN.test(raw[at] ?? '') && /^\$\w+$/.test(raw[at - 1] ?? '') && /^[A-Za-z.~\\/]/.test(raw[at + 1] ?? ''))
// A PowerShell assignment with a target LEAD does not read: a type apart from its variable ([string] $x =), one with brackets in it
// ([string[]]$x =), a list ($a, $b =), an index or member ($h['k'] =, $h[$i + 1].x =), a static one ([T]::X =), ??= or an operator
// glued to one side ($x= prog). Before a word that can be a program only.
const PS_TYPE = String.raw`\[(?:[^[\]\n]|\[[^[\]\n]{0,200}\]){1,200}\]`
const PS_TARGET = String.raw`(?:${PS_TYPE}[ \t]*)*(?:\$(?:\{[^{}\n]{1,200}\}|[\w:]+)|(?<=\])::\w+)(?:\.\w+|${PS_TYPE})*`
const PS_ASSIGNED = String.raw`${PS_TARGET}(?:[ \t]*,[ \t]*${PS_TARGET})*[ \t]*(?:[-+*/%]|\?\?)?=(?![=~])[ \t]*`
const PS_START = String.raw`(^|[\n;|&({=]|\b(?:return|throw|exit)[ \t])[ \t]*`
const PS_ASSIGNMENT = new RegExp(String.raw`${PS_START}((?:${PS_ASSIGNED})+)(?=[A-Za-z.~\\/])`, 'g')
// PS_ASSIGNMENT reads a chain ($a=$b=...) again from each of its parts: one this long takes seconds, and no real line holds one.
const PS_LONG_CHAIN = new RegExp(`${PS_START}(?:${PS_ASSIGNED}){400}`)
const PLAIN_TARGET = /^(?:(?:\[[^\]]*\])*\$[\w:.{}[\]]*(?:[ \t]+[-+*/%]?=[ \t]+|[-+*/%]?=(?![ \t])))+$/
const withoutTargets = (text: string) => {
  if (PS_LONG_CHAIN.test(text)) {
    throw new Unreadable('the command chains too many assignments to read')
  }

  return text.replace(PS_ASSIGNMENT, (whole: string, before: string, targets: string) => (PLAIN_TARGET.test(targets) ? whole : `${before} `))
}
// PowerShell's assignment written as one word: $out=terraform runs terraform.
const ASSIGNED = /^(?:\[[^\]]*\])*\$[\w:.{}[\]]+[-+*/%]?=(.+)$/s
// A heredoc's opening: its - (<<- drops leading tabs) and its tag word as written, which bash cooks as a word: <<\EOF, <<"E"OF
// and <<'EOF' all end at a line EOF, and any quote or backslash in it keeps $( ) in the body unexpanded. <<< is a here-string.
const OPENER = /<<(?!<)(-?)[ \t]*((?:\$'(?:[^'\\\n]|\\[^\n])*'|[^\s;&|()<>'"\\]|\\[^\n]|'[^'\n]*'|"[^"\n]*")+)/y
const OPENER_EXACT = /<(?:\\\n)*<(?!(?:\\\n)*<)(?:\\\n)*(-?)(?:[ \t]|\\\n)*((?:\$'(?:[^'\\\n]|\\[^\n])*'|[^ \t\n;&|()<>'"\\]|\\[\s\S]|'[^'\n]*'|"(?:[^"\\\n]|\\[\s\S])*")+)/y
// A shell named on a heredoc's opening line, or piped the heredoc after its end, reads the body as its script: bash <<EOF,
// cat <<EOF | sh, and cat <<EOF | ... EOF sh. make -f - reads it as its makefile, whose recipes run.
// source and . read it too where they are the program (. /dev/stdin <<EOF, not cp x . <<EOF or cat > source <<EOF), after
// VAR=x, a redirection, builtin, a wrapper (command, eval, exec, sudo, time, coproc), !, {, a keyword (if, then, do, while) and
// their flags, at the line's start or after ; | & ( ) or the first { of a run (case x in x) source, f() { source, coproc JOB { source). Matched against the line as
// written and with its quotes and backslashes gone, as the shell drops them from a name (sou""rce, b\ash).
const SHELL = /(^|[\s;|&(\\/"'])(bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|pwsh|powershell|cmd|nu)(\.exe)?(?=[\s;|&)"'<>]|$)/i
// The shell's own names for one ($SHELL x, ${BASH:-bash} x), and $0 where a command starts (awk's $0 is followed by no word).
const OWN_SHELL = /\$\{?(?:SHELL|BASH)\b|(?:^|[;&|(\n])[ \t]*["']?\$(?:0|\{0\})["']?(?:[ \t]+[\w./$"'<-]|[ \t]*(?:\n|$))/i
const MAKE_STDIN = /(^|[\s;|&(\\/"'])[bgp]?make(\.exe)?\s[^;|&\n]{0,200}?(-[a-z]*f\s*|--(make)?file(=|\s+))["']?(-|\/dev\/stdin|\/dev\/fd\/0|\/proc\/self\/fd\/0)["']?(?=[\s;|&)]|$)/i
// make -f <(printf 'x:\n\tprog verb'), its words up to the bare <.
const MAKE_FILE = /(^|[\s\\/])(?:[bgp]?make|just)(\.exe)?\s(?:[^\n]*\s)?(-[a-z]*f|--(make|just)?file=?)\s*<?$/i
// A redirection is one word (2>/dev/null, <<<x) or a bare one and its target (2> /dev/null); the target is never a redirection
// itself (2> 2>). Each word is taken once, by the first way that reads it ((?=(...))\2 does not backtrack): a target that also
// reads as a word of its own (2> -x, 2> time) would otherwise double the work for each one.
const SOURCE_LINE = new RegExp(
  String.raw`(^|[;|&()]|(?<!\{\s*)\{)\s*(?:(?=((?:\w+(?:\[[^\]\s]*\])?\+?=\S*|\d*[<>]+&?[ \t]+(?!\d*[<>])[^\s;|&]+|\d*[<>][^\s;|&]*|builtin|${WRAPPER.source.slice(1, -1)}|!|\{|if|then|else|elif|do|while|until|-[\w-]*)\s+))\2)*(source|\.)(?=\s)`,
)
// A line that runs make or just: text it reads as a script is read as recipes too, their @, - and + prefixes and line continuations
// gone and $(shell ...) taken as $(...).
const MAKES = /(^|[\s;&|(\\/"'])([bgp]?make|just)(\.exe)?(?=[\s;&|)"']|$)/i
const asRecipes = (text: string) => text.replace(/\\\r?\n[ \t]*/g, '').replace(/^([ \t]*)>?[@+-]*/gm, '$1').replace(/\$\(shell[ \t]/g, '$(').replace(/^\s*shell\s+/, '')
const readsHeredoc = (line: string) => [line, line.replace(/\$?["']|\\/g, '')].some(one => SHELL.test(one) || OWN_SHELL.test(one) || SOURCE_LINE.test(one) || MAKE_STDIN.test(one))
// A function or alias defined anywhere in the command (f() { source /dev/stdin; }, function f { . x; }, alias s='bash') whose
// call can read its input as a script: then every heredoc, here-string and pipe in the command is read as one. A guess toward
// reading: any definition and any source, ., eval, read, xargs or shell word anywhere count, as the body is not matched to the call.
const DEFINES = /\w\s*\(\s*\)|\bfunction\s|\b(alias|set-alias|new-alias|sal|nal)\s/i
const SOURCE_WORD = /(^|[\s;&|({=])(source|\.|eval|read|xargs|parallel|iex|invoke-expression)(?=[\s;&|)}<>]|$)/i
const definesReader = (source: string) =>
  [source, source.replace(/\$?["']|\\/g, '')].some(one => DEFINES.test(one) && (SOURCE_WORD.test(one) || SHELL.test(one)))
// A command that writes a file and runs it (cat > x.sh <<EOF ... EOF; bash x.sh, echo "..." > x.ps1; & C:\t\x.ps1, cat > x.py <<EOF
// ... EOF; python x.py) runs what it wrote. A file counts as run when the last part of its path stands again anywhere in the
// command, so however it is run (after VAR=x, any wrapper, xargs, gc | iex, Start-Process) does not matter. Then the command is
// read like one that defines a reader (every heredoc, here-string and pipe as a script), the words echo, printf and each writer
// are handed are read as a script too, and its heredoc bodies are handed as code to an interpreter that runs a written name.
// shortcut: a file written by code (python -c "open('x','w')...") or through a descriptor (exec 3>x; echo ... >&3) is not followed
// unless its name is also written to some other way; nor is a file written by one command and run by a later one.
// A redirection's target, and each word after a program that writes or copies a file (up to 400 characters, to its command's end).
// Both start at a fixed character and read ahead a bounded way, so a 64 KB line stays linear.
// bash's >&file writes the file too, where the word is no descriptor (>&2, >&-).
const REDIRECT_TO = /(?<![>|])&?>>?(?:\||&(?![ \t]*(?:\d+-?|-)(?=[\s;&|()<>]|$)))?[ \t]*(["']?)([^\s;&|()<>"'`]+)/g
const WRITE_WORD =
  /(?<![\w.-])(tee|tee-object|set-content|add-content|out-file|sc|ac|ni|new-item|cp|copy|copy-item|cpi|install|mv|move|move-item|mi|dd|ln|rsync|sponge)(\.exe)?(?=[ \t])|((write|append)all(text|lines|bytes)(async)?|createtext|appendtext|openwrite|create)\s*\(/gi
const WRITER = /^(.*[\\/])?(tee|tee-object|set-content|add-content|out-file|sc|ac|ni|new-item|dd|sponge|echo|printf|write-output|write-host)(\.exe)?$|(write|append)all(text|lines|bytes)|createtext|appendtext|openwrite/i
// What is no file: a device, a descriptor's path and Windows' NUL.
// Set-Content's -Value and Out-File's -InputObject, by any prefix.
const WRITTEN_VALUE = /^-(?:v(?:a(?:l(?:ue?)?)?)?|in(?:p(?:u(?:t\w*)?)?)?):?$/i
const DEVICE = /^(\/dev\/(null|std(in|out|err)|tty\w*|fd\/\d+|pts\/\d+|(tcp|udp)\/.*)|\/proc\/[\w/]*fd\/\d+|(.*[\\/])?nul|\$null)$/i
// The names of the files a command writes, or undefined when there are too many to check (every one then counts as run).
const writtenNames = (source: string, most = 64): string[] | undefined => {
  const names = new Set<string>()
  // A bare number after a program that writes is mostly an option's value (install -m 755, dd bs=1), not after tee.
  const add = (word: string, isFile: boolean) => {
    const path = word.replace(/["'`]/g, '')
    const name = path.split(/[\\/]/).pop() ?? ''

    if (name !== '' && !/^(-.*|\.+)$/.test(name) && !DEVICE.test(path) && (isFile || !/^\d+$/.test(path))) {
      names.add(name)
    }
  }

  for (const match of source.matchAll(REDIRECT_TO)) {
    add(match[2] ?? '', true)
  }

  for (const match of source.matchAll(WRITE_WORD)) {
    const from = (match.index ?? 0) + match[0].length
    const rest = source.slice(from, from + 400)
    const end = rest.search(/[;&|\n]/)

    if (end < 0 && from + 400 < source.length) {
      return undefined
    }

    for (const word of (end < 0 ? rest : rest.slice(0, end)).split(/[\s,()=]+/)) {
      add(word, match[1] === 'tee')
    }
  }

  return names.size > most ? undefined : [...names]
}
// The command as written names are matched in: lower case, quotes dropped, ${f} as $f (bash "$f" runs what cat > "${f}" wrote).
const plainNames = (source: string) => source.toLowerCase().replace(/["'`]/g, '').replace(/\$\{(\w+)\}/g, '$$$1')
// And as bash cooks them: $'...' decoded and backslashes gone (bash run\.sh). A Windows path is matched as written, above.
const cookedNames = (source: string) => plainNames(source.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (_, inner: string) => decode(inner)).replace(/\$(?=")|\\(?=\S)/g, ''))
// A word's file name as written names are kept.
const nameOf = (word: string) => plainNames(word.split(/[\\/]/).pop() ?? '')
// Whether a written name stands at least twice in the command: where it is written, and where it is run.
const isRunAgain = (source: string, name: string) => {
  let seen = 0

  for (let at = source.indexOf(name); at >= 0 && seen < 2; at = source.indexOf(name, at + 1)) {
    const after = source.slice(at + name.length, at + name.length + 2)

    seen += /[\w.-]/.test(source[at - 1] ?? '') || /^([\w-]|\.\w)/.test(after) ? 0 : 1
  }

  return seen >= 2
}
// A written name counts as run when it stands again and either looks like a script (a script's extension, or none) or the line
// runs something that could take it (a shell, source or ., an interpreter, make, xargs, iex, Start-Process or PowerShell's &): so
// a notes.txt written and then handed to git add does not, while bash notes.txt does. A makefile counts beside make or just.
const SCRIPTISH = /\.(sh|bash|zsh|ksh|fish|ps1|psm1|bat|cmd|py|js|mjs|cjs|ts|rb|pl|php|lua|tcl|exp|awk|sed)$/i
const RUNNER_WORD =
  /(^|[\s;&|(])(source|\.|g?make|just|i?python[\d.]*|py|node(js)?|deno|bun|perl|ruby|php|lua|tclsh|expect|osascript|iex|invoke-expression|start-process|saps|g?xargs|parallel)(\.exe)?(?=[\s;&|)<>]|$)|(^|[\s;|(])&(?=\s)/i
// A file only an interpreter runs, as its own code (cat > x.py <<EOF ... EOF; python x.py): its heredoc bodies go to that
// interpreter and are not also read as a shell script. Not when the line has a shell, source or ., a runner that hands it on, or
// runs the file as a program (bash x.py, . x.py, ./x.py with a shebang).
const CODE_FILE = /\.(py|js|mjs|cjs|ts|rb|pl|php|lua|tcl|exp)$/i
const HANDS_ON = /(^|[\s;&|(])(source|\.|g?make|just|iex|invoke-expression|start-process|saps|g?xargs|parallel|exec|env|sudo|doas|nohup|time|nice|timeout|watch|eval)(\.exe)?(?=[\s;&|)<>]|$)|(^|[\s;|(])&(?=\s)/i
const INTERPRETER = '(^|[\\s;&|(])(i?python[\\d.]*|py|node(js)?|deno|bun|perl|ruby|php|lua|tclsh|expect)(\\.exe)?(\\s+-\\S+)*\\s+\\S*'
// A name set to a shell (PY=bash; $PY x.py, alias python=bash).
const NAMED_SHELL = /=(?:[^\s;&|()]*[\\/])?(?:bash|sh|zsh|dash|ksh|ash)(?:\.exe)?(?=[\s;&|)<>]|$)/i
const isCodeOnly = (source: string, name: string) =>
  CODE_FILE.test(name) &&
  !SHELL.test(source) &&
  !NAMED_SHELL.test(source) &&
  !OWN_SHELL.test(source) &&
  // A file whose text is a command ($(cat x.py)).
  !isEvaluatedFile(source, name) &&
  !HANDS_ON.test(source) &&
  // node /tmp/x.cjs hands the file to node; what is left must not run it (./x.py, /tmp/x.py).
  !isProgram(source.replace(new RegExp(`${INTERPRETER}${name.replace(/[^\w]/g, '\\$&')}(?=[\\s;&|)]|$)`, 'gi'), '$1'), name)
const MAKEFILE = /^(gnu)?makefile$|\.mk$|^justfile$/i
// find or xargs handing files to a shell, or running them: any written file may be one of them.
const RUNS_FOUND =
  /(?:\s-(?:exec|ok)(?:dir)?|(?:^|[\s;&|(])(?:g?xargs|parallel)(?:\.exe)?)\s(?:[^;&|\n]{0,200}?[\s\\/])?(?:bash|sh|zsh|dash|ksh|ash)(?![^\s;&|)}])(?!\s+-\w*c\s)|\s-(?:exec|ok)(?:dir)?\s+\{\}/i
// A file whose text the shell runs as a command: eval "$(cat x)", $(cat x) or $(<x) where a command starts, and a loop that reads
// x and runs each line (while read -r l; do $l; done < x). Matched in the line as written names are, its quotes gone.
// shortcut: `cat x` where a command starts is not told from cat x; $(...) is.
const EVALS = String.raw`(?:^|[;&|({\n]|\s(?:then|do|else|in)\s)[ \t]*(?:(?:builtin|command|if|elif|while|until|time|!|env|sudo|doas|nohup|nice|ionice|setsid|stdbuf|coproc|exec|trap|set[ \t]+--|timeout|-[ugsk][ \t]+\w+|--?[\w=-]*|[\d.]+[smhd]?|\w+=[^\s;&|()<>$\x60]*)[ \t]+){0,6}`
// What prints a file's text, or a part of it.
const PRINTS_FILE = String.raw`(?:command[ \t]+)?(?:[\w./]*/)?(?:cat|head|tail|sed|tac|tr|grep|awk|cut|sort|paste|nl|uniq|fold|fmt|xargs|dd|tee|rev|iconv|strings|envsubst|bat|less|more|column|expand)`
const isEvaluatedFile = (source: string, name: string) => {
  const file = String.raw`(?<![\w.-])${name.replace(/[^\w]/g, '\\$&')}(?![\w-]|\.\w)`

  // awk '{ system($0) }' x runs each line of it, and so does awk '{ print | "sh" }' x.
  const awkRuns = String.raw`[gmn]?awk\s[^\n]{0,400}?(?:\bsystem\b|\|[ \t]*(?:getline\b|(?:[\w./]*/)?(?:ba|z|da|k)?sh\b))`

  if (new RegExp(String.raw`${EVALS}(?:eval\s[^;&\n]{0,400}?|${awkRuns}[^\n]{0,400}?|(?:\$\([ \t]*echo[ \t]+)?\$\([ \t]*(?:<|${PRINTS_FILE}\s)[^;&\n()]{0,400}?)${file}|${file}[ \t]*\|[ \t]*${awkRuns}`).test(source)) {
    return true
  }

  // The ` ` of c=`cat x` are gone, as quotes are.
  const filled = [...source.matchAll(new RegExp(String.raw`(?:(?<![\w$])([a-z_]\w*)=|\bprintf[ \t]+-v[ \t]+(\w+)[ \t]+(?:%s[ \t]+)?)(?:\$\([ \t]*(?:<|${PRINTS_FILE}\s)|${PRINTS_FILE}\s)[^;&\n()]{0,400}?${file}`, 'g'))].map(([, name = '', printed = '']) => name || printed)

  // A name that read fills may hold any file's text, however that gets there (x | (read l; $l), read l <<< "$(cat x)"; $l).
  // read and mapfile with no name fill REPLY and MAPFILE.
  const names = new Set([...filled, ...(/(?<![\w.-])(?:read|mapfile|readarray)(?![\w.-])/.test(source) ? ['reply', 'mapfile'] : []), ...[...source.matchAll(/(?<![\w.-])(?:read|mapfile|readarray)((?:[ \t]+[\w.-]+){1,16})/g)].flatMap(([, words = '']) => words.trim().split(/\s+/)).filter(word => /^[a-z_]\w*$/.test(word))])

  // More names than can be looked for: taken as run.
  return names.size > 32 || (names.size > 0 && new RegExp(String.raw`${EVALS}(?:eval\s[^;&\n]{0,400}?)?\$\{?(?:${[...names].join('|')})(?!\w)`).test(source))
}
const isRun = (source: string, name: string, globs: readonly string[]) =>
  (isRunAgain(source, name) && isEvaluatedFile(source, name)) ||
  (MAKEFILE.test(name) && /(^|[\s;&|(])(g?make|just)(\.exe)?(?=[\s;&|)]|$)/i.test(source)) ||
  ((isRunAgain(source, name) || standsFor(globs, name)) && (SCRIPTISH.test(name) || SHELL.test(source) || NAMED_SHELL.test(source) || OWN_SHELL.test(source) || RUNNER_WORD.test(source) || isProgram(source, name)))
// The file names with a wildcard in a command (bash x*.sh runs the xy.sh it wrote), or undefined where every written file counts as
// run: a wildcard with no name in it handed to a shell, looped over or run (bash *, for f in *, ./*), or more than can be checked.
// A brace list (bash {xy,z}.sh) is taken as a *.
const wildNames = (source: string): string[] | undefined => {
  const found = new Set<string>()

  for (const part of source.replace(/\{[^{}\s]{0,400},[^{}\s]{0,400}\}/g, '*').split(/[;&|\n]/)) {
    let isHanded = false
    let isLoop = false

    for (const [at, word] of part.split(/[\s()<>=]+/).filter(Boolean).entries()) {
      isLoop ||= word === 'for'
      isHanded ||= READER.test(word) || SOURCER.test(word) || (isLoop && word === 'in')

      const name = /[*?[]/.test(word) ? (word.split(/[\\/]/).pop() ?? '') : ''

      if (/[*?[]/.test(name)) {
        // Past the last ] no [ opens a set, so none is looked for there.
        const end = name.lastIndexOf(']') + 1

        if (/\w/.test(name.slice(0, end).replace(/\[[^\]]*\]/g, '') + name.slice(end))) {
          found.add(name)
        } else if (isHanded || (at === 0 && name !== word)) {
          return undefined
        }
      }
    }
  }

  return found.size > 4096 ? undefined : [...found]
}
// Whether a wildcard can stand for a name, each [ ] taken as any one character. It goes back to the last * only, so the work is the
// two lengths multiplied at most.
const isLike = (glob: string, name: string) => {
  const like = glob.replace(/\[[^\]]+\]/g, '?')
  let [i, k, star, from] = [0, 0, -1, 0]

  while (k < name.length) {
    if (like[i] === '*') {
      star = i++
      from = k
    } else if (i < like.length && (like[i] === '?' || like[i] === name[k])) {
      i++
      k++
    } else if (star >= 0) {
      i = star + 1
      k = ++from
    } else {
      return false
    }
  }

  return /^\**$/.test(like.slice(i))
}
// A written name that is itself a wildcard (cp *.sh dir) is where it is written, not where it is run.
const standsFor = (globs: readonly string[], name: string) => !/[*?[]/.test(name) && globs.some(glob => isLike(glob, name))
// Whether a word names a written file, by a wildcard too (python x*.py).
const isWrittenName = (word: string, written: readonly string[]) => written.includes(nameOf(word)) || (/[*?[]/.test(word) && written.some(name => standsFor([nameOf(word)], name)))
// Whether a name stands as a command's program (cat > x <<EOF ... EOF; chmod +x x; ./x), its folder or none before it, or with
// its folder after a word that is no flag or after find's -exec (sudo ./x, find . -exec /tmp/x \;): so --body-file /tmp/x is not.
const isProgram = (source: string, name: string) => {
  const escaped = `${name.replace(/[^\w]/g, '\\$&')}(?=[\\s;&|)]|$)`

  return (
    new RegExp(`(^|[;&|(\\n]|(^|\\s)(then|do|else|exec|\\{|-exec|-execdir|-ok|-okdir)[ \\t])[ \\t]*([^\\s;&|()<>]*[\\\\/])?${escaped}`).test(source) ||
    new RegExp(`(^|\\s)[^\\s;&|()<>-][^\\s;&|()<>]*[ \\t]+[^\\s;&|()<>]*[\\\\/]${escaped}`).test(source)
  )
}
// What echo or printf prints, first or after wrappers and assignments (command printf, env A=1 printf): escapes decoded as bash's
// $'...' decodes them (\0nnn too in echo's words and for %b), and printf's %-directives filled with its arguments in turn (a precision
// cuts %s and %b, a length as in %ls is nothing, %(terra)T prints its text but for the date in it, %n prints nothing), its format
// again while any are left (printf '%s %s' prog verb, printf 'pr\x6fg'). For text piped or written to a script.
// shortcut: a field width is dropped and %d, %x and the like print their argument as written; follow printf's rules if that bites.
const DIRECTIVE = /%[-+ #0']*([1-9]\d*|\*)?(?:\.(\d*|\*))?(?:\(([^)]{0,256})\)T|[hjlLtz]*([a-zA-Z%]))/g
const PRINTER = /^(.*[\\/])?(echo|printf)(\.exe)?$/i
const withOctal = (text: string) => text.replace(/\\(?:0([0-7]{0,3})|[\s\S])/g, (whole: string, digits?: string) => (digits === undefined ? whole : `\\${digits || '0'}`))
const printed = (words: readonly string[]): string | undefined => {
  const at = words.findIndex(word => PRINTER.test(word))

  if (at < 0 || !(leads(words.slice(0, at)) || WRAPPER_NAME.test(words[0] ?? ''))) {
    return undefined
  }

  const args = words.slice(at + 1)

  if (/echo(\.exe)?$/i.test(words[at] ?? '')) {
    return decode(withOctal(args.slice(args.findIndex(word => !/^-[neE]+$/.test(word)) >>> 0).join(' ')), true)
  }

  // -v sets a variable, only where it stands before the format.
  if (/^-v/.test(args[0] ?? '')) {
    return undefined
  }

  const [format = '', ...values] = args[0] === '--' ? args.slice(1) : args
  let out = ''
  let taken = 0
  let scanned = 0

  do {
    let last = 0

    for (const match of format.matchAll(DIRECTIVE)) {
      out += decode(format.slice(last, match.index), true)
      last = (match.index ?? 0) + match[0].length
      const [, width, precision, date, kind = ''] = match

      if (width === '*') {
        taken++
      }

      const limit = precision === undefined ? Infinity : Number(precision === '*' ? values[taken++] : precision || 0)

      if (kind === '%') {
        out += '%'
        continue
      }

      const value = kind === 'b' ? decode(withOctal(values[taken++] ?? ''), true) : (values[taken++] ?? '')

      if (date !== undefined) {
        out += date.replace(/%([a-zA-Z%])/g, (_, letter: string) => ({ '%': '%', n: '\n', t: '\t' })[letter] ?? '')
        continue
      }

      out += kind === 'n' ? '' : kind === 'c' ? value.slice(0, 1) : /[sb]/.test(kind) && Number.isFinite(limit) ? value.slice(0, limit) : value
    }

    out += decode(format.slice(last), true)


    scanned += format.length

    if (out.length > MOST || scanned > MOST) {
      throw new Unreadable('what printf prints is longer than 64 KB')
    }
  } while (taken > 0 && taken < values.length)

  return out
}
// One word of a command as written: quotes and a $( ) with no ( ) in it whole. A blank before it may be a line continuation.
const WRITTEN_WORD = /(?:[^\s;|&()<>'"\\`$]|\$(?!\()|\\[^\r\n]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|\$\([^()]*\)|`[^`]*`)+/y
const WRITTEN_BLANK = /(?:[ \t]|[\\`]\r?\n)*/y
const WRITTEN_REDIRECT = /\d*[<>]+&?[ \t]*/y
// The words from `at` to their command's end, redirections left out, and where they end.
const writtenWords = (text: string, at: number): { words: string[]; targets: string[]; end: number } => {
  const words: string[] = []
  const targets: string[] = []
  const take = (pattern: RegExp) => {
    pattern.lastIndex = at
    const found = pattern.exec(text)?.[0] ?? ''
    at += found.length

    return found
  }

  for (;;) {
    take(WRITTEN_BLANK)
    const redirect = take(WRITTEN_REDIRECT)
    const word = take(WRITTEN_WORD)

    if (word === '') {
      return { words, targets, end: at }
    }

    if (redirect === '') {
      words.push(word)
    } else {
      targets.push(redirect + word)
    }
  }
}
// Such a word as the shell hands it on, but for what it fills in.
const cookedWord = (word: string) =>
  word.replace(/\\([\s\S])|'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"/g, (_, escaped?: string, single?: string, double?: string) => escaped ?? single ?? (double ?? '').replace(/\\(["\\$`])/g, '$1'))
// A cooked word put back where it stands in "..." (quoted) or bare, where the shell splits it on blanks and reads nothing else in it.
const rewritten = (word: string, isQuoted: boolean) => (isQuoted ? word.replace(/["\\]/g, '\\$&') : word.replace(/\s+/g, ' ').replace(/[^\w $()`{}@%+=:,./-]/g, '\\$&'))
// The line with each $(echo ...), $(printf ...) and `echo ...` as what it prints, where that may be run: anywhere in a line with an
// eval or a shell (eval "$(echo prog verb)", bash -c "$(printf 'prog verb')"), else in a program's place. Among a program's
// arguments it stays a word the shell fills in, which guards judge.
const RUNS_TEXT =
  /\b(?:eval|iex|invoke-expression|(?:new)?scriptblock|invokescript|addscript|su|runuser|ssh|wsl|watch|trap|source|parallel|xargs|alias)\b|\[powershell\]|\$\{?(?:SHELL|BASH)\b|(?:^|[\s;&|])\.[ \t]+(?:<\(|\/dev\/)/i
const runsPrinted = (text: string) => RUNS_TEXT.test(text) || SHELL.test(text)
// A variable's value too, as the variable may stand there (x=$(echo prog verb); $x).
const isProgramPlace = (text: string, at: number) => /(?:^|[\n;&|({]|\w=)[ \t]*$/.test(text.slice(Math.max(0, at - 64), at))
// A $( ) or ` ` that is the program itself, after a keyword, an assignment or a program that runs another too (then $(...), sudo $(...)).
const PROGRAM_LEAD =
  /(?:^|[\n;&|(){])[ \t]*(?:(?:then|do|else|elif|if|while|until|!|coproc|\w+=[^\s"'$`]*|\d*[<>]+&?[ \t]*[^\s"'$`<>&][^\s"'$`<>]*)[ \t]+)*(?:(?:time|exec|command|builtin|env|sudo|doas|nohup|nice|ionice|timeout|setsid|stdbuf|busybox)[ \t][^\n;&|(){}]*)?$/
const standsAsProgram = (text: string, at: number) => PROGRAM_LEAD.test(text.slice(Math.max(0, at - 128), at))
// A variable run as the program ($x, sudo $x, "$@"), not one assigned to ($x = ...).
const RUNS_VARIABLE = /(?:^|[\n;&|(){]|\b(?:then|do|else|exec|command|builtin|env|sudo|doas|time|nohup)[ \t])[ \t]*"?\$\{?[\w@*!]+(?![\w}]*[ \t]*(?:[-+*/%]|\?\?)?=)/
// The shell a body that prints is read as piped to: no call of the line's own, so no guard is handed it.
const PRINTED_TO = '/ccg-printed/sh'
// A body that prints text of the line: read with quotes and escapes gone (ec''ho).
const PRINTS_TEXT = /\b(?:echo|printf?|puts|say|write-output|write-host|console\.log|jq|yq)\b|<<</i
// One that is a heredoc handed to cat and nothing else is withHeredocText's: a message or a document is no command line.
const HEREDOC_ONLY = /^\s*(?:command[ \t]+)?cat(?:[ \t]+-)?[ \t]*<<-?[ \t]*['"\\]?([\w-]+)['"]?[ \t]*\n(?:[\s\S]*?\n)??[ \t]*\1[ \t]*(?=\n|$)/
const isHeredocOnly = (body: string) => {
  const whole = HEREDOC_ONLY.exec(body)?.[0]

  return whole !== undefined && body.slice(whole.length).trim() === ''
}
// And one that is an echo or printf and nothing else is withEchoed's, by the same rules.
const isEchoOnly = (body: string) => {
  const lead = /^[ \t]*(?:(?:command|builtin|env|\w+=[^\s()]*)[ \t]+){0,4}(?=(?:echo|printf)[ \t])/.exec(body)?.[0].length
  const { words, end } = lead === undefined ? { words: [], end: -1 } : writtenWords(body, lead)

  return end === body.length && !words.some(word => word.includes('$(')) && printed(words.map(cookedWord)) !== undefined
}
// Inline code with a variable's plain text put where it is joined to more text: c='terra'; os.system(c+'form ...'), awk's c "form ...".
// shortcut: one plain assignment each, joined by + (or a blank in awk); a value from a list, a loop or a call is not worked out.
const CODE_PROGRAM = /(?<![\w.-])(?:python[\d.]*|py|node(?:js)?|deno|bun|ruby|[gmn]?awk)(?:\.exe)?[ \t]/i
const CODE_VALUE = /(?<![\w$.-])([A-Za-z_]\w{0,30})[ \t]*=[ \t]*(["'])([^"'\\$`\n]{1,200})\2[ \t]*(?=[;\n])/g
const withCodeValues = (text: string) => {
  const values = CODE_PROGRAM.test(text) ? new Map([...text.matchAll(CODE_VALUE)].map(([, name = '', quote = '', value = '']) => [name, `${quote}${value}${quote}`])) : new Map<string, string>()

  return values.size === 0
    ? text
    : text
        .replace(/(?<![\w$."'])([A-Za-z_]\w{0,30})(?=[ \t]*\+(?!=)|[ \t]+["'])/g, name => values.get(name) ?? name)
        .replace(/(\+[ \t]*)([A-Za-z_]\w{0,30})(?![\w("'[.])/g, (whole, plus: string, name: string) => (values.has(name) ? `${plus}${values.get(name)}` : whole))
        .replace(/(["'])(?:[ \t]*\+[ \t]*|[ \t]+)\1/g, '')
}
// A program that is itself filled in: what the echo prints may be its verb ($TF $(echo destroy), $(which aws) $(echo iam)).
const FILLED_PROGRAM = /(?:^|[\n;&|])[ \t]*"?(?:\$\(|`)/
const withEchoed = (text: string) => {
  const runsText = runsPrinted(text) || RUNS_VARIABLE.test(text) || FILLED_PROGRAM.test(text)
  let out = ''
  let last = 0

  for (const match of text.matchAll(/(\$\(|`)[ \t]*(?=(?:(?:command|builtin|env|\w+=[^\s()]*)[ \t]+){0,4}(?:echo|printf)[ \t])/g)) {
    const from = match.index + match[0].length

    if (match.index < last || !(runsText || isProgramPlace(text, match.index))) {
      continue
    }

    const isTick = match[1] === '`'
    const close = isTick ? text.indexOf('`', from) : -1
    const { words, end } = writtenWords(isTick ? text.slice(from, Math.max(from, close)) : text, isTick ? 0 : from)
    const stop = isTick ? from + end : end

    if (isTick ? stop !== close : text[stop] !== ')' || words.some(word => word.includes('$('))) {
      continue
    }

    const before = text[match.index - 1]
    const shown = printed(words.map(cookedWord))

    if (shown !== undefined) {
      // An assignment's value is not split: n=$(echo a b).
      out += text.slice(last, match.index) + (before === '=' ? `"${rewritten(shown, true)}"` : rewritten(shown, before === '"'))
      last = stop + 1
    }
  }

  return out + text.slice(last)
}
// A quantifier in what plainPattern gives.
const REPEATS = /(?<!\\)[*+?]/
// A pattern as sed or -replace takes it, or undefined for one not worked out: groups, a backreference, or more than one quantifier
// (none in a long text), so matching stays fast.
const plainPattern = (pattern: string, isExtended: boolean, length: number): string | undefined => {
  let out = ''
  let repeats = 0

  for (const [, escaped, list, char = ''] of pattern.matchAll(/\\([\s\S])|(\[\^?[^\]\\[]+\])|([\s\S])/g)) {
    if (escaped !== undefined) {
      if (/[^\Wntswd]|[(){}|+?<>]/.test(escaped) && !(isExtended && /[(){}|+?]/.test(escaped))) {
        return undefined
      }

      out += `\\${escaped}`
    } else if (list !== undefined) {
      out += list
    } else if (char === '*' || (isExtended && /[+?]/.test(char))) {
      repeats++
      out += char
    } else if (/[[\]]/.test(char) || (isExtended && /[(){}|]/.test(char))) {
      return undefined
    } else {
      out += /[(){}|+?/]/.test(char) ? `\\${char}` : char
    }
  }

  return repeats > 1 || (repeats === 1 && length > 4096) || /^\^?[*+?]/.test(out) ? undefined : out
}
// The characters a tr set stands for: ranges, escapes and classes written out. printed() hands a NUL on as a line break.
const TR_CLASS: Record<string, string> = { upper: 'A-Z', lower: 'a-z', digit: '0-9', alpha: 'A-Za-z', alnum: '0-9A-Za-z', blank: ' \\t', space: ' \\t\\n\\r\\f\\v' }
const trSet = (set: string): string[] =>
  [...set.replace(/\[:(\w+):\]/g, (whole, name: string) => TR_CLASS[name] ?? whole).matchAll(/(\\(?:[0-7]{1,3}|[\s\S])|[\s\S])(?:-(\\(?:[0-7]{1,3}|[\s\S])|[\s\S]))?/g)].flatMap(([, from = '', to = from]) => {
    const [first = 10, last = 10] = [from, to].map(one => (/^\\0+$/.test(one) ? 10 : decode(one).charCodeAt(0)))

    return Array.from({ length: Math.min(256, Math.max(1, last - first + 1)) }, (_, i) => String.fromCharCode(first + i))
  })
const trText = (args: readonly string[], text: string): string => {
  const flags = args.filter(word => /^-./.test(word)).map(word => (word.startsWith('--') ? (word[2] ?? '') : word)).join('')
  const [set = '', instead] = args.filter(word => !/^-./.test(word)).map(trSet)
  const by = new Map([...set].map((char, i) => [char, /d/.test(flags) ? '' : (instead?.[i] ?? instead?.at(-1) ?? char)] as const))
  const isOthers = /c/i.test(flags)
  const out = [...text].map(char => (isOthers === by.has(char) ? char : /d/.test(flags) ? '' : isOthers ? (instead?.at(-1) ?? char) : (by.get(char) ?? char)))

  if (!/s/.test(flags)) {
    return out.join('')
  }

  // -s leaves one of a run of the last set's characters.
  const squeezed = new Set(instead ?? set)

  return out.filter(Boolean).filter((char, i, all) => char !== all[i - 1] || (instead === undefined && isOthers) === squeezed.has(char)).join('')
}
// cut's characters or fields: 2-, -5, 1,3-4.
const cutText = (args: readonly string[], text: string): string | undefined => {
  const value = (letter: string, long: string) => {
    const at = args.findIndex(word => word.startsWith(`-${letter}`) || word.startsWith(`--${long}`))
    const word = args[at] ?? ''

    return at < 0 ? undefined : word.startsWith('--') ? (word.split('=')[1] ?? args[at + 1]) : word.length > 2 ? word.slice(2) : args[at + 1]
  }
  const places = value('c', 'characters') ?? value('b', 'bytes')
  const fields = value('f', 'fields')
  const list = places ?? fields

  if (list === undefined || !/^[\d,-]+$/.test(list) || args.includes('--complement')) {
    return undefined
  }

  const by = places === undefined ? (value('d', 'delimiter') ?? '\t') : ''
  const ranges = list.split(',').map(one => /^(\d*)(-?)(\d*)$/.exec(one) ?? []).slice(0, 16)
  const isKept = (at: number) => ranges.some(([, from, dash, to]) => at + 1 >= Number(from || 1) && at + 1 <= (dash ? Number(to || Infinity) : Number(from)))

  return text
    .split('\n')
    .map(line => (by !== '' && !line.includes(by) ? line : line.split(by).filter((_, i) => isKept(i)).join(by)))
    .join('\n')
}
// What finding `pattern` in `text` may cost: it is tried from each character, and one with a quantifier may run to the end from each.
const spendMatch = (state: State, text: string, pattern: string, repeats: boolean) => spend(state, (text.length * (repeats ? text.length : pattern.length)) / 16)
// Hands on each piece an edit puts in, counted: a few short edits in a row can grow a line past what the process holds.
const counted = () => {
  let size = 0

  return (piece: string) => {
    size += piece.length

    if (size > MOST) {
      throw new Unreadable('text that the line edits grows past 64 KB')
    }

    return piece
  }
}
// sed's s and y commands, one after another, on every line or the lines numbered (1s, 2,$s) or matched (/x/s) before them; undefined
// where any other stands or a pattern is not worked out.
const SED_COMMAND =
  /[ \t]*(?:(?<first>\d+|\$)(?:,(?<last>\d+|\$))?|\/(?<only>(?:\\[\s\S]|[^\\/\n])+)\/)?[ \t]*(?<verb>[sy])(?<by>[^\w\s\\;])(?<from>(?:\\[\s\S]|(?!\k<by>)[^\\\n])*)\k<by>(?<to>(?:\\[\s\S]|(?!\k<by>)[^\\\n])*)\k<by>(?<flags>[gIip\d]*)[ \t]*(?:[;\n]\s*|$)/y
const sedText = (args: readonly string[], text: string, state: State): string | undefined => {
  const isExtended = args.some(word => /^(-\w*[Er]\w*|--regexp-extended)$/.test(word))
  const written = args.flatMap((word, i) => (/^(-\w*e|--expression)$/.test(args[i - 1] ?? '') ? [word] : /^--expression=/.test(word) ? [word.slice(13)] : []))
  const script = written.length > 0 ? written.join('\n') : (args.find(word => !word.startsWith('-')) ?? '')
  const command = new RegExp(SED_COMMAND)
  let out = text

  for (let turns = 0; command.lastIndex < script.length; turns++) {
    const found = command.exec(script)?.groups

    if (found === undefined || turns >= 16) {
      return undefined
    }

    const { first, last = first, only, verb, by = '', from = '', to = '', flags = '' } = found
    const lines = out.split('\n')
    // The break that ends the text starts no line.
    const count = lines.length - (lines.length > 1 && lines.at(-1) === '' ? 1 : 0)
    const [start = 1, end = Infinity] = [first, last].map(one => (one === undefined ? undefined : one === '$' ? count : Number(one)))
    const where = only === undefined ? '' : plainPattern(only, isExtended, out.length)
    const pattern = verb === 'y' ? '' : plainPattern(from.replaceAll(`\\${by}`, () => by), isExtended, out.length)

    if (where === undefined || pattern === undefined || (verb === 's' && /\\\d/.test(to)) || (verb === 'y' && (first ?? only) !== undefined)) {
      return undefined
    }

    if (verb === 'y') {
      // A - is a letter to sed, a range to tr; an escape pair stays whole, so a\\- does not end in a range.
      const asSet = (set: string) => set.replace(/\\[\s\S]|-/g, part => (part === '-' ? '\\-' : part))

      out = trText([asSet(from), asSet(to)], out)
      continue
    }

    const onLines = new RegExp(where)
    const re = new RegExp(pattern, `g${/i/i.test(flags) ? 'i' : ''}`)
    // s/x/y/2 edits the second match, 2g that one and all after it, and none the first.
    const nth = Number(/\d+/.exec(flags)?.[0] ?? 1)
    const put = counted()

    out = lines
      .map((line, i) => {
        spendMatch(state, line, `${where}${pattern}`, REPEATS.test(where) || REPEATS.test(pattern))

        // A range that ends before it starts is its first line.
        if (i + 1 < start || i + 1 > Math.max(start, end) || !onLines.test(line)) {
          return line
        }

        let seen = 0

        return line.replace(re, match =>
          ++seen === nth || (seen > nth && flags.includes('g')) ? put(to.replace(/\\([\s\S])|&/g, (_, escaped?: string) => (escaped === undefined ? put(match) : escaped === 'n' ? '\n' : escaped))) : match,
        )
      })
      .join('\n')

    counted()(out)
    spend(state, out.length)
  }

  return out
}
// What a filter makes of the text piped into it, or undefined for one not worked out. One that picks or orders lines (head, sort,
// grep) hands them all on: more is read, not less.
const LINE_FILTER = /^(cat|tac|tee|head|tail|sort|uniq|shuf|[ef]?grep|sponge|pv)$/
const filteredText = (words: readonly string[], text: string, state: State): string | undefined => {
  const at = words.findIndex(word => !/^\w+=/.test(word) && !/^(command|env|sudo|exec|builtin|busybox)$/.test(word))
  const name = /([\w-]+)(?:\.exe)?$/.exec(words[at] ?? '')?.[1]?.toLowerCase() ?? ''
  const args = words.slice(at + 1)

  if (/^(head|tail)$/.test(name)) {
    const count = /^(?:-c|--bytes=)\s*([+-]?)(\d+)$/.exec(args.join(' '))

    if (count !== null) {
      const size = Number(count[2])

      return name === 'head' ? text.slice(0, count[1] === '-' ? Math.max(0, text.length - size) : size) : text.slice(count[1] === '+' ? Math.max(0, size - 1) : Math.max(0, text.length - size))
    }
  }

  return LINE_FILTER.test(name)
    ? text
    : name === 'rev'
      ? text.split('\n').map(line => [...line].reverse().join('')).join('\n')
      : name === 'tr' || name === 'gtr'
        ? trText(args, text)
        : name === 'cut' || name === 'gcut'
          ? cutText(args, text)
          : name === 'sed' || name === 'gsed'
            ? sedText(args, text, state)
            : name === 'xargs' && args.length === 0
              ? text.replace(/\s+/g, ' ')
              : undefined
}
// The line with text the line writes and pipes through filters (echo x | rev | sh, eval "$(rev <<< x)") as a printf of what comes out.
// shortcut: awk, a pattern with groups, and a heredoc's body fed to a filter are not worked out; add them if that bites.
const FILTERS = String.raw`(?:rev|g?tr|g?cut|g?sed|cat|tac|tee|head|tail|sort|uniq|shuf|[ef]?grep|sponge|pv|xargs)`
const FILTERED = new RegExp(String.raw`(?<![\w-])${FILTERS}(?![\w-])`)
const FILTER_START = new RegExp(String.raw`(?<![\w.-])(?:echo|printf|${FILTERS}(?=[^;&|\n]{0,300}<<<))(?=[ \t]|<<<)`, 'g')
const PIPED_ON = /[ \t]*\|(?!\|)&?(?:\s|\\\n)*([({]\s*)?/y
// One such command in ( ) or { } of its own: (echo x) | (rev) | sh.
const GROUP_OPEN = /(?<![$\w<>@=)({][ \t]*)(?:\([ \t]*|\{[ \t]+)$/
const GROUP_CLOSE = /[ \t]*;?\s*[)}]/y
// A word as a command gets it, $'...' decoded and a NUL as a line break, as xargs -0 splits there.
const filterWord = (word: string) => cookedWord(word.replace(/\$'((?:[^'\\]|\\[\s\S])*)'/g, (_, inner: string) => `'${inner.includes("\\'") ? '' : decode(inner)}'`))
const withFiltered = (text: string, state: State): string => {
  if (!(text.includes('<<<') || (text.includes('|') && /\b(?:echo|printf)\b/.test(text))) || !FILTERED.test(text)) {
    return text
  }

  let out = ''
  let last = 0

  // How far a command has been read, and how far as plain words: an echo among those is its argument, not a command.
  let readTo = 0
  let plainTo = 0

  for (const match of text.matchAll(FILTER_START)) {
    if (match.index < Math.max(last, plainTo)) {
      continue
    }

    let { words, targets, end } = writtenWords(text, match.index)
    let from = match.index
    // Where the ( ) or { } that holds only what ends at `at` ends, or undefined.
    const closed = (at: number) => {
      GROUP_CLOSE.lastIndex = at

      return GROUP_CLOSE.test(text) ? GROUP_CLOSE.lastIndex : undefined
    }

    // A second read of the same words (an echo in another's quotes) costs what it takes: a line of thousands took 6 s.
    spend(state, (end - match.index) * (match.index < readTo ? 16 : 1))
    readTo = Math.max(readTo, end)
    plainTo = /["'`$(){}\\]/.test(text.slice(match.index, end)) ? plainTo : end

    const opener = GROUP_OPEN.exec(text.slice(Math.max(last, from - 16), from))?.[0]
    const past = opener === undefined ? undefined : closed(end)

    if (opener !== undefined && past !== undefined) {
      from -= opener.length
      end = past
    }

    const given = targets.find(one => one.startsWith('<<<'))?.replace(/^<<<\s*/, '')
    const plain = words.map(filterWord)

    // What a variable or a substitution gives is not known here: the readings that fill one in are read for filters too.
    if ([...words, given ?? ''].some(word => /[$`]/.test(word.replace(/\$?'[^']*'|\\[\s\S]/g, '')))) {
      continue
    }

    // bash's echo prints a backslash as it is without -e.
    const isRaw = plain[0] === 'echo' && !/^-n?[eE]/.test(plain[1] ?? '')
    let shown = given === undefined && isRaw ? plain.slice(plain[1] === '-n' ? 2 : 1).join(' ') : given === undefined ? printed(plain.map(word => word.replace(/\\(?:0{1,3}|x00?)(?![0-7])/g, '\n'))) : /^(echo|printf)$/.test(match[0]) ? undefined : filteredText(plain, filterWord(given), state)
    let isFiltered = given !== undefined

    for (let turns = 0; shown !== undefined && turns < 8; turns++) {
      PIPED_ON.lastIndex = end

      const [pipe, group] = PIPED_ON.exec(text) ?? []
      const next = pipe === undefined ? undefined : writtenWords(text, end + pipe.length)
      const to = next === undefined || group === undefined ? next?.end : closed(next.end)

      spend(state, shown.length + (next === undefined ? 0 : next.end - end))

      const filtered = next === undefined || next.words.length === 0 ? undefined : filteredText(next.words.map(filterWord), shown, state)

      if (next === undefined || to === undefined || filtered === undefined) {
        break
      }

      isFiltered = true
      shown = filtered
      targets = next.targets
      end = to
    }

    if (shown === undefined || !isFiltered) {
      continue
    }

    // Escaped, not quoted, so it reads the same inside the quotes of a script handed to a shell.
    const escaped = shown.replace(/[\0\uFDD0-\uFDD5]/g, ' ').replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/[^\w%+=:,./@-]/gu, '\\$&')

    out += `${text.slice(last, from)}printf %b ${escaped} ${targets.filter(one => !one.startsWith('<')).join(' ')}`
    last = end
  }

  return out + text.slice(last)
}
// The same for $(cat <<EOF ... EOF): the heredoc's body stands in its place.
const withHeredocText = (text: string, state: State) => {
  const runsText = runsPrinted(text)
  let out = ''
  let last = 0

  for (const match of text.matchAll(/(\$\(|`)\s*(?:command[ \t]+|\\|\/(?:usr\/)?bin\/)?cat(?:[ \t]+-)?[ \t]*(?=<<)/g)) {
    const from = match.index + match[0].length
    const opener = match.index < last || !(runsText || isProgramPlace(text, match.index)) ? undefined : heredocAt(text, from, true)
    const line = opener === undefined ? '' : (/^[^\n<>]*\n/.exec(text.slice(from + opener.length, from + opener.length + 256))?.[0] ?? '')

    if (opener === undefined || line === '') {
      continue
    }

    const start = from + opener.length + line.length
    const close = new RegExp(`(?<=\\n)${opener.tag}\\s*(?=[)${'`'}])`, 'g')

    close.lastIndex = start

    const end = close.exec(text)

    spend(state, (end?.index ?? text.length) - start)

    if (end === null) {
      continue
    }

    const stop = end.index + end[0].length
    const before = text[match.index - 1]
    const body = text.slice(start, end.index).trimEnd()
    const shown = match[1] === '`' ? body.replace(/\\([\\`$])/g, '$1') : body
    const literal = shown.replace(/["\\$`]/g, '\\$&')

    out += text.slice(last, match.index) + (before === '=' ? `"${literal}"` : before === '"' || text[stop + 1] === '"' ? literal : rewritten(shown, false))
    last = stop + 1
  }

  return out + text.slice(last)
}
// A program that reads its input as commands: what is piped to it is a command line (echo "prog ..." | bash).
const READER = wordTest(/^(.*[\\/])?(bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|nu|pwsh|powershell|cmd|iex|invoke-expression)(\.exe)?$/i)
// bash's builtins that run a file as a script, piped input too (echo "prog ..." | source /dev/stdin): only as the program word,
// after builtin or command and their flags if any.
const SOURCER = wordTest(/^(source|\.)$/)
const BUILTIN = wordTest(/^(builtin|command|--|-[a-zA-Z]+)$/)
// Programs that start a shell on their input when given no command (su, ssh host, wsl, aws-vault exec p, script, at, batch, newgrp g,
// chroot dir; sudo and doas with -s, -i, --shell or --login), as the program or after wrappers: their input is read as a command line
// whatever follows them, which denies only a guarded call.
const STDIN_SHELL = wordTest(/^(.*[\\/])?(su|runuser|ssh|sshpass|wsl|aws-vault|script|at|batch|chroot|newgrp|sg|nsenter|unshare|fakeroot)(\.exe)?$/i)
const ELEVATE = /^(.*[\\/])?(sudo|doas|run0|gsudo)(\.exe)?$/i
const opensShell = (list: readonly string[]) => {
  const at = list.findIndex(word => READER.test(word) || STDIN_SHELL.test(word))
  const elevateAt = list.findIndex(word => ELEVATE.test(word))

  return (
    (at >= 0 && (leads(list.slice(0, at)) || (WRAPPER_NAME.test(list[0] ?? '') && STDIN_SHELL.test(list[at] ?? '')))) ||
    (elevateAt >= 0 && leads(list.slice(0, elevateAt)) && list.some(word => /^-([a-zA-Z]*[si][a-zA-Z]*|-shell|-login)$/.test(word)))
  )
}
// A word the shell fills in: a substitution's NUL or a variable, bash's special parameters too ($@, $*, $!, $#, $?, $$, $-).
const FILLED = /\0|\$[\w{@*!#?$-]/
const NO_PIECES: ReadonlySet<number> = new Set()
// Wrappers that add words from their input to the call: what they run has arguments the shell fills in (echo apply | xargs prog),
// named on their own or inside a script a wrapper runs (sh -c 'xargs "$@"' sh prog).
const FEEDER = /(^|[\s;&|(`'"\\/])(g?xargs|parallel)(\.exe)?(?=[\s;&|)`'"]|$)/i
const FEEDER_NAME = wordTest(/^(.*[\\/])?(g?xargs|parallel)(\.exe)?$/i)
// xargs and parallel options that take the next word as their value when it is not attached (-n 2, -P4), BSD's -J and -R included.
const VALUED = 'adELnPsRSjN'

// Whether `list` runs source or . : first, or after wrappers, builtin, command, their flags, VAR=x, a redirection and its target
// and the like (eval source x, 2> /dev/null source x).
// A coproc's name and a { or ( that opens a body pass too (coproc JOB { source /dev/stdin; }).
const leads = (list: readonly string[]) =>
  list.every((word, i) => BUILTIN.test(word) || WRAPPER_NAME.test(word) || LEAD.test(word) || /^[{(]$/.test(word) || /^(\d*[<>]+[&|]?|coproc)$/.test(list[i - 1] ?? ''))
const sources = (list: readonly string[]) => {
  const at = list.findIndex(word => SOURCER.test(word))

  return at >= 0 && leads(list.slice(0, at))
}

// More replacement strings than this, or one we cannot read, and every word after the program counts as replaced: it bounds
// the work too.
const MOST_REPLACED = 8

// The strings xargs or parallel replace with their input wherever they stand in what runs after them, read generously so a
// misread marks more, never fewer: -I, -J, -i, any long option naming replace or a prefix of it (--replace, --rep,
// --extensionreplace) and every long option of parallel's give their attached value, its words and the next word, and -i and
// --replace {} too; parallel replaces {} always. Options are read up to the
// program; a long one without = may take the next word as its value, so that word is passed over too.
// shortcut: parallel's other replacement strings ({.}, {/}, {1}) are caught by its { alone.
// Also where the program stands: the words before it are the options' own (-I{} is not the input's).
const replacements = (words: readonly string[]): { found: string[]; program: number } => {
  const found: string[] = []
  let program = words.length
  // A feeder among the words an earlier one's options already read (xargs -a xargs -a ...) is not read again: linear work.
  let read = 0

  words.forEach((feeder, at) => {
    if (at < read || !FEEDER_NAME.test(feeder)) {
      return
    }

    const isParallel = /parallel/i.test(feeder)

    if (isParallel) {
      found.push('{')
    }

    let i = at + 1

    for (; i < words.length; i++) {
      const word = words[i] ?? ''

      if (word === '--') {
        i++
        break
      }

      if (!/^-./.test(word)) {
        break
      }

      if (word.startsWith('--')) {
        const [, name = '', value] = /^--([^=]*)(?:=([\s\S]*))?$/.exec(word) ?? []
        // Both take any unique prefix of a long option (--rep, --r are xargs' --replace); parallel has too many options that set
        // a replacement string (--er, --bnr, --rpl 'tag perl') to tell apart, so every value of its long options counts.
        const isReplace = isParallel || /replace/i.test(name) || 'replace'.startsWith(name.toLowerCase())
        const taken = (one: string) => (isReplace ? [one, ...one.split(/\s+/)] : [])

        if (isReplace) {
          found.push(...taken(value || '{}'))
        }

        if (value === undefined && !/^-/.test(words[i + 1] ?? '-')) {
          found.push(...taken(words[i + 1] ?? ''))
          i++
        }

        continue
      }

      for (let k = 1; k < word.length; k++) {
        const letter = word[k] ?? ''
        const rest = word.slice(k + 1)

        if (letter === 'I' || letter === 'J') {
          found.push(rest || (words[++i] ?? ''))
          break
        }

        // -i takes an attached value in xargs and the next word in parallel: both are taken, the next word left in place.
        if (letter === 'i') {
          found.push(rest || '{}', rest ? '' : (words[i + 1] ?? ''))
          break
        }

        if (VALUED.includes(letter)) {
          i += rest ? 0 : 1
          break
        }

        // -e and -l take an attached value only.
        if (letter === 'e' || letter === 'l') {
          break
        }
      }
    }

    // The first feeder's program: a later feeder's options stand in its arguments, which are marked anyway.
    program = Math.min(program, i)
    read = i
  })

  return { found: found.filter(Boolean), program }
}

// The strings replaced in a call through a wrapper, from its words as written and from each script split into words, so one
// standing feeder does not hide a script's (sh -c 'xargs -Iplan "$@"' xargs terraform plan); and where the first feeder's
// program stands.
const SPLITS = wordTest(/[\s"'\\]/)
const replacedBy = (words: readonly string[]) => {
  const { found, program } = replacements(words)

  // Words with no blank, quote or backslash are their own tokens.
  if (!words.some(word => word === '' || SPLITS.test(word))) {
    return { replaced: [...new Set(found)], program }
  }

  const tokens = words.flatMap(word => word.replace(/\$?["']|\\/g, '').split(/\s+/)).filter(Boolean)

  return { replaced: [...new Set([...found, ...replacements(tokens).found])], program }
}

// Whether xargs or parallel has only wrappers (xargs env, xargs nice -n 5), its input's own string (parallel {}) or, for parallel,
// nothing to run: its input then names the program.
const FEEDER_SWITCH = /^--(null|no-run-if-empty|verbose|interactive|exit|open-tty|dry-?run|keep-order|bar|progress|eta|will-cite|no-notice|line-?buffer(ed)?|lb|ungroup|group|tag|xargs|quote|resume(-failed)?|plain|pipe|round-robin|shuf|semaphore)$/
// GNU parallel under its other name.
const IS_SEM = wordTest(/^(.*[\\/])?sem(\.exe)?$/i)
const runsInput = (words: readonly string[]) => {
  if (!words.some(word => FEEDER_NAME.test(word) || IS_SEM.test(word))) {
    return false
  }

  // replacements passes over the word after a long option, which one with no value has none of.
  const list = words.filter(word => !FEEDER_SWITCH.test(word)).map(word => (IS_SEM.test(word) ? 'parallel' : word))
  const { found, program } = replacements(list)
  const rest = list.slice(program).filter(word => !/^\d*[<>]/.test(word))
  const at = programAt(rest)

  return at < rest.length ? found.some(one => (rest[at] ?? '').startsWith(one)) : rest.length > 0 || list.some(word => /^(.*[\\/])?parallel(\.exe)?$/i.test(word))
}

// DYNAMIC for each word from `start` on that holds a replaced string, or for every one past MOST_REPLACED strings.
const marked = (words: readonly string[], replaced: readonly string[], start: number) =>
  words.map((word, at) => (at >= start && word !== DYNAMIC && (replaced.length > MOST_REPLACED || replaced.some(one => word.includes(one))) ? DYNAMIC : word))

// A wrapper counts by its name wherever it is installed: /bin/bash, /usr/bin/env, C:\...\pwsh.exe.
const WRAPPER_NAME = wordTest(new RegExp(String.raw`^(.*[\\/])?${WRAPPER.source.slice(1)}`, 'i'))

// PowerShell's -EncodedCommand, by any prefix it takes (-e, -en, -enc, -ec), with - -- or /, its value next or after a colon.
const POWERSHELL = /^(.*[\\/])?(pwsh|powershell)(\.exe)?$/i
const encodedFlag = (word: string): { value?: string } | undefined => {
  const [, name = '', value] = /^(?:--?|\/)([a-z]+)(?::([\s\S]*))?$/i.exec(word) ?? []
  const lower = name.toLowerCase()

  return lower !== '' && (lower === 'ec' || 'encodedcommand'.startsWith(lower)) ? { value } : undefined
}
// Its value: base64 of the script as UTF-16LE. One that does not decode cleanly is refused, not passed.
const encodedScript = (base64: string, state: State): string => {
  const refuse = () => new Unreadable('a PowerShell -EncodedCommand cannot be decoded')
  let bytes: string

  spend(state, base64.length + 1)

  try {
    bytes = atob(base64)
  } catch {
    throw refuse()
  }

  if (bytes.length % 2 !== 0) {
    throw refuse()
  }

  let script = ''

  for (let i = 0; i < bytes.length; i += 2) {
    script += String.fromCharCode(bytes.charCodeAt(i) | (bytes.charCodeAt(i + 1) << 8))
  }

  if (/[\0\uFDD0-\uFDD2\uFDD5]/.test(script)) {
    throw refuse()
  }

  return script
}

// Programs whose code or script says what they print, and one that decodes base64.
const PRINTS_CODE = /^(.*[\\/])?(i?python[\d.]*|py|node(js)?|deno|bun|perl|ruby|php|lua|[gmn]?awk|g?sed|jq|yq)(\.exe)?$/i
const DECODES = /^(?:\S*[\\/])?(?:base64(?:\.exe)?\s(?:\S+\s+)*?(?:-[a-z]*[dD]\b|--decode\b)|openssl(?:\.exe)?\s(?:base64|enc)\s(?:\S+\s+)*?-d\b)/
// A name of a decoder, quotes and escapes gone (ba''se64). shortcut: rot13, rev, gzip and the like are not read.
// A number made a character counts (chr, [char], %c, %o, bytes(...)), and so does an escape undone.
const DECODING =
  /base64|basenc|b64|base32|b32|openssl|\batob\b|xxd|hex|\b(?:un)?pack1?\b|\[(?:char|byte)\b|\bto(?:char|u?int(?:16|32)|byte)\b|getstring|from(?:charcode|codepoint)|\bchr\b|\bbyte(?:s|array)\(|buffer\.(?:from|alloc)|uint8array|%0?\d?[coxX](?![a-z])|unescape|decodeuri/i
// A character written out in code, or put together by printf (printf "\\$c", "\\x$c").
const WRITTEN_OUT = /\\(?:x|u00)[2-7][\da-f]|\bprintf[ \t]+['"]?\\{1,2}x?0?\$/i
// Code in another language that runs a command line or more code.
const RUNS_CODE = /\b(?:system|popen\d?|exec\w*|spawn\w*|subprocess|child_process|qx|eval)\b/i
// A string of Python or JavaScript; an escape outside one is passed over.
const CODE_STRING = /\\[\s\S]|('''|"""|['"`])((?:\\[\s\S]|(?!\1)[^\\])*)\1/g
const CODE_NAME = /\b(python[\d.]*|node|perl|ruby|php|deno|bun)\b/
const decodedBytes = (base64: string): string => {
  const text = base64.replace(/\s/g, '')
  const digits = text.replace(/={1,2}$/, '')

  // What atob throws at, told beforehand: a throw for each word of a long line takes a second.
  return /[^A-Za-z\d+/]/.test(digits) || digits.length % 4 === 1 || (digits !== text && text.length % 4 !== 0) ? '' : atob(text)
}
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
const base32Bytes = (text: string) => {
  let out = ''
  let bits = 0
  let held = 0

  for (const char of text.toUpperCase().replace(/=+$/, '')) {
    held = ((held << 5) | BASE32.indexOf(char)) & 0xfff
    bits += 5

    if (bits >= 8) {
      bits -= 8
      out += String.fromCharCode((held >> bits) & 0xff)
    }
  }

  return out
}
const hexBytes = (text: string) => (text.match(/../g) ?? []).map(pair => String.fromCharCode(parseInt(pair, 16))).join('')
// Decoded bytes as the texts they may be (UTF-8, or UTF-16 as PowerShell writes it), a character no command line uses put out of the
// way. Random bytes are none: a text is printable throughout or holds 8 printable characters in a row.
const textsOf = (bytes: string): string[] => {
  let text = bytes.replaceAll('\0', '')

  if (/[\x80-\xFF]/.test(text)) {
    try {
      text = decodeURIComponent(text.replace(/[%\x80-\xFF]/g, char => `%${char.charCodeAt(0).toString(16).padStart(2, '0')}`))
    } catch {
      text = text.replace(/[\x80-\xFF]/g, '\uFFFD')
    }
  }

  const wide = bytes.includes('\0') ? bytes.replace(/([\s\S])([\s\S])/g, (_, low: string, high: string) => String.fromCharCode(low.charCodeAt(0) | (high.charCodeAt(0) << 8))) : text

  return [...new Set([text, wide])].filter(one => /^[\t\n\r\x20-\x7E]+$|[\t\n\r\x20-\x7E]{8}/.test(one)).map(one => one.replace(/[\0-\x08\x0B\x0C\x0E-\x1F\x7F\uFDD0-\uFDD5]/g, '\uFFFD'))
}
// A word's texts, kept: each reading of a line asks for the same words again.
const wordTexts = remembered(word => textsOf(decodedBytes(word.replaceAll('-', '+').replaceAll('_', '/'))))
// What the encoded words of a line decode to: each as written and with its quotes gone (dGVy''cmFm), and each quoted string and heredoc
// body as one, blanks and line ends in it gone, as base64 prints lines of 76.
const decodings = (source: string, state: State): Set<string> => {
  const isHex = /xxd|hex|pack|\b16\b/i.test(source)
  const is32 = /base32|b32|basenc/i.test(source)
  const blocks = [...source.split("'"), ...source.split('"')]

  for (const match of source.matchAll(/<<-?[ \t]*([^\s;|&()<>]+)[^\n]*\n/g)) {
    const start = match.index + match[0].length
    const tag = (match[1] ?? '').replace(/['"\\]/g, '')
    const lines: string[] = []

    for (let at = start; at < source.length; ) {
      const end = source.indexOf('\n', at)
      const line = source.slice(at, end < 0 ? source.length : end)

      if (line.trim() === tag) {
        break
      }

      // Paid for, as each of many never closed is read to the end.
      spend(state, 16 + line.length)
      lines.push(line)
      at += line.length + 1
    }

    blocks.push(lines.join('\n'))
  }

  const bare = source.replace(/[\\`]\r?\n|['"\\]/g, '')
  const words = [source, bare].flatMap(text => text.match(/[\w+/-]{8,}={0,2}/g) ?? [])
  // A word glued to other text by a - or _ (x-dGVy...) is read apart too.
  const encoded = new Set([...words, ...words.flatMap(word => word.match(/[A-Za-z\d+/]{8,}={0,2}/g) ?? [])])

  for (const block of blocks) {
    const text = block.replace(/[^\w+/=-]/g, '')

    // shortcut: a block that is mostly other characters (base64 -di drops them) is not joined.
    if (text.length >= 8 && text.length * 2 >= block.length) {
      encoded.add(text)
    }
  }

  const found = new Set<string>()

  for (const word of encoded) {
    wordTexts(word).forEach(text => found.add(text))

    for (const bytes of [
      ...(isHex && /^[\da-f]+$/i.test(word) ? [hexBytes(word)] : []),
      ...(is32 && /^[A-Z2-7]+=*$/i.test(word) ? [base32Bytes(word)] : []),
    ]) {
      textsOf(bytes).forEach(text => found.add(text))
    }
  }

  // Encoded in pieces ((echo <a>; echo <b>) | base64 -d): the words' own bytes joined, and the words joined.
  // shortcut: a piece under 8 characters, or pieces out of order, is not joined.
  const pieces = bare.match(/[\w+/-]{8,}={0,2}/g) ?? []

  if (pieces.length > 1) {
    const plain = pieces.map(word => decodedBytes(word.replaceAll('-', '+').replaceAll('_', '/'))).filter(bytes => /^[\t\n\r\x20-\x7E]+$/.test(bytes))

    ;[plain.join(''), decodedBytes(pieces.join(''))].flatMap(textsOf).forEach(text => found.add(text))
  }

  // A list of character codes, decimal, hex or octal, whatever stands between them ([char[]](116,101,...), String.fromCharCode(...),
  // '74-65-...' -split '-', '%74%65...', '\x74\x65...').
  for (const [list] of source.matchAll(/(?:(?<!\w)(?:0?x|0o?|u00|u\+?)?[\da-f]{2,3}[^\w]{1,8}){7,}(?:0?x|0o?|u00|u\+?)?[\da-f]{2,3}(?!\w)/gi)) {
    const codes = list.split(/[^\w]+/).filter(Boolean)

    for (const base of [8, 10, 16]) {
      const text = codes.map(code => String.fromCharCode(parseInt(code.replace(/^(?:0?x|0o|u00|u)/i, ''), /^(?:0?x|u)/i.test(code) ? 16 : base) & 0xff)).join('')

      // Without its first too, which may be another number ('%c' * 31 % (116,101,...)).
      ;[text, text.slice(1)].flatMap(textsOf).forEach(one => found.add(one))
    }
  }

  // Characters made one at a time and joined (chr(116)+chr(101), [char]116+'erra...', "$([char]116)erra..."): the run of them with the
  // strings in it, those in ' and those in " apart, as the other kind may be the shell's own.
  // shortcut: a piece kept in a variable is not joined.
  for (const quoted of /\bchr|\[char\]|\bfromc/i.test(source) ? ["'([^']*)'", '"([^"]*)"'] : []) {
    const items = [...source.matchAll(new RegExp(`(?:\\bchr|\\[char\\]|\\bfrom(?:charcode|codepoint))[\\s(]*(0x[\\da-f]{1,4}|\\d{1,5})(?![\\w,])\\)?|${quoted}`, 'gi'))]
    let run = ''
    let codes = 0
    let last = 0

    for (const { 0: whole, 1: code, 2: literal, index } of [...items, { 0: '', 1: undefined, 2: undefined, index: source.length + 33 }]) {
      // What joins two: + . & or a comma, a method's name (.concat(), a string's end with the next $( ) or nothing.
      if (!(index - last <= 32 && /^[\s)"']*(?:[+.&,]|\.concat\()?[\s("']*(?:\$\()?[\s(]*(?:string\.)?$/i.test(source.slice(last, index)))) {
        if (codes > 0) {
          textsOf(run).forEach(text => found.add(text))
        }

        run = ''
        codes = 0
      }

      run += code === undefined ? (literal ?? '') : String.fromCharCode(Number(code) & 0xffff)
      codes += code === undefined ? 0 : 1
      last = index + whole.length
    }
  }

  // And the line with each written-out character in its place ("$([char]116)erra...", '\x74erra...').
  const plain = source
    .replace(/\$\([\s(]*\[char\][\s(]*(0x[\da-f]{1,4}|\d{1,5})[\s)]*\)/gi, (_, code: string) => String.fromCharCode(Number(code) & 0xffff))
    .replace(/\\x([\da-f]{2})|\\u00([\da-f]{2})|%([2-7][\da-f])/gi, (_, ...codes: (string | undefined)[]) => String.fromCharCode(parseInt(codes.slice(0, 3).find(code => code !== undefined) ?? '0', 16)))

  if (plain !== source) {
    found.add(plain.replace(/[\0-\x08\x0B\x0C\x0E-\x1F\x7F\uFDD0-\uFDD5]/g, '\uFFFD'))
  }

  return found
}
// Whether a line holds an encoded text of more than one word. The line with its escapes undone is one of its decodings, told by its length.
const holdsEncoded = remembered(source => [...decodings(source, { left: WORK } as State)].some(text => text.length * 4 <= source.length * 3 && /[a-z]{2}\s+\S/i.test(text)))
const decodedText = (base64: string): string => decodedBytes(base64).replace(/[\0\uFDD0-\uFDD5]/g, ' ')

/** Thrown for a command line the parser cannot read. A guard must deny it. */
export class Unreadable extends Error {}
export const DYNAMIC = '-\u0000'

const MOST = 65_536
const DEEPEST = 8
// Words dropped one by one from the front of what a line writes: past this many each counts as a level of nesting again.
const MOST_DROPPED = 64
// Characters read in all, over every reading and nested command line: what stops a line built to be slow.
const WORK = 1 << 24
// Stand-ins for an unquoted { } and , while a word is put together: Unicode noncharacters, refused in the input.
const OPEN = '\uFDD0'
const CLOSE = '\uFDD1'
const COMMA = '\uFDD2'
// Marks where a heredoc stood, around its number in State.bodies: a noncharacter, refused in the input.
const BODY = '﷕'
// Stands between two texts read apart (placedCalls): a character no word pattern takes.
const CALL = '\uFDD3\uFDD3'
// Programs that run code they read on stdin: what reaches it is handed to guards as their last words.
const CODE_READER = wordTest(/^(.*[\\/])?(i?python[\d.]*|py|node(js)?|deno|bun|perl|ruby|php|expect|tclsh|wish|lua|osascript)(\.exe)?$/i)
// More that do, and awk where its program is stdin (-f -).
const CODE_FED = wordTest(new RegExp(`${CODE_READER.source}|${String.raw`^(.*[\\/])?(python[\d.]*[tw]|pypy[\d.]*|pyw|tsx|ts-node|luajit|R|Rscript|julia|bb|elixir|guile|racket|jshell|groovy(?:sh)?|scala|cljs?|clojure)(\.exe)?$`}`, 'i'))
const AWK = wordTest(/^(.*[\\/])?[gmn]?awk(\.exe)?$/i)
const AWK_FILE = /^(?:-[fE]|--(?:file|exec)=?)/
const readsAwkCode = (args: readonly string[]) =>
  args.some((word, i) => (AWK_FILE.test(word) && STDIN_FILE.test(word.replace(AWK_FILE, ''))) || (/^(-[fE]|--(file|exec))$/.test(args[i - 1] ?? '') && STDIN_FILE.test(word)))
// A command's stdin text: its heredoc bodies and here-strings (<<< x, <<<x).
const stdinOf = (command: Command | undefined): string[] =>
  command === undefined
    ? []
    : [
        ...command.stdin,
        ...command.raw.flatMap((raw, at) =>
          /^\d*<<<$/.test(raw) ? [command.words[at + 1] ?? ''] : /^\d*<<</.test(raw) ? [(command.words[at] ?? '').replace(/^\d*<<</, '')] : [],
        ),
      ]
const PAIR = new RegExp(`${OPEN}([^${OPEN}${CLOSE}]*)${CLOSE}`)
// bash's {a..c} and {1..9..2}: the words it stands for are not worked out, it is marked like a substitution.
const SEQUENCE = new RegExp(`${OPEN}(?:-?\\d+\\.\\.-?\\d+|[A-Za-z]\\.\\.[A-Za-z])(?:\\.\\.-?\\d+)?${CLOSE}`, 'g')
// The same written out ({e..e} is e, {a..c} is {a,b,c}) for a reading beside the marked one (delet{e..e}-role). Up to 32 words
// each and 64 lists a line; {01..3} is left, as bash pads it.
const withSequences = (text: string) => {
  let lists = 0

  return text.replace(/(?<!\$)\{(?:(-?(?:0|[1-9]\d{0,5}))\.\.(-?(?:0|[1-9]\d{0,5}))|([A-Za-z])\.\.([A-Za-z]))(?:\.\.-?(\d{1,6}))?\}/g, (whole: string, from?: string, to?: string, first?: string, last?: string, by?: string) => {
    const [start, end] = from === undefined ? [first?.charCodeAt(0) ?? 0, last?.charCodeAt(0) ?? 0] : [Number(from), Number(to)]
    const step = Math.max(1, Number(by ?? 1))
    const count = Math.floor(Math.abs(end - start) / step) + 1

    if (count > 32 || (count > 1 && ++lists > 64)) {
      return whole
    }

    const words = Array.from({ length: count }, (_, i) => start + (end < start ? -1 : 1) * step * i).map(one => (from === undefined ? String.fromCharCode(one) : String(one)))

    return count === 1 ? (words[0] ?? '') : `{${words.join(',')}}`
  })
}
// The escapes bash decodes inside $'...'. \x{0072} keeps its last two digits, and its } may be left out.
const ANSI = /\\(x\{[\da-fA-F]*\}?|x[\da-fA-F]{1,2}|u[\da-fA-F]{1,4}|U[\da-fA-F]{1,8}|[0-7]{1,3}|c[\s\S]|[\s\S])/g
const NAMED: Record<string, string> = { a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' }

// The line is read once as each shell would, and a call found by any reading counts. They differ in the character that escapes
// the next one (terraf`orm, terr\aform and terr^aform are terraform to one shell each), and: bash expands a brace list
// (-{auto-approve,x}) and runs ` `; PowerShell drops <# #> and takes ( ) as an argument; cmd has no # comment.
type Shell = 'bash' | 'powershell' | 'cmd'
const ESCAPE: Record<Shell, string> = { bash: '\\', powershell: '`', cmd: '^' }
// cmd's %V% and !V!, with a substring or substitution after a colon too (%OS:~0,0%, %OS:x=%).
// Whether a line may hold a cmd for loop's variable (%i, %~i, %%i, any character: %#, %1): carets dropped (f^or), two linear scans.
const uncareted = (text: string) => text.replace(/\^([\s\S])/g, '$1')
const hasForVariable = (text: string) => /\bfor\b/i.test(uncareted(text)) && /%[^\s"]/.test(text)
const CMD_VAR = /%\w+(?::[^%\s]*)?%|!\w+(?::[^!\s]*)?!/

// isAnsi: whether this reading takes $'...' as bash does. A shell without it (an older dash) reads a $ and plain quotes, and a \'
// closes there what it does not close in bash, so a line that holds one is read both ways.
// isReader: the whole command defines a function or alias that may read its input as a script (definesReader), or runs a file
// it writes; written: the names of the files it writes and names again (all of them when undefined: too many to check).
// isNamed: this is the reading with the names the line sets put in (withNamesSet), which is not done again inside it: a value
// that uses its own name (body=@body.md) would grow at each turn.
// isEvaluated: this is a string of a line that runs a variable as code, read as a command line; its own strings are not read
// again, so the work does not grow with each level.
type State = {
  left: number
  seen: Map<string, string[][]>
  isAnsi: boolean
  // isExact: this is a second reading that follows the shell's own rules where the first one guesses: bash's comments and heredocs
  // inside "$( )", its ` ` pairs, a heredoc's tag and end line to the letter, and PowerShell's `n, `t and the like, its "$( )" and the
  // comments it starts in an expression ($a='x'# note); cmd's own reading of a line it is handed, where ' quotes nothing.
  isExact: boolean
  // isCmd: this line is what a cmd /c is handed, so it is read as cmd reads it too.
  isCmd: boolean
  // isPiece: this line is the start of a sed command cut at a comma, whose whole was judged already.
  isPiece: boolean
  // hasExtglob: the line, or one around it, names bash's extglob, so @( ) and its like may be patterns.
  hasExtglob: boolean
  isReader: boolean
  // isInside: some heredoc of the line may stand in a $( ), <( ), >( ) or ` `.
  isInside: boolean
  // pipesRead: what any command pipes may be read as a script (a defined reader, or too many written files to tell).
  pipesRead: boolean
  written: string[] | undefined
  bodies: string[]
  isNamed: boolean
  isEvaluated: boolean
  // runsVariable: some reading of the line so far runs a variable or string as code (eval "$c", $c, bash -c "$c").
  runsVariable: boolean
  // runsText: one of them runs a variable's own text, not only as arithmetic; runsWords: one that bash splits or takes as an
  // array ($c, "${a[@]}"), where a line break is a blank.
  runsText: boolean
  runsWords: boolean
  // isFilled: the line reads input into a variable (FILLS). strings: the line's strings and those of each reading in it that sets a
  // variable, read as command lines at the line's end if it runs one; texts: every input that may be such a variable's text.
  isFilled: boolean
  strings: Set<string>
  // isWrittenOut: the shell fills in nothing on the line but a path's folder, and cuts no word behind a sed (FILLS_SED).
  isWrittenOut: boolean
  // Words dropped so far from the front of a writer's command, one a reading (MOST_DROPPED).
  dropped: number
  // numbers: the names set to numbers the line makes (NUMBER_MADE); undefined where it may rename a program.
  numbers: ReadonlySet<string> | undefined
  // apart: the marks that stand for the bodies no shell reads (dataBodies), though the line runs another file it writes.
  apart: ReadonlySet<string>
  // Each written script read with the arguments it was run with, so a line's many readings read it once.
  ran: Set<string>
  texts: Set<string>
}
// dynamic: how many words stood before each substitution, PowerShell ( ) or brace sequence in the command.
// isGroup: a { or ( opened before its first word (| { true; bash; }); isClosing: it starts right after a } or ) that closes one;
// isCalled: PowerShell's & or . calls its first ( ). isInParens: it stands in a ( ), before one or after one, where zsh may take its
// words for a part of a wildcard: qualifiers that add a program's name or run code (print(Pbcat[0], 'b'), x*(e'...')).
// glued: the words a substitution is glued to with no blank between (aw$(x), $(x)s); joins: each glued word that goes on in the
// next one, both pieces of one word (a$(x)w).
// targets: each bare redirection whose target is one of those unread words (< $(x), > %OUT%), not the word after it.
type Command = {
  raw: string[]
  words: string[]
  dynamic: number[]
  isPiped: boolean
  stdin: string[]
  isGroup: boolean
  isClosing: boolean
  isCalled: boolean
  isInParens: boolean
  glued: number[]
  joins: number[]
  targets: number[]
}

const spend = (state: State, cost: number) => {
  state.left -= cost

  if (state.left < 0) {
    throw new Unreadable('the command is too complex to read')
  }
}

// Past the backtick that closes the one at `at`, or 0 for none. In the exact reading an escaped one does not close it, as in bash.
const tickEnd = (text: string, at: number, state: State): number => {
  let end = at + 1

  while (state.isExact && end < text.length && text[end] !== '`') {
    end += text[end] === '\\' ? 2 : 1
  }

  return state.isExact ? (end < text.length ? end + 1 : 0) : text.indexOf('`', end) + 1
}

// Whether the word is a member or an index of a value in ( ) that a PowerShell line shows, keeps in a variable or leaves alone. Only
// where every ( on the line opens such a value and nothing on it runs one: & @('prog','x')[0] verb, prog ('verb','x')[0] and
// $x = (...)[0]; & $x verb run what the guard cannot see. A line whose quotes a pattern cannot tell apart is no such line.
const RUNS_VALUE = /(?<![\w-])(?:start(?:-process)?|saps|iex|icm|ii|invoke(?!-(?:restmethod|webrequest))[\w-]*|cmd|powershell|pwsh|wsl|bash|sh|zsh|eval|sudo|gsudo|runas|xargs|parallel|sal|nal|\w+-alias|alias|scriptblock|foreach-object)(?![\w-])|%/i
const CALLS_VALUE = /(?<![&>])&(?!&)|(?:^|[\s;|&({])\.(?=[\s@$('"{])/
const VALUE_PLACE = /(?<=^|[\n;{(]|&&|\|\|)[ \t]*(?:\$[\w:]+[ \t]*=[ \t]*|(?:write-(?:output|host)|echo)[ \t]+|\[math\]::\w+(?=\())?@?\((?=[ \t]*[($A-Za-z])/gi
const isMember = (source: string, wild: string, state: State) => {
  if (!/^(?:\.\w+|\[\d+\])+$/.test(wild)) {
    return false
  }

  spend(state, 4 * source.length)

  const plain = source.replace(/'[^']*'|"[^"$]*"/g, ' 0 ')

  return (
    !/\bcase\b|\\\r?\n|[`#\u2018-\u201E]|@['"]|\\['"]/.test(source) &&
    source.split(wild).length === source.split(`)${wild}`).length &&
    !/['"]|,\s*\n/.test(plain) &&
    !RUNS_VALUE.test(plain) &&
    !CALLS_VALUE.test(plain) &&
    plain.split('(').length - 1 === [...plain.matchAll(VALUE_PLACE)].length
  )
}

const unclosed = () => new Unreadable('a ${ } in the command is never closed')

// Where bash's ${ } that starts at `at` ends: a } quoted or nested in it does not end it (${a:-"}"}, ${a:-${b}}, ${a:-$(echo })}).
// Inside double quotes a ' in it quotes or not by bash version, so that line is refused, not guessed; so is one never closed.
const braceEnd = (text: string, at: number, state: State, isQuoted: boolean, depth = 0): number => {
  if (depth > DEEPEST) {
    throw new Unreadable('the command nests too deeply to read')
  }

  let end = at + 2

  while (end < text.length && text[end] !== '}') {
    const char = text[end]

    if (char === "'" && isQuoted) {
      throw new Unreadable("a ' inside a quoted ${ } cannot be read")
    }

    const next =
      char === '\\'
        ? end + 2
        : char === '$' && text[end + 1] === '{'
          ? braceEnd(text, end, state, isQuoted, depth + 1)
          : char === '$' && text[end + 1] === '('
            ? parenEnd(text, end + 1, state, depth + 1)
            : char === '$' && text[end + 1] === "'" && state.isAnsi && !isQuoted
              ? skip(text, end, 'bash', state, depth + 1)
              : char === '"'
                ? skip(text, end, 'bash', state, depth + 1)
                : char === "'"
                  ? text.indexOf("'", end + 1) + 1
                  : char === '`'
                    ? tickEnd(text, end, state)
                    : end + 1

    if (next <= end) {
      throw unclosed()
    }

    end = next
  }

  if (end >= text.length) {
    throw unclosed()
  }

  spend(state, end - at)

  return end + 1
}

// What starts a word before it, in the exact reading.
const STARTS_WORD = ' \t\n;|&()'
// Follows a bash text in the exact reading (note: each character outside quotes and substitutions, in order) and tells whether a # that
// starts a word begins a comment there. In a [[ =~ ]] regular expression and an extended pattern it is text. In (( )) and a
// subscript it is an operator and what follows on the line runs, but where those end is not sure ((( may open two groups), so that
// line is refused: no real one holds a # there.
const hashReader = (state: State) => {
  let open = 0
  // How many ( are open inside the arithmetic, the pattern and the array's list ( =( ) this stands in; 0 for none.
  let arithmeticAt = 0
  let patternAt = 0
  // Whether that pattern is a !( ), which may also be a group turned around: a # or a << in it is one to bash there.
  let isBang = false
  let listAt = 0
  let subscripts = 0
  let isTest = false
  // Where the regular expression after a =~ starts, and the ( open before it.
  let regexAt = Infinity
  let regexOpen = 0

  return {
    note: (text: string, at: number, isWordStart: boolean) => {
      const char = text[at] ?? ''
      const before = text[at - 1] ?? ''

      if (at > regexAt && open === regexOpen && /[\s;&<>)]/.test(char)) {
        regexAt = Infinity
      }

      if (char === '(') {
        open++

        if (at < regexAt && patternAt === 0 && arithmeticAt === 0) {
          if ('?*+@!'.includes(before || ' ') && (isTest || state.hasExtglob)) {
            patternAt = open
            isBang = before === '!'
          } else if (text[at + 1] === '(') {
            // bash takes a $(( whole, up to the ) of its first (.
            arithmeticAt = before === '$' ? open : open + 1
          }
        }

        listAt ||= before === '=' ? open : 0
      } else if (char === ')') {
        patternAt = open === patternAt ? 0 : patternAt
        arithmeticAt = open === arithmeticAt ? 0 : arithmeticAt
        listAt = open === listAt ? 0 : listAt
        open = Math.max(0, open - 1)
      } else if (char === '[') {
        isTest ||= isWordStart && /^\[\s/.test(text.slice(at + 1, at + 3))
        subscripts += patternAt === 0 && (subscripts > 0 || /[\w$]/.test(before) || (listAt > 0 && isWordStart)) ? 1 : 0
      } else if (char === ']') {
        isTest &&= !(isWordStart && text[at + 1] === ']')
        subscripts = Math.max(0, subscripts - (patternAt === 0 ? 1 : 0))
      } else if (char === '=' && isTest && /^=~\s/.test(text.slice(at, at + 3))) {
        regexAt = at + 2
        regexOpen = open

        while (/\s/.test(text[regexAt] ?? '')) {
          regexAt++
        }
      }
    },
    // Whether the << at `at` is a pattern's or a regular expression's text, which opens no heredoc.
    isText: (at: number) => {
      if (patternAt > 0 && isBang) {
        throw new Unreadable('a << inside a !( ) cannot be read')
      }

      return at > regexAt || patternAt > 0
    },
    // Whether what stands at `at` is a pattern's or a regular expression's, so a * in it names no program ([[ $x =~ ^(#.*|b.*)$ ]]).
    isPattern: (at: number) => at > regexAt || (patternAt > 0 && !isBang),
    isComment: (text: string, at: number) => {
      if (at > regexAt) {
        return false
      }

      if (arithmeticAt > 0) {
        throw new Unreadable('a # inside (( )) cannot be read')
      }

      if (patternAt === 0 && subscripts === 0) {
        return true
      }

      const line = text.indexOf('\n', at)
      const rest = text.slice(at, line < 0 ? text.length : line)

      spend(state, rest.length)

      // Whether what a comment here would hide changes how the lines after it are read.
      const isPlain = !/['"`\\$<(]/.test(rest)

      if (subscripts > 0) {
        if (rest.includes(']') || (!isPlain && text.includes(']', at))) {
          throw new Unreadable('a # inside a subscript cannot be read')
        }

        return true
      }

      if (!isPlain && isBang) {
        throw new Unreadable('a # inside a !( ) cannot be read')
      }

      return false
    },
  }
}

// Where the $( ) whose ( stands at `at` ends, read for braceEnd: quotes and nested ( ) and ${ } in it.
const parenEnd = (text: string, at: number, state: State, depth: number): number => {
  let open = 0

  const waiting: string[] = []
  // Whether each ( open here is part of a word ($(x), <(x)), and whether the last ) closed one that is not: a # after that is a comment.
  const inWord: boolean[] = []
  let isOperator = false
  const hashes = hashReader(state)
  // Whether the character before was quoted or escaped: a # after it goes on in its word.
  let isQuoted = false

  for (let end = at; end < text.length; ) {
    const char = text[end]

    // A comment and a heredoc's body hold no ) or quote bash reads.
    if (state.isExact) {
      const opener = char === '<' && !(text[end + 1] === '<' && hashes.isText(end)) ? heredocAt(text, end, true) : undefined

      if (opener !== undefined) {
        waiting.push(opener.tag)
        end += opener.length
        continue
      }

      if (char === '#' && !isQuoted && (' \t\n;|&('.includes(text[end - 1] ?? '') || (text[end - 1] === ')' && isOperator)) && hashes.isComment(text, end)) {
        const line = text.indexOf('\n', end)

        if (line < 0) {
          throw unclosed()
        }

        end = line
        continue
      }

      if (char === '\n' && waiting.length > 0) {
        for (const tag of waiting.splice(0)) {
          // bash also ends it at a line that starts with the tag and holds the substitution's ).
          const close = new RegExp(`(?<=\\n)${tag}(?=\\n|[^\\n]*\\))`, 'g')
          close.lastIndex = end + 1
          const ends = close.exec(text)

          spend(state, (ends?.index ?? text.length) - end)
          end = ends === null ? end : ends.index + ends[0].length - (text[ends.index + ends[0].length] === '\n' ? 0 : 1)
        }

        end++
        continue
      }

      hashes.note(text, end, !isQuoted && STARTS_WORD.includes(text[end - 1] ?? ' '))
    }

    if (char === '(' || char === ')') {
      open += char === '(' ? 1 : -1

      if (state.isExact && char === '(') {
        inWord.push('$<>='.includes(text[end - 1] ?? ' '))
      } else if (state.isExact) {
        isOperator = inWord.pop() === false
      }

      if (open === 0) {
        spend(state, end - at)

        return end + 1
      }
    }

    const next =
      char === '\\'
        ? end + 2
        : char === '$' && text[end + 1] === '{'
          ? braceEnd(text, end, state, false, depth + 1)
          : char === '"' || (char === '$' && text[end + 1] === "'" && state.isAnsi)
            ? skip(text, end, 'bash', state, depth + 1)
            : char === "'"
              ? text.indexOf("'", end + 1) + 1
              : end + 1

    if (next <= end) {
      throw unclosed()
    }

    isQuoted = char === '\\' || next > end + 1
    end = next
  }

  throw unclosed()
}

// The heredoc that opens at `at`, if one does: how long its opening is, its - and tag word as written, and the tag as a pattern.
// isExact: bash's own reading of it, where a backslash-newline is nothing, a backslash in "..." goes before $ ` " \ and only a
// blank, a tab or a newline ends the tag; the first reading takes a few of these another way.
const heredocAt = (text: string, at: number, isExact: boolean) => {
  if (text[at - 1] === '<') {
    return undefined
  }

  const opener = isExact ? OPENER_EXACT : OPENER

  opener.lastIndex = at

  const [whole, dash, word = ''] = opener.exec(text) ?? []

  if (whole === undefined) {
    return undefined
  }

  // $'...' and $"..." quote too ($'EOF' ends at EOF).
  const quotes = isExact ? /\\([\s\S])|\$'((?:[^'\\]|\\[\s\S])*)'|'([^']*)'|\$?"((?:[^"\\]|\\[\s\S])*)"/g : /\\([\s\S])|\$'((?:[^'\\]|\\[\s\S])*)'|'([^']*)'|\$?"([^"]*)"/g
  const tag = (isExact ? word.replace(/\\\n/g, '') : word).replace(quotes, (_, escaped?: string, ansi?: string, single?: string, double?: string) =>
    escaped ?? (ansi === undefined ? (single ?? (isExact ? (double ?? '').replace(/\\(["\\$`])/g, '$1') : (double ?? ''))) : decode(ansi)),
  )

  return { length: whole.length, word, tag: `${dash ? '\\t*' : ''}${tag.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')}` }
}

// The text with bash's line continuations gone, as bash takes a backslash-newline out before it reads a word: $\ then (x) is $(x),
// and a heredoc's end line may stand on two. Not in '...', a comment or a quoted heredoc's body, where bash keeps it.
const withoutContinuations = (text: string, state: State): string => {
  if (!text.includes('\\\n')) {
    return text
  }

  spend(state, text.length)

  let out = ''
  let isQuoted = false
  // Whether each ( open here stands in "...".
  const outer: boolean[] = []
  const waiting: [RegExp, boolean][] = []
  let before = ''

  for (let at = 0; at < text.length; ) {
    const char = text[at] ?? ''
    let end = at + 1

    if (char === '\\') {
      end = at + 2

      if (text[at + 1] === '\n') {
        at = end
        continue
      }
    } else if (char === "'" && !isQuoted) {
      while (end < text.length && text[end] !== "'") {
        end += before === '$' && text[end] === '\\' ? 2 : 1
      }

      // One never closed quotes nothing.
      end = end < text.length ? end + 1 : at + 1
    } else if (char === '"') {
      isQuoted = !isQuoted
    } else if (char === '(' && (!isQuoted || before === '$')) {
      outer.push(isQuoted)
      isQuoted = false
    } else if (char === ')' && !isQuoted) {
      isQuoted = outer.pop() ?? false
    } else if (char === '#' && !isQuoted && /^$|[ \t\n;|&(]/.test(before.at(-1) ?? '')) {
      const line = text.indexOf('\n', at)

      end = line < 0 ? text.length : line
    } else if (char === '<' && !isQuoted) {
      const opener = heredocAt(text, at, true)

      if (opener !== undefined) {
        waiting.push([new RegExp(`^${opener.tag}$`), /['"\\]/.test(opener.word.replace(/\\\n/g, ''))])
        end = at + opener.length
      }
    } else if (char === '\n' && !isQuoted) {
      // Each body line by line, a line of an unquoted one with those it goes on in, to its end line; "at" stays on a newline.
      for (const [tag, isLiteral] of waiting.splice(0)) {
        for (let line = '', isOpen = true; isOpen && at < text.length; ) {
          const next = text.indexOf('\n', at + 1)
          const piece = text.slice(at + 1, next < 0 ? text.length : next)
          let slashes = 0

          while (!isLiteral && piece.at(-1 - slashes) === '\\') {
            slashes++
          }

          at = next < 0 ? text.length : next
          line += slashes % 2 === 1 ? piece.slice(0, -1) : piece

          if (slashes % 2 === 0 || next < 0) {
            out += `\n${line}`
            isOpen = !tag.test(line)
            line = ''
          }
        }
      }

      end = Math.min(text.length, at + 1)
    }

    before = text.slice(at, end)
    out += before
    at = end
  }

  return out
}

// Where a $( ) inside double quotes ends. One never closed ("fix $( parsing") is no substitution: only its $ is passed over.
const substitutionEnd = (text: string, at: number, state: State, depth: number): number => {
  if (depth > DEEPEST) {
    throw new Unreadable('the command nests too deeply to read')
  }

  try {
    return parenEnd(text, at + 1, state, depth + 1)
  } catch (error) {
    if (error instanceof Unreadable && error.message === unclosed().message) {
      // Paid for, as each of many may be read to the end.
      spend(state, text.length - at)

      return at + 1
    }

    throw error
  }
}

// How long the $( ) at `at` is in PowerShell's "...": its ( and ) are counted, quoted or not. One never closed is passed over by its $.
const psSubstitution = (text: string, at: number, state: State): number => {
  let open = 0

  for (let end = at + 1; end < text.length; end++) {
    open += text[end] === '(' ? 1 : text[end] === ')' ? -1 : 0

    if (open === 0) {
      return end + 1 - at
    }
  }

  spend(state, text.length - at)

  return 1
}

// A PowerShell here-string's opening: @' or @" with only blanks after it on its line, of any kind and number.
const HERE = /@['"](?:[^\S\n]|\u0085)*\n/y
const opensHere = (text: string, at: number) => {
  HERE.lastIndex = at

  return HERE.test(text)
}

// The characters from `at` on that no shell reads as anything but themselves, or ''. Taken whole, as a turn for each of them was
// most of the time a long line took.
const PLAIN_RUN = /[\w.:/=%+-]+/y
const plainRun = (text: string, at: number) => {
  PLAIN_RUN.lastIndex = at

  return PLAIN_RUN.test(text) ? text.slice(at, PLAIN_RUN.lastIndex) : ''
}

// Where the quoted run, escaped character or ${VAR} that starts at `at` ends; `at` itself when none starts there (an open quote too).
const skip = (text: string, at: number, shell: Shell, state: State, depth = 0): number => {
  const char = text[at]

  // bash on Linux and macOS escapes the CR of a CR LF alone, so the line ends there; one built for Windows goes on.
  if (char === ESCAPE[shell] && at + 1 < text.length) {
    return at + (text.startsWith('\r\n', at + 1) && !(shell === 'bash' && state.isExact) ? 3 : 2)
  }

  // $$ is one word of its own: the quote after it is a plain one ($$'a\' ends at the \').
  if (shell === 'bash' && char === '$' && text[at + 1] === '$') {
    return at + 2
  }

  // bash's $'...' ends at the first ' no backslash escapes.
  if (shell === 'bash' && state.isAnsi && char === '$' && text[at + 1] === "'") {
    let end = at + 2

    while (end < text.length && text[end] !== "'") {
      end += text[end] === '\\' ? 2 : 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  if (shell === 'bash' && char === '$' && text[at + 1] === '{') {
    return braceEnd(text, at, state, false, depth)
  }

  // PowerShell's here-string: @' or @" at a line's end, closed by '@ or "@ at a line's start; a quote inside it closes nothing.
  if (shell === 'powershell' && char === '@' && opensHere(text, at)) {
    const end = text.indexOf(`\n${text[at + 1]}@`, at + 2)

    spend(state, end < 0 ? text.length - at : end - at)

    if (end >= 0) {
      return end + 3
    }
  }

  // bash's double quotes: a ${ }, $( ) or ` ` in them is read whole, quotes in it nested ("${a:-"}"}", "$(echo " #")" are one word).
  if (shell === 'bash' && char === '"') {
    let end = at + 1

    while (end < text.length && text[end] !== '"') {
      end =
        text[end] === '\\'
          ? end + 2
          : text[end] === '$' && text[end + 1] === '{'
            ? braceEnd(text, end, state, true, depth)
            : text[end] === '$' && text[end + 1] === '('
              ? substitutionEnd(text, end, state, depth)
              : text[end] === '`'
                ? Math.max(end + 1, tickEnd(text, end, state))
                : end + 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  // cmd has no ' quote and no variable in braces: in a line cmd is handed (isExact) they are plain characters.
  if (shell === 'cmd' && state.isExact && char !== '"') {
    return at
  }

  if (char === "'" || (char === '$' && text[at + 1] === '{')) {
    let end = text.indexOf(char === "'" ? "'" : '}', at + 1)

    // PowerShell's '' inside '...' is one quote, not its end ('it''s').
    while (shell === 'powershell' && char === "'" && end >= 0 && text[end + 1] === "'") {
      end = text.indexOf("'", end + 2)
    }

    spend(state, end < 0 ? text.length - at : 0)

    return end < 0 ? at : end + 1
  }

  if (char === '"') {
    let end = at + 1

    // cmd's ^ escapes nothing inside double quotes. PowerShell takes a $( ) in them whole, up to its ) by count alone.
    while (end < text.length && text[end] !== '"') {
      end += shell !== 'cmd' && text[end] === ESCAPE[shell] ? 2 : shell === 'powershell' && state.isExact && text.startsWith('$(', end) ? psSubstitution(text, end, state) : 1
    }

    spend(state, end - at)

    return end < text.length ? end + 1 : at
  }

  return at
}

// PowerShell's block comment, only where a <# stands outside a string and a line comment ("<#", '<#', # <#). One never closed is
// left in. A here-string (@' or @" at a line's end) is a string to its '@ or "@.
const withoutBlocks = (text: string) => {
  let out = ''
  let at = 0
  let hasClose = true

  while (at < text.length) {
    const char = text[at] ?? ''
    let end = at + 1

    if (char === '@' && opensHere(text, at)) {
      const close = text.indexOf(`\n${text[at + 1]}@`, at + 2)

      end = close < 0 ? text.length : close + 3
    } else if (char === "'" || char === '"') {
      // '' and "" go on in the string, and in "..." a backtick keeps the character after it.
      while (end < text.length && !(text[end] === char && text[end + 1] !== char)) {
        end += (char === '"' && text[end] === '`') || text[end] === char ? 2 : 1
      }

      end++
    } else if (char === '`') {
      end = at + 2
    } else if (char === '#' && /^$|[\s;|&(){}]/.test(text[at - 1] ?? '')) {
      const line = text.indexOf('\n', at)

      end = line < 0 ? text.length : line
    } else if (hasClose && text.startsWith('<#', at)) {
      const close = text.indexOf('#>', at + 2)

      // None after this one: none after a later one either, so the text is searched once.
      hasClose = close >= 0

      if (hasClose) {
        out += ' '
        at = close + 2
        continue
      }
    }

    out += text.slice(at, end)
    at = end
  }

  return out
}

// Hands the body of every $( ) and, where the shell has them, ` ` to `nested`, innermost first, and leaves a NUL where each stood:
// what it puts there is not known. Text glued to it stays glued (aw$(x), $(x)s), so lex can tell the word it is part of.
// shortcut: quotes and escapes are not read here, so '$(prog)' and \$(prog) count as calls; read them if that bites.
// shortcut: a case inside $( ) is refused, not read: its pattern's ) would end the substitution early and hide the rest
// ($(case x in a) prog ;; esac)). Read the case if that bites.
// Looked for from the first case only, so a long run of them is read once.
// The in may touch its first pattern's ( (case x in(a)), and a backslash-newline may stand in either word.
const holdsCase = (text: string) =>
  [text, ...(/\\\r?\n/.test(text) ? [text.replace(/\\\r?\n/g, '')] : [])].some(one => {
    const first = /(?:^|[\s;&|({])case\s/.exec(one)

    return first !== null && /\sin(?:[\s(]|$)/.test(one.slice(first.index + first[0].length))
  })
// A text's quoted strings, comments and heredoc bodies, each found from where the last one ended.
const SET_APART = /\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|(?<![^\s;|&()])#[^\n]*|<<(-?)[ \t]*(['"\\]?)([\w-]+)\2([^\n]*)\n(?:[\s\S]*?\n)??\t*\3(?=\n|$)/g
// The exact reading's body of a $( ), refused with a case in it too: the first reading, which counts a quoted ), may not see one there.
// In a heredoc's body a case in quotes counts too: a stray quote in a comment there would hide a real one.
const wholeBody = (body: string, inHeredoc = false) => {
  if (holdsCase(body) && (inHeredoc || holdsCase(body.replace(SET_APART, (_, _dash, _quote, tag?: string, rest?: string) => (tag === undefined ? 'x' : `x ${rest}\n`))))) {
    throw new Unreadable('a case inside $( ) cannot be read')
  }

  return body
}
// bash 5.3's ${ cmd; } and ${| cmd; } run their body like $( ): a ${ followed by a blank or a |. Its end is found as braceEnd
// finds one, quotes read (${ echo '}'; prog; }).
// A backtick pair that spans lines is read as a command line, and its text is also left in place: quotes and escapes are not
// read here, so the pair may be no substitution at all (echo "\`" ... echo "\`"), and its lines must still be seen.
const UNOPENED = /[^$()`]+/y
const substitute = (text: string, hasBackticks: boolean, nested: (body: string) => void, state: State): string => {
  // Each open one: the text before it and how it opened ('$(' or '(').
  const outer: [string, string][] = []
  let out = ''
  // Whether a backtick may still find its end: once one does not, no later one does.
  let isTick = hasBackticks

  for (let at = 0; at < text.length; at++) {
    UNOPENED.lastIndex = at

    if (UNOPENED.test(text)) {
      out += text.slice(at, UNOPENED.lastIndex)
      at = UNOPENED.lastIndex

      if (at >= text.length) {
        break
      }
    }

    const char = text[at]
    const top = outer.at(-1)?.[1]

    if (char === '$' && text[at + 1] === '(') {
      outer.push([out, '$('])
      out = ''
      at++
    } else if (char === '$' && text[at + 1] === '{' && /[\s|]/.test(text[at + 2] ?? '')) {
      const end = braceEnd(text, at, state, false)

      nested(text.slice(at + (text[at + 2] === '|' ? 3 : 2), end - 1))
      out += '\0'
      at = end - 1
    } else if (char === '(') {
      outer.push([out, '('])
      out = ''
    } else if (char === ')' && (top === '$(' || top === '(')) {
      const [before, opener] = outer.pop() ?? ['', '']

      if (opener === '$(') {
        if (holdsCase(out)) {
          throw new Unreadable('a case inside $( ) cannot be read')
        }

        nested(out)
        out = `${before}\0`
      } else {
        out = `${before}${opener}${out}${char}`
      }
    } else if (char === '`' && isTick) {
      // An escaped backtick does not end it, and the body runs with \\, \` and \$ unescaped (echo `g\\it x` runs git x).
      let end = at + 1

      while (end < text.length && text[end] !== '`') {
        end += text[end] === '\\' ? 2 : 1
      }

      if (end >= text.length) {
        isTick = false
        out += char
        continue
      }

      const body = text.slice(at + 1, end).replace(/\\([\\`$])/g, '$1')

      if (body.includes('\n')) {
        nested(body)
        out += char
      } else {
        nested(body)
        out += '\0'
        at = end
      }
    } else {
      out += char
    }
  }

  // One never closed is no substitution: its text stays.
  for (let open = outer.pop(); open !== undefined; open = outer.pop()) {
    out = `${open[0]}${open[1]}${out}`
  }

  return out
}

// Takes out comments and heredoc bodies, read left to right with the quotes, so a quote in a comment opens nothing and a << in
// quotes, a comment or arithmetic (echo '<<EOF', ;# <<EOF, $((1<<2))) starts no heredoc. A body is data unless a shell runs it.
const cut = (text: string, shell: Shell, state: State, nested: (body: string) => void): string => {
  const waiting: [string, string, number, boolean][] = []
  let out = ''
  let lineAt = 0
  let isWordStart = true
  // How many ( are open since a (( or $(( began, and [ since a $[ or a subscript's (a[1<<2]=x): arithmetic, where << is a shift. Not reset at a line end,
  // as arithmetic may span lines.
  let parens = 0
  let brackets = 0
  const hashes = hashReader(state)
  // ( less ) and ` since the line's first heredoc opened.
  let opened = 0
  let ticks = 0

  const isExact = state.isExact && shell === 'bash'
  // PowerShell ends a word at a # in an expression ($a = 1# note), a statement that starts with a variable, a type or a value, and
  // after a quoted word: read both ways, as in an argument (echo a#b) it does not.
  const isExactPs = state.isExact && shell === 'powershell'
  let isExpression: boolean | undefined
  let hasClose = isExactPs
  // The $( ) at `from` read whole, in or out of double quotes: a mark is left in its place, and where it ends is given.
  const substituted = (from: number) => {
    const end = substitutionEnd(text, from, state, 0)

    if (end > from + 1) {
      nested(wholeBody(text.slice(from + 2, end - 1)))
      out += '\0'
    }

    return end
  }
  // Each $( ) and ` ` of an unquoted heredoc's body whole, as bash reads it: a ) in a string, a comment or a heredoc of its own does not
  // end it ($(echo ")"; prog)), and a quote outside one is plain text.
  const readsBody = (body: string) => {
    for (let at = 0; at < body.length; ) {
      const isTick = body[at] === '`'
      const end = isTick ? tickEnd(body, at, state) : body.startsWith('$(', at) ? substitutionEnd(body, at, state, 0) : 0

      if (end > at + 1) {
        nested(isTick ? body.slice(at + 1, end - 1).replace(/\\([\\`$])/g, '$1') : wholeBody(body.slice(at + 2, end - 1), true))
      }

      at = Math.max(end, at + (body[at] === '\\' ? 2 : 1))
    }
  }

  for (let at = 0; at < text.length; ) {
    // The exact readings look at each character.
    const run = isExact || isExactPs ? '' : plainRun(text, at)

    if (run !== '') {
      out += run
      at += run.length
      isWordStart = false
      continue
    }

    const end = skip(text, at, shell, state)

    if (end > at) {
      if (isExact && (text[at] === '"' || text.startsWith('${', at))) {
        for (let from = at; from < end; ) {
          const next = text[from] === '$' && text[from + 1] === '(' ? substituted(from) : from + 1

          if (next > from + 1) {
            from = next
          } else {
            const to = Math.min(end, from + (text[from] === '\\' ? 2 : 1))

            out += text.slice(from, to)
            from = to
          }
        }
      } else {
        out += text.slice(at, end)
      }

      isExpression ??= text[at] !== '`'
      // An escaped blank between words is a blank to PowerShell.
      isWordStart = isExactPs && (isExpression || /['"]/.test(text[at] ?? '') || (isWordStart && /^`[ \t]$/.test(text.slice(at, end))))
      at = end
      continue
    }

    const char = text[at] ?? ''

    // PowerShell's block comment. None closed after this one: none after a later one either.
    if (hasClose && char === '<' && text[at + 1] === '#') {
      const close = text.indexOf('#>', at + 2)

      hasClose = close >= 0

      if (hasClose) {
        out += ' '
        at = close + 2
        isWordStart = true
        continue
      }
    }

    if (isExact && char === '$' && text[at + 1] === '(') {
      const next = substituted(at)

      if (next > at + 1) {
        at = next
        isWordStart = false
        continue
      }
    }

    // bash finds a backtick pair's end before it reads anything in it: a # or a quote there runs no further.
    if (isExact && char === '`') {
      let close = at + 1

      while (close < text.length && text[close] !== '`') {
        close += text[close] === '\\' ? 2 : 1
      }

      if (close < text.length) {
        nested(text.slice(at + 1, close).replace(/\\([\\`$])/g, '$1'))
        out += '\0'
        at = close + 1
        isWordStart = false
        continue
      }
    }

    // A # where a word starts runs to the end of its line, whatever ends the line. A substitution in it still counts, as it did.
    if (char === '#' && isWordStart && shell !== 'cmd' && (!isExact || hashes.isComment(text, at))) {
      const line = text.indexOf('\n', at)
      const stop = line < 0 ? text.length : line

      substitute(text.slice(at, stop), shell === 'bash', nested, state)
      at = stop
      continue
    }

    const opener = char === '<' && !(isExact && text[at + 1] === '<' && hashes.isText(at)) ? heredocAt(text, at, isExact) : undefined
    // A $( ) in the tag is part of it as written (E$(x)F), which OPENER does not read: refused.
    // So is a ${ } that goes on past where OPENER ends the tag (E${x:-)}).
    if (opener !== undefined && (text[at + opener.length] === '(' || /\$\{[^}]*$/.test(opener.word))) {
      throw new Unreadable('a heredoc tag with a ( or an open ${ in it cannot be read')
    }

    // A shift in an array item's key (m[1<<2]='prog verb'): its value is no tag.
    const isShift = opener !== undefined && /\]\+?=/.test(opener.word)

    if (isShift) {
      spend(state, text.length >> 4)

      if (new RegExp(`\\n${opener.tag}(?:\\r?\\n|$)`).test(text)) {
        throw new Unreadable('a heredoc tag with a ]= in it cannot be read')
      }
    }

    if (opener !== undefined && !isShift) {
      // A mark where the heredoc stood, so lex can hand its body to the command as stdin. In arithmetic a << is a shift, but
      // the count of ( and [ may be wrong (\$[, a case's ((a)): taken as a heredoc whose body is also read as commands, so
      // its lines are read either way and a quote in them hides nothing after it.
      // A $( ), ` ` or <( ) opened after the first << of a line and still open at its end: bash reads its lines as commands and
      // starts the body after it; refused at the line's end.
      if (waiting.length === 0) {
        opened = 0
        ticks = 0
      }

      waiting.push([/['"\\]/.test(isExact ? opener.word.replace(/\\\n/g, '') : opener.word) ? 'quoted' : '', opener.tag, state.bodies.push('') - 1, parens > 0 || brackets > 0])
      out += ` ${BODY}${state.bodies.length - 1}${BODY}`
      at += opener.length
      isWordStart = false
      continue
    }

    if (char === '\n' && waiting.length > 0) {
      if (opened > 0 || ticks % 2 === 1) {
        throw new Unreadable("a substitution left open on a heredoc's first line cannot be read")
      }

      // The opening line as it runs: comments and the << tags gone, so a tag named SH names no shell.
      const opening = out.slice(lineAt)
      let from = at
      let resume = at

      for (const [quote, tag, id, isArithmetic] of waiting.splice(0)) {
        // The body ends where bash ends it, at the first line that is the tag and nothing else (tabs before it for <<-): a line that
        // only starts with it (EOF it's) is body, as a quote read in its rest could hide the commands after the real end.
        // A CR before the line end is taken as one too: bash would read on to a clean end line, as the exact reading does.
        const close = new RegExp(isExact ? `(?<=\\n)${tag}(?=\\n|(?![\\s\\S]))|(?![\\s\\S])` : `(?<=\\n)${tag}(?=\\r?\\n|\\r?(?![\\s\\S]))`, 'g')
        close.lastIndex = Math.min(from + 1, text.length)
        const ends = close.exec(text)

        spend(state, (ends?.index ?? text.length) - from)

        // No end line: no heredoc, and the lines after it run. bash takes one to the end of the text, but in arithmetic it is a shift.
        if (ends === null || (isArithmetic && ends[0] === '')) {
          continue
        }

        // A body that runs to the end of the text has no line end before its close to drop.
        const body = text.slice(from + 1, Math.max(from + 1, text[ends.index - 1] === '\n' ? ends.index - 1 : ends.index))
        state.bodies[id] = body

        // In a <( ), >( ) or $( ) bash ends the body at a line E) and runs what follows: read as commands too.
        const cut = state.isInside ? new RegExp(`(?:^|\\n)${tag}[ \\t]*\\)`).exec(body) : null

        if (cut !== null) {
          nested(body.slice(cut.index + cut[0].length))
        }

        let after = ends.index + ends[0].length

        resume = after

        while (/\s/.test(text[after] ?? '')) {
          after++
        }

        spend(state, after - resume)
        // The whole line after the end, so a wrapped shell (env sh) counts too.
        const lineEnd = text.indexOf('\n', after)
        const pipedTo = opening.trimEnd().endsWith('|') ? text.slice(after, lineEnd < 0 ? text.length : lineEnd) : ''

        const isRead = (state.isReader && !state.apart.has(body)) || isArithmetic || readsHeredoc(opening) || readsHeredoc(pipedTo)

        if (isRead) {
          nested(body)

          // What a program prints into the shell stands in its strings (python - <<'E' | bash, print(''' ... ''')).
          if (CODE_NAME.test(opening) && (/>/.test(opening.replace(NOWHERE, ' ')) || readsHeredoc(opening) || readsHeredoc(pipedTo))) {
            for (const [, , inner = ''] of body.matchAll(CODE_STRING)) {
              if (/\s/.test(inner)) {
                nested(inner.replace(/\\n/g, '\n').replace(/\\(.)/g, '$1'))
              }
            }
          }
        }

        if (!quote) {
          // An unquoted body runs its substitutions wherever it goes: cat <<EOF $(terraform apply) EOF. So does one a shell reads: its
          // # hides none of them.
          if (!isRead || isExact) {
            substitute(body, true, nested, state)
          }

          if (isExact) {
            readsBody(body)
          }
        }

        const next = text.indexOf('\n', resume)
        from = next < 0 ? text.length : next
      }

      // The bodies go, and what follows the last end line joins the opening line: cat <<EOF | ... EOF sh.
      if (resume > at) {
        at = resume
        continue
      }
    }

    out += isExact && '*?[]'.includes(char) && hashes.isPattern(at) ? 'x' : char

    if (isExact) {
      hashes.note(text, at, isWordStart)
    }

    if (char === '\n') {
      lineAt = out.length
    } else if (char === '(' && (parens > 0 || text[at + 1] === '(')) {
      parens++
    } else if (char === ')' && parens > 0) {
      parens--
    } else if (char === '[' && (brackets > 0 || /[\w$]/.test(text[at - 1] ?? ''))) {
      brackets++
    } else if (char === ']' && brackets > 0) {
      brackets--
    }

    opened += char === '(' ? 1 : char === ')' ? -1 : 0
    ticks += char === '`' && shell === 'bash' ? 1 : 0

    // bash starts a comment only after a blank or ; | & ( : not after } { or a CR, nor after the ) that closes a $( ) ($(x)#; prog).
    // After any other ) it does (case x in x)# note), which the exact reading follows, as it reads each $( ) whole.
    isWordStart = (shell === 'bash' ? (isExact ? STARTS_WORD : ' \t\n;|&(') : ' \t\r\n;|&(){}').includes(char)

    if (isExactPs) {
      isExpression = '\n;|&({'.includes(char) ? undefined : (isExpression ?? (/\s/.test(char) ? undefined : /[$[@\d!+-]/.test(char)))
      isWordStart ||= '],=+'.includes(char) || (isExpression === true && char !== '$')
    }

    at++
  }

  return out
}

// What PowerShell makes of the inside of "...": `u{2d} is a dash, and a backtick keeps the character after it, or stands with it for
// a control character (`n is a newline) in the exact reading.
const PS_NAMED: Record<string, string> = { ...NAMED, 0: '\uFFFD' }
const psDecoded = (inner: string, isExact: boolean) =>
  inner.replace(/`u\{([\da-fA-F]{1,6})\}|`([\s\S])/g, (_, hex: string | undefined, kept: string) => {
    const code = hex === undefined ? -1 : parseInt(hex, 16)

    return hex === undefined ? ((isExact ? PS_NAMED[kept] : undefined) ?? kept) : code > 0x10ffff || /[\0\uFDD0-\uFDD2\uFDD5]/.test(String.fromCodePoint(code)) ? '\uFFFD' : String.fromCodePoint(code)
  })

// What bash makes of the inside of $'...': \x2d, \055 and \u002d are all a dash. isPrinted: of what echo or printf prints.
const decode = (inner: string, isPrinted = false) =>
  inner
    .replace(ANSI, (_, code: string) =>
      code.startsWith('x{')
        ? String.fromCharCode(parseInt(code.replace(/[x{}]/g, '').slice(-2) || '0', 16))
        : /^[xuU]./.test(code)
        ? String.fromCodePoint(parseInt(code.slice(1), 16))
        : /^[0-7]/.test(code)
          ? String.fromCharCode(parseInt(code, 8) & 0xff)
          : code.length > 1
            ? String.fromCharCode(code.charCodeAt(1) & 31)
            : (NAMED[code] ?? (/[\\'"?]/.test(code) ? code : `\\${code}`)),
    )
    // bash ends the string at a NUL (\0, \x00, \c@): $'aws\0x' is aws. One printed to a shell is dropped.
    .replace(isPrinted ? /\0/g : /\0[\s\S]*/, '')
    // A decoded character must not pass for one of the parser's own marks.
    .replace(/[\0\uFDD0-\uFDD2\uFDD5]/g, '\uFFFD')

// Every word a brace list stands for, as bash expands it: -{a,b} is -a -b. A pair with no comma inside is no list, and bash
// leaves its braces as written: {-a,-var={x}} is -a -var={x}.
const expand = (word: string, state: State, out: string[] = []): string[] => {
  const pair = PAIR.exec(word)

  spend(state, word.length + 1)

  if (pair === null) {
    out.push(word)
  } else {
    const inner = pair[1] ?? ''

    for (const one of inner.includes(COMMA) ? inner.split(COMMA) : [`{${inner}}`]) {
      expand(word.slice(0, pair.index) + one + word.slice(pair.index + pair[0].length), state, out)
    }
  }

  return out
}

// How long the {name} or {name[i]} of a redirection at `at` is ({log}>file, {fd}<&-), or 0.
const FD_NAME = /\{[A-Za-z_]\w*(?:\[[^\]\s]*\])?\}(?=[<>])/y
const fdNameAt = (text: string, at: number): number => {
  FD_NAME.lastIndex = at

  return FD_NAME.exec(text)?.[0].length ?? 0
}

// The text with each <( ) and >( ) of bash's as one plain word, so the program's words after it are still its own
// (prog 2> >(tee log) verb). What runs inside is read where it stands.
const withProcessWords = (text: string, state: State): string => {
  let out = ''
  let last = 0

  for (let at = 0; at < text.length; ) {
    if (/[<>]/.test(text[at] ?? '') && text[at + 1] === '(') {
      const end = substitutionEnd(text, at, state, 0)

      if (end > at + 1) {
        out += `${text.slice(last, at)}ccgproc`
        last = end
        at = end
        continue
      }
    }

    at = Math.max(at + 1, skip(text, at, 'bash', state))
  }

  return out + text.slice(last)
}

// A word with an extended pattern (t@(erraform), zsh's /usr/bin/(prog)): the words it stands for where they can be written out, else
// a [ ] pattern, which is refused as a program's path. Each text holds one of each such word, 16 at most. A pattern in a pattern
// (t@(e@(rr)aform)) is read once more, as a [ ] where that would make more than 16.
const PATTERN_PART = String.raw`\(((?:[^()'"\n]|'[^'\n]*'|"[^"\n]*")*)\)`
const PATTERN_WORD = new RegExp(String.raw`(?<![^\s;&|()<>'"])[^\s;&|()<>'"]*(?:${PATTERN_PART}[^\s;&|()<>'"]*)+`, 'g')
const PATTERN_PIECE = new RegExp(String.raw`([@+?*!]?)${PATTERN_PART}`, 'g')
const MOST_PATTERNS = 16
const withPatternWords = (text: string): string[] => {
  let texts = [text]

  for (let turn = 0, isMore = true; isMore && turn < 4; turn++) {
    const next = texts.map(one => patternWords(one, turn === 3))
    const count = next.reduce((sum, made) => sum + Math.max(1, made.length), 0)

    isMore = next.some(made => made.length > 0)
    texts = texts.flatMap((one, i) => (count > MOST_PATTERNS ? patternWords(one, true) : (next[i] ?? [])).concat(next[i]?.length ? [] : one))
  }

  return texts
}
const patternWords = (text: string, isWild: boolean): string[] => {
  let most = 0

  const words = (word: string): string[] => {
    let made = ['']
    let last = 0

    for (const match of word.matchAll(PATTERN_PIECE)) {
      const [whole, kind = '', inner = ''] = match
      const before = word.slice(last, match.index)

      last = match.index + whole.length

      // No pattern: a call, a function's (), a $( ) or an array's =( ).
      if (kind === '' && (!/\//.test(word.slice(0, match.index)) || /[$=]$/.test(before) || inner === '')) {
        made = made.map(one => one + before + whole)
        continue
      }

      const parts = inner.split('|')
      const isOpenEnded = isWild || kind === '!' || (/[+*]/.test(kind) && parts.length > 1) || made.length * (parts.length + 1) > MOST_PATTERNS
      const ways = isOpenEnded ? ['[ccgpattern]'] : /[?*]/.test(kind) ? [...parts, ''] : parts

      made = made.flatMap(one => ways.map(way => one + before + way))
    }

    most = Math.max(most, made.length)

    return made.map(one => one + word.slice(last))
  }

  const all = new Map<string, string[]>()

  for (const [word] of text.matchAll(PATTERN_WORD)) {
    if (!all.has(word)) {
      all.set(word, words(word))
    }
  }

  return Array.from({ length: most }, (_, i) => text.replace(PATTERN_WORD, word => {
    const made = all.get(word) ?? [word]

    return made[i % made.length] ?? word
  })).filter(one => one !== text)
}

// A PowerShell hashtable's keys gone, as each value is a statement that runs: @{ a = prog verb; 'b' = prog verb }.
const HASH_KEY = /(@\{|[;\n])[ \t]*(?:[\w.-]+|'[^'\n]*'|"[^"\n]*"|\([^()\n]*\))[ \t]*=[ \t]*(?=[A-Za-z.~\\/])/g
// A PowerShell argument that starts with a quoted string ends at its closing quote: prog "verb"-flag is prog verb -flag. So does one that
// starts with a variable's member or item: prog $x.Path-flag.
// shortcut: "$x"y is left whole but after an option (--opt "$x"verb), as bash's joined paths would be read cut (rm -rf "$HOME"x); only a
// dash splits after a filled one. So is a string with a blank or ( in it that ends at a \", as bash's inline code is written
// (python -c "f(\"build\")").
const PS_STRINGS = /(?<![^\s;|&({,])(?:"(?:[^"`]|`[\s\S]|"")*"(?!")|'(?:[^']|'')*'(?!'))+/g
const PS_JOINED = /"(?:[^"`]|`[\s\S]|"")*"(?!")|'(?:[^']|'')*'(?!')/g
const PS_MEMBER = /(?<![^\s;|&({,])\$(?:\{\w+\}|[\w:]+)(?:\.\w+|\[[^\]\s]*\])+(?=-[A-Za-z-]|['"])/g
const withSplitStrings = (given: string) => {
  const text = given.replace(PS_MEMBER, '$& ')

  return text.replace(PS_STRINGS, (chain: string, at: number) => {
    const isOption = /(?:^|\s)(?:--[\w-]+|-[a-eg-qs-zA-QS-Z])[ \t]+$/.test(text.slice(Math.max(0, at - 64), at))
    const next = text.slice(at + chain.length, at + chain.length + 2)

    return chain.replace(PS_JOINED, (one: string, start: number) => {
      const after = `${chain.slice(start + one.length, start + one.length + 2)}${next}`
      const isPlain = !/[$`\n\s(]/.test(one)
      const splits = one.startsWith("'")
        ? /^(?:[\w-]|"[^\s;|&()"])/.test(after)
        : isPlain || !one.endsWith('\\"')
          ? after.startsWith('-') || (/^[\w']/.test(after) && (isOption || !/[$`]/.test(one)))
          : false

      return splits ? `${one} ` : one
    })
  })
}
// The other ways a text may split into commands and words, each read beside it.
const variants = (text: string, shell: Shell, state: State): string[] => {
  if (shell === 'powershell') {
    // Only beside a hashtable: `; h=` in inline code is a name it sets (python -c "import os; h=os.environ['HOME']").
    const keyless = text.includes('@{') ? text.replace(HASH_KEY, '$1 ') : text
    return [...new Set([keyless, withSplitStrings(keyless)])].filter(one => one !== text)
  }

  if (shell === 'cmd') {
    return []
  }

  return [
    ...(/[<>]\(/.test(text) ? [withProcessWords(text, state)] : []),
    // From each ( back over its own word, not from each / on: a line of slashes stays linear.
    ...(/(?<=[@+?*!/][^\s;&|()<>'"]*)\(/.test(text) ? withPatternWords(text) : []),
    // Only a blank, a tab and a newline split bash's words: a\u2003b, a\fb and a\rb are one word each.
    ...(/[^\S \t\n\r]|\r(?!\n)/.test(text) ? [text.replace(/[^\S \t\n\r]|\r(?!\n)/g, '\uFFFD')] : []),
  ].filter(one => one !== text)
}

// The commands of a line, each as its words: raw as written (to tell a quoted `>` from a redirection) and as the shell hands them
// on, quotes and escapes gone. ; | & and a newline end a command, and so do ( ) ` and a brace that is no list: a group, or a
// PowerShell script block.
// splitsParens: PowerShell's ( ) read as commands of their own too, as what stands in one runs (Write-Host (prog verb)).
// keepsBraces: a lone brace among a bash command's words is text there (prog -dir=a} verb). The first reading ends the command at it,
// as PowerShell does; where that cuts a bash command short, this one is added beside it. A } the command ends with is left out: a
// PowerShell block's (if ($ok) { prog verb } else { ... }).
// shortcut: so is a } before a PowerShell keyword and its block, in bash too; hand the tool's name in to tell them apart.
const BLOCK_END = /(?:[ \t\r]{0,64}\}){0,64}[ \t\r]{0,64}(?:$|[;\n|&)]|(?:else|elseif|catch|finally|while|until)\b[^;\n|&{}]{0,200}[({])/iy
const PS_ARGS = wordTest(/^[@$]args$/i)
const BRACE_LEAD = /^(?:if|then|elif|else|while|until|do|!|time|-p|coproc)$/
// 'stacked': each ( ) is a command of its own and the one around it goes on after the ), as an argument in it may hold one too:
// Write-Host (prog (x) verb).
const lex = (source: string, shell: Shell, state: State, splitsParens: boolean | 'stacked' = shell !== 'powershell', keepsBraces = false): Command[] => {
  // A cmd for loop's body is a command of its own: for %i in (x) do prog reads as for %i in (x) & prog.
  const text = shell === 'cmd' ? source.replace(/(\)[\s,;=]*)\^?d\^?o(?=[\s,;=^]|$)/gi, '$1&') : source
  const forVariables = hasForVariable(text)
  // ( not yet closed: a ) with none open ends a case pattern (case x in x) ...), not a subshell.
  let parens = 0
  const blank = (): Command => ({ raw: [], words: [], dynamic: [], isPiped: false, stdin: [], isGroup: false, isClosing: false, isCalled: false, isInParens: parens > 0, glued: [], joins: [], targets: [] })
  let command = blank()
  const commands = [command]
  let raw = ''
  let word = ''
  let isOpen = false
  // Whether the last NUL was glued to text before it: a NUL right after it is too (a$(x)$(y)w).
  let isAfterText = false
  let at = 0
  let hasTextBrace = false
  const around: Command[] = []

  const isTextBrace = (cooked: string) => {
    BLOCK_END.lastIndex = at

    // The { that opens a function's or a coproc's body (function f {) is no text.
    const opensBody = command.words.length === 2 && /^(?:function|coproc)$/.test(command.words[0] ?? '')

    return shell === 'bash' && !opensBody && command.words.some(one => !BRACE_LEAD.test(one)) && !(cooked.endsWith(CLOSE) && BLOCK_END.test(text))
  }

  const endCommand = (isPiped: boolean) => {
    // Nothing between a pipe and a & or a line end (|& prog, a | at the end of a line): the pipe goes on to the next command.
    if (!isPiped && command.raw.length === 0 && commands.at(-2)?.isPiped === true) {
      return
    }

    command.isPiped = isPiped
    command = blank()
    commands.push(command)
  }

  const noteTarget = () => {
    if (/^\d*[<>]+[&|]?$/.test(command.raw.at(-1) ?? '')) {
      command.targets.push(command.raw.length - 1)
    }
  }

  const endWord = () => {
    if (!isOpen) {
      return
    }

    const written = raw
    const cooked = word

    raw = ''
    word = ''
    isOpen = false

    // Words the shell fills in: a PowerShell splat (@a) or $args, a %VAR% (cmd, and PowerShell after --%), cmd's %V%x and !V!.
    // A splat right after an option or `workspace` is taken for a name there (pnpm --filter @web, yarn workspace @web), as bash
    // reads it. bash's "$@" is not: a function's (tf() { terraform "$@"; }) is read through its calls (withNamesSet).
    const previous = command.words.at(-1) ?? ''
    const isSplat = cooked.startsWith('@') && /^@\w+$/.test(cooked) && !/^-|^workspace$/i.test(previous)

    if (
      (shell === 'powershell' && (isSplat || PS_ARGS.test(cooked))) ||
      (cooked.startsWith('%') && /^%\w+(?::[^%\s]*)?%$/.test(cooked)) ||
      (shell === 'cmd' && CMD_VAR.test(cooked)) ||
      // A cmd for loop's variable is filled in inside the program word too (for %i in (terr) do %iaform ...): %i, %~i, %%i.
      // In an argument it is left as written, as before: the guards judge what it could be.
      (shell === 'cmd' && forVariables && command.words.length === 0 && /%[^\s%"]|%%./.test(cooked))
    ) {
      noteTarget()
      command.dynamic.push(command.words.length)
      return
    }

    if (!cooked.includes(OPEN) && !cooked.includes(CLOSE)) {
      command.raw.push(written)
      command.words.push(cooked.replaceAll(COMMA, ','))

      // zsh's short forms run the command right after a condition's ]] (if [[ x ]] prog).
      if (shell === 'bash' && written === ']]') {
        endCommand(false)
      }

      return
    }

    const listed = shell === 'bash' ? cooked.replace(SEQUENCE, '\0') : cooked

    if (listed !== cooked) {
      command.dynamic.push(command.words.length)
    }

    for (const one of shell === 'bash' ? expand(listed, state) : [cooked]) {
      if (/[\uFDD0\uFDD1]/.test(one) && isTextBrace(one)) {
        hasTextBrace = true

        if (keepsBraces) {
          const word = one.replaceAll(COMMA, ',').replaceAll(OPEN, '{').replaceAll(CLOSE, '}')

          command.raw.push(one === cooked ? written : /[<>]/.test(word) && !/^[\d*]*[<>]/.test(written) ? `'${word}'` : word)
          command.words.push(word)
          continue
        }
      }

      for (const part of one.replaceAll(COMMA, ',').split(new RegExp(`([${OPEN}${CLOSE}])`))) {
        if (part === OPEN || part === CLOSE) {
          command.isGroup ||= part === OPEN && command.raw.length === 0
          endCommand(false)
          command.isClosing = part === CLOSE && cooked.startsWith(CLOSE)
        } else if (part !== '') {
          // A < or > that redirects starts its word, so one further on was quoted and is none (cat {a,'>'} b).
          command.raw.push(/[<>]/.test(part) && !/^[\d*]*[<>]/.test(written) ? `'${part}'` : part)
          command.words.push(part)
        }
      }
    }
  }

  for (; at < text.length; at++) {
    const run = plainRun(text, at)

    if (run !== '') {
      isOpen = true
      raw += run
      word += run
      at += run.length - 1
      continue
    }

    const end = skip(text, at, shell, state)
    const char = text[at] ?? ''

    if (end > at) {
      const part = text.slice(at, end)
      const inner = part.slice(1, -1)

      if (char === ESCAPE[shell] && (part.endsWith('\n') || (part[1] === '\r' && !state.isExact))) {
        // A line continuation: bash's leaves nothing behind (a split word is whole again), PowerShell's is a space.
        if (shell === 'powershell') {
          endWord()
        }
      } else if (shell === 'bash' && /^\$\{IFS(?!\w)/.test(part)) {
        // An unquoted ${IFS} splits the word: terraform${IFS}destroy is two words.
        endWord()
      } else if (char === '@') {
        // A PowerShell here-string: its lines, without the newline after the opening and before the closing.
        isOpen = true
        raw += part

        const lines = part.slice(2, -2).replace(/^(?:[^\S\n]|\u0085)*\n|\r?\n$/g, '')

        word += part[1] === '"' ? psDecoded(lines, state.isExact) : lines
      } else {
        isOpen = true
        raw += part
        word +=
          char === ESCAPE[shell]
            ? shell === 'powershell'
              ? psDecoded(part, state.isExact)
              : part.slice(1)
            : part.startsWith("$'")
              ? decode(part.slice(2, -1))
              : char === "'"
              ? shell === 'powershell'
                ? inner.replaceAll("''", "'")
                : inner
              : char === '$'
                ? part
                : shell === 'bash'
                  ? inner.replace(/\\(["\\$`]|\r?\n)/g, (_, kept: string) => (/\n/.test(kept) ? '' : kept))
                  : shell === 'powershell'
                    ? psDecoded(inner, state.isExact)
                    : inner
      }

      at = end - 1
    } else if ((char === '&' ? /[<>]/.test(text[at - 1] ?? '') : char === '|' && text[at - 1] === '>') && isOpen && text[at - 2] !== ESCAPE[shell]) {
      // 2>&1 is one word, and so are <&0, <&- and >|out. An escaped > is no redirection: echo \>| prog pipes to prog.
      raw += char
      word += char
    } else if (char === '\n' || char === ';' || char === '|') {
      endWord()
      endCommand(char === '|')
    } else if (char === '(' || char === ')') {
      endWord()

      // PowerShell takes ( ) among the arguments as one: terraform destroy ('-auto-approve').
      if (splitsParens === 'stacked') {
        if (char === '(') {
          around.push(command)
          command = blank()
          commands.push(command)
        } else if (around.length > 0) {
          command = around.pop() ?? command
          command.dynamic.push(command.words.length)
        }
      } else if (splitsParens) {
        command.isGroup ||= char === '(' && command.raw.length === 0
        command.isInParens = true
        endCommand(false)
        command.isInParens = true
        command.isClosing = char === ')' && parens > 0
        parens = Math.max(0, parens + (char === '(' ? 1 : -1))
      } else if (char === '(') {
        command.isCalled ||=
          command.words.every(one => one === '.') &&
          /(?:^|[\s;|({])[&.][ \t]*$/.test(text.slice(Math.max(0, at - 32), at)) &&
          !CALLED_NAME.test(text.slice(at, at + 512))
        command.dynamic.push(command.words.length)
      }
    } else if (char === '&' || (char === '`' && shell !== 'powershell')) {
      endWord()
      endCommand(false)
    } else if (char === BODY) {
      // A heredoc's mark: its body is the command's stdin, not a word.
      const close = text.indexOf(BODY, at + 1)

      endWord()
      command.stdin.push(state.bodies[Number(text.slice(at + 1, close))] ?? '')
      at = close < 0 ? text.length : close
    } else if (char === '\0') {
      const isBefore = isOpen || (text[at - 1] === '\0' && isAfterText)
      const isAfter = /[^\s;|&()<>`\0]/.test(text[at + 1] ?? ' ')

      endWord()
      noteTarget()

      if (isBefore) {
        command.glued.push(command.words.length - 1)
      }

      if (isAfter) {
        command.glued.push(command.words.length)
      }

      if (isBefore && isAfter) {
        command.joins.push(command.words.length - 1)
      }

      isAfterText = isBefore
      command.dynamic.push(command.words.length)
    } else if (shell === 'bash' && char === '{' && !isOpen && fdNameAt(text, at) > 0) {
      // bash's {name}>file: the redirection's descriptor, no word.
      at += fdNameAt(text, at) - 1
    } else if (shell === 'bash' && text.startsWith('$IFS', at) && !/\w/.test(text[at + 4] ?? '')) {
      endWord()
      at += 3
    } else if (/\s/.test(char) || (char === '\u0085' && shell === 'powershell') || char === '"' || (char === "'" && !(shell === 'cmd' && state.isExact))) {
      // PowerShell takes U+0085 (NEL) as a blank too.
      // A quote never closed ends the word and is dropped, so what follows it is still read.
      endWord()
    } else if (char === ESCAPE[shell]) {
      // The last character of the line: it escapes nothing and is dropped (terraform destroy `-auto-approve`).
      isOpen = true
    } else if (char === '$' && /["']/.test(text[at + 1] ?? '')) {
      // bash's $"..." quotes too, and so does a $'...' another shell is handed: $'terraform' is terraform.
      isOpen = true
      raw += char
    } else {
      // An unquoted < or > ends the word before it (prog verb>out is prog verb >out) unless that word is the redirection's own
      // start: a descriptor (2>, PowerShell's *>), another < > & | (>>, <<<, >&2). bash's * there is a word (rm -rf *>out),
      // but before $null, which bash refuses to write to.
      if ((char === '<' || char === '>') && isOpen && !/^\d*[<>&|]*$/.test(raw) && !(/^\*[<>&|]*$/.test(raw) && (shell !== 'bash' || /^>{1,2}[ \t]*\$null(?!\w)/i.test(text.slice(at - raw.length + 1, at + 16))))) {
        endWord()
      }

      isOpen = true
      raw += char
      word += char === '{' ? OPEN : char === '}' ? CLOSE : char === ',' ? COMMA : char
    }
  }

  endWord()

  if (hasTextBrace && !keepsBraces) {
    spend(state, text.length)

    return [...commands, ...lex(source, shell, state, splitsParens, true)]
  }

  return commands
}

// A program that runs the one after it: a wrapper, or a container's exec or run (docker exec box prog, kubectl exec pod -- prog,
// oc rsh pod prog).
// exec, run, debug or rsh may stand after the program's own options and their values (kubectl --context c -n ns exec, docker --host h
// container exec): words are read up to the first that is not an option, a word after one (its value, or not) or a group.
const CONTAINER = wordTest(/^(.*[\\/])?(docker|podman|nerdctl|kubectl|oc|docker-compose|podman-compose|apptainer|singularity)(\.exe)?$/i)
const containerRuns = (words: readonly string[]) => {
  let isAfterOption = false

  for (const word of words.slice(1)) {
    if (/^(exec|run|debug|rsh)$/i.test(word)) {
      return true
    }

    if (word === '--' || (!word.startsWith('-') && !isAfterOption && !/^(container|compose|alpha)$/i.test(word))) {
      return false
    }

    isAfterOption = word.startsWith('-') && !word.includes('=')
  }

  return false
}
// Wrappers with only options, VAR=x and a fixed number of words before the program they run: the options that take the next word,
// and that number (timeout -s KILL 60 prog, chroot /mnt prog).
const PREFIXES = new Map<string, readonly [valued: string, words: number]>([
  ['sudo', ['ugpCrtUDRTh', 0]], ['doas', ['uC', 0]], ['env', ['uC', 0]], ['nice', ['n', 0]], ['ionice', ['cnpPu', 0]], ['stdbuf', ['ioe', 0]],
  ['timeout', ['sk', 1]], ['time', ['fo', 0]], ['nohup', ['', 0]], ['setsid', ['', 0]], ['exec', ['a', 0]], ['command', ['', 0]], ['builtin', ['', 0]],
  ['chroot', ['', 1]], ['flock', ['wE', 1]], ['taskset', ['', 1]], ['chrt', ['TPD', 1]], ['strace', ['eopsPuEaSbOX', 0]], ['caffeinate', ['tw', 0]],
  ['unbuffer', ['', 0]], ['eatmydata', ['', 0]], ['pkexec', ['', 0]], ['gosu', ['', 1]], ['su-exec', ['', 1]], ['proxychains', ['f', 0]], ['proxychains4', ['f', 0]],
  ['watch', ['nq', 0]], ['xargs', ['adEILnPsRSjJ', 0]], ['ltrace', ['aeFlnopsuwAD', 0]],
])
const LONG_VALUED = /^--(user|group|prompt|host|chdir|role|type|close-from|other-user|command-timeout|unset|signal|kill-after|adjustment|class|classdata|input|output|error|format|wait|timeout)$/
const prefixOf = remembered(word => {
  const name = word.toLowerCase().replace(/^.*[\\/]|\.exe$/g, '')

  return { name, prefix: PREFIXES.get(name) ?? PREFIXES.get(name.replace(/^g/, '')) }
})
// Where the program such wrappers run stands (sudo -n timeout 60 prog), or the first word that is none of them.
const programAt = (words: readonly string[]): number => {
  let at = 0

  for (;;) {
    const { name, prefix } = prefixOf(words[at] ?? '')

    if (prefix === undefined) {
      return at
    }

    let [valued, before] = prefix

    for (at++; at < words.length; at++) {
      const word = words[at] ?? ''

      // command -v prog only says where prog is.
      if (name === 'command' && /^-[vV]/.test(word)) {
        return words.length
      }

      if (/^-/.test(word)) {
        at += LONG_VALUED.test(word) || (/^-[a-zA-Z]+$/.test(word) && [...word].findIndex(letter => valued.includes(letter)) === word.length - 1) ? 1 : 0
      } else if (!/^\w+=/.test(word) && before-- <= 0) {
        break
      }
    }
  }
}
// Wrappers that join their words with blanks into one command line for a shell: eval, ssh, watch, parallel, wsl, cmd /c, pwsh -c, tmux.
const JOINER = wordTest(/^(.*[\\/])?(eval|ssh|sshpass|watch|parallel|sem|wsl|cmd|pwsh|powershell|tmux)(\.exe)?$/i)
const POSIX_SHELL = /^(.*[\\/])?(bash|sh|zsh|dash|ksh|ash|mksh|rbash|yash|posh)(\.exe)?$/i
// Where the script of the shell at `at` stands: after its -c, further options (bash -c -e -o pipefail 'prog') and a --. 0 for none.
const scriptPlace = (words: readonly string[], at: number): number => {
  let i = words.findIndex((word, k) => k > at && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(word)) + 1

  while (i > 0 && /^(--|[-+][a-zA-Z]+)$/.test(words[i] ?? '')) {
    i += /[oO]$/.test(words[i] ?? '') ? 2 : 1

    if (words[i - 1] === '--') {
      break
    }
  }

  return i
}
// pipx's own verbs start no program (pipx install x); any other word may (pipx run x, pipx $VERB x).
const PIPX = /^(.*[\\/])?pipx(\.exe)?$/i
const PIPX_ONLY = /^(install|install-all|inject|uninject|upgrade|upgrade-all|uninstall|uninstall-all|reinstall|reinstall-all|list|ensurepath|environment|interpreter|completions)$/
const runsAnother = (words: readonly string[]) =>
  (WRAPPER_NAME.test(words[0] ?? '') && !(PIPX.test(words[0] ?? '') && !words.includes('run') && PIPX_ONLY.test(words.slice(1).find(word => !word.startsWith('-')) ?? ''))) ||
  (CONTAINER.test(words[0] ?? '') && (words.slice(1, 6).some(word => /^(exec|run|debug|rsh)$/i.test(word)) || containerRuns(words)))
// PowerShell calls that take a string as code: [scriptblock]::Create('...'), [scriptblock]::Create.Invoke('...'),
// $ExecutionContext.InvokeCommand.NewScriptBlock('...').
const EVAL_TEXT =
  /\$\[|(?:^|[\s;&|(){])(?:let|declare|typeset|local)\s|\$\{!|@[PEAKa]\}|\b(?:PS[0-4]|PROMPT_COMMAND|BASH_ENV|ENV)=|wscript\.shell|shell\.application|win32_process|wmic(?:\.exe)?\s/i
// A (( or $(( on the line, but for one in a plain string (grep '((' f), which no shell takes for arithmetic. A line that holds a sign
// by which a string may end elsewhere counts, and so does one with a program that may run the string (trap ': $((x))' EXIT).
const hasArithmetic = (source: string): boolean => {
  if (!source.includes('((')) {
    return false
  }

  const plain = source.replace(/(?<!\$)(?:'[^'\n]*'|"[^"\\$\x60\n]*")/g, ' 0 ')

  return plain.includes('((') || /['"\\\x60#\u2018-\u201E]|<</.test(plain) || !runsNothing(source)
}
const EVALUATES = wordTest(/(\]::create|\.newscriptblock|\.invokescript|\.addscript)(?!\w)/i)
// An expansion glued between other text (a${X}b, a$X.b), and any expansion, for splitting a word on them. A ${ } may hold others,
// three deep (a${X:-$IFS}b, a${X:-${Y}}b).
const BRACED = String.raw`\$\{(?:[^{}]|\{(?:[^{}]|\{[^{}]*\})*\})*\}`
const GLUED = wordTest(new RegExp(String.raw`\S(?:${BRACED}|\$[A-Za-z_]\w*(?!\w))\S`))
const EXPANSION = new RegExp(String.raw`${BRACED}|\$[A-Za-z_]\w*`)
// A relative path wholly in double quotes, a folder's name first and no .. in it.
const QUOTED_PATH = /^"(?![^"]*\.\.)(?:\.[\\/])?\w[\w.-]*[\\/](?:[\w.\\/ -]|\$(?=\w)|\$\{\w+\})*"$/
const READS_AGAIN = /^(?:eval|source|\.)$/
// A path that opens with a variable or, where it is not set, a folder in another: ${CACHE:-$HOME/.cache}/app.
const DEFAULT_PATH = /^\$\{\w+:?-(?:\$\w+|\$\{\w+\})[\\/][\w.][^\s{}$]*\}[\\/][^\s$]*$/
// An unquoted *, ? or [...] in a word, beside other text: a glob. A PowerShell type ([int], [void][IO.File]::Open, [ordered]@{) and test's [ and [[
// are none, nor is PowerShell's ? (Where-Object).
const isGlob = (word?: string) => word !== undefined && isGlobWord(word)
const isGlobWord = remembered(word => {
  const bare = /^(-|\[\[?$|\[\[[\w.]+\]::|\?$|(\[[\w.]+(\[[\w.,\s]*\])?\])+(::|@|\$|\(|['"]|$))|[$\0]/.test(word) ? '' : word.replace(/'[^']*'|"[^"]*"|\\[\s\S]/g, '')

  // A name needs written text besides the pattern (terr*, /bin/b?sh): a bare [...] is a list or an index in code (['aws','s3']),
  // and one with = is an assignment in code (sys.argv=['aws']).
  return (/[*?]/.test(bare) || bare.indexOf(']', bare.indexOf('[') + 1) > bare.indexOf('[')) && /[\w/]/.test(bare.replace(/\[[^\]]*\]|[*?]/g, '')) && !bare.includes('=')
})
// Whether a wildcard can name no program: /* is the root's first folder, as at a comment's start (/** ... */), no path of a program
// holds a line break, and one that ends in a / is a folder (s/.*:://); ( and { may start a list of paths. A folder's wildcard before a
// written name (/usr/b*/prog) stays refused: guards also look for a program's path in the line's text, and for the file a line made.
const namesNone = remembered(word => /^\/\*+$|(?<!\\)\n|^[^({]*\/$/.test(word))
// zsh's wildcard for a number, which the lexer takes for redirections: ./d*/<-> names a file in the folder.
const ZSH_NUMBER = /<[\d\\\r\n]*-[\d\\\r\n]*>/
// A variable set before the program (X=v, a[i]+=v): its value is a string the line holds.
// Also an array's item under a key of its own (m=([x]='prog verb')).
const ASSIGNMENT = /^(?:\w+(\[[^\]]*\])?|\[[^\]]*\])\+?=/
const ITEM = /\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|(\]\+?=)/g

// Names the line itself sets, and what each stands for: a variable set to a written value (F=-auto-approve, $a = 'x','y',
// $env:V = 'x', and $p = @{Terminate=$true}, which a splat @p hands on as -Terminate:$true), an alias (alias n=npm, Set-Alias n
// npm), a function (n() { npm "$@"; }, function n { npm @args }) and a program found by Get-Command.
// shortcut: every value a name is set to anywhere in the line stands for it at once; scope and order are not followed, and a
// value with a $ or backtick in it is not taken. No pattern repeats a part that overlaps what follows it, so the work stays linear.
const SET_VALUE = String.raw`(?:'[^']*'|"[^"$${'`'}]*"|[^\s;&|$${'`'}'"()<>{},]+)`
// PowerShell's scopes: $env:x, $script:x, ${global:x}.
const SCOPE = String.raw`(?:(?:env|script|global|local|private|using):)?`
const VALUE_WORD = String.raw`((?:'[^']*'|"[^"]*"|[^\s;&|()'"])*)`
// A value: written text, a list, a hashtable ([ordered]@{...}) or an array (@('a','b'), bash's (a b)).
const SETS = new RegExp(
  String.raw`(?<![\w$@%.-])(?:\$${SCOPE}(\w+)[ \t]*\+?|(\w+)\+?)=[ \t]*((?:\[ordered\])?@\{[^{}]*\}|@?\([^()]*\)|${SET_VALUE}(?:[ \t]*,[ \t]*${SET_VALUE})*)`,
  'gi',
)
// The quoted arguments of a line's sed calls, each from its opening quote to its closing one. Read up to the first thing that hides which
// quotes open (a comment, a heredoc, $'...', a backtick, a quote inside "$( )" or "${ }"), and none where the line gives sed another meaning
// or takes its words up again (sed "s/ V=x"; export $_).
const SED_TOKEN =
  /\\[\s\S]|'[^']*'|"(?:[^"\\]|\\[\s\S])*"|[;&|)\n]|(?<=(?:^|[;&|\n]|(?<!=)\(|(?<![\w-])(?:do|then|else|sudo|\{)[ \t])[ \t]{0,40})(?:[\w./]{0,40}\/)?g?sed(?=\s)|(?<![^\s;&|(])#|<<|\$'|\$\{(?!\w+\})|["'`]/g
const sedArguments = (text: string): [open: number, close: number][] => {
  const found: [number, number][] = []
  let isSed = false

  if (/(?<![\w-])(?:alias|function)(?![\w-])|sed['"\\\]]*\s*[=(]|\$\{?[!#]?(?:_|BASH_COMMAND)(?!\w)/.test(text)) {
    return found
  }

  for (const { 0: token, index } of text.matchAll(SED_TOKEN)) {
    if (token.length > 1 && /^["']/.test(token)) {
      isSed && found.push([index, index + token.length - 1])

      if (token.startsWith('"') && /`|\$\(|\$\{(?!\w+\})/.test(token)) {
        break
      }
    } else if (/sed$/.test(token) || /^[;&|)\n]$/.test(token)) {
      isSed = token.endsWith('sed')
    } else if (!token.startsWith('\\')) {
      break
    }
  }

  return found
}
// Where a name stands in the pattern of sed's s command or in its address, which no shell sets, runs or prints: first in the argument, a word or
// two before it ("s/^export V=.*/", "/^V=/s/=.*/"), or glued to a later s/ (not to an s, which braces can open: {s,V=x}).
const IN_PATTERN = /^[\d,$]{0,20}(?:\/|s[/#,@])\^?(?:\w{1,20}[ \t]){0,2}$|s[/#@]\^?$/
const CHOSEN = new RegExp(
  String.raw`\$${SCOPE}(\w+)[ \t]*\+?=[ \t]*(?:[$@]?\([ \t]*)?(?:if[ \t]*\([^\n{}]{0,400}\)(\s{0,20}\{[^{}]{0,400}\}(?:\s{0,20}else(?:if[^\n{}]{0,400})?\s{0,20}\{[^{}]{0,400}\}){0,20})|[^\n;{}|?]{1,200}\?([^\n;{}]{0,400}))`,
  'gi',
)
// A hashtable's key and value: written text, a list ('a', 'b') or an array (@('a', 'b')).
const HASH_ITEM = /['"]?(?<!\w)(\w+)['"]?\s*=\s*(@\([^()]*\)|(?:'[^']*'|"[^"]*"|[^;}\s]+)(?:[ \t]*,\s*(?:'[^']*'|"[^"]*"|[^;}\s]+))*)/g
const LIST_VALUE = /^@\(|^(?:'[^']*'|"[^"]*")\s*,/
// bash's elements set one by one (a[0]=prog; a[1]=verb) and an array's with their places written ([0]=prog [1]=verb).
const ELEMENT = new RegExp(String.raw`(?<![\w$@%.-])(\w+)\[([^[\]\s]*)\]\+?=${VALUE_WORD}`, 'g')
const PLACED_LIST = /(?<![\w$@%.-])(\w+)\+?=\(([^()]*)\)/g
// A key added to a hashtable later: $p.Terminate = $true, $p['Terminate'] = $true, and by a method: $p.Add('Terminate', $true),
// $p.set_Item(...), an [ordered] one's $p.Insert(0, 'Terminate', $true).
const MEMBER = new RegExp(String.raw`\$(\w+)(?:\.(\w+)|\[['"](\w+)['"]\])[ \t]*=[ \t]*(\$\w+|${SET_VALUE})`, 'gi')
const METHOD_KEY = new RegExp(String.raw`\$(\w+)\.(?:add|set_item|insert)\([ \t]*(?:\d+[ \t]*,[ \t]*)?['"](\w+)['"][ \t]*,[ \t]*(\$\w+|${SET_VALUE})[ \t]*\)`, 'gi')
// A PowerShell assignment's own target ($p = ...) is no use. ${c:-x}, ${=c} and the like use c.
const USES = new RegExp(
  String.raw`\$\{${SCOPE}[=~^#!]?(\w+)(?:[^\w}][^{}$]*)?\}|\$${SCOPE}(\w+)(?!\w)(?![ \t]*[-+*/%]?=(?!=))|(?<![\w@])@(\w+)(?=[\s;|&)}]|$)|%(\w+)%|\$\{?([@*])\}?`,
  'gi',
)
// bash's set -- a b: "$@" and "$*" are a b. So are they for set a b, set - a b and after options (set -e a b, set -o pipefail a b).
// Options end at a -- or a lone -: what follows is an argument, whatever it starts with (set -- --force).
const SET_ARGS = /\bset[ \t]+((?:[^;\n|&\\]|\\[\s\S])*)/g
const SET_OPTIONS = /^(?:(?!--?(?:\s|$))[-+][^\s]*(?:(?<=o)[ \t]+\w+)?(?:[ \t]+|$))*(?:--?(?:[ \t]+|$))?/
// The builtin's name starts no flag, and a flag holds no such start, so a run of them (-alias -alias ...) is read once.
const BASH_ALIAS = /(?<![\w-])alias\s+(?:-[\w-]*\s+)*([\w.-]+)=('[^']*'|"[^"]*"|[^\s;&|]*)/gi
// Every name=value of an alias command (alias a=ls n=npm).
const ALIAS_WORDS = /\balias((?:[ \t]+(?:'[^']*'|"[^"]*"|[^\s;&|'"])+)+)/gi
const ALIAS_WORD = new RegExp(String.raw`[ \t]([\w.-]+)=${VALUE_WORD}`, 'g')
// bash's own tables of them, and zsh's: BASH_CMDS[n]=/usr/bin/npm, BASH_ALIASES=([n]=npm), aliases[n]=npm.
const TABLE = String.raw`\b(BASH_CMDS|BASH_ALIASES|commands|[gs]?aliases|functions)`
const TABLE_ITEM = new RegExp(String.raw`${TABLE}\[([^\]\s]*)\]\+?=${VALUE_WORD}`, 'g')
const TABLE_LIST = new RegExp(String.raw`${TABLE}\+?=\(([^()]*)\)`, 'g')
const LIST_ITEM = new RegExp(String.raw`\[([^\]\s]*)\]=${VALUE_WORD}`, 'g')
// bash's hash -p PATH NAME: NAME runs PATH, as an alias would (hash -p /usr/bin/prog ls; ls verb).
const BASH_HASH = /(?<![\w-])hash['"]?\s+(?:-[a-oq-z]+\s+)*-[a-z]*p\s*('[^']*'|"[^"]*"|[^\s;&|]+)([^;&|\n]*)/gi
// Set-Alias, Set-Variable and an item on the Alias: drive (New-Item -Path Alias:n -Value npm).
// PowerShell's function: and alias: drives: $function:n = 'npm ...', ${function:n} = { npm ... }, $alias:n = 'npm'.
// A ( ) finds the program ($alias:n = (gcm prog).Source): one the shell names.
const PS_FUNCTION = new RegExp(String.raw`\$\{?(?:function|alias):([\w.-]+)\}?[ \t]*=[ \t]*(\{[^{}]*\}|${SET_VALUE}|(?=[($]))`, 'gi')
// The setters' switches, by any prefix (-Force, -PassThru, -WhatIf, -Confirm, -Verbose, -Debug): no value follows them.
const PS_SWITCH = /^-(f\w*|pas\w*|wh\w*|conf\w*|verb\w*|deb\w*)$/i
const PS_SETTER = /\b(set-alias|new-alias|sal|nal|set-variable|new-variable|sv|nv|new-item|ni|set-item|si)\s+([^;\n|&]*)/gi
// A body in { } (one level of { } inside it) or ( ). A name starts only where no name character stands before it, so a run of
// them (a.a.a...) is not tried from each of its characters.
const FUNCTION =
  /(?:(?<![\w.:-])function\s+(?:\w+:)?([\w.-]+)(?:\s*\(\s*\))?|(?<![\w.-])([\w.-]+)\s*\(\s*\))\s*(?:\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}|\(([^()]*)\))/gi
// A name right after a ${ is a variable's (log() { ...; } and "${LOG}").
const WORD = /(?<![\w.$@%\\/-]|\$\{)[\w.-]+(?![\w.-])/g
// bash takes any compound command as a function's body (f() if ...; fi, function f for ...; done), which FUNCTION does not read,
// and command_not_found_handle (zsh's ...handler, PowerShell's lookup actions) runs any name the shell cannot find: refused.
const COMPOUND_BODY =
  /(?:^|[;&|\n({'"`])[ \t]*(?:function[ \t]+[\w.:-]+(?:[ \t]*\([ \t]*\))?|[\w.:-]+[ \t]*\([ \t]*\))[ \t\n]*(?:if|for|while|until|case|select|\[\[)(?=[\s;]|$)/
const NOT_FOUND = /command_not_found_handler?[ \t]*\(|function[ \t]+command_not_found_handler?(?![\w-])|(?:CommandNotFound|PreCommandLookup|PostCommandLookup)Action[ \t]*=/i
// A program found by Get-Command: & (Get-Command npm).Source, (gcm npm*)[0].Path, $c = gcm npm, other parameters too. Only in
// ( ) or as a value, so a lookup (Get-Command npm -Syntax) stays one. A wildcard is dropped (npm* is taken for npm). And
// $ExecutionContext.InvokeCommand.GetCommand('npm', 'Application').
const LOOKUP =
  /\(\s*(?:get-command|gcm)\s+(?:-name[:\s]\s*)?(['"]?)([\w.\\/:*?-]+)\1(?:\s+-[^()]*|\s*)\)(?:\[\d+\])?(?:\.\w+)*|\b(?:get-command|gcm)(?<==[ \t]*(?:get-command|gcm))\s+(?:-name[:\s]\s*)?(['"]?)([\w.\\/:*?-]+)\3(?=[ \t]*(?:[;|&\n)]|$))|\.getcommand\(\s*(['"])([\w.-]+)\5[^()]*\)/gi

// PowerShell's call of what a ( ) or an array gives, its ( last.
const CALLED_GROUP = /(?:(?<![&<>|])&|(?<=^|[\s;|({=])\.)[ \t]*@?\(/g
// A ( ) after & that names its program plainly: ('prog'), (Get-Command prog).Source, which the readings take as prog already. A
// wildcard lookup (gcm aw*, gcm a?s) does not: which program it finds is the shell's.
const CALLED_NAME = /^\(\s*(?:(['"]?)[\w.\\/:-]+\1|(?:get-command|gcm)\s+(?:-name[:\s]\s*)?(['"]?)(?!-)[\w.\\/:-]+\2(?:\s+-[^()]*)?)\s*\)/i

const unquoted = (value: string) => value.replace(/^(['"])([\s\S]*)\1$/, '$2')

// A call of a function the line defines, as its body with the call's words where it has "$@", $*, $1, @args or $args[0], for a body
// that has them anywhere (run() { echo x; "$@" || exit 1; }; run prog verb). withNamesSet puts them after the body only.
const FUNCTION_HEAD = /(?:(?<![\w.:-])function\s+(?:\w+:)?([\w.-]+)(?:\s*\(\s*\))?|(?<![\w.-])([\w.-]+)\s*\(\s*\))\s*([{(])/gi
const FORWARDED = /\$(?:[@*\d]|\{[@*\d]|args\b)|@args\b/i
// Where a call can stand: at a command's start, after a keyword, an assignment or an opening quote; other code's run(x) is none.
const BEFORE_CALL = /(?:^|[\n;&|({)`"'=!]|(?:^|[\s;])(?:then|do|else|elif|if|while|until|time|eval|trap|return|\.|\w+=\S*))[ \t]*$/
const AFTER_CALL = /^(?=[ \t\\<>])(?![ \t]*[=:,])/
// Plain statements one after another, up to where a shift stands as one of its own, and the words that can keep it from running.
// In "..." a \n, a \033, a \" or a \$ is text, and a $( ) runs apart. >&2 only redirects, | tee and && echo end before the next
// statement, and local n="$1" && goes on: only the end of a statement takes that &&, or a run of them has 2^n readings.
const ALWAYS =
  /^(?:(?:[^&|(){}`#"'\\;\n]|>&\d|\|(?=[ \t]*tee[ \t])|(?<!(?:^|[;\n])[ \t]{0,40}local[ \t]+\w+=(?:"\$\d"|\$\d)[ \t]{0,4})&&(?=[ \t]*(?:echo|printf)[ \t])|\$\((?:[\w \t%+:./-]|'[^'()\n]*')*\)|"(?:[^"`\\$]|\\[\w"$]|\$(?!\()|\$\((?:[^()"'`\\]|'[^'"()`\\]*')*\))*"|'[^']*')*(?:[;\n]|(?<=(?:^|[;\n])[ \t]{0,40}local[ \t]+\w+=(?:"\$\d"|\$\d)[ \t]{0,4})&&))*[ \t]*$/
// A comment on a line of its own. One with a quote in it may stand in a string, and stays.
const OWN_COMMENT = /(?<=^|\n)[ \t]*#[^\n"'`$\\]*(?=\n)/g
// A shift that is a statement of its own, and what only names one: a string.
const SHIFTS = /(?:^|[;\n]|&&)[ \t]*shift(?=[ \t]*(?:\d+[ \t]*)?[;\n])/g
const STRINGS = /"(?:\\[\w"$]|[^"\\])*"|'[^']*'/g
// A statement whose strings are only text (a " stands for each): what it prints, or a value.
const TEXT_ONLY = /^[ \t]*(?:(?:echo|printf|tee)[ \t]|(?:local[ \t]+)?\w+="[ \t]*$)/
const PRINTED_TEXT = /(?<=(?:^|[;\n])[ \t]{0,40}(?:echo|printf)[ \t]{1,40})"[\w $.:=,-]*"(?=[ \t]*[;\n])/g
// Options that leave the arguments as they are.
const SETS_ERRORS = /(?<=^|[;\n])[ \t]*set[ \t]+-(?:[eux]+|[eux]*o[ \t]+pipefail)[ \t]*(?=[;\n])/g
// A shift that runs apart, in a pipe or behind the line.
const APART = /^(?:[^;\n|&]|>&)*(?:\|(?!\|)|&(?!&))/
// A line that can make local fail.
const READ_ONLY = /(?<![\w-])readonly(?![\w-])|(?<![\w-])(?:local|declare|typeset)[ \t][^\n;]*-\w*r/
const BRANCHES = /(?<![\w-])(?:if|case|while|until|for|select|then|else|do|return|exit|exec|set|eval|alias|break|continue)(?![\w-])/
// A line that makes shift something else.
const OWN_SHIFT = /(?<![\w-])(?:function[ \t]+shift(?![\w-])|shift[ \t]*\(|(?:alias|enable)[ \t][^\n;]*shift)/
// A word that stays one, whatever its quotes hold.
const ONE_WORD = /^(?:[\w./:=@%+,-]|"(?:[^"\\`$]|\$\w|\$\{\w+\})*"|'[^']*')+$/
// Whether a lead that ALWAYS takes holds a word that can keep the shift after it from running; one inside a printed text cannot.
const canBranch = (lead: string) => {
  const bare = lead.replace(STRINGS, '"').replace(SETS_ERRORS, '')

  // A heredoc's text may hold what looks like a shift.
  return lead.includes('<<') || BRANCHES.test(bare) || (BRANCHES.test(lead.replace(SETS_ERRORS, '')) && bare.split(/[;\n|&]/).some(one => one.includes('"') && !TEXT_ONLY.test(one)))
}
const placedCalls = (source: string, state: State): string[] => {
  if (!FORWARDED.test(source)) {
    return []
  }

  const functions = new Map<string, Set<string>>()

  for (const match of source.matchAll(FUNCTION_HEAD)) {
    const open = match.index + match[0].length - 1
    const body = source.slice(open + 1, bodyEnd(source, open, state, true) ?? bodyEnd(source, open, state, false) ?? open)

    if (FORWARDED.test(body)) {
      const name = (match[1] ?? match[2] ?? '').toLowerCase()

      functions.set(name, (functions.get(name) ?? new Set()).add(body))
    }
  }

  const found: string[] = []
  // A body's call of the same name is followed only while it has fewer words than the call it came from (run run prog), so this ends.
  const place = (text: string, most: ReadonlyMap<string, number>) => {
    for (const { 0: name, index } of text.matchAll(WORD)) {
      const bodies = functions.get(name.toLowerCase())
      const after = index + name.length

      if (bodies === undefined || !BEFORE_CALL.test(text.slice(Math.max(0, index - 64), index)) || !AFTER_CALL.test(text.slice(after, after + 64))) {
        continue
      }

      const { words, end } = writtenWords(text, after)

      spend(state, end - after)

      if (words.length === 0 || words.length >= (most.get(name.toLowerCase()) ?? Infinity)) {
        continue
      }

      for (const body of bodies) {
        // Each shift may have run or not; one in a loop, or by a count that is not written, may have dropped any number of words.
        const shifts = [...body.matchAll(/\bshift\b(?:[ \t]+(\d+)(?![\d>]))?/g)]
        const isLoose = shifts.length > 0 && /\b(?:while|until|for)\b|\bshift[ \t]+[^\s;&|)}\d]/.test(body.replace(PRINTED_TEXT, '""'))
        const most8 = Math.min(8, words.length)
        const drops = isLoose
          ? new Set(Array.from({ length: most8 + 1 }, (_, i) => i))
          : shifts.reduce((all, [, by]) => new Set([...all, ...[...all].map(one => one + Number(by ?? 1)).filter(one => one <= most8)]), new Set([0]))
        // A shift that always runs drops its words, a label with a variable in it too (run "plan $ENV" prog verb): only read as it runs.
        const total = shifts.reduce((sum, [, by]) => sum + Number(by ?? 1), 0)
        const lead = body.slice(0, shifts.at(-1)?.index ?? 0).replace(OWN_COMMENT, '')
        const isSure = shifts.length > 0 && shifts.length <= 8 && !isLoose && !OWN_SHIFT.test(source) && total <= words.length && words.slice(0, total).every(word => ONE_WORD.test(word)) && ALWAYS.test(lead) && !canBranch(lead) && !APART.test(body.slice((shifts.at(-1)?.index ?? 0) + (shifts.at(-1)?.[0].length ?? 0))) && (lead.replace(STRINGS, '').match(SHIFTS) ?? []).length === shifts.length - 1 && !(lead.includes('&&') && READ_ONLY.test(source))
        const placings = isSure ? [] : [...drops].filter(drop => drop === 0 || !isGlob(words[drop])).map(drop => withArguments(body, words.slice(drop)))

        // And as it runs: the words before a shift as given, those after it without what it drops (local c="$1"; shift; "$c" "$@").
        if (shifts.length > 0 && shifts.length <= 8 && !isLoose) {
          let from = 0
          let dropped = 0
          let ran = ''

          for (const { 0: whole, 1: by, index } of shifts) {
            ran += `${withArguments(body.slice(from, index), words.slice(dropped))}:`
            from = index + whole.length
            dropped += Number(by ?? 1)
          }

          // With the names it sets itself: beside the other placings each would have several values.
          placings.push(withNamesSet(ran + withArguments(body.slice(from), words.slice(dropped)), state))
        }

        for (const placed of placings) {
          // Each copy is read whole later on: paid for as such, so a long body called many times stops early.
          spend(state, placed.length * 4 + 1024)
          found.push(placed)
          place(placed, new Map([...most, [name.toLowerCase(), words.length]]))
        }
      }
    }
  }

  if (functions.size > 0) {
    place(source, new Map())
  }

  return found
}
// The arguments of a .NET call whose text starts at "from", each as written, up to its ) or its statement's end. At most 4,000 characters.
const callArguments = (text: string, from: number): string[] => {
  const parts = ['']
  let depth = 0

  for (let at = from; at < text.length && at < from + 4000; at++) {
    const char = text[at] ?? ''
    const close = char === "'" || char === '"' ? text.indexOf(char, at + 1) : -1

    if (close > 0) {
      parts.push((parts.pop() ?? '') + text.slice(at, close + 1))
      at = close
      continue
    }

    // A list goes on after a comma at a line's end.
    if (depth === 0 && (/[)\]};|]/.test(char) || (char === '\n' && parts.at(-1)?.trim() !== ''))) {
      break
    }

    depth += /[([{]/.test(char) ? 1 : /[)\]}]/.test(char) ? -1 : 0

    if (char === ',' && depth === 0) {
      parts.push('')
    } else {
      parts.push((parts.pop() ?? '') + char)
    }
  }

  return parts.map(part => part.trim())
}
// Such an argument as words of a command line: a plain string as it is, a list's strings, and a NUL (an unread word) for what a
// variable or an expression gives. A hashtable's keys are parameters (@{Recurse=$true} is -Recurse).
const argumentWords = (part: string): string => {
  const [, single, double] = /^(?:'([^']*)'|"([^"]*)")$/.exec(part) ?? []

  if (single !== undefined || double !== undefined || part === '') {
    return single ?? double ?? ''
  }

  const list = /@\{/.test(part) ? part.replace(/(['"]?)(\w+)\1[ \t]*=/g, ' -$2 ') : part
  const words = [...list.replace(/\[[\w.]+(?:\[\])?\]/g, ' ').matchAll(/'([^']*)'|"([^"]*)"|([^\s,;'"()@+{}]+)/g)].map(([, a, b, bare]) =>
    bare === undefined ? (a ?? b ?? '') : /^\$(null|true|false)$/i.test(bare) ? '' : bare.includes('$') ? '\0' : bare,
  )

  return words.join(' ')
}
// The command lines a program is handed in an option's value and runs (tar -I 'prog ...', vim -c '!prog ...', make --eval='x:;prog
// ...', fd -x prog ...), from the words after its name.
const OPTION_RUNNER = /^(?:.*[\\/])?(tar|bsdtar|gtar|vim?|nvim|view|ex|less|man|fd|fdfind|g?split|g?sort|rg|[bg]?make|sqlite3|compgen|complete|mapfile|readarray|bind)(?:\.exe)?$/i
const OPTION_LINES: readonly (readonly [RegExp, RegExp])[] = [
  [/tar$/, /^(?:--(?:use-c|to-c|checkpoint-a|info-s|new-v|rsh|rmt)[\w-]*|-[A-Za-z]*[IF])$/],
  [/^(?:vim?|nvim|view|ex|less)$/, /^(?:-c|--cmd|\+)$/],
  [/^man$/, /^(?:-P|--pager)$/],
  [/split$/, /^--fil[\w-]*$/],
  [/sort$/, /^--compress-p[\w-]*$/],
  [/^rg$/, /^--pre$/],
  [/make$/, /^(?:-E|--eval)$/],
  [/^(?:compgen|complete|mapfile|readarray)$/, /^-[A-Za-z]*C$/],
  [/^bind$/, /^-[A-Za-z]*x$/],
]
const optionLines = (program: string, args: readonly string[]): string[] => {
  const name = OPTION_RUNNER.exec(program)?.[1]?.toLowerCase()

  if (name === undefined) {
    return []
  }

  if (name === 'sqlite3') {
    return args.flatMap(arg => /^\s*\.(?:shell|system)\s([\s\S]*)/.exec(arg)?.[1] ?? [])
  }

  if (/^fd/.test(name)) {
    const at = args.findIndex(arg => /^(?:-[xX]|--exec(?:-batch)?)$/.test(arg))

    return at < 0 ? [] : [args.slice(at + 1).map(shellWord).join(' ')]
  }

  const [, option] = OPTION_LINES.find(([program]) => program.test(name)) ?? []

  return args.flatMap((arg, i) => {
    // An option's value is the next word, after = or glued to a one-letter option.
    const [, flag = '', value] = /^(--[\w-]+)=([\s\S]*)$/.exec(arg) ?? /^(-\w|\+)([\s\S]+)$/.exec(arg) ?? []
    const line = option?.test(arg) ? args[i + 1] : option?.test(flag) ? value : undefined

    if (line === undefined) {
      return []
    }

    if (/vi|ex|less/.test(name)) {
      // An editor's command runs a shell only after a ! of its own (:!prog, :w !prog, not :silent!).
      const shown = line.replace(/\b(sil\w*|w\w*|e|q\w*|x)!/g, '$1')

      return shown.includes('!') ? [shown.slice(shown.indexOf('!') + 1)] : []
    }

    // bind -x '"\C-t": prog verb'.
    return [name === 'bind' ? unquoted(line.replace(/^[^:]*:\s*/, '')) : /make/.test(name) ? asRecipes(line.replace(/^[^:\n]*:[^;\n]*;?/, '')) : line.replace(/^exec=/, '')]
  })
}
// bash takes most characters in a function's or an alias's name (del+, a:b, é), which the patterns here do not follow: the line with
// each such name as a plain one.
const ODD_NAME = String.raw`[^\s;|&()<>{}'"${'`'}\\$=]+`
const DEFINED_NAME = new RegExp(
  String.raw`(?:^|[\s;|&(){}'"])(?:function[ \t]+(${ODD_NAME})(?=[\s({])|(${ODD_NAME})[ \t]*\([ \t]*\)(?=\s*[{(]|[ \t]*(?:if|for|while|until|case|select|\[\[)\s)|(?:alias|set-alias|new-alias|sal|nal)[ \t]+(?:-\S+[ \t]+)*(${ODD_NAME}))`,
  'gi',
)
const withPlainNames = (text: string): string => {
  const names = new Map<string, string>()

  for (const match of text.matchAll(DEFINED_NAME)) {
    const name = match[1] ?? match[2] ?? match[3] ?? ''

    if (!/^[\w.-]+$/.test(name) && !names.has(name)) {
      names.set(name, `ccgname${names.size}`)
    }
  }

  return names.size === 0 ? text : text.replace(new RegExp(ODD_NAME, 'g'), word => names.get(word) ?? word)
}
// The line with the name of a function it defines bare where a call quotes it ("run" prog verb, \run prog verb).
const withBareCalls = (text: string): string => {
  const names = /["'\\]/.test(text) ? new Set([...text.matchAll(FUNCTION_HEAD)].map(match => (match[1] ?? match[2] ?? '').toLowerCase())) : NO_NAMES

  return names.size === 0
    ? text
    : text.replace(/(?<![^\s;|&(){}])(?:(["'])([\w.-]+)\1|\\([\w.-]+))(?=[\s;|&)<>]|$)/g, (word: string, _quote?: string, quoted?: string, escaped?: string) => (names.has((quoted ?? escaped ?? '').toLowerCase()) ? (quoted ?? escaped ?? '') : word))
}
const NO_NAMES: ReadonlySet<string> = new Set()
// The line with each option an expansion gives or not as given: ${F:+--force}, ${F:---force}, ${F:="--force"}.
const GIVEN_OPTION = /\$\{\w+(?:\[[^\]\s{}]*\])?:?[-+=](?=[ \t]*["']?-)((?:[^{}`]|\{[^{}]*\})*)\}/g
const withGivenOptions = (text: string): string => text.replace(GIVEN_OPTION, (_, option: string) => unquoted(option.trim()))
// The line with PowerShell's joined lists as the string they make: 'a','b' -join ' ', ('a','b') -join ' ', [string]::Join(' ', 'a', 'b').
const PS_STRING = String.raw`(?:'[^']*'|"[^"$${'`'}]*")`
const PS_LIST = String.raw`(?<!,[ \t]{0,20})(${PS_STRING}(?:[ \t]*,\s*${PS_STRING})+)`
const LIST_STRING = new RegExp(PS_STRING, 'g')
const WRITTEN_LIST = new RegExp(String.raw`@?\(\s*${PS_STRING}(?:\s*,\s*${PS_STRING})*\s*\)`, 'g')
const JOINED_LISTS = [
  new RegExp(String.raw`@?\(\s*${PS_LIST}\s*\)[ \t]*-join[ \t]*(${PS_STRING})`, 'gi'),
  new RegExp(String.raw`${PS_LIST}[ \t]*-join[ \t]*(${PS_STRING})`, 'gi'),
]
const JOIN_CALL = new RegExp(String.raw`\[(?:system\.)?string\]::join\(\s*(${PS_STRING})\s*,\s*(?:@?\(\s*)?(${PS_STRING}(?:[ \t]*,\s*${PS_STRING})*)\s*\)?\s*\)`, 'gi')
// [string]::Concat('prog', ' verb') does too.
const CONCAT_CALL = new RegExp(String.raw`\[(?:system\.)?string\]::concat\(\s*(?:@?\(\s*)?(${PS_STRING}(?:\s*,\s*${PS_STRING})*)\s*\)?\s*\)`, 'gi')
// -join ('prog', ' verb') puts them together with nothing between.
const UNARY_JOIN = new RegExp(String.raw`-join[ \t]*@?\(\s*${PS_LIST}\s*\)`, 'gi')
const withJoinedLists = (text: string): string => {
  if (!/-join|::(?:join|concat)/i.test(text)) {
    return text
  }

  const joined = (list: string, by: string) => `'${[...list.matchAll(/'([^']*)'|"([^"]*)"/g)].map(([, a, b]) => a ?? b ?? '').join(unquoted(by)).replaceAll("'", "''")}'`

  return JOINED_LISTS.reduce((all, one) => all.replace(one, (_, list: string, by: string) => joined(list, by)), text.replace(JOIN_CALL, (_, by: string, list: string) => joined(list, by)).replace(CONCAT_CALL, (_, list: string) => joined(list, "''")).replace(UNARY_JOIN, (_, list: string) => joined(list, "''")))
}
// The line with a PowerShell string's own edits made: 'terraXform'.Replace('X', ''), 'a b' -replace 'a', 'c', 'X'.ToLower(), 'a {0}' -f
// 'b', and a [char]116 as the string it is.
const PS_EDITED = new RegExp(
  String.raw`(${PS_STRING})\s*(?:\.(replace|tolower|toupper|tolowerinvariant|toupperinvariant|trim|trimstart|trimend|tostring|substring|remove|insert)\(([^()]{0,1000})\)|-([ci]?replace|f)(?![\w-])[ \t]*(${PS_STRING})(?:[ \t]*,[ \t]*(${PS_STRING}))?(?:[ \t]*,[ \t]*(${PS_STRING}))?)`,
  'gi',
)
const putting = (piece: string) => {
  const put = counted()

  return () => put(piece)
}
const psEdit = (value: string, method: string, given: readonly string[]): string | undefined => {
  const [first = '', second = ''] = given
  const at = Number(first)

  switch (method.toLowerCase().replace('invariant', '')) {
    case 'replace':
      return first === '' ? undefined : value.replaceAll(first, putting(second))
    case 'tolower':
      return value.toLowerCase()
    case 'toupper':
      return value.toUpperCase()
    case 'substring':
      return value.substring(at, second === '' ? undefined : at + Number(second))
    case 'remove':
      return value.slice(0, at) + (second === '' ? '' : value.slice(at + Number(second)))
    case 'insert':
      return value.slice(0, at) + second + value.slice(at)
    default: {
      const isTrimmed = (char: string) => (first === '' ? /\s/.test(char) : given.join('').includes(char))
      let from = 0
      let to = value.length

      while (!/^(trimend|tostring)$/i.test(method) && from < to && isTrimmed(value[from] ?? '')) {
        from++
      }

      while (!/^(trimstart|tostring)$/i.test(method) && to > from && isTrimmed(value[to - 1] ?? '')) {
        to--
      }

      return value.slice(from, to)
    }
  }
}
const withStringEdits = (source: string, state: State): string => {
  let text = source.replace(/\[char\][ \t]*\(?[ \t]*(0x[\da-f]{1,4}|\d{1,5})\b[ \t]*\)?/gi, (whole, code: string) => {
    const char = String.fromCharCode(Number(code) & 0xffff)

    return /['\0-\x08\uFDD0-\uFDD5]/.test(char) ? whole : `'${char}'`
  })

  // Each pass makes the edits whose string stands written, so a chain of them ('a'.Trim().Replace('b', 'c')) takes one each.
  for (let turns = 0; turns < 16; turns++) {
    const next = text.replace(PS_EDITED, (whole, quoted: string, method: string | undefined, args = '', operator?: string, ...given: (string | undefined)[]) => {
      const value = unquoted(quoted)
      const [first = '', second, third] = given.slice(0, 3).map(one => (one === undefined ? undefined : unquoted(one)))

      spend(state, value.length + 16)

      let out: string | undefined

      if (method !== undefined) {
        const words = [...args.matchAll(/'([^']*)'|"([^"$`]*)"|(\d+)/g)].map(([, a, b, c]) => a ?? b ?? c ?? '')

        spendMatch(state, value, words[0] ?? '', false)
        out = psEdit(value, method, words)
      } else if (operator?.toLowerCase() === 'f') {
        const put = counted()

        out = value.replace(/\{([0-2])[^{}]*\}/g, (_, at: string) => put([first, second, third][Number(at)] ?? ''))
      } else {
        const pattern = plainPattern(first, true, value.length)

        spendMatch(state, value, pattern ?? '', REPEATS.test(pattern ?? ''))
        out = pattern === undefined ? undefined : value.replace(new RegExp(pattern, operator?.toLowerCase().startsWith('c') ? 'g' : 'gi'), putting(second ?? ''))
      }

      spend(state, out?.length ?? 0)

      return out === undefined || out.length > MOST ? whole : `'${out.replaceAll("'", "''")}'`
    })

    if (next === text) {
      break
    }

    text = next
  }

  return text
}
// The scripts of a package.json the line writes (echo '{"scripts":{"x":"prog verb"}}' > package.json; npm run x, npm pkg set
// scripts.x='prog verb') that the line also runs, by name or as the step an install, a test or a publish runs.
const writtenScripts = (source: string): string[] => {
  if (!/\bscripts\b/.test(source)) {
    return []
  }

  const run = new Set([...source.matchAll(/(?<![\w-])(?:(?:npm|pnpm|yarn|bun)(?:\.cmd)?|node(?:\.exe)?[ \t]+--run)[ \t=]+([^\n;&|"'`)]{0,1000})/g)].flatMap(([, words = '']) => words.trim().split(/\s+/)))
  const steps = [
    ...(['install', 'i', 'ci', 'add', 'update', 'link'].some(word => run.has(word)) ? ['install', 'prepare', 'prepublish'] : []),
    ...(['pack', 'publish'].some(word => run.has(word)) ? ['pack', 'publish', 'prepare', 'publishOnly'] : []),
    ...(run.has('t') ? ['test'] : []),
  ]
  const isRun = (name: string) => [name, name.replace(/^(pre|post)/, '')].some(one => run.has(one) || steps.includes(one))
  const found: string[] = []

  for (const text of new Set([source, source.replace(/\\"/g, '"')])) {
    for (const [, body = ''] of text.matchAll(/"scripts"\s*:\s*\{([^{}]*)/g)) {
      found.push(...[...body.matchAll(/"([^"\\\n]+)"\s*:\s*"((?:[^"\\]|\\[\s\S])*)"/g)].filter(([, name = '']) => isRun(name)).map(([, , line = '']) => line.replace(/\\([\s\S])/g, (_, one: string) => (one === 'n' ? '\n' : one === 't' ? '\t' : one))))
    }
  }

  for (const [, name = '', single, double, bare] of source.matchAll(/\bscripts(?:\.|\[["']?)([\w:-]+)(?:["']?\])?["']?\s*=\s*(?:'([^']*)'|"((?:[^"\\]|\\[\s\S])*)"|([^\s'";&|]+))/g)) {
    if (isRun(name)) {
      found.push(single ?? double?.replace(/\\(["\\])/g, '$1') ?? bare ?? '')
    }
  }

  // The whole pair in quotes, the usual way to write one with blanks: npm pkg set "scripts.x=prog verb".
  for (const [, single, double] of source.matchAll(/'(scripts[.[][^']*)'|"(scripts[.[](?:[^"\\]|\\[\s\S])*)"/g)) {
    const [, name = '', line = ''] = /^scripts(?:\.|\[["']?)([\w:-]+)(?:["']?\])?=([\s\S]*)$/.exec(single ?? double?.replace(/\\(["\\])/g, '$1') ?? '') ?? []

    if (isRun(name)) {
      found.push(line)
    }
  }

  return found
}
// A table of steps run in a loop ($s = @(@{Exe='prog';Args=@('verb')}); foreach ($x in $s) { & $x.Exe $x.Args }): the line once for each
// hashtable, its values where a variable's key of that name is used, and the hashtables themselves gone.
const PS_TABLE = /@\{((?:[^{}]|\{[^{}]*\})*)\}/g
const KEY_USE = /(=[ \t]*|-a\w*[ \t:]+)?(@?\([ \t]*)?\$\w+(?:\.(\w+)(?![\w(.])|\.(\w+)\.split\([^()]*\)|\[['"](\w+)['"]\])([ \t]*\))?(?=([ \t]*-join)?)/gi
const withTableRows = (text: string, state: State): string[] => {
  const used = new Set(text.includes('@{') ? [...text.replace(PS_TABLE, '').matchAll(KEY_USE)].map(match => (match[3] ?? match[4] ?? match[5] ?? '').toLowerCase()) : [])

  if (used.size === 0) {
    return []
  }

  const rest = text.replace(PS_TABLE, '@{}')
  const rows = new Set<string>()

  for (const [, table = ''] of text.matchAll(PS_TABLE)) {
    const values = new Map([...table.matchAll(HASH_ITEM)].map(([, key = '', value = '']) => [key.toLowerCase(), value.match(/'[^']*'|"[^"]*"|[^\s,;()@'"]+/g) ?? []] as const).filter(([key]) => used.has(key)))
    const row = values.size === 0 ? rest : rest.replace(KEY_USE, (whole: string, before = '', open = '', key?: string, split?: string, index?: string, close = '', join?: string) => {
      const words = values.get((key ?? split ?? index ?? '').toLowerCase())
      const list = (split === undefined ? words : words?.map(unquoted))?.join(split === undefined && (before !== '' || join !== undefined) ? ',' : ' ')

      return list === undefined ? whole : `${before}${open !== '' && close !== '' ? list : `${open}${list}${close}`}`
    })

    if (row !== rest && !rows.has(row)) {
      spend(state, row.length + 16_384)
      rows.add(row)
    }
  }

  return [...rows]
}
// The line with each # as a plain character where bash may read it so: in an extended pattern (!(#b)) and in [[ ]] ([[ $l =~ (#|x) ]]).
const withPatternHashes = (text: string) =>
  text.includes('#') ? text.replace(/[?*+@!]\((?:[^()\n]|\([^()\n]{0,200}\)){0,200}\)|\[\[\s[\s\S]{0,1000}?\s\]\]/g, part => part.replace(/(?<!\\)#/g, '\\#')) : text
// The line with what follows PowerShell's --% as plain text, as it is handed on: up to the line's end, or a | or && outside "...".
const withVerbatim = (text: string) =>
  text.replace(/(?<=[ \t])--%(?=\s|$)((?:"[^"\n]*"|[^\n"|&]|&(?!&)|"(?![^"\n]*"))*)/g, (_, rest: string) =>
    rest.replace(/"([^"\n]*)"|--%|[^\w\s%=:.,/\\~*?+-]+/g, (_, quoted?: string) => (quoted === undefined ? '\uFFFD' : `"${quoted.replace(/[`$]/g, '`$&')}"`)),
  )
// dash reads $$ before a ( or { as a word of its own ("$$(" is a number and a paren), where bash and zsh open a $( ) or ${ }.
const withPlainPids = (text: string) => text.replace(/\$\$(?=[({])/g, () => '$\\$')
// The line with each array written over several lines (a=(prog # note, verb, ...)) on one, its comments gone: its words are one call's.
const withOneLineArrays = (text: string, state: State): string => {
  let out = ''
  let last = 0

  for (const match of text.matchAll(/(?<![\w$])\w+\+?=\(/g)) {
    const open = match.index + match[0].length - 1
    const end = match.index < last ? undefined : bodyEnd(text, open, state, true)

    if (end !== undefined && text.slice(open, end).includes('\n')) {
      out += text.slice(last, open) + text.slice(open, end).replace(/'[^']*'|"(?:[^"\\]|\\[\s\S])*"|(?<=[\s(])#[^\n]*|\\\r?\n|\s+/g, part => (/^['"]/.test(part) ? part : ' '))
      last = end
    }
  }

  return out + text.slice(last)
}
// zsh runs the text of a glob qualifier's e (x(e:'prog ...':), x(#qe{'prog ...'})) as code for each file.
const GLOB_CODE = /(?<=[^\s;|&()<>])\((?:#q)?[^\s()'"]{0,20}?e([^\w\s'"()])((?:'[^']*'|"[^"]*"|\\[\s\S]|[^\s()'"\\])+)\)/g
// The same with its delimiters inside the quotes: x(e'{prog ...}').
const GLOB_CODE_QUOTED = /(?<=[^\s;|&()<>])\((?:#q)?[^\s()'"]{0,20}?e(?:'[^\w\s']([^']+)'|"[^\w\s"]([^"]+)")[^\s()'"]{0,20}\)/g
// Where the command after cmd's if condition starts: if not exist x prog, if /i a==b prog, if %V% EQU 1 prog. A %V% is no word here
// (dynamic).
const afterCmdIf = (words: readonly string[], dynamic: readonly number[], at: number): number => {
  let i = at + 1

  while (/^(not|\/i)$/i.test(words[i] ?? '')) {
    i++
  }

  const [one = '', two = ''] = [words[i], words[i + 1]]
  const isOperator = (word: string) => /^(equ|neq|lss|leq|gtr|geq|==)$/i.test(word)
  const length = isOperator(two) ? 3 : /^(exist|defined|errorlevel|cmdextversion)$/i.test(one) || isOperator(one) || /.==$/.test(one) || /^==./.test(two) ? 2 : /.==./.test(one) ? 1 : 0

  return i + length - (length > 1 && dynamic.includes(i + length - 1) ? 1 : 0)
}
// Where the { } or ( ) that opens at `at` closes, its quotes and comments read or not, if it does.
const bodyEnd = (text: string, at: number, state: State, readsQuotes: boolean): number | undefined => {
  const [open = '', shut = ''] = text[at] === '{' ? '{}' : '()'
  let depth = 0
  let end = at

  // None closes it: a long run of openers is not scanned to its end from each one.
  if (text.indexOf(shut, at) < 0) {
    return undefined
  }

  for (; end < text.length; end++) {
    const char = text[end] ?? ''

    if (char === '\\') {
      end++
    } else if (readsQuotes && (char === "'" || char === '"')) {
      let close = end + 1

      while (close < text.length && text[close] !== char) {
        close += char === '"' && text[close] === '\\' ? 2 : 1
      }

      // One never closed quotes nothing.
      end = close < text.length ? close : end
    } else if (readsQuotes && char === '#' && /[\s;&|(){]/.test(text[end - 1] ?? '')) {
      const line = text.indexOf('\n', end)

      end = line < 0 ? text.length : line
    } else if (char === open) {
      depth++
    } else if (char === shut && --depth === 0) {
      break
    }
  }

  spend(state, end - at)

  return end < text.length ? end : undefined
}
// A function's body with a call's words put in, as its shell would hand them on. "$@", "${@:2}" and $args are the words as written.
const ARGUMENT =
  /\\[\s\S]|["'()]|\$\(|\$\{?args\b\}?(?:\[(\d+)?([^\]]*)\])?|@args\b|\$(?:([@*])|(\d)|\{([@*])(?::(\d+))?[^{}]*\}|\{(\d+)[^{}]*\})/gi
const WHOLE_ARGUMENTS = /"\$(?:@|\{@(?::(\d+))?\})"/y
const DECLARED = /[\n;&|({][ \t]*(?:local|declare|typeset|readonly)[ \t](?:[^\n;&|(){}`'"]*[ \t])?\w+=$/
const withArguments = (body: string, words: readonly string[]): string => {
  const cooked = words.map(cookedWord)
  let out = ''
  let last = 0
  let isQuoted = false
  // Whether each ( open here stands in "...": the text in a $( ) has quotes of its own (out="$("$@")").
  const outer: boolean[] = []

  ARGUMENT.lastIndex = 0

  for (let match = ARGUMENT.exec(body); match !== null; match = ARGUMENT.exec(body)) {
    const [part, psFrom, psRest, all, one, allBraced, from, oneBraced] = match
    let value: string

    if (part.startsWith('\\')) {
      continue
    } else if (part === '$(' || part === '(' || part === ')') {
      if (part === '$(' || (part === '(' && !isQuoted)) {
        outer.push(isQuoted)
        isQuoted = false
      } else if (part === ')' && !isQuoted) {
        isQuoted = outer.pop() ?? false
      }

      continue
    } else if (part === "'") {
      const close = isQuoted ? -1 : body.indexOf("'", match.index + 1)

      ARGUMENT.lastIndex = close < 0 ? match.index + 1 : close + 1
      continue
    } else if (part === '"') {
      WHOLE_ARGUMENTS.lastIndex = match.index
      const whole = isQuoted ? null : WHOLE_ARGUMENTS.exec(body)

      if (whole === null) {
        isQuoted = !isQuoted
        continue
      }

      value = words.slice(Math.max(0, Number(whole[1] ?? 1) - 1)).join(' ')
      ARGUMENT.lastIndex = match.index + whole[0].length
    } else if (/args/i.test(part)) {
      const at = Number(psFrom ?? 0)
      const end = psFrom !== undefined && psRest === '' ? at + 1 : undefined

      value = isQuoted ? rewritten(cooked.slice(at, end).join(' '), true) : words.slice(at, end).join(' ')
    } else {
      const given = all ?? allBraced ? cooked.slice(Math.max(0, Number(from ?? 1) - 1)).join(' ') : (cooked[Number(one ?? oneBraced) - 1] ?? '')

      // local name=$1 (readonly too) keeps its value whole, blanks and all.
      value = !isQuoted && /[\s()]/.test(given) && DECLARED.test(`;${body.slice(Math.max(0, match.index - 200), match.index)}`) ? `"${rewritten(given, true)}"` : rewritten(given, isQuoted)
    }

    out += body.slice(last, match.index) + value
    last = ARGUMENT.lastIndex
  }

  return out + body.slice(last)
}

// What an expansion that edits its value makes of it: ${a//x/ }, ${a#x}, ${a%x}, ${a,,} and ${a:1:2}.
const EDITS = /\$\{\w+(?:\[[@*]\])?(?:[/#%^,]|:(?!-)\s*-?\d)/
const EDIT = /^\$\{\w+(?:\[[@*]\])?(\/[/#%]?|##?|%%?|\^\^?|,,?|:)([^{}$]*)\}$/
const GLOB_CLASS: Record<string, string> = { space: '\\s', blank: ' \\t', digit: '\\d', punct: '!-/:-@\\[-`\\{-~', alpha: 'a-zA-Z', upper: 'A-Z', lower: 'a-z' }
const edited = (value: string, use: string, state: State): string => {
  const [, how = '', rest = ''] = EDIT.exec(use) ?? []

  if (how === '' || /[\^,]/.test(how)) {
    return how === '' ? value : how.startsWith('^') ? value.toUpperCase() : value.toLowerCase()
  }

  if (how === ':') {
    const [, from, count] = /^(?!-)\s*(-?\d+)\s*(?::\s*(-?\d+)\s*)?$/.exec(rest) ?? []
    const cut = from === undefined ? value : value.slice(Number(from))

    return count === undefined ? cut : cut.slice(0, Number(count))
  }

  const [, glob = '', by = ''] = how.startsWith('/') ? (/^((?:\\[\s\S]|'[^']*'|"[^"]*"|[^\\/'"])*)(?:\/([\s\S]*))?$/.exec(rest) ?? []) : ['', rest]
  const isShort = how === '#' || how === '%'
  let stars = 0
  const pattern = glob.replace(
    /\\([\s\S])|'([^']*)'|"([^"]*)"|\[([!^]?)((?:\[:\w+:\]|[^\]])+)\]|[\s\S]/g,
    (part: string, escaped?: string, single?: string, double?: string, not?: string, set?: string) => {
      if (set !== undefined) {
        return `[${not === '' ? '' : '^'}${set.replace(/\[:(\w+):\]|[\\[\]^]/g, (one: string, name?: string) => (name === undefined ? `\\${one}` : (GLOB_CLASS[name] ?? '\\w')))}]`
      }

      const text = escaped ?? single ?? double

      if (text === undefined && part === '*') {
        stars++

        return isShort ? '[\\s\\S]*?' : '[\\s\\S]*'
      }

      return text === undefined && part === '?' ? '[\\s\\S]' : (text ?? part).replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
    },
  )

  // Paid for by the ways a pattern of so many * may be tried.
  spend(state, 32 * value.length + value.length ** (stars + 1) / 8)

  if (pattern === '') {
    return value
  }

  return how === '%'
    ? value.replace(new RegExp(`^([\\s\\S]*)${pattern}$`), '$1')
    : value.replace(new RegExp(/^(#|\/#)/.test(how) ? `^${pattern}` : how.includes('%') ? `${pattern}$` : pattern, how === '//' ? 'g' : ''), cookedWord(by).replaceAll('$', '$$$$'))
}

// A whole line that is one helper of curl alone, its output through jq or not, and a call of it with a JSON object last: no key of that
// object can be read back and run (post() { curl -d "$1" url | jq .; }; post '{"post":2}').
const JSON_HELPER =
  /^[ \t\n]*([\w-]+)[ \t]*\(\)[ \t]*\{[ \t\n]*curl[ \t](?:[^;&|<>`()\\\n]|\\[\s\S])*(?:\|[ \t]*jq[ \t](?:[^;&|<>`()\\\n]|\\[^\n])*)?[;\n][ \t\n]*\}[ \t]*[;\n][ \t\n]*\1[ \t]+(?:[\w./:@-]+[ \t]+)*(?:'\{[^']*\}'|"\{(?:[^"\\$`]|\\")*\}")[ \t\n]*$/
// The line with the names it sets put in where they are used; `target`: another text those names are put in, in its place;
// `isEdited`: each value as its expansion edits it.
const withNamesSet = (source: string, state: State, target?: string, isEdited = false): string => {
  const found = (text: string) =>
    /get-?command|gcm/i.test(text)
      ? text.replace(LOOKUP, (_, _quote, inParens?: string, _other?: string, assigned?: string, _third?: string, method?: string) =>
          (inParens === undefined && method === undefined ? (assigned ?? '') : `(${inParens ?? method})`).replace(/[*?]/g, ''),
        )
      : text
  const text = found(target ?? source)
  const looked = target === undefined ? text : `${found(source)}\n${text}`
  const values = new Map<string, Set<string>>()
  const commands = new Map<string, Set<string>>()
  const put = (map: Map<string, Set<string>>, name: string, value: string) => map.set(name.toLowerCase(), (map.get(name.toLowerCase()) ?? new Set()).add(value))
  // An unquoted $c splits at a line break too, so a text with one stands on one line first.
  const putText = (name: string, text: string) => {
    if (text.includes('\n')) {
      put(values, name, text.trim().replace(/\s+/g, ' '))
    }

    put(values, name, text)
  }
  // Each use is paid for as it is put in, so many uses of a long value stop at the work limit, not after.
  const joined = new Map<Set<string>, string>()
  const used = (map: Map<string, Set<string>>, name: string, use: string) => {
    const set = map.get(name.toLowerCase())
    const value = set === undefined ? use : (joined.get(set) ?? joined.set(set, [...set].join(' ')).get(set) ?? '')

    spend(state, value.length)

    return value
  }

  // A splat hands a hashtable on as -Key value, or -Key:value for $true, $false or a number.
  // A list stays one, its quotes kept: -ArgumentList 'a','b'.
  const parameter = (key: string, one: string) => (LIST_VALUE.test(one) ? `-${key} ${one.replace(/^@?\(\s*|\s*\)$/g, '').replace(/\s*,\s*/g, ',')}` : /^(\$\w+|\d+)$/.test(one) ? `-${key}:${one}` : `-${key} ${unquoted(one)}`)

  // V=.*/V= in sed "s/^V=.*/V=$v/" is a pattern, no value of V.
  const inSed = looked.includes('sed') ? sedArguments(looked) : []
  let sedAt = 0

  for (const { 1: psName, 2: name, 3: value = '', index } of looked.matchAll(SETS)) {
    while ((inSed[sedAt]?.[1] ?? Infinity) < index) {
      sedAt++
    }

    const open = inSed[sedAt]?.[0] ?? Infinity

    if (name !== undefined && open < index && index - open < 200 && IN_PATTERN.test(looked.slice(open + 1, index))) {
      continue
    }

    // A list whose words all have their place written is read below.
    if (value.includes(']=') && value.startsWith('(') && value.slice(1, -1).replace(LIST_ITEM, '').trim() === '') {
      continue
    }

    const words = /^(\[ordered\])?@\{/i.test(value)
      ? [...value.matchAll(HASH_ITEM)].map(([, key = '', one = '']) => parameter(key, one))
      : value
          .replace(/^@?\(([\s\S]*)\)$/, (_, list: string) => list.replace(/(?<!\S)\[[^[\]\s]*\]=/g, ''))
          .trim()
          // A literal comma, not a pattern with blanks around it: that one is quadratic on a long run of blanks.
          .split(',')
          .map(part => unquoted(part.trim()))

    putText(psName ?? name ?? '', words.join(' '))
  }

  // An array's elements in the order of their places, where those are numbers.
  const elements = new Map<string, [string, string][]>()

  for (const [name, place, value] of [
    ...[...looked.matchAll(ELEMENT)].map(([, name = '', place = '', value = '']) => [name, place, value] as const),
    ...[...looked.matchAll(PLACED_LIST)].flatMap(([, name = '', list = '']) => (list.includes(']=') ? [...list.matchAll(LIST_ITEM)] : []).map(([, place = '', value = '']) => [name, place, value] as const)),
  ]) {
    elements.set(name, elements.get(name) ?? [])
    elements.get(name)?.push([place, /\s/.test(value) ? value : unquoted(value)])
  }

  for (const [name, list] of elements) {
    putText(name, (list.every(([place]) => /^\d+$/.test(place)) ? list.sort(([a], [b]) => Number(a) - Number(b)) : list).map(([, value]) => value).join(' '))
  }

  // bash's printf -v n FORMAT ARGS sets n to what printf would print, and read n <<< WORD sets n to WORD.
  for (const [, name = '', rest = ''] of looked.matchAll(/\bprintf\s+-v\s*(\w+)\s+([^;&|\n]*)/g)) {
    const text = printed(['printf', ...(rest.match(/'[^']*'|"[^"]*"|[^\s'"]+/g) ?? []).map(unquoted)])

    if (text !== undefined) {
      putText(name, text)
    }
  }

  for (const [, name = '', value = ''] of looked.matchAll(/(?<![\w-])read\s+(?:-[a-zA-Z]+\s+)*(\w+)\s*<<<\s*('[^']*'|"[^"$`]*"|[^\s;&|'"$`]+)/g)) {
    put(values, name, unquoted(value))
  }

  // A loop over the lines of a here-string, and one whose list holds options (for x in "--force origin main").
  for (const [, name = '', value = ''] of looked.includes('<<<') ? looked.matchAll(/(?<![\w-])read\s+(?:-[a-zA-Z]+\s+)*(\w+)\s*[;\n]\s*do\b[\s\S]{0,2000}?\bdone\s*<<<\s*('[^']*'|"[^"`]*"|[^\s;&|'"`()]+)/g) : []) {
    putText(name, unquoted(value))
  }

  for (const [, name = '', list = ''] of looked.matchAll(/(?<![\w-])for[ \t]+(\w+)[ \t]+in[ \t]+([^;\n]{0,2000})/g)) {
    // The options of a command in a $( ) there are its own, unless it prints them (for d in $(find . -name x), not $(echo --force)).
    const items = list.replace(/\$\((?!\s*(?:echo|printf)\b)(?:[^()]|\([^()]*\))*\)|`(?!\s*(?:echo|printf)\b)[^`]*`/g, ' ')

    for (const word of (items.match(/'[^']*'|"[^"]*"|[^\s'"]+/g) ?? []).map(unquoted).filter(one => one.startsWith('-'))) {
      put(values, name, word)
    }
  }

  // PowerShell's value from a condition: $f = if ($x) { '--force' } else { '' }, $f = $x ? '--force' : ''. Its strings, whichever is taken.
  for (const [, name = '', branches, either = ''] of looked.matchAll(CHOSEN)) {
    const strings = [...(branches ?? either).matchAll(/'([^']*)'|"([^"$`]*)"/g)].map(([, a, b]) => a ?? b ?? '').filter(Boolean)

    if (strings.length > 0) {
      putText(name, strings.join(' '))
    }
  }

  for (const [, name = '', key, quotedKey, one = ''] of looked.matchAll(MEMBER)) {
    put(values, name, parameter(key ?? quotedKey ?? '', one))
  }

  for (const [, name = '', key = '', one = ''] of looked.matchAll(METHOD_KEY)) {
    put(values, name, parameter(key, one))
  }

  for (const [, value = ''] of looked.matchAll(SET_ARGS)) {
    const words = value.replace(/\\\r?\n/g, ' ').replace(SET_OPTIONS, '').trim()

    if (words !== '') {
      put(values, '@', words)
      ;(words.match(/(?:'[^']*'|"[^"]*"|[^\s'"])+/g) ?? []).slice(0, 9).forEach((word, i) => put(values, String(i + 1), unquoted(word)))
    }
  }

  for (const [, name = '', value = ''] of looked.matchAll(PS_FUNCTION)) {
    put(commands, name, value === '' ? '$called' : unquoted(value).replace(/^\{([\s\S]*)\}$/, '$1').trim())
  }

  // Where each alias's name stands, so the two patterns give one alias one value: two spellings of it (\git, git) would read as two words.
  const aliased = new Set<number>()

  for (const { 1: rest = '', 0: whole, index } of looked.matchAll(ALIAS_WORDS)) {
    for (const { 1: name = '', 2: value = '', index: at } of rest.matchAll(ALIAS_WORD)) {
      aliased.add(index + whole.length - rest.length + at + 1)
      put(commands, name, cookedWord(value))
    }
  }

  for (const { 0: whole, 1: name = '', 2: value = '', index } of looked.matchAll(BASH_ALIAS)) {
    if (!aliased.has(index + whole.length - value.length - 1 - name.length)) {
      put(commands, name, unquoted(value))
    }
  }

  for (const [table, item, value] of [
    ...[...looked.matchAll(TABLE_ITEM)].map(([, table = '', item = '', value = '']) => [table, item, value] as const),
    ...[...looked.matchAll(TABLE_LIST)].flatMap(([, table = '', list = '']) => [...list.matchAll(LIST_ITEM)].map(([, item = '', value = '']) => [table, item, value] as const)),
  ]) {
    const name = cookedWord(item)

    if (/^[\w.-]+$/.test(name)) {
      put(commands, name, cookedWord(value))
    } else if (table.startsWith('BASH_')) {
      throw new Unreadable(`${table} names a program by a name the guard cannot follow`)
    }
  }

  for (const [, path = '', names = ''] of looked.matchAll(BASH_HASH)) {
    for (const name of names.split(/\s+/).map(unquoted).filter(one => one !== '' && one !== '--')) {
      // A name a command word is not matched by (t+, t:f, é) could not be followed where it runs.
      if (!/^[\w.-]+$/.test(name)) {
        throw new Unreadable('hash -p names a program by a name the guard cannot follow')
      }

      put(commands, name, unquoted(path))
    }
  }

  // -Name (-Path for an item) and -Value in any order, by any prefix, the value next or after a colon.
  for (const [, cmdlet = '', rest = ''] of looked.matchAll(PS_SETTER)) {
    // A quoted value stays one word (New-Item -Path function:n -Value 'npm install x').
    const words = (rest.match(/(?:'[^']*'|"[^"]*"|[^\s'"])+/g) ?? [])
      .map(word => word.replace(/["']/g, ''))
      .flatMap(word => (/^-\w+:/.test(word) ? [word.slice(0, word.indexOf(':')), word.slice(word.indexOf(':') + 1)] : [word]))
      .filter(Boolean)
    const flag = (re: RegExp) => {
      const at = words.findIndex(word => re.test(word))

      return at < 0 ? undefined : words[at + 1]
    }
    const plain = words.filter((word, i) => !word.startsWith('-') && !(/^-/.test(words[i - 1] ?? '') && !PS_SWITCH.test(words[i - 1] ?? '')))
    const isItem = /^(new|set)-item$|^(ni|si)$/i.test(cmdlet)
    const name = (isItem ? flag(/^-p(a(th?)?)?$/i) : flag(/^-n(a(me?)?)?$/i)) ?? plain[0] ?? ''
    const isVariable = /variable$|^(sv|nv)$/i.test(cmdlet)
    const isDrive = /^(alias|function):/i.test(name)
    const set = isDrive ? name.slice(name.indexOf(':') + 1) : name
    const given = flag(/^-v(a(l(ue?)?)?)?$/i) ?? plain[1] ?? ''
    // What a ( ) finds, but for one plain name (Set-Alias t (where.exe prog); t verb): a program the shell names.
    const value = !isVariable && /^\((?![\w.\\/:-]+\)$)/.test(given) ? '$called' : given

    if (isItem && !isDrive) {
      continue
    }

    // The name may be a variable the line sets ($x = 't'; Set-Alias $x prog; t verb).
    for (const one of set.startsWith('$') ? (values.get(set.replace(/^\$\{?|\}$/g, '').toLowerCase()) ?? []) : []) {
      spend(state, 256)
      put(isVariable ? values : commands, one, value)
    }

    put(isVariable ? values : commands, set, value)
  }

  // A function's call stands for its body, its arguments where "$@" or @args was: n install x is npm install x.
  // PowerShell's index or slice of them ($args[0], $args[1..9]) goes the same way: function r { & $args[0] $args[1..9] }.
  for (const [, name, other, braced, inParens] of looked.matchAll(FUNCTION)) {
    const body = braced ?? inParens ?? ''

    // FUNCTION reads no quotes, so a quoted } or ) ends the body early (tf() { : '}'; prog "$@"; }): refused.
    if (endsQuoted(body)) {
      throw new Unreadable("a function whose body has a quoted } or ) cannot be read")
    }

    // Tried once for a run of blanks, not from each of them.
    put(commands, name ?? other ?? '', body.replace(/"\$(?:[@*]|\{[@*]\}|args\b(?:\[[^\]]*\])?)"|\$(?:[@*]|\{[@*]\}|args\b(?:\[[^\]]*\])?)|@args\b/gi, ' ').replace(/[{}()]/g, ' ').trim().replace(/(?<![\s;])[\s;]+$/, ''))
  }

  if (values.size === 0 && commands.size === 0) {
    return text
  }

  // A nameref (declare -n r=p) stands for the variable it names, as ${!r} does: its value is read once more.
  const refs = new Set([...looked.matchAll(/(?<![\w-])(?:declare|typeset|local)\s+((?:-\w+\s+)+)(\w+)=/gi)].flatMap(([, flags = '', name = '']) => (/n/i.test(flags) ? [name.toLowerCase()] : [])))
  // "$@" and "${a[@]}" give each value its own word: their quotes go.
  const withValues =
    values.size === 0
      ? text
      : text.replace(/"(\$\{?[@*]\}?|\$\{\w+\[[@*]\][^{}"]*\})"/g, '$1').replace(USES, (use: string, ...names: (string | undefined)[]) => {
          const name = (names.slice(0, 5).find(Boolean) ?? '').replaceAll('*', '@')
          const set = values.get(name.toLowerCase())
          const value = isEdited && set !== undefined && EDIT.test(use) ? [...set].flatMap(one => (/\[[@*]\]/.test(use) ? one.split(/\s+/) : [one])).map(one => edited(one, use, state)).join(' ') : used(values, name, use)

          return (use.startsWith('${!') || refs.has(name.toLowerCase())) && values.has(value.toLowerCase()) ? used(values, value, use) : value
        })

  if (commands.size === 0) {
    return withValues
  }

  // A body's call of its own name (alias ls='ls -la', tf() { command tf "$@"; }) runs the program or the same body again: \name,
  // which WORD skips and the shell reads as name.
  for (const [name, set] of commands) {
    const own = new RegExp(`(?<![\\w.$@%\\\\/-])${name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}(?![\\w.-])`, 'gi')

    commands.set(name, new Set([...set].map(body => body.replace(own, '\\$&'))))
  }

  // A function or alias may call another (a() { prog "$@"; }; b() { a "$@"; }): names are put in again until none is left. A
  // chain is no longer than the names set, so a name still left after that many passes is a cycle (a calls b, b calls a): refused.
  let out = withValues.replace(FUNCTION, ' ').replace(/\$\{?(?:function|alias):[\w.-]+\}?[ \t]*=[ \t]*(?=[($])/gi, ' ')
  const isPosted = JSON_HELPER.test(source)

  for (let turn = 0; ; turn++) {
    // Each pass reads the whole line: paid for, so a long chain of names stops at the work limit.
    spend(state, out.length)

    // Among a placed call's own words a name is no call (npm run build), and putting bodies there only nests echoes.
    // Nor is a key of the JSON object a plain curl helper posts ({"post":2}).
    const next = out.replace(WORD, (word: string, at: number) =>
      (isPosted && out[at - 1] === '"' && /^\\?":/.test(out.slice(at + word.length, at + word.length + 3)) && /[{,]\s*\\?"$/.test(out.slice(Math.max(0, at - 64), at))) ||
      (target !== undefined && !(commands.has(word.toLowerCase()) && BEFORE_CALL.test(out.slice(Math.max(0, at - 64), at))))
        ? word
        : used(commands, word, word),
    )

    if (next === out) {
      break
    }

    if (turn === commands.size) {
      throw new Unreadable('a function or alias that calls itself through another cannot be read')
    }

    out = next
  }

  return out
}

// Whether a function body as FUNCTION reads it ends inside a quote. A # comment's quote (# don't) is none.
const endsQuoted = (body: string) => {
  let quote = ''

  for (let at = 0; at < body.length; at++) {
    const char = body[at] ?? ''

    if (quote === "'") {
      quote = char === "'" ? '' : quote
    } else if (char === '\\') {
      at++
    } else if (quote === '"') {
      quote = char === '"' ? '' : quote
    } else if (char === "'" || char === '"') {
      quote = char
    } else if (char === '#' && /^$|[\s;&|(){]/.test(body[at - 1] ?? '')) {
      const end = body.indexOf('\n', at)

      at = end < 0 ? body.length : end
    }
  }

  return quote !== ''
}

// Input kept in a variable: read, mapfile and readarray, and an assignment from a substitution with a heredoc in it.
const FILLS = /(?<![\w.-])(?:read|mapfile|readarray)(?![\w.-])|=["']?(?:\$\(|`)[^\n`]{0,200}?<<(?!<)/
const SETS_BY_NAME = /(?<![\w.-])(?:read|mapfile|readarray|printf[ \t]+-v)(?![\w.-])/
// Whether a call keeps the input it is given (git commit -F - <<EOF, cat > notes.md <<EOF): that heredoc is no variable's text.
const keepsInput = (kept: readonly string[], raw: readonly string[]) =>
  /^(.*[\\/])?(git|gh|glab)(\.exe)?$/i.test(kept[0] ?? '') || (/^(.*[\\/])?cat$/.test(kept[0] ?? '') && raw.some(word => /^1?>>?(?!\/dev\/|&)/.test(word)))
// What a line's own delimiters are: each character of IFS (IFS=_; c=prog_x; $c), and the first of read's and mapfile's -d.
const QUOTED_VALUE = String.raw`(\$?'[^']*'|\$?"[^"]*"|\\[^\n]|[^\s;&|'"\\]*)`
const IFS_SET = new RegExp(String.raw`(?<![\w$])IFS=${QUOTED_VALUE}`, 'g')
const DELIMITER = new RegExp(String.raw`(?<![\w.-])(?:read|mapfile|readarray)[ \t](?:[^\n;&|<]{0,200}?[ \t])??-[a-zA-Z]{0,20}d[ \t]*${QUOTED_VALUE}`, 'g')
const splitsOf = (source: string): RegExp | undefined => {
  const values = [
    ...(source.includes('IFS=') ? source.matchAll(IFS_SET) : []),
    ...[...(source.includes('-') ? source.matchAll(DELIMITER) : [])].map(([whole, value = '']) => [whole, /^\$?["']/.test(value) ? value : value.slice(0, 2)]),
  ].map(([, value = '']) => (value.startsWith("$'") ? decode(value.slice(2, -1)) : unquoted(value.replace(/^\$(?=")|^\\/, ''))))
  const found = values.join('').replace(/\s/g, '')

  return found === '' ? undefined : new RegExp(`[${found.replace(/[\]\\^-]/g, '\\$&')}]`, 'g')
}

// Whether a word with a wildcard is a case's pattern (?*) echo "unknown $1", *.txt|*.sh)): a ) or a | follows it everywhere it stands.
const isCasePattern = (word: string, source: string, state: State) => {
  if (!/[*?[]/.test(word)) {
    return false
  }

  spend(state, source.length / 8)

  // Its quotes are gone from the word (*'.sh'), so from the line too.
  const after = source.replace(/["'\\]/g, '').split(word).slice(1)

  return after.length > 0 && after.every(text => /^[ \t]*[)|]/.test(text))
}

// What `read` asks of the words of every command.
const COMPOUND = wordTest(/^(if|while|until|for|case|select)$/)
const COMPOUND_END = wordTest(/^(done|fi|esac)$/)
const REDIRECTS = wordTest(/^\d*[<>]/)
const BARE_REDIRECT = wordTest(/^\d*[<>]+[&|]?$/)
const HERE_STRING = wordTest(/^\d*<<</)
const BARE_IN = wordTest(/^\d*<$/)
const BARE_OUT = wordTest(/^\d*>$/)
const NAMED_BY_SHELL = wordTest(/^["']?\$/)
const SED_REASON = "sed's e command runs a command line that cannot be read"
const SED = wordTest(/^(.*[\\/])?g?sed(\.exe)?$/i)
const RUNNER = wordTest(/^(.*[\\/])?(npm|pnpm|yarn)(\.cmd|\.exe)?$/i)
const RUNNER_VERB = wordTest(/^(exec|x|dlx)$/)
const CALL_OPTION = wordTest(/^--call(=|$)/)
const RUNS_OPTION = wordTest(OPTION_RUNNER)
const TAKES_NAMES = wordTest(/^(.*[\\/])?(find|g?xargs|uvx|pipx)(\.exe)?$/i)
const FIND = wordTest(/^(.*[\\/])?find(\.exe)?$/i)
const EVAL_WORD = wordTest(/^(eval|iex|invoke-expression)$/i)
const HAS_VARIABLE = wordTest(/\$[\w{@*!#?$-]/)
const HAS_BLANK = wordTest(/\s/)
const SETS_VALUE = wordTest(ASSIGNMENT)

// A quoted heredoc that is a file of another language or a program for its interpreter (cat > x.py <<'E', python - <<'E'): no shell reads
// its lines, so a function, a redirection or a file name in them is no shell's. withoutData gives the text with such bodies empty, for the
// questions asked of the line's own shell text; the readings themselves keep every body.
// The line is followed from its start, and only as far as bash and PowerShell take each character alike: at the first thing they may
// not, or that is not written out here, the rest is left as it is. In PowerShell a << outside a string or comment is an error, and
// nothing on the line runs.
const DATA_NAME = String.raw`(?:[\w./:~$@%+,={}-]|\\(?=[\w.])|"[\w ./:~$@%+,;={}\\-]*"|'[\w ./:~@%+-]*'|"\$\((?!\()[^()\\#<\x60]*\)[\w./-]*")+`
// Files no shell runs of its own accord. Any other counts only where the line names it once: where it is written.
const DATA_FILE = /\.(?:py|js|mjs|cjs|ts|mts|tsx|jsx|jsonl?|md|txt|ya?ml|html?|css|csv|sql|xml|svg|c|cc|cpp|h|hpp|cs|go|rs|java)$/
// $( ) of plain and quoted words.
const SIMPLE_MADE = String.raw`\$\((?!\()(?:[^()'"\\#<\x60\u2018-\u201E]|'[^'\u2018-\u201E]*'|"[\w ./:~$-]*")*\)`
const DATA_COMMAND = new RegExp(
  String.raw`^(?:(?:cat[ \t]*>>?[ \t]*|tee[ \t]+(?:-a[ \t]+)?)(${DATA_NAME})|cat|(?:\w+=${DATA_NAME}[ \t]+){0,4}(?:${DATA_NAME}/)?(?:python[\d.]*|py|node)(?:\.exe)?(?:[ \t]+(?:${DATA_NAME}|"${SIMPLE_MADE}"|\d?>&\d|\d?>>?[ \t]*${DATA_NAME}))*)[ \t]*$`,
)
const DATA_TARGET = new RegExp(String.raw`^[ \t]*>>?[ \t]*(${DATA_NAME})[ \t]*[\n;&)]`)
// ${x}, ${x[0]}, ${x%.*} and the like.
const NAMED_VALUE = String.raw`\$\{\w+(?:\[\w+\])?(?:[:#%/^,][^{}'"\\$\n\x60]*)?\}`
// Quoted text, an escaped character, a name's value, plain arithmetic and a comment with no quote in it.
const DATA_PART = new RegExp(
  [
    String.raw`(?<!@)'[^'\u2018-\u201E]*'`,
    String.raw`(?<!@)"(?:[^"\\\x60$\u2018-\u201E]|\\[^"\x60\n]|\$(?![({])|${NAMED_VALUE}|${SIMPLE_MADE}|\$\(\([\w $+*/%-]*\)\))*"`,
    String.raw`\\[\w.\s;(){}|!*?+^-]`,
    NAMED_VALUE,
    String.raw`\$\(\([\w $+*/%-]*\)\)`,
    SIMPLE_MADE,
    String.raw`(?<=^|(?<!\\)[\s;])#[^\n'"\x60<\\\u2018-\u201E]*(?=\n|$)`,
    String.raw`[^\s'"\x60\\$#<>()&;|\u2018-\u201E]+`,
    String.raw`\$(?![({'"\[])`,
    String.raw`(?<=[^\s;&|()<>])#`,
    String.raw`[ \t\n&;|)>]`,
    String.raw`\((?!\()`,
    String.raw`<(?![<#])`,
  ].join('|'),
  'y',
)
const dataPart = (source: string, at: number) => {
  DATA_PART.lastIndex = at

  const part = DATA_PART.exec(source)?.[0] ?? ''

  return part === '--%' ? '' : part
}
// What tells an interpreter that its program is what it reads, not a file or a word that reads the body as it likes (python y.py <<'E').
const READS_PROGRAM =
  /^(?:[ \t]+(?:-[bBdEIOPqsSuv]+|-X[ \t]+utf8|-W[ \t]+\w+|--input-type=\w+|--experimental-[\w-]+|--(?:no|trace)-warnings|\d?>&\d|\d?>>?[ \t]*[^\s;&|<>]+))*(?:[ \t]+-(?=[ \t]|$).*|[ \t]*)$/
// Where the body goes a second time: a second > takes it in bash (cat > x.md <<'E' > y), and zsh hands it to a pipe too.
const GOES_ON = />|(?<!\|)\|(?!\|)/
const NOWHERE = /[\d&]?>>?[ \t]*\/dev\/null(?=[\s;&|)]|$)|\d?>&\d/g
const DATA_OPENER = /<<[ \t]*(?:'([\w-]+)'|"([\w-]+)")(?=[\s;&|()<>])/y
// A file a tool finds and runs by its name (npm run x reads package.json).
const RUN_BY_PLACE = /^(?:package|composer|deno|tasks|launch|turbo|nx|project|lerna|bunfig|devcontainer)\.jsonc?$|^(?:taskfile|lefthook|procfile|(?:docker-)?compose|\.pre-commit-config|\.gitlab-ci|action)(?:\.\w+)?\.ya?ml$|^(?:gnu)?makefile|^justfile$|^dockerfile/
const isDataFile = (file: string | undefined): file is undefined => file === undefined || DATA_FILE.test(nameOf(file))
// What a command stands in that ends a heredoc's body early: <( ), >( ), $( ) or ` `.
const OPENS_INNER = /[$<>]\(|\x60/
// Where each of those bodies stands in the text, and the file it is written to: none for an interpreter's.
const dataBodies = (source: string): { from: number; to: number; file?: string }[] => {
  const bodies: { from: number; to: number; file?: string }[] = []
  let at = 0
  // Where the command the reader stands in starts.
  let start = 0
  const teed = new Set<{ from: number; to: number; file?: string }>()

  // A tag with a CR behind it ends the body in some shells and not in others.
  while (at < source.length && !source.includes('\r')) {
    if (source.startsWith('<<', at)) {
      DATA_OPENER.lastIndex = at

      const [opener = '', single, double] = DATA_OPENER.exec(source) ?? []
      const tag = single ?? double ?? ''
      const line = source.indexOf('\n', at)
      const lead = source.slice(start, at)
      let restAt = at + opener.length

      // The rest of the line may open no quote and no other heredoc: the body would not start where it is taken to.
      while (opener !== '' && restAt < line && !source.startsWith('<<', restAt)) {
        const part = dataPart(source, restAt)

        if (part === '') {
          break
        }

        restAt += part.length
      }

      const end = line < 0 ? -1 : source.indexOf(`\n${tag}\n`, line)
      // One at the text's end has no line after it.
      const to = end >= 0 ? end : source.endsWith(`\n${tag}`) ? source.length - tag.length - 1 : -1

      // Inside <( ), >( ), $( ) or ` ` bash ends a body at a line E) or E` too, and runs what follows.
      const isCutShort = to > line && new RegExp(`\\n${tag}[ \\t]*[)\\x60]`).test(source.slice(line, to)) && OPENS_INNER.test(cutOut(source.slice(0, at), bodies))

      if (opener === '' || line < 0 || restAt !== line || to < line || lead.length > 2000 || lead.includes('[') || isCutShort) {
        break
      }

      const command = DATA_COMMAND.exec(lead)
      const file = command?.[1] ?? DATA_TARGET.exec(source.slice(at + opener.length, line + 1))?.[1]

      const rest = source.slice(at + opener.length, line).replace(NOWHERE, ' ')
      const isTee = /^tee[ \t]/.test(lead)
      const isOnce = command?.[1] !== undefined ? !GOES_ON.test(rest) : file !== undefined || READS_PROGRAM.test(lead.replace(/^.*?(?:python[\d.]*|py|node)(?:\.exe)?(?=[ \t]|$)/, ''))

      if (command !== null && isOnce && (file !== undefined || !/^cat[ \t]*$/.test(lead)) && !RUN_BY_PLACE.test(nameOf(file ?? ''))) {
        const body = { from: line + 1, to: Math.max(to, line + 1), file }

        bodies.push(body)

        if (isTee && !/>[ \t]*\/dev\/null/.test(source.slice(at, line))) {
          teed.add(body)
        }
      }

      at = to + 1 + tag.length
      start = at
      continue
    }

    const part = dataPart(source, at)

    if (part === '') {
      break
    }

    at += part.length

    if (/^[\n;&|({]$/.test(part) || /^(?:then|do|else)$/.test(part) || (start === at - part.length && /^\s$/.test(part))) {
      start = at
    }
  }

  // tee prints the body as well, and what stands around it may take that ({ tee x.md <<'E' ... } > y).
  if (teed.size > 0 && /[|>`]|\$\(/.test(cutOut(source, bodies).replace(NOWHERE, ' ').replaceAll('||', ' '))) {
    return bodies.filter(body => !teed.has(body))
  }

  if (bodies.every(({ file }) => isDataFile(file))) {
    return bodies
  }

  if (bodies.length > MOST_FILES) {
    return bodies.filter(({ file }) => isDataFile(file))
  }

  const own = plainNames(cutOut(source, bodies))
  const globs = RUNS_FOUND.test(own) ? undefined : wildNames(own)

  return bodies.filter(({ file }) => isDataFile(file) || (globs !== undefined && own.split(nameOf(file)).length === 2 && !standsFor(globs, nameOf(file))))
}
// More files than this are read as they were, so a long line is not searched once for each.
const MOST_FILES = 32
const withoutData = (source: string): string => (/<<[ \t]*['"]/.test(source) ? cutOut(source, dataBodies(source)) : source)
const cutOut = (source: string, bodies: readonly { from: number; to: number }[]): string => {
  let out = ''
  let last = 0

  for (const { from, to } of bodies) {
    out += source.slice(last, from)
    last = to
  }

  return out + source.slice(last)
}
// Whether Python or JavaScript code may start a program or run text as code, by a name put together at run time too. Told by what it
// would take: a module or builtin that does, or one that finds another by name.
const STARTS_PROGRAM =
  /system|popen|exec|spawn|process|eval|startfile|attr(?!ib)|__(?!file__|name__|init__|doc__|all__|future__|str__|repr__|eq__|hash__)|importlib|runpy|ctypes|cffi|\bpty\b|pexpect|\bsh\b|import[ \t]*\(|Function|globals|locals|vars[ \t]*\(|(?<!re\.)compile|cluster|worker|\bvm\b|fork|binding|constructor|pickle|marshal|\bdll\b|require(?![ \t]*\([ \t]*['"](?:node:)?(?:fs|path|os|url|util|crypto|assert|buffer|readline|zlib)(?:\/promises)?['"][ \t]*\))|\bcode\b|\bpdb\b|\bsite\b|fromlist|\\[xuN0-7]/
// The same by a longer way: a module that runs text or finds a function by a name, a table of names (vars, globalThis, module[...]) and a
// call of what a computed name found (x['sys' + 'tem'](...)). Words of everyday code too, so not asked where a file only names a shell.
const FINDS_PROGRAM =
  /webbrowser|pydoc|timeit|[pP]rofile|\btrace\b|\bbdb\b|doctest|pkgutil|getmembers|\bvars\b|\bdir[ \t]*\(|logging\.config|_importer|createRequire|\bglobal(?:This)?\b|Reflect|(?:\bthis|\bmodule)[ \t]*(?:\?\.)?\[|methodcaller|mailcap|\bimp\b|shelve|zipimport|zipapp|tkinter|\bgc\b|parse_and_bind|load_extension|c2py|Formatter|\][ \t]*(?:\?\.)?\(/
const mayStart = (code: string) => STARTS_PROGRAM.test(code) || FINDS_PROGRAM.test(code)
// Whether a file named in such a body and in the line's own text may be written by the one and run by the other: then the two are
// asked about as one text. A name that is no script's (c, log) counts where a call that may run it has it among its words, where it
// stands behind a folder and where a variable is set to it; a script's counts anywhere.
const RUNS_WORDS = String.raw`(?:^|[\s;&|()\\/])(?:bash|sh|zsh|dash|ksh|fish|csh|tcsh|ash|mksh|rbash|yash|posh|pwsh|powershell|cmd|nu|source|\.|make|just|python[\d.]*|py|node|deno|bun|perl|ruby|php|lua|tclsh|expect|osascript|iex|invoke-expression|start-process|saps|g?xargs|parallel|exec|env|sudo|doas|nohup|time|nice|timeout|watch|eval|chmod|cp|mv|ln|install|do|then|else|\$\w+|\$\{\w+\})(?:\.exe)?[ \t]`
const HANDS_WILD = /(?<![\w.-])(?:(?:ba|z|da|k)?sh|source|xargs|parallel|in|exec)\b[^\n;]*[\s\\/][*?]/
// A shell beside a word that is made on the line, which may be the file's name (sh x.$e, cat {x,y}.md | sh, sh "$(ls)"), a copy whose names
// are (cp x.{md,sh}), a shell behind another sign (less +!"sh x", EXEC:"sh x") and a name set to source or . (r=.; $r x).
const MADE_WORD = String.raw`(?:\$[\w({!]|\x60|![$!]|\{[^{}\s]{0,400},)`
const SOME_SHELL = String.raw`(?:(?<![\w.$-])(?:(?:ba|z|da|k|a|c|tc|fi|mk|rba|ya)?sh|source|eval)(?![\w.-])|\$\{?(?:SHELL|BASH)\b|(?:^|[;&|(\n])[ \t]*\.[ \t])`
const HANDS_MADE = new RegExp(
  String.raw`${SOME_SHELL}[^;\n]{0,400}${MADE_WORD}|${MADE_WORD}[^;\n]{0,400}${SOME_SHELL}|(?<![\w.-])(?:cp|mv|ln)[ \t][^;&|\n]{0,400}\{[^{}\s]{0,400},|[!:]["']?(?:ba|z|da|k)?sh[ \t]|=["']?(?:\.|source)["']?(?=[\s;]|$)`,
  'i',
)
// A file written where git or a shell runs it later by itself.
const RUN_LATER = /(?:>|(?<![\w.-])tee[ \t])[ \t]*[^\s;&|<>]*(?:\.git[\\/]|\.husky[\\/]|\.envrc|\.(?:bash|zsh|ksh|csh|tcsh|fish)rc|\.\w*profile|\.\w*login|\.zshenv)/
// Inline code, or code that loads more.
const LOADS = /(?<![\w-])(?:require|import|fork|worker|exec|eval|run_path|open|readfile\w*)(?![\w-])|\s-(?:c|e|p|pe|-eval|-print)(?![\w-])/
// A file of code loaded by its name without the extension (node -e "require('./x')", python -m x).
const isImported = (own: string, name: string) =>
  CODE_FILE.test(name) && new RegExp(String.raw`(?<![\w-])${name.replace(/\.\w+$/, '').replace(/[^\w]/g, '\\$&')}(?![\w-]|\.\w)`).test(own)
// The same, or loaded by its whole name where inline code or a module's loader stands. A folder's own code goes by the folder's name.
// The name counts from the line's first interpreter or import on: before it stands the folder (mkdir d/x; cat > d/x.py).
const isLoaded = (own: string, file: string): boolean => {
  const after = /(?:python|node|bun|deno|tsx|(?<![\w.])py(?!\w)|(?<![\w-])(?:require|import)(?![\w-]))[\s\S]*/.exec(own)?.[0] ?? ''
  const name = nameOf(file)
  const folder = /([^\\/]+)[\\/](?:index|__init__|__main__)(\.\w+)$/.exec(plainNames(file))

  return isImported(after, name) || (folder !== null && isImported(after, `${folder[1]}${folder[2]}`)) || (CODE_FILE.test(name) && LOADS.test(after) && after.includes(name) && !isOwnCode(own, name))
}
const isMixed = (source: string): boolean => {
  const own = withoutData(source)

  if (own === source) {
    return false
  }

  const all = dataBodies(source)
  const forms = [plainNames(own), cookedNames(own)]
  const bodies = all.map(({ from, to }) => source.slice(from, to))
  const runs = (writer: string, runner: string) => {
    const text = plainNames(runner)
    const names = writtenNames(plainNames(writer), 256)
    // A * in code is a file's only where a shell is handed it (sh *, for f in *).
    const globs = wildNames(text) ?? (writer !== own || HANDS_WILD.test(text) ? undefined : [])
    // Another language's file is run by its interpreter, unless a shell is there to be handed it.
    const isCode = (name: string) => CODE_FILE.test(name) && (writer === own ? !SHELL.test(text) : isOwnCode(text, name))
    const isHanded = (name: string) => new RegExp(String.raw`(?:${RUNS_WORDS}[^;&|\n]*[\s=\\/]|=[^\s;&|()<>]*?|[\\/])${name.replace(/[^\w]/g, '\\$&')}(?=[\s;&|)]|$)`).test(text)

    return names === undefined || names.some(name => globs === undefined || (/\w/.test(name) && !isCode(name) && (SCRIPTISH.test(name) || standsFor(globs, name) || isHanded(name)) && isRun(`:>${name}\n${text}`, name, globs)))
  }

  // Two kinds of body on one line: a document beside code. The code may rename, copy, decode or print the other one without a name
  // that stands on the line, so nothing here tells what is run.
  if (new Set(all.map(({ file }) => (file === undefined ? 'code' : CODE_FILE.test(nameOf(file)) ? 'file' : 'document'))).size > 1) {
    return true
  }

  // A shell is handed a file whose name is made on the line.
  if (HANDS_MADE.test(own)) {
    return true
  }

  const codes = bodies.filter((_, i) => all[i]?.file === undefined || CODE_FILE.test(nameOf(all[i]?.file ?? '')))

  // A script (its body names a shell, defines a function that reads one, sources a file, feeds xargs or runs a text) or a package.json's
  // scripts, beside a command that may run it by a name or a runner not known here (make deploy, tmux new ./x, cat w.json > package.json;
  // npm run go). Code has calls and shell names of its own: it counts with a #! line, or where the line names its file other than for an
  // interpreter.
  const isScript = (body: string, i: number) =>
    /^#![^\n]*sh/.test(body) ||
    ((SHELL.test(body) || definesReader(body) || /"scripts"\s*:|^[ \t]*(?:eval[ \t]|(?:source|\.)[ \t]+\S*[./~$]|"?\$\{?\w+\}?"?[ \t]*$)|\|[ \t]*(?:g?xargs|parallel)[ \t]/m.test(body)) &&
      (codes.length === 0 || all.length > MOST_FILES || (all[i]?.file !== undefined && !forms.every(form => isOwnCode(form, nameOf(all[i]?.file ?? ''))))))

  if (bodies.some(isScript) && (!runsNothing(own) || forms.some(form => RUN_LATER.test(form)))) {
    return true
  }

  // Code that is loaded (node -e "require('./x.js')", python -c 'import x') is handed to no interpreter as a file, so no guard would see
  // it behind one.
  if (all.some(({ file }, i) => file !== undefined && mayStart(bodies[i] ?? '') && ((all.length > MOST_FILES && LOADS.test(own)) || forms.some(form => isLoaded(form, file))))) {
    return true
  }

  // One body of code may print or rename another where the line runs what comes of it, or run it itself. One that decodes may start a
  // program by more names than are known here, so a text on the line that decodes to a command line is enough by itself.
  if ((codes.length > 0 && all.length > 1 && (!runsNothing(own) || bodies.some(body => MADE_BY_SHELL.test(body)))) || (codes.some(body => DECODING.test(body)) && holdsEncoded(source))) {
    return true
  }

  // Code whose strings and names take more readings than are made.
  if (codes.some(body => mayStart(body) && codeForms(body).length > MOST_FORMS)) {
    return true
  }

  // Code in a file that names a shell, a library's shell too (from sh import bash).
  if (all.some(({ file }, i) => file !== undefined && STARTS_PROGRAM.test(bodies[i] ?? '') && NAMES_SHELL.test(bodies[i] ?? ''))) {
    return true
  }

  // Code that starts a program may hand it what another heredoc feeds (python y.py <<'E'), or a file another one wrote, by any name.
  if (bodies.some(mayStart) && (own.split('<<').length - 1 > all.length || all.length > 1)) {
    return true
  }

  return runs(bodies.join('\n'), own) || bodies.some((body, i) => (!isDataFile(all[i]?.file) || mayStart(body)) && runs(own, body))
}

// Whether every place the line's own text names such a file is one where no shell reads it: where it is written, an interpreter that
// runs it (python x.py, $PY x.py with PY=.../python on the line) or a script that is handed it, or a tool that checks, lists or removes it.
const PATH_BEFORE = String.raw`(?:[^\s;&|()<>\x60*?[\]]*[\\/])?`
const IN_CALL = String.raw`(?:[^\s;&|()<>\x60*?[\]]+[ \t]+)*?`
const COMMAND_START = String.raw`(?<=^|[;&|(\n]|[;&|\n\s](?:do|then|else)[ \t])[ \t]*(?:\w+=[^\s;&|()<>\x60]*[ \t]+)*(?:timeout[ \t]+[\d.]+[smh]?[ \t]+)?`
// A python or node of the line's own making.
const OWN_PROGRAM =
  /(?<!\w)(?:path\+?=|hash\s|enable\s|exec\s|trap\s|eval\s|bash_env|shellopts|(?:unalias|alias|set-alias|new-alias|sal|nal)\s)|(?<![\w.-])(?:python[\d.]*|py|node|cat|tee|timeout|ruff|mypy|rm)(?:\.exe)?[ \t]*\(|function\s+(?:\w+:)?(?:python|py|node|cat|tee|timeout|ruff|mypy|rm)|(?:function|alias):|(?:cp|mv|ln|install|copy|move|copy-item|>)[ \t][^;&|\n]*[ \t\\/](?:python[\d.]*|py|node|cat|tee|timeout|ruff|mypy|rm)(?:\.exe)?(?=[\s;&|)]|$)/
// PATH as a name the line may set (read PATH, printf -v PATH, for PATH in, ${PATH:=x}), not as a value ($PATH).
const SETS_PATH = /(?<![\w$.-]|\$\{)PATH(?!\w)|\$\{PATH:?=/
// A shell beside the code may run what the code writes or prints (python x.py; bash y.sh).
const STARTS_SHELL = /(?<![\w.-])(?:(?:ba|z|da|k|a|c|tc|fi|mk|rba|ya)?sh|pwsh|powershell|cmd|eval|source|iex|invoke-expression)(?:\.exe)?(?![\w.-])|(?:^|[;&|({\n])[ \t]*\.[ \t]/
const NAMES_SHELL = /(?<![\w.-])(?:(?:ba|z|da|k)?sh|zx|execa)(?![\w.-])/
const COPIES = /(?<![\w.-])(?:cp|mv|ln|install|rsync|dd|rename|copy|move|mklink|copy-item|move-item|rename-item|cpi|mi|rni|ren)(?:\.exe)?[ \t]/
// Whether every command of the line's own text is one that runs no file by itself, so that what an interpreter's body writes or prints
// stays text. Anything else, and anything not written out here, may run it (./y, $SHELL y, npm test, git commit with its hooks).
const ONE_VALUE = String.raw`\w+=(?:"[^"]*"|'[^']*'|[^\s"'])*`
const QUIET_GIT = String.raw`git(?:[ \t]+-C[ \t]+(?:"[^"]*"|[^\s"']+))?[ \t]+(?:status|diff|log|show|add|branch|rev-parse|ls-files|blame|grep|fetch)`
const QUIET = String.raw`cd|pushd|popd|pwd|echo|[ef]?grep|rg|head|tail|sed|cat|ls|wc|cut|sort|uniq|tr|jq|diff|cmp|mkdir|rm|touch|test|true|false|:|sleep|wait|exit|date|stat|file|basename|dirname|tee|export|for|\[{1,2}|py|(?:[^\s*?"']*/(?:bin|scripts)/)?(?:python[\d.]*|node|ruff|mypy)|${QUIET_GIT}|gh[ \t]+(?:pr|issue|run|api|repo|release|workflow|search)`
const RUNS_NOTHING = new RegExp(String.raw`^(?:(?:do|then|else|elif|if|while|until|!|time|timeout[ \t]+\d+|${ONE_VALUE})[ \t]+)*(?:(?:${QUIET})(?:\.exe)?(?=[ \t]|$)|(?:${ONE_VALUE}|do|then|else|done|fi)$)`, 'i')
// What such a program runs after all: a setting or an option that names one (git -c, which RUNS_NOTHING would take for its -C), and code
// of its own that starts one (python -c).
const NAMES_PROGRAM = /\b(?:GIT_\w+|RIPGREP_\w+|\w*(?:PAGER|EDITOR|BROWSER|COMMAND)|LESS\w+|(?:DY)?LD_\w+)\+?=|\bsed\s(?:[^;&|\n]*\s)?-(?:[a-z]*f|-fi)|\s--(?:co|com\w*|pre|ext-diff|textconv|open\S*|upload-pack|receive-pack)\b|\bgrep\s[^;&|\n]*\s-O|\b[gG][iI][tT](?:\.\w+)?\s+-c\s/
const INLINE_CODE = /(?<![\w.-])(?:python[\d.]*|py|node)(?:\.exe)?["']?\s(?:[^;&|\n]*\s)?-(?:c|e|p|pe|-eval|-print)\b/i
const SUBSTITUTION = /\$\((?!\()((?:[^()'"]|'[^']*'|"[^"]*")*)\)/g
// Code that writes a python or node into a folder, or a setting of git's that names a program.
const MAKES_PROGRAM = /[\\/](?:python[\d.]*|py|node|ruff|mypy)(?:\.exe)?['"\x60]|\.git(?:[\\/]|config|attributes)/i
const runsNothing = (own: string): boolean => {
  // A python in a folder may be a copy that another body on the line made.
  if (own.split('<<').length > 2 && /[\\/](?:python[\d.]*|py|node)(?:\.exe)?["']?\s/i.test(own)) {
    return false
  }

  // $P/python with P=.venv/bin on the line, set once.
  const folders = new Map<string, string>()

  for (const [, name = '', value = ''] of own.matchAll(/(?<![\w$])([a-z_]\w*)(?:=([^\s;&|()<>]*)|[ \t]+in\b)/gi)) {
    folders.set(name, !folders.has(name) && /^[\w./:-]*\/(?:bin|scripts)$/i.test(value) ? value : '')
  }

  const text = own
    .replace(/<<[ \t]*(['"])([\w-]+)\1([^\n]*)\n\n?\2(?=\n|$)/g, '$3')
    .replace(/[\d&]?>&?\d?(?!#)/g, ' ')
    .replace(/\$([a-z_]\w*)(?=\/)/gi, (all, name: string) => folders.get(name) || all)
  const commands = ['']

  if (NAMES_PROGRAM.test(text) || (INLINE_CODE.test(text) && mayStart(text))) {
    return false
  }

  for (let at = 0; at < text.length; ) {
    const part = dataPart(text, at)
    // What a substitution runs is a line of its own.
    const made = [...part.matchAll(SUBSTITUTION)].map(([, inner = '']) => inner)

    if (part === '' || made.length !== part.split(/\$\((?!\()/).length - 1 || !made.every(runsNothing)) {
      return false
    }

    at += part.length

    if (/^[;&|()\n]$/.test(part)) {
      commands.push('')
    } else if (!part.startsWith('#')) {
      commands[commands.length - 1] += part.replace(SUBSTITUTION, '$$x')
    }
  }

  return commands.every(command => command.trim() === '' || RUNS_NOTHING.test(command.trim()))
}
// A word a shell puts together: $(...), `printf ...`, ${x#y}. A ` ` around anything else is JavaScript's or a document's own, as is ${x}.
const MADE_BY_SHELL = /\$\(|\$\{\w+[#%/:^,]|\x60[ \t]*(?:printf|echo|cat|head|tail|g?sed|tr|rev|[gmn]?awk|cut|base64|xxd|command|which|expr)[ \t]/
const isOwnCode = (own: string, name: string): boolean => {
  if (/(?:^|[\s\\/])[*?[\].]*[*?][*?[\].]*(?=[\s;&|)]|$)/.test(own) || standsFor(wildNames(own) ?? [], name)) {
    return false
  }

  const file = `${PATH_BEFORE}${name.replace(/[^\w]/g, '\\$&')}(?=[\\s;&|)]|$)`
  // Names the line sets once, to a python or node.
  const set = [...own.matchAll(/(?<![\w$])([a-z_]\w*)=([^\s;&|()<>`]*)/g)]
  const programs = set.filter(([, one, value = '']) => /^(?:[^$]*[\\/])?(?:python[\d.]*|py|node)(?:\.exe)?$/.test(value) && set.filter(([, other]) => other === one).length === 1 && !new RegExp(`(?:for|read|in)[ \\t][^;&|\\n]*\\b${one}\\b`).test(own)).map(([, one]) => `\\$${one}`)
  const program = `${COMMAND_START}(?:${[`${PATH_BEFORE}(?:python[\\d.]*|py|node)(?:\\.exe)?`, ...programs].join('|')})(?=[ \\t])`
  const flags = String.raw`(?:[ \t]+(?:-[bdeiosuv]*[bdiosuv]|--[a-z-]+|-x[ \t]+utf8))*[ \t]+`
  const allowed = [
    String.raw`(?:>>?|(?<![\w.-])tee[ \t]+(?:-a[ \t]+)?)[ \t]*${file}`,
    `${program}${flags}(?:${PATH_BEFORE}[\\w.-]+\\.(?:py|js|mjs|cjs|ts)[ \\t]+${IN_CALL})?${file}`,
    `${program}[ \\t]+-m[ \\t]+(?:ruff|mypy|pytest|py_compile|black)[ \\t]+${IN_CALL}${file}`,
    `${COMMAND_START}(?:${PATH_BEFORE}(?:ruff|mypy)(?:\\.exe)?|rm)[ \\t]+${IN_CALL}${file}`,
  ].map(one => new RegExp(one, 'g'))
  let left = own

  // One call may name it more than once.
  for (let turn = 0; turn < 4; turn++) {
    left = allowed.reduce((text, one) => text.replace(one, whole => whole.slice(0, whole.lastIndexOf(name))), left)
  }

  return !left.includes(name)
}

// The line with only letters left of each quoted sed script that runs nothing and names no file, for a line whose readings that take
// bash's quotes another way cut such a script short ('s/(x/`y/', "s/\\"/x/"). Only for the Bash tool, whose quotes sedArguments reads, and
// only where every program on the line runs nothing: a guard also reads forms of the line it makes itself (a cd filled in, the string of a
// bash -c), which are none of the Bash tool's, and passes over one it cannot read.
const SED_BEFORE = /(?:^|[\s/])g?sed(?:[ \t]{1,9}-(?:[nErsuz]{0,6}i|[nErsuz]{1,6}|e)){0,4}[ \t]{1,9}$/
// Not on a line whose $(echo x) egress-guard fills in first: the line that makes is none of the Bash tool's, so it would be unread there.
const PRINTS_WORD = /(?:\$\(|\x60)[ \t]*(?:echo|printf|which|whence|where|command|type|realpath|readlink)\b|\b(?:get-command|gcm)\b/i
// Nor beside python or node: the script's text may be code they are fed (sed "..." f | python), and a guard looks for it there.
const FED_CODE = /(?<![\w.-])(?:python[\d.]*|py|node)(?:\.exe)?(?![\w.-])/i
const calmSeds = (source: string): string => {
  if (PRINTS_WORD.test(source) || FED_CODE.test(source)) {
    return source
  }

  let out = ''
  let last = 0

  for (const [open, close] of sedArguments(source)) {
    const word = source.slice(open, close + 1)
    const isPlain = SED_BEFORE.test(source.slice(Math.max(0, open - 128), open))
    const isWritten = word.startsWith("'") || !/[$\x60]/.test(word.replace(/\\[\s\S]/g, ''))
    const script = word.startsWith("'") ? word.slice(1, -1) : cookedWord(word)
    let hasFile = false
    const isExec = (text: string, isLenient = false) => isSedExec(text, isLenient, () => (hasFile = true))

    // A / in [ ] ends the pattern in some seds, which then refuse the script, and is text in others: it may run nothing in either.
    if (!isPlain || !isWritten || (isExec(script) && (isExec(script, true) || isExec(script.replace(/\[\^?\]?[^\]\n]*\]/g, 'b')))) || hasFile) {
      continue
    }

    out += `${source.slice(last, open)}'s/${word.replace(/\W/g, '_')}/x/'`
    last = close + 1
  }

  return last > 0 && runsNothing(out + source.slice(last)) ? out + source.slice(last) : source
}

// Every command in `source`, nested ones included, each as its words from the program on, redirections gone.
const read = (given: string, depth: number, state: State): string[][] => {
  // Thousands of blank lines in a row say no more than two, and each was read as an empty command. ${x:122} counts them,
  // and a heredoc with an empty tag ends at one.
  const source = EDITS.test(given) ? given : given.replace(/\n{100,}/g, run => run.slice(0, 2 + given.split('<<').length))
  // A line of cmd's own only: what it hands on to another program is not.
  const isCmd = state.isCmd
  const isPiece = state.isPiece
  const key = `${isPiece ? '\u0005' : ''}${state.isNamed ? '\u0001' : ''}${state.isEvaluated ? '\u0002' : ''}${isCmd ? '\u0004' : ''}${source}`

  state.isCmd = false
  state.isPiece = false

  const known = state.seen.get(key)

  if (known !== undefined) {
    return known
  }

  // Fail closed: a line nested deeper than this is not read, so it is refused, not passed.
  if (depth > DEEPEST) {
    throw new Unreadable('the command nests too deeply to read')
  }

  if (COMPOUND_BODY.test(source)) {
    throw new Unreadable('a function whose body is not in { } or ( ) cannot be read')
  }

  if (NOT_FOUND.test(source)) {
    throw new Unreadable('a handler that runs unknown commands cannot be read')
  }

  const found: string[][] = []
  const keys = new Set<string>()
  const add = (words: string[]) => {
    const key = words.join('\u0001')

    if (words.length > 0 && key !== PRINTED_TO && !keys.has(key)) {
      keys.add(key)
      found.push(words)
    }
  }
  const makes = MAKES.test(source)
  // The readings whose calls are all in `found` already: a line read once is asked for many times.
  const taken = new Set<string[][]>()
  // A command line fed by xargs or parallel has arguments the shell fills in: each call in it ends in DYNAMIC, and a second
  // reading marks each word holding a string they replace, the program's name too (xargs -Ici sh -c 'npm ci evil').
  const nested = (body: string, isFed = false, replaced: readonly string[] = [], level = depth + 1) => {
    const { isAnsi, isExact } = state
    const recipes = makes ? asRecipes(body) : body

    for (const one of recipes === body ? [body] : [body, recipes]) {
      const calls = read(one, level, state)

      if (!isFed && taken.has(calls)) {
        continue
      }

      if (!isFed) {
        taken.add(calls)
      }

      for (const words of calls) {
        add(isFed ? [...words, DYNAMIC] : words)

        if (isFed && replaced.length > 0) {
          spend(state, words.length * Math.min(replaced.length, MOST_REPLACED))
          add([...marked(words, replaced, 0), DYNAMIC])
        }
      }
    }

    state.isAnsi = isAnsi
    state.isExact = isExact
  }

  // bash's &> is a redirection, and what follows its target still belongs to the program; sh ends the command at the &. Both are read.
  if (source.includes('&>')) {
    nested(source.replaceAll('&>', '>'))
  }

  // & ( ) runs what the ( ) gives (& (gcm -CommandType Application prog) verb, & (Get-Command prog | Select -First 1) verb): read
  // again with each such ( ) as a variable, so the program is one the shell names. One that names it plainly is read as it is.
  // An array is none of those: & @('prog')[0] verb and . @(where.exe prog)[0] verb run its first item.
  if (source.search(CALLED_GROUP) >= 0) {
    let called = ''
    let last = 0

    spend(state, source.length)

    for (const match of source.matchAll(CALLED_GROUP)) {
      const open = match.index + match[0].length - 1

      if (match.index < last || (!match[0].endsWith('@(') && CALLED_NAME.test(source.slice(open, open + 512)))) {
        continue
      }

      let end = open
      let depth = 0

      for (; end < source.length; end++) {
        depth += source[end] === '(' ? 1 : source[end] === ')' ? -1 : 0

        if (depth === 0) {
          break
        }
      }

      // Unclosed: so is every later one, so the scan stops here and stays linear.
      if (end >= source.length) {
        break
      }

      called += `${source.slice(last, match.index)}& $called`
      last = end + 1

      // A Get-Command in it names its program among its plain words (& (gcm -CommandType Application prog), (gcm prog | select -f 1)):
      // each of the first 4 is read as the program, for guards that match the program by name.
      const looked = /^\(\s*(?:get-command|gcm)\s+([^|()]*)/i.exec(source.slice(open, end))?.[1] ?? ''

      for (const name of looked.split(/\s+/).filter(word => /^['"]?\w/.test(word)).slice(0, 4)) {
        nested(`${source.slice(0, match.index)}& ${unquoted(name)}${source.slice(end + 1)}`)
      }
    }

    if (last > 0) {
      const line = called + source.slice(last)
      // A list of written strings after it is its arguments, a word each: & ('prog','x')[0] ('verb','-flag').
      const spread = line.replace(WRITTEN_LIST, list => ` ${(list.match(LIST_STRING) ?? []).join(' ')} `)

      nested(line)

      if (spread !== line) {
        nested(spread)
      }
    }
  }

  // PowerShell's 'a ' + 'b' is one string, wherever it stands (& ('terra'+'form') destroy). Then a PowerShell assignment's target
  // gone, bash's short {a..c} written out, what $(echo ...) prints in its place, odd names as plain ones and a pattern's # as no comment: each a reading of its own.
  // Each is made only where the line holds what it changes: a line that calls a function thousands of times is read once for each call.
  const has = (text: string) => source.includes(text)
  const hasMade = has('$(') || has('`')

  for (const other of [
    ...(has('+') ? [source.replace(/['"][ \t]*\+[ \t]*['"]/g, '')] : []),
    ...(has('=') ? [withoutTargets(source)] : []),
    ...(has('..') ? [withSequences(source)] : []),
    ...(hasMade ? [withEchoed(source), withHeredocText(source, state)] : []),
    ...(has('=(') ? [withOneLineArrays(source, state)] : []),
    ...(/\(|function|alias|sal|nal/i.test(source) ? [withPlainNames(source)] : []),
    withPatternHashes(source),
    ...(has('--%') ? [withVerbatim(source)] : []),
    ...(has('$$') ? [withPlainPids(source)] : []),
    withBareCalls(source),
    ...(has('${') ? [withGivenOptions(source)] : []),
    withJoinedLists(source),
    withStringEdits(source, state),
    withFiltered(source, state),
    withCodeValues(source),
  ]) {
    if (other !== source) {
      nested(other)
    }
  }

  for (const line of writtenScripts(source)) {
    nested(line)
  }

  // Read with the names it sets only: before that a step's arguments ($a = $x.Args; & $x.Exe @a) are the shell's.
  if (!state.isNamed) {
    for (const row of withTableRows(source, state)) {
      const filled = withNamesSet(row, state)

      state.isNamed = true
      nested(filled)
      state.isNamed = false
    }
  }

  for (const [, open = '', code = ''] of has('(') ? source.matchAll(GLOB_CODE) : []) {
    const close = { '[': ']', '{': '}' }[open] ?? open

    nested(cookedWord(code.slice(0, Math.max(0, code.lastIndexOf(close)))))
  }

  for (const [, single, double = ''] of has('(') ? source.matchAll(GLOB_CODE_QUOTED) : []) {
    nested((single ?? double).slice(0, -1))
  }

  // A cmd for loop runs its body once per item, the variable filled in anywhere in a word (for %i in (delete-role) do aws iam %i,
  // %~i, %%i in a .bat): the body is read once per item of a plain list, or with a %VAR% the guards cannot read where the items
  // come from a command, a file or a wildcard (for /f, for /r, *).
  if (hasForVariable(source)) {
    // A ( or ) the list holds escaped or quoted does not end it: put out of the way.
    const plain = uncareted(source.replace(/\^[()]/g, '\uFFFD').replace(/"[^"\n]*"/g, quoted => quoted.replace(/[()]/g, '\uFFFD')))

    for (const [, flags = '', variable = '', list = '', body = ''] of [...new Set([uncareted(source), plain])].flatMap(text => [...text.matchAll(
      /\bfor[\s,;=]+((?:\/[a-z]+[\s,;=]+|"[^"]{0,200}"[\s,;=]+){0,3})%%?([^\s%"])[\s,;=]+in[\s,;=]*\(([^)]{0,2000}|[^()]*)\)[\s,;=]*do[\s,;=]+([^\n]*)/gi,
    )])) {
      const items = list.split(/[\s,;=]+/).filter(Boolean)
      const isPlain = !/\/[fr]/i.test(flags) && items.length <= 20 && items.every(item => /^[^*?%!'"`]+$/.test(item))
      // for /f's tokens= and delims= options fill the letters after the named one too (tokens=1,2 with %i sets %j).
      const isMany = /\/f/i.test(flags) && /^[a-z]$/i.test(variable)
      const letters = isMany ? `[${variable}-${variable < 'a' ? 'Z' : 'z'}]` : variable.replace(/[^\w]/g, '\\$&')
      const filled = (value: string) => body.replace(new RegExp(`%%?(~[a-zA-Z]*)?${letters}`, 'g'), () => value)

      for (const value of isPlain ? items : ['%FORVAR%']) {
        nested(filled(value))
      }
    }
  }

  // Start-Process runs its program with the -ArgumentList items joined by spaces (Start-Process pwsh -ArgumentList '-c','prog x'):
  // the program and items, by name or by place, are read as one command line,
  // its text up to a ; & or |, and up to one outside quotes.
  const starts = /Start-Process|saps/i.test(source) ? [/(?:^|[\s;&|({])(?:Start-Process|saps)(\s[^;&|\n]*)/gi, /(?:^|[\s;&|({])(?:Start-Process|saps)(\s(?:'[^'\n]*'|"[^"\n]*"|[^;&|\n])*)/gi] : []

  for (const [, statement = ''] of starts.flatMap(pattern => [...source.matchAll(pattern)])) {
    const tokens = [...statement.matchAll(/'((?:[^']|'')*)'|"([^"]*)"|(,)|([^\s,'"()@]+)/g)].map(([, a, b, comma, bare]) =>
      comma ? ',' : (a?.replaceAll("''", "'") ?? b ?? bare ?? ''),
    ).flatMap(token => {
      // -FilePath:prog and -ArgumentList:x bind a value with a colon.
      const [, name, value] = /^(-\w+):([\s\S]*)$/.exec(token) ?? []

      return name === undefined ? [token] : value === '' ? [name] : [name, value]
    })
    let program = ''
    const args: string[] = []
    let positional = 0

    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i] ?? ''
      const takeList = () => {
        do {
          args.push(tokens[++i] ?? '')
        } while (tokens[i + 1] === ',' && ++i)
      }

      if (/^-(f|fi|fil|file|filep|filepa|filepat|filepath|path|pspath|lp)$/i.test(token)) {
        program = tokens[++i] ?? ''
      } else if (/^-(a|ar|arg|args|argu|argum|argume|argumen|argument|argumentl|argumentli|argumentlis|argumentlist)$/i.test(token)) {
        takeList()
      } else if (/^-(wait|nonewwindow|passthru|usenewenvironment|loaduserprofile|nonew\w*|w|pa|u|lo)$/i.test(token)) {
        // a switch
      } else if (/^-\w+$/.test(token) && i + 1 < tokens.length) {
        i++
      } else if (token !== ',' && positional++ === 0 && program === '') {
        program = token
      } else if (token !== ',') {
        i--
        takeList()
      }
    }

    if (program !== '') {
      nested(`${/[\s'"]/.test(program) ? `"${program.replace(/"/g, '')}"` : program} ${args.join(' ')}`)
    }
  }

  // .NET's Process.Start runs its first argument with the second as its command line ([Diagnostics.Process]::Start('prog', 'verb')),
  // and so does a ProcessStartInfo made from them or given FileName and Arguments.
  const quotedProgram = (program: string) => (/[\s'"]/.test(program) ? `"${program.replace(/"/g, '')}"` : program)

  const startsNet = /Process\]::Start|ProcessStartInfo/i.test(source)

  for (const [, a, b, c, d] of startsNet ? source.matchAll(
    /(?:Process\]::Start|ProcessStartInfo(?:\]::new)?)\s*(?:\(\s*)?(?:-ArgumentList\s+)?(?:'([^']*)'|"([^"]*)")(?:\s*,\s*(?:'([^']*)'|"([^"]*)"))?/gi,
  ) : []) {
    nested(`${quotedProgram(a ?? b ?? '')} ${c ?? d ?? ''}`)
  }

  // The same with a program or arguments that are no plain string. A variable among them is a word the shell fills in; one alone is
  // a file, an address or a ProcessStartInfo.
  const programOf = (part: string) => (/^\$\w+$/.test(part) ? part : quotedProgram(argumentWords(part)))
  // PowerShell 7's $i.ArgumentList.Add('x') adds one argument to a StartInfo.
  const added = (/ArgumentList\./i.test(source) ? [...source.matchAll(/\bArgumentList\.(?:Add|Insert)\s*\(/gi)] : []).map(match => argumentWords(callArguments(source, match.index + match[0].length).at(-1) ?? ''))

  for (const match of startsNet ? source.matchAll(/(?:Process\]::Start|ProcessStartInfo(?:\]::new)?)\s*(?:\(\s*)?(?:-ArgumentList\s+)?(?:@?\(\s*)?/gi) : []) {
    const [program = '', args = ''] = callArguments(source, match.index + match[0].length)

    if (program !== '' && (args !== '' || !program.includes('$'))) {
      nested(`${programOf(program)} ${argumentWords(args)} ${added.join(' ')}`)
    }
  }

  // A StartInfo's FileName and Arguments, in either order (a hashtable too): each program with every argument string. One set to
  // anything but a plain string ($i.Arguments = $a) cannot be read, so the line is refused.
  if (/StartInfo|Diagnostics\.Process|\[Process\]/i.test(source) && /\b(set_)?(FileName|Arguments)\s*[=(]/i.test(source)) {
    const programs: string[] = []
    const args: string[] = []

    for (const [, key = '', a, b] of source.matchAll(/\b(?:set_)?(FileName|Arguments)\s*(?:=|\()\s*(?:(?:'([^']*)'|"([^"$`]*)")(?=\s*(?:[;}\n)]|$)))?/gi)) {
      if (a === undefined && b === undefined) {
        throw new Unreadable(`a process's ${key} is not a plain string`)
      }

      ;(/^filename$/i.test(key) ? programs : args).push(a ?? b ?? '')
    }

    for (const program of programs) {
      nested(`${quotedProgram(program)} ${[...args, ...added].join(' ')}`)
    }
  }

  // A PowerShell object's command and arguments, added one string at a time ([powershell]::Create().AddCommand('prog')...).
  if (/\.addcommand\s*\(/i.test(source)) {
    nested([...source.matchAll(/\.add(?:command|argument|parameter)\s*\(\s*(?:'([^']*)'|"([^"]*)")/gi)].map(([, single, double]) => single ?? double ?? '').join(' '))
    // And with each value read, a parameter's name with its dash, and a second command as one of its own.
    nested(
      [...source.matchAll(/\.add(command|argument|parameters?)\s*\(/gi)]
        .map(match => {
          const words = callArguments(source, match.index + match[0].length).map(argumentWords).join(' ')

          return /command/i.test(match[1] ?? '') ? `; ${words}` : /parameter$/i.test(match[1] ?? '') && !/^[-\0]/.test(words) ? `-${words}` : words
        })
        .join(' '),
    )
  }

  // Shell.Application's ShellExecute(file, arguments, ...) runs the two joined.
  for (const match of /\.shellexecute/i.test(source) ? source.matchAll(/\.shellexecute\s*\(/gi) : []) {
    const [program = '', args = ''] = callArguments(source, match.index + match[0].length)

    if (args !== '') {
      nested(`${programOf(program)} ${argumentWords(args)}`)
    }
  }

  // cmd's for /f ... in ('command') and in (`command`) with usebackq run the command.
  for (const [, single, backtick] of !has('(') ? [] : source.matchAll(/\bfor\s+\/f\b[^(\n]{0,200}\(\s*(?:'([^'\n]*)'|`([^`\n]*)`)/gi)) {
    nested(single ?? backtick ?? '')
  }

  const runsText = runsPrinted(source)
  const runsMade = runsText || RUNS_VARIABLE.test(source)
  const subs = (hasMade ? [...source.matchAll(/\$\(|`/g)] : []).filter(match => runsMade || standsAsProgram(source, match.index))

  // A line that decodes base64 and may run text it makes (bash -c "$(base64 -d <<< ...)", $(... | base64 -d), code with os.system,
  // iex (...FromBase64String('...'))) may run any encoded text it holds, however that gets there.
  // shortcut: text put together from pieces under 8 characters, or encoded another way, is not read; follow the variables if that is seen.
  if ((DECODING.test(source.replace(/['"\\`^]/g, '')) || WRITTEN_OUT.test(source)) && (subs.length > 0 || runsMade || RUNS_CODE.test(source) || state.written === undefined || state.written.length > 0)) {
    spend(state, 8 * source.length)

    const code = RUNS_CODE.test(source) ? CODE_NAME.exec(source)?.[1] : undefined

    for (const text of decodings(source, state)) {
      nested(text)

      if (code !== undefined) {
        nested(`${code} ${/^python/.test(code) ? '-c' : code === 'php' ? '-r' : '-e'} ${shellWord(text)}`)
      }
    }
  }

  // A '...' that holds a quote of its own (bash's '\'' or '"'"', PowerShell's '') and a $( ): below, that quote would end the string, so
  // it is read as the shell hands it on (eval 'eval "$(true; echo '\''prog verb'\'')"').
  if (runsMade) {
    for (const [chain] of source.matchAll(/'[^']*'(?:'[^']*'|\\'|"'")+/g)) {
      if (/\$\(|`/.test(chain)) {
        spend(state, 2 * chain.length)
        nested(cookedWord(chain))

        if (/''/.test(chain)) {
          nested(chain.slice(1, -1).replaceAll("''", "'"))
        }
      }
    }
  }

  // What a $( ) or ` ` prints runs as if piped to a shell where the line runs text (eval "$(true; echo 'prog verb')", bash -c "set -e;
  // $(echo 'prog verb' | cat)") or it stands as the program. withEchoed reads one that is an echo alone.
  for (const match of subs) {
    const from = match.index + match[0].length
    const end = match[0] === '`' ? tickEnd(source, match.index, state) : substitutionEnd(source, match.index, state, 0)
    const body = source.slice(from, Math.max(from, end - 1))

    spend(state, body.length)

    // One plain word decoded and nothing else is read above.
    if (PRINTS_TEXT.test(body.replace(/['"\\`^]/g, '')) && !isHeredocOnly(body) && !/^[ \t]*echo[ \t]+[\w+/]+=*[ \t]*\|[ \t]*base64[ \t]+(?:-d|--decode)[ \t]*$/.test(body) &&!((runsText || isProgramPlace(source, match.index)) && isEchoOnly(body))) {
      nested(`{ ${body}\n} | ${PRINTED_TO}`)

      // What its echoes and printfs print is one text (printf 'prog '; echo verb), and tr or an unquoted $( ) puts its lines on one.
      // shortcut: the first 64 of them; raise it if a longer one is seen.
      const pieces = [...body.matchAll(/(?<![\w.-])(?:echo|printf)[ \t]/g)].slice(0, 64).map(({ index }) => printed(writtenWords(body, index).words.map(cookedWord)) ?? '')

      spend(state, 2 * pieces.join('').length)

      for (const text of new Set([pieces.join(''), pieces.join(' ')])) {
        nested(text.trim().replace(/\s+/g, ' '))
      }
    }
  }

  // A second reading with the names the line itself sets put in where they are used.
  const named = state.isNamed ? source : withNamesSet(source, state)
  const calls = state.isNamed ? [] : [...new Set(placedCalls(source, state))]

  // Each call of a function with its arguments where the body has them, those names put in there too.
  for (const one of [named, ...(!state.isNamed && EDITS.test(source) ? [withNamesSet(source, state, undefined, true)] : []), ...(calls.length === 0 ? [] : withNamesSet(source, state, calls.join(`\n${CALL}\n`)).split(CALL))]) {
    if (one !== source) {
      state.isNamed = true
      nested(one)
      state.isNamed = false
    }
  }

  const shells: Shell[] = ['bash']

  // PowerShell's reading differs only where one of these is written; cmd's is taken where a ^, cmd itself or a %VAR% or !VAR!
  // is. A splat or here-string (@a, @'), a Unicode quote or dash, a NEL and a lone CR are PowerShell's too.
  // So is a doubled quote, PowerShell's escape for one inside a string (bash -c '$''prog'' verb' hands bash $'prog' verb).
  if (/[`\\({‘-„\u0085\u2013-\u2015]|<#|@[\w'"]|''|""|\r(?!\n)/.test(source) || withSplitStrings(source) !== source) {
    shells.push('powershell')
  }

  const isBatch = state.written?.some(name => /\.(bat|cmd)$/i.test(name)) === true

  if (isCmd || isBatch || /\^|\bcmd\b|\.bat\b|%\w+:[^%\s]*%|%\w+%|!\w+!/i.test(source) || hasForVariable(source)) {
    shells.push('cmd')
  }

  // Taken where the exact reading can differ from the first (State.isExact).
  const subAt = source.indexOf('$(')
  const joined = source.replace(/\\\r?\n/g, '')
  const isExactBash =
    /\$\\\n|\\\n[ \t]*#/.test(source) ||
    /\)#|\\\r\n/.test(source) ||
    // A # in arithmetic, a subscript, a regular expression or a pattern, a comment to the first reading.
    (/[\s;|&()]#/.test(joined) && (state.hasExtglob || /\(\(|[\w$]\[/.test(joined) || (joined.includes('[') && /=\(|=~|[?*+@!]\(/.test(joined)))) ||
    // A quoted or escaped ( or ) in a $( ), whose end the first reading takes by count.
    (subAt >= 0 && /['"][^'"]*[()]|\\[()]/.test(source.slice(subAt))) ||
    (source.includes('`') && /[#'"\\]/.test(source)) || (source.includes('$(') && /#|<\\?\n?</.test(source)) || (/<\\?\n?</.test(source) && /[\\\r]|[^\S \t\n]/.test(source))
  // cmd's own reading takes ' for a plain character; the other one reads what the program it starts makes of it (cmd /c "b^ash -c '...'").
  const readings: [Shell, boolean, boolean][] = [
    ...shells.flatMap((shell): [Shell, boolean, boolean][] => (shell === 'bash' && source.includes("$'") ? [[shell, true, false], [shell, false, false]] : shell === 'cmd' && (isCmd || isBatch) ? [[shell, false, true], [shell, false, false]] : [[shell, false, false]])),
    ...(isExactBash ? [['bash', /\$(?:\\\n)*'/.test(source), true] as [Shell, boolean, boolean]] : []),
    ...(/`[nrtabefv0]|[^\s;|&(){}$]#|` #/.test(source) || (subAt >= 0 && /['"]/.test(source.slice(subAt)) && source.includes('"')) ? [['powershell', false, true] as [Shell, boolean, boolean]] : []),
  ]

  // Whether the line runs code held in a variable (eval "$c", iex $c, $c, sudo $c): then every string it holds is read as a command
  // line too (evaluated), as the variable may hold any of them however it was set (printf -v c '...', read c <<< '...').
  let evaluates = false
  // bash runs a variable's value as code in arithmetic (a[$(...)] as an index), [[ -eq ]], let, declare -i, ${!x}, ${x@P} and
  // PS4/PROMPT_COMMAND; WScript.Shell, Shell.Application and Win32_Process run a string they are given.
  const isRunAsCode = hasArithmetic(source) || EVAL_TEXT.test(source) || (source.includes('[[') && /\s-(eq|ne|lt|le|gt|ge)\s/.test(source))
  const strings = new Set<string>()
  const splits = splitsOf(source)

  state.isFilled ||= FILLS.test(source)

  for (const [shell, isAnsi, isExact] of readings) {
    state.isAnsi = isAnsi
    state.isExact = isExact
    spend(state, source.length + 1)

    // PowerShell takes the Unicode quotes U+2018-201B as ' and U+201C-201E as ", the dashes U+2013-2015 as -, and a lone CR as a
    // line end.
    const numbered = state.numbers !== undefined && source.includes('sed') ? withNumbers(source, state.numbers, nested) : source
    const text =
      shell === 'powershell'
        ? numbered.replace(/[‘-‛]/g, "'").replace(/[“-„]/g, '"').replace(/[\u2013-\u2015]/g, '-').replace(/\r(?!\n)/g, '\n')
        : isExact && shell === 'bash'
          ? withoutContinuations(numbered, state)
          : numbered
    // In its exact reading PowerShell's block comments go with the others, as that one knows where a string or a comment ends.
    const visible = cut(shell === 'powershell' && !isExact ? withoutBlocks(text) : text, shell, state, nested)
    let isQuoted = false
    const substituted = substitute(
      visible,
      shell === 'bash',
      body => {
        isQuoted ||= /['"]/.test(body)
        nested(body)
      },
      state,
    )
    // substitute does not read quotes, so where a body holds one, what it took for a substitution may be none or end elsewhere
    // ($(echo ')'; prog; echo ')'), echo '$('; prog; echo ')'): the text is read with them left in place too, so no command is hidden.
    const texts = [substituted, ...(isQuoted ? [visible.replaceAll('$(', ' (')] : [])]
    const written = texts.flatMap(one => [
      ...lex(one, shell, state),
      // Where bash may take the ( for text, in a string or ` ` that ends elsewhere there or escaped: its reading splits at every other one.
      // So is a Unicode dash or quote, which is itself in bash's. The quote may stand in a comment, gone from `one`.
      ...(shell === 'powershell' && one.includes('(') && /["'`\\\u0085\u2013-\u2015\u2018-\u201E]/.test(source) ? lex(one, shell, state, true) : []),
      ...(shell === 'powershell' && /\([^()]*\([^()]*\)/.test(one) ? lex(one, shell, state, 'stacked') : []),
      ...variants(one, shell, state).flatMap(other => {
        spend(state, other.length)

        return lex(other, shell, state)
      }),
    ])
    // The line once more with each launch gone (bundle exec prog), a launch in a launch too.
    let launches = written

    for (let turn = 0, isMore = true; isMore && turn < 4; turn++) {
      isMore = false
      launches = launches.map(command => {
        const inner = launched(command)

        isMore ||= inner !== undefined

        return inner ?? command
      })
    }

    const commands = launches.some((command, i) => command !== written[i]) ? [...written, ...launches] : written

    // What the loop below costs for even a command of one word: 60,000 of them on one line took seconds.
    spend(state, 400 * commands.length)

    let feeds = false
    let readsFd = false
    // Whether a command after this one reads its input as a script: a group, subshell or compound piped into reads its input there.
    let readerAfter = false
    // A coproc that runs a shell reads what any command writes to it (coproc bash; echo "prog ..." >&"${COPROC[1]}").
    const coprocReads = /\bcoproc\b/.test(source) && SHELL.test(source)

    // A group or subshell piped or written to a shell ({ echo "prog ..."; } 2>&1 | bash, ( ... ) > >(sh)): the pipe stands on the
    // command after its closing } or ), so every command back to the group's opening is fed too, groups inside it counted.
    let isGroupFed = false
    let groupDepth = 0

    // Whether a command closes a group, subshell or compound that has a shell, source or eval in it, which then reads the input the
    // whole is given ({ bash; } <<< "prog ...", if x; then sh; fi <<EOF, while read x; do eval "$x"; done < <(...)).
    const groupReads = (at: number): boolean => {
      const closes = (k: number) => commands[k]?.isClosing === true || /^(done|fi|esac)$/.test(commands[k]?.words[0] ?? '')
      // A shell with a script of its own (bash "$f") does not read its input as one.
      const reads = (words: readonly string[]) => {
        const shellAt = words.findIndex(word => READER.test(word))
        const script = words.slice(shellAt + 1).find((word, i, all) => !/^[-+]./.test(word) && !/^\d*[<>]/.test(word) && !/^([-+][oO]|\d*[<>]+)$/.test(all[i - 1] ?? ''))
        const isPlain = shellAt < 0 || script === undefined || words.includes('-s') || STDIN_FILE.test(script)

        return words.includes('eval') || (isPlain && (opensShell(words) || (shellAt > 0 && words.slice(0, shellAt).some(word => WRAPPER_NAME.test(word))))) || (sources(words) && words.some(word => STDIN_FILE.test(word)))
      }


      for (let k = at, open = 0; closes(at) && k >= 0; k--) {
        const { raw = [], words = [], isGroup = false } = commands[k] ?? {}

        // Paid for by what its patterns cost, not by its words alone.
        spend(state, 64 * (words.length + 1))
        open += closes(k) ? 1 : 0

        if (k < at && (reads(words) || /^["']?\$\{?(SHELL|BASH)\b/.test(raw[0] ?? ''))) {
          return true
        }

        open -= (isGroup ? 1 : 0) + (/^(if|while|until|for|case|select)$/.test(words.find((_, i) => !/^(then|do|else|!|time)$/.test(words[i] ?? '')) ?? '') ? 1 : 0)

        if (open <= 0) {
          break
        }
      }

      return false
    }

    // What the line writes that takes arguments, worked out at the first script it runs with any.
    let scripts: string[] | undefined

    // A process substitution a shell or source reads as its script (source <(echo "prog ..."), bash <(printf ...), bash < <(...)):
    // what the commands inside it print is a command line, as if piped to it.
    const procFed = new Set<number>()

    // The command ends at the ( after its bare <; a group inside marks the (empty) command before its own (, and the command after
    // a ) is closing.
    for (let i = 0; i + 1 < commands.length; i++) {
      const { raw = [], words = [] } = commands[i] ?? {}

      if (!BARE_IN.test(raw.at(-1) ?? '') || !(sources(words) || opensShell(words) || groupReads(i) || MAKE_FILE.test(words.join(' ')))) {
        continue
      }

      for (let k = i + 1, open = 1; k < commands.length; k++) {
        open -= commands[k]?.isClosing === true ? 1 : 0

        if (open <= 0) {
          break
        }

        procFed.add(k)
        open += commands[k]?.isGroup === true ? 1 : 0
      }
    }

    for (let i = commands.length - 1; i >= 0; i--) {
      const { raw = [], words = [], dynamic = [], targets = [], isPiped = false, isCalled = false } = commands[i] ?? {}
      const next = commands[i + 1]?.words ?? []
      // A { ends a command: what is piped to coproc JOB { source /dev/stdin; } or time { bash; } reaches the one after it.
      const body = next.length > 0 && leads(next) ? (commands[i + 2]?.words ?? []) : []
      // A bare > before a ( is a process substitution written into (echo "prog ..." > >(bash)): a pipe of its own.
      const isWritten = isPiped || BARE_OUT.test(raw.at(-1) ?? '')
      const opensGroup = commands[i + 1]?.isGroup === true || COMPOUND.test(next[0] ?? '')
      // A shell the shell names (| $SHELL, | "$BASH", | $(which bash)).
      const isNamedNext = shell === 'bash' && (NAMED_BY_SHELL.test(commands[i + 1]?.raw[0] ?? '') || commands[i + 1]?.dynamic[0] === 0)

      // Piped to a shell, straight or through other commands (echo "prog ..." | tee log | bash), or anywhere inside a group or
      // compound piped into (| { true; bash; }, | if :; then bash; fi): every command up to the line's end is taken as inside it.
      feeds =
        (isWritten &&
          ([next, body].some(list => list.some(word => READER.test(word)) || sources(list) || opensShell(list) || runsInput(list) || MAKE_STDIN.test(list.join(' '))) ||
            isNamedNext ||
            ((feeds || state.pipesRead || next.some(word => isWrittenName(word, state.written ?? []))) && next.length > 0) ||
            (opensGroup && readerAfter))) ||
        (coprocReads && raw.some((word, k) => /^\d*>&?.*\$/.test(word) || (/^\d*>&?$/.test(word) && (raw[k + 1] ?? '').includes('$'))))
      readerAfter ||= words.some(word => READER.test(word)) || sources(words)
      feeds ||= isGroupFed || procFed.has(i)

      if ((commands[i]?.isClosing === true || COMPOUND_END.test(words[0] ?? '')) && (isGroupFed || (feeds && isWritten))) {
        isGroupFed = true
        groupDepth++
      }

      if (isGroupFed && (commands[i]?.isGroup === true || /^(if|while|until|for|case|select)$/.test(words[0] ?? '')) && --groupDepth <= 0) {
        isGroupFed = false
      }

      let from = 0

      // A bare redirection takes the next word as its target, unless a substitution is (cat < $(x) .env, cat<$(x) .env): that
      // one is no word here, and the word after it is the program's.
      const isBare = (at: number) => BARE_REDIRECT.test(raw[at] ?? '') && !targets.includes(at)

      // cmd's @ (no echo) and its blanks (, ; =) may stand apart from the program or be glued to it (below).
      while (from < raw.length && (isLead(raw, from) || (shell === 'cmd' && /^@?(if|else)$/i.test(raw[from] ?? '')) || (shell === 'cmd' && /^[@,;=]+$/.test(raw[from] ?? '')))) {
        from = shell === 'cmd' && /^@?if$/i.test(raw[from] ?? '') ? afterCmdIf(words, dynamic, from) : from + (isBare(from) ? 2 : 1)
      }

      // Redirections (2>&1, >file, > file) are not arguments of the program.
      const isKept = (at: number) => !REDIRECTS.test(raw[at] ?? '') && !(at > from && isBare(at - 1))
      const kept = words.slice(from).filter((_, at) => isKept(from + at))
      const assigned = kept[0]?.includes('=') ? ASSIGNED.exec(kept[0]) : null

      if (shell === 'cmd' && /^[@,;=]/.test(kept[0] ?? '')) {
        kept[0] = (kept[0] ?? '').replace(/^[@,;=]+/, '')
      }

      if (assigned !== null) {
        kept[0] = assigned[1] ?? ''
      }

      // GNU sed's e command runs a command line, its input's line where none is given (echo "prog ..." | sed e), and s///e runs
      // what the substitution makes: what runs is not on the line, so a sed with either is refused.
      // Each word named sed may be the program (env -u sed /usr/bin/sed e): the words up to the next sed word are read as its
      // arguments, so each word is read once.
      // What a program that reads its code on stdin gets there: a heredoc, a here-string, or what is echoed or fed to the pipe into it.
      const before = commands[i - 1]
      const stdin = () => {
        const texts = [...stdinOf(commands[i]), ...(before?.isPiped ? [printed(before.words) ?? '', ...stdinOf(before)] : [])].filter(Boolean)

        // Read as a script character by character, once for each sed on the line.
        spend(state, 32 * texts.join('').length)

        return texts
      }


      for (let at = kept.length - 1, end = kept.length; at >= 0; at--) {
        if (SED.test(kept[at] ?? '')) {
          const script = sedScript(kept.slice(at + 1, end), stdin)

          if (state.isWrittenOut && dynamic.length === 0 && script === kept[at + 1] && NO_SCRIPT.test(script)) {
            end = at
            continue
          }

          // cmd leaves a ' in place, and sed takes no script that starts with one.
          if (isSedExec(script, isPiece || (shell === 'cmd' && script.startsWith("'")))) {
            throw new Unreadable(SED_REASON)
          }

          end = at
        }
      }

      // npx, npm exec, pnpm and yarn run a --call value as a command line (npx --call='prog ...', npm exec --call 'prog'), and
      // npm's, pnpm's and yarn's -c value too (npm exec -c 'prog ...').
      const isRunner = RUNNER.test(kept[0] ?? '')
      // In shell mode (pnpm -c or --shell-mode anywhere, yarn exec) the words after exec are a command line.
      const run = isRunner ? kept.findIndex((word, i) => i > 0 && RUNNER_VERB.test(word)) : -1

      if (isRunner && run !== -1 && (/yarn/i.test(kept[0] ?? '') || kept.some(word => /^(-c|--shell-mode)$/.test(word)))) {
        nested(kept.slice(run + 1).filter(word => !/^(-c|--shell-mode)$/.test(word)).join(' '))
      }

      for (let at = 0; at < kept.length; at++) {
        const word = kept[at] ?? ''

        if (CALL_OPTION.test(word)) {
          nested(word === '--call' ? (kept[at + 1] ?? '') : word.slice(7))
        } else if (isRunner && word === '-c') {
          nested(kept[at + 1] ?? '')
        }
      }

      const optionAt = RUNS_OPTION.test(kept[0] ?? '') ? 0 : WRAPPER_NAME.test(kept[0] ?? '') ? kept.findIndex(word => RUNS_OPTION.test(word)) : -1

      if (optionAt >= 0) {
        for (const line of optionLines(kept[optionAt] ?? '', kept.slice(optionAt + 1))) {
          nested(line)
        }
      }

      // bash expands a glob in the program word to a path (/usr/bin/terr* destroy, /bin/b?sh <<EOF), first, right after a wrapper or
      // after its options (timeout 60 /bin/terr*): which program runs is not known, so the line is refused. find takes paths, not a program, there, and uvx and pipx a
      // package with its extras (uvx fastapi[standard]). In a string read
      // as a command line (sh -c '...', python -c "...['aws']", what ls *.tf prints to xargs) only a path glob counts.
      // shortcut: sh -c 'terr* destroy' passes; bash runs it only where a file named terraform sits in the folder.
      const wild = shell !== 'bash' || !raw.some(isGlob) ? undefined : [raw[from], WRAPPER_NAME.test(kept[0] ?? '') && !TAKES_NAMES.test(kept[0] ?? '') ? raw[from + 1] : undefined, raw.slice(from).filter((_, at) => isKept(from + at))[programAt(kept)], ...(FIND.test(kept[0] ?? '') ? raw.filter((_, at) => /^-(exec|ok)(dir)?$/.test(raw[at - 1] ?? '')) : [])].find(word => isGlob(word) && (depth === 0 || /[\\/]/.test(word ?? '')) && (commands[i]?.isInParens === true || ZSH_NUMBER.test(source) || !namesNone(word ?? '')))

      // (cat a.json | ConvertFrom-Json).items[0].name is PowerShell's: bash takes no word glued to a ), but after a case pattern.
      if (wild !== undefined && !isMember(source, wild, state)) {
        // print(rows[0]) in inline code: bash's ( ends the call's name, so its indexed argument stands as a program.
        throw new Unreadable(`a wildcard in the program word cannot be read${/^\w[\w.]*\[/.test(wild) ? ' (for an index in Python or JavaScript code, give the value a name first: x = rows[0], then print(x))' : ''}`)
      }

      // xargs or parallel among a wrapper's words, itself or in a script it runs: what it runs gets words from the input.
      // Quotes and backslashes go first, as the script's own shell drops them (sh -c 'x""args "$@"').
      // shortcut: any word counts, so a harmless one (find -name xargs) marks the call too; narrow it if that bites.
      const isFed = WRAPPER_NAME.test(kept[0] ?? '') && kept.some(word => FEEDER.test(word.replace(/\$?["']|\\/g, '')))
      const fedBy = isFed ? replacedBy(kept).replaced : []

      // What is echoed to xargs is written on the line: its call with those words (echo "--hard" | xargs git reset).
      const feederAt = isFed ? kept.findIndex(word => FEEDER_NAME.test(word)) : -1
      // A NUL printf writes there splits words, as xargs -0 reads it (printf 'prog\0verb' | xargs -0 env).
      const given = feederAt >= 0 && before?.isPiped === true && !kept.some(word => word.includes('\0')) ? printed(before.words.map(word => word.replace(/\\(?:0{1,3}|x00?)(?![0-7])/g, '\n'))) : undefined

      if (given !== undefined && given.trim() !== '' && !given.includes('\0')) {
        const { found: slots, program } = replacements(kept)
        const run = kept.slice(program)

        spend(state, (run.length + 1) * given.length)

        // Only where they give an option: any other word is read as the shell's already, and a second call beside it (two curls) is none.
        if (/(?:^|\s)-/.test(given) || run.some(word => word.startsWith('-') && slots.some(slot => word.includes(slot)))) nested((slots.length > 0 ? run.map(word => slots.reduce((all, slot) => all.replaceAll(slot, () => given.trim()), word)) : [...run, ...given.trim().split(/\s+/)]).map(shellWord).join(' '))
      }

      // source or . reads a here-string as its script too (source /dev/stdin <<< "..."), so its words are read as a wrapper's are;
      // so does any call with one in a command that defines a reader (f() { source /dev/stdin; }; f <<< "...").
      // So does PowerShell code made from a string ([scriptblock]::Create('...')).
      // make -f - takes a here-string as its makefile too, whose recipes run (make -f /dev/stdin <<< $'x:\n\tprog ...').
      const readsAll =
        sources(words) ||
        (raw.some(word => HERE_STRING.test(word)) && (state.isReader || MAKE_STDIN.test(raw.join(' ')))) ||
        words.some(word => EVALUATES.test(word))

      if (runsAnother(kept) || readsAll) {
        let isSplit = false

        // A quoted argument of a wrapper is a command line of its own, an option's attached one (su --command="...") and a
        // here-string (bash <<< "...") too.
        // Every word for source: its here-string may stand before it (<<< "..." source /dev/stdin).
        // A word with no blank is a command line too where a shell parses it again whole: a shell's -c script, eval's and trap's
        // words ({prog,verb}, prog${IFS}verb, prog$IFS''verb), when it holds something that parse changes.
        const evalAt = words.findIndex((word, k) => k >= from && /^(.*[\\/])?(eval|trap)$/.test(word))
        const readerAt = words.findIndex((word, k) => k >= from && (READER.test(word) || STDIN_SHELL.test(word)))
        const scriptIn = readerAt < 0 ? -1 : scriptPlace(words, readerAt)
        // ssh, watch and the like hand on a line with no option before it. A lone $X is this line's own.
        const lineAt = words.findIndex((word, k) => k >= from && JOINER.test(word))
        const reparses = (j: number) =>
          (/[{$`'"\\;&|<>()]/.test(words[j] ?? '') &&
            ((evalAt >= 0 && j > evalAt) || j === scriptIn || (readerAt >= 0 && readerAt < j - 1 && /^-[a-zA-Z]*c[a-zA-Z]*$/.test(words[j - 1] ?? '')))) ||
          (lineAt >= 0 && j > lineAt && /(?<!\$)\{[^{}]*,|\$\{?IFS|[;&|<>`]/.test(words[j] ?? ''))

        const cmdAt = words.findIndex((word, k) => k >= from && /^(.*[\\/])?cmd(\.exe)?$/i.test(word))

        for (let j = readsAll ? 0 : from + 1; j < words.length; j++) {
          const isOfCmd = cmdAt >= 0 && j > cmdAt
          // env -S 'A=1 prog' verb: the words after the split string go on its command line. The string may be glued to the
          // option (-Sprog, --split-string='-i prog', or a shorter --s...), open with env's own options, take \_ and \t for a
          // blank and end at \c or a # word; so it is read as env's line. The first one only: the rest are in the line it makes,
          // each word quoted again.
          const split = isSplit
            ? undefined
            : (/^(?:-[A-Za-z]*S|--s[\w-]*=)([\s\S]+)$/.exec(words[j] ?? '')?.[1] ?? (/^(-[A-Za-z]*S|--s[\w-]*)$/.test(words[j - 1] ?? '') ? words[j] : undefined))

          if (split !== undefined) {
            isSplit = true
            nested(`env ${split.replace(/\\c[\s\S]*$/, '').replace(/(^|\s)#[\s\S]*$/, '').replace(/\\[_tnrfv]/g, ' ')} ${words.slice(j + 1).map(one => (/^[\w./:=@%+,-]+$/.test(one) ? one : `'${one.replaceAll("'", "'\\''")}'`)).join(' ')}`, isFed, fedBy)
          }

          // env -S takes \_ as a blank.
          for (const word of new Set([words[j] ?? '', (words[j] ?? '').replaceAll('\\_', ' ')])) {
            if (!/\s/.test(word) && !reparses(j)) {
              continue
            }

            // socat's EXEC: and SYSTEM: addresses run their command line, and so may a Name= value (ssh -o 'ProxyCommand=...').
            const script = word.replace(/^(--?[\w-]+=|\d*<<<|(?:exec|system):)/i, '')

            state.isCmd = isOfCmd
            nested(script, isFed, fedBy)
            state.isCmd = false

            if (/^[\w.-]+=/.test(script)) {
              nested(script.replace(/^[\w.-]+=/, ''), isFed, fedBy)
            }

            // A short option's attached script (env -vS'...', su -c'...', script -qefc'...'): what follows the letters where a quote
            // starts it as written, and otherwise what follows each of the first 4 letters and of the first 4 S or c letters.
            const letters = /^-[A-Za-z]+/.exec(word)?.[0].length ?? 0
            const quoted = /^-[A-Za-z]+(?=['"$])/.exec(raw[j] ?? '')?.[0].length ?? 0
            let scripts = 0

            for (let at = 2; at <= letters; at++) {
              const isScript = /[Sc]/.test(word[at - 1] ?? '') && ++scripts <= 4

              if (at <= 4 || isScript || at === quoted) {
                nested(word.slice(at), isFed, fedBy)
              }
            }
          }
        }

        // A wrapper that joins its words into one command line runs them joined: a program and its verb quoted apart from a flag
        // (eval 'prog verb' -flag), and a quoted ; & | or # (ssh h prog ';' echo --dry-run) reach its shell as written. cmd's
        // switch may be glued to the program, after other switches too (cmd /cprog, cmd /d/cprog).
        const joinAt = kept.findIndex(word => JOINER.test(word))

        if (joinAt >= 0) {
          const isCmd = /^(.*[\\/])?cmd(\.exe)?$/i.test(kept[joinAt] ?? '')
          const joined = kept.slice(joinAt).map(word => (isCmd ? word.replace(/^((?:\/[a-z](?::\w+)?)*)\/([ckr])(?=\S)/i, '$1/$2 ') : word))

          if (
            joined.some(
              (word, k) =>
                k > 0 && ((k < joined.length - 1 && /[\s;|&#]/.test(word)) || /^(#.*|;|&&?|\|\|?)$/.test(word) || word !== kept[joinAt + k]),
            )
          ) {
            nested(joined.join(' '), isFed, fedBy)
          }
        }

        // sh -c SCRIPT NAME ARGS: the script's $0, $1 ... and "$@" are the words after it.
        const shAt = kept.findIndex(word => POSIX_SHELL.test(word))
        const scriptAt = shAt < 0 ? -1 : scriptPlace(kept, shAt)
        const script = kept[scriptAt] ?? ''
        const params = kept.slice(scriptAt + 1)

        if (scriptAt > 0 && params.length > 0) {
          // Paid for before it is built: each $ may stand for every word after the script.
          spend(state, (script.split('$').length - 1) * params.join(' ').length)

          const filled = script.replace(/"\$\{?[@*]\}?"|\$\{([@*]|\d+)\}|\$([@*\d])/g, (_, braced?: string, bare?: string) => {
            const name = braced ?? bare ?? '@'

            return /[@*]/.test(name) ? params.slice(1).join(' ') : (params[Number(name)] ?? '')
          })

          if (filled !== script) {
            nested(filled, isFed, fedBy)
          }
        }

        // A PowerShell it runs with -EncodedCommand runs the decoded script (pwsh -enc ..., Start-Process pwsh -ArgumentList '-enc','...').
        const shellAt = kept.findIndex(word => POWERSHELL.test(word))
        const tokens = shellAt < 0 ? [] : kept.slice(shellAt + 1).flatMap(word => word.split(/[\s,]+/)).filter(Boolean)

        tokens.forEach((word, i) => {
          const flag = encodedFlag(word)

          if (flag !== undefined) {
            const value = flag.value ?? tokens[i + 1] ?? ''
            const after = flag.value === undefined ? i + 2 : i + 1
            let end = after

            while (end < tokens.length && /^[A-Za-z0-9+/=]+$/.test(tokens[end] ?? '')) {
              end++
            }

            nested(encodedScript(value, state), isFed, fedBy)

            // PowerShell drops whitespace inside a base64 value (-enc "dABl AHIA..."), which the split above cut apart.
            if (end > after) {
              nested(encodedScript([value, ...tokens.slice(after, end)].join(''), state), isFed, fedBy)
            }
          }
        })
      }

      // In a line that defines a reader or runs a file it writes, what echo, printf or a writer writes is a script too.
      // Where the words dropped so far would be levels past the deepest, the rest are dropped to the last one, whatever they are: such a
      // line was refused before, so any call in it must still be found (w0 ... w7 echo a.sh w0 ... w7 prog verb).
      if (feeds || (kept.length > 1 && state.dropped > 0 && depth + state.dropped >= DEEPEST) || (state.isReader && (WRITER.test(kept[0] ?? '') || raw.some(word => /^\d*>>?\|?(?!&(?:\d+-?|-)$)/.test(word) || WRITER.test(word))))) {
        // Its heredoc bodies and here-strings too (cat <<'EOF' | sudo -s).
        for (const word of [...kept.filter(one => /\s/.test(one)), ...stdinOf(commands[i]).filter(one => feeds || !state.apart.has(one))]) {
          nested(word)
        }

        // One word shorter each time, and so no nesting: a script of ten words written to a file (tee, Set-Content) is no deep line.
        const rest = kept.slice(1).join(' ')

        state.dropped++
        spend(state, 16 * rest.length)
        nested(rest, false, [], depth > 0 && state.dropped <= MOST_DROPPED ? depth : depth + 1)
        state.dropped--

        // The text after the file's name or its option, where a variable put it there (Set-Content x.ps1 $body; ./x.ps1).
        for (const at of [kept.findIndex((word, i) => i > 0 && isWrittenName(word, state.written ?? [])), kept.findIndex(word => WRITTEN_VALUE.test(word))]) {
          if (at > 0) {
            nested(kept.slice(at + 1).join(' '))
          }
        }

        // PowerShell's arguments in a call, each on its own ([IO.File]::WriteAllTextAsync('x.ps1','prog ...')).
        if (kept.some(word => word.includes(','))) {
          for (const [at, part] of kept.join(' ').split(',').entries()) {
            // sed -n 1,5p f: the whole was judged above. Not a piece that may hold a second command.
            state.isPiece = at === 0 && SED.test(kept[0] ?? '') && !/[;&|()<>`$\n]/.test(part)
            nested(part)
            state.isPiece = false
          }
        }

        const text = printed(kept)

        if (text !== undefined) {
          nested(text)
        }

        // What code may print (awk '{ print "prog verb" }', python -c "print('prog verb')", jq's input), what sed's s puts in, and what base64
        // decodes: each string of it, read as a line of its own.
        const isCoder = PRINTS_CODE.test(kept[0] ?? '')

        for (const word of kept.slice(1).filter(one => /\s/.test(one) && (isCoder || /^\s*[[{]/.test(one)))) {
          const [, delimiter = '"'] = /(?:^|[\s;}\d$])s([^\w\s\\])/.exec(word) ?? []

          spend(state, 16 * word.length)

          for (const one of [...[...word.matchAll(/'((?:[^'\\]|\\[\s\S])*)'|"((?:[^"\\]|\\[\s\S])*)"/g)].map(([, a, b]) => decode(a ?? b ?? '')), ...(SED.test(kept[0] ?? '') ? word.split(delimiter) : [])]) {
            if (/\S\s+\S/.test(one)) {
              nested(one)
            }
          }
        }

        if (DECODES.test(kept.join(' '))) {
          for (const one of stdin()) {
            nested(decodedText(one))
          }
        }

        // xargs puts the lines it reads on one.
        if (runsInput(next)) {
          for (const one of [text ?? '', ...stdinOf(commands[i])]) {
            nested(one.trim().replace(/\s+/g, ' '))
          }
        }
      }

      // A script the line writes, run with arguments (./x.sh prog verb, bash x.sh --force): its text with them where it has "$@", as a
      // function's call is read. A lone * there is case's last pattern (*) echo "unknown $1").
      const writtenAt = state.written === undefined || state.written.length === 0 || /^\*\)?$/.test(kept[0] ?? '') || !(isWrittenName(kept[0] ?? '', state.written) || WRAPPER_NAME.test(kept[0] ?? '')) ? -1 : kept.findIndex(word => isWrittenName(word, state.written ?? []))

      if (writtenAt >= 0 && writtenAt + 1 < kept.length && !isCasePattern(kept[0] ?? '', source, state)) {
        const given = raw.slice(from).filter((_, at) => isKept(from + at)).slice(writtenAt + 1).join(' ')

        scripts ??= [...new Set([...state.bodies.filter(one => !state.apart.has(one)), ...commands.flatMap(one => (one.isPiped || one.raw.some(word => /^\d*>/.test(word)) ? (printed(one.words) ?? []) : []))])].filter(text => FORWARDED.test(text))

        // The same arguments again read the same; others are paid for by what putting them in costs.
        for (const text of scripts) {
          const run = `${state.isNamed}${state.isEvaluated}${given}\0${text}`

          if (state.ran.has(run)) {
            continue
          }

          state.ran.add(run)
          spend(state, 96 * (text.length + given.length))

          for (const placed of placedCalls(`ccgscript() {\n${text}\n}\nccgscript ${given}`, state)) {
            nested(placed)
          }
        }
      }

      // Kept as written: DYNAMIC where each unread word stood (one in the program's own place is not an argument), NULs left in.
      const marks = dynamic.length > 0 ? new Set(dynamic) : NO_PIECES
      const placed: string[] = []
      // The word each placed one is, or for a DYNAMIC the word after it.
      const placedAt: number[] = []

      for (let at = from, taken = 0; at <= words.length; at++) {
        if (at > from && marks.has(at)) {
          placed.push(DYNAMIC)
          placedAt.push(at)
        }

        if (at < words.length && isKept(at)) {
          placed.push(kept[taken++] ?? '')
          placedAt.push(at)
        }
      }

      // An interpreter, first or after a wrapper, gets the code it reads on stdin as words at its end: each heredoc body and
      // here-string, and the arguments of the command piped into it with that command's own (cat <<EOF | ruby). Only when it
      // reads its code there: a `-`, or no word but flags (node task.mjs <<EOF reads data).
      const readerAt = CODE_FED.test(kept[0] ?? '') ? 0 : WRAPPER_NAME.test(kept[0] ?? '') ? kept.findIndex(word => CODE_FED.test(word)) : -1
      const readerArgs = readerAt < 0 ? [] : kept.slice(readerAt + 1)

      // /dev/stdin and fd 0 name stdin as the script (python /dev/stdin <<EOF).
      // An interpreter that runs a file the line writes (writtenNames) may be running any heredoc body in it.
      // Its script is a word that is no flag, up to the first with a script's extension (python -X utf8 x.py runs x.py, node x.mjs
      // data.json reads data.json).
      const args = readerArgs.filter(word => !word.startsWith('-'))
      const scriptAt = args.findIndex(word => SCRIPTISH.test(nameOf(word)))
      const runsWrittenFile = args.slice(0, scriptAt < 0 ? 1 : scriptAt + 1).some(word => state.written === undefined || isWrittenName(word, state.written))

      if (readerAt >= 0 && (runsWrittenFile || readerArgs.some(word => STDIN_FILE.test(word)) || readerArgs.every(word => word.startsWith('-')))) {
        const fed = [
          ...stdinOf(commands[i]),
          ...(before?.isPiped ? [before.words.slice(1).join(' '), printed(before.words) ?? '', ...stdinOf(before)] : []),
          ...(runsWrittenFile ? state.bodies : []),
        ].filter(Boolean)

        spend(state, fed.join('').length)
        placed.push(...fed)
      }

      const awkAt = AWK.test(kept[0] ?? '') ? 0 : WRAPPER_NAME.test(kept[0] ?? '') ? kept.findIndex(word => AWK.test(word)) : -1

      if (awkAt >= 0 && readsAwkCode(kept.slice(awkAt + 1))) {
        placed.push(...stdin())
      }

      // Any other program handed a written file (awk -f x.awk, sed -f x.sed) gets the bodies as words too.
      if (!CODE_READER.test(kept[readerAt] ?? '') && state.bodies.length > 0 && state.written !== undefined && kept.slice(1).some(word => isWrittenName(word, state.written ?? []))) {
        spend(state, state.bodies.join('').length)
        placed.push(...state.bodies)
      }

      if (isFed) {
        placed.push(DYNAMIC)

        // A second reading where a word holding a string xargs or parallel replace is the input's, the program's name too
        // (xargs -IX X apply); the first, as written, still names the program for a guard that reads it. The strings come from
        // a script a wrapper runs too (sh -c 'xargs -Iplan "$@"' sh terraform plan), whose words are then all after its program.
        const direct = placed.some(word => FEEDER_NAME.test(word))
        const { replaced, program } = replacedBy(placed)

        spend(state, placed.length * Math.min(replaced.length, MOST_REPLACED))

        if (replaced.length > 0) {
          add(marked(placed, replaced, direct ? program : 1))
        }
      }

      add(placed)

      // A program the shell names: a word starting with a variable first, which LEAD passes over as PowerShell's `$out =` ($NPM install x), or a
      // substitution in the program's place ($(echo npm) install x). Kept for namedByShell, marked by a DYNAMIC first.
      // PowerShell's ( ) there is left out: (terraform plan) runs what is inside it.
      // shortcut: FOO=$(x) npm reads as a substitution in the program's place too; it errs toward a shell-named program.
      const isNamed = from > 0 && raw.slice(0, from).some((word, i) => word.startsWith('$') && !/^[-+*/%]?=/.test(raw[i + 1] ?? ''))

      // But & ( ) and . ( ) run what the ( ) gives: & ('terra'+'form'), & (gcm -CommandType Application terraform).
      if (isNamed || ((shell !== 'powershell' || isCalled) && marks.has(from))) {
        add([DYNAMIC, ...placed])
      }

      // A substitution glued into the program's word, first or after a wrapper (aw$(x), $(x)s, a$(x)w, sudo $(x)s), fills in the
      // program: read again with each glued word and the substitutions in it as one DYNAMIC, so the program is one the shell names.
      // Most calls have none: no Set is made for them.
      const pieces = commands[i]?.glued.length ? new Set(commands[i]?.glued) : NO_PIECES

      if (pieces.size > 0 && (pieces.has(from) || (WRAPPER_NAME.test(kept[0] ?? '') && [...pieces].some(at => at > from)))) {
        add(
          placed
            .map((word, k) => (pieces.has(placedAt[k] ?? -1) || (word === DYNAMIC && pieces.has((placedAt[k] ?? 0) - 1)) ? DYNAMIC : word))
            .filter((word, k, all) => word !== DYNAMIC || all[k - 1] !== DYNAMIC),
        )
      }

      // A program that reads its input as a script, the shell's own or one the shell names ($SHELL <<EOF, "$BASH" <<< "...", sudo -s
      // <<EOF), reads each heredoc body and here-string it gets as a command line; so does one reading an fd another command
      // saved a body on (exec 3<<EOF ... bash <&3).
      // Asked only of a call that gets input (a body, a here-string or an fd, each written with a <): on a 64 KB line of thousands
      // of calls the checks below are the parser's main cost.
      const getsInput = (commands[i]?.stdin.length ?? 0) > 0 || raw.some(word => word.includes('<'))
      const readsInput =
        getsInput &&
        (isNamed ||
          marks.has(from) ||
          pieces.has(from) ||
          FILLED.test(kept[0] ?? '') ||
          (WRAPPER_NAME.test(kept[0] ?? '') && placed.slice(1).some(word => FILLED.test(word))) ||
          opensShell(kept) ||
          sources(kept) ||
          groupReads(i))

      if (readsInput) {
        for (const one of stdinOf(commands[i])) {
          nested(one)
        }
      }

      readsFd ||= readsInput && raw.some((word, k) => /^\d*<&\d/.test(word) || (/^\d*<&$/.test(word) && /^\d/.test(raw[k + 1] ?? '')))

      // bash splits an unquoted expansion's value on blanks, and any value may hold one (${IFS[0]}, ${PS4:1}): a word with one
      // glued between other text (terraform${X}destroy) is read split there too.
      if (shell === 'bash' && placed.some(word => GLUED.test(word))) {
        const takesCode = kept.some(word => WRAPPER_NAME.test(word) || READS_AGAIN.test(word))

        add(
          placed.flatMap((word, k) => {
            // A written file's text, handed over as a word above, is no word the shell splits. Nor is a path in double quotes
            // ("build/$V/"), but where the program may read its words again: it is read as it is where the variable is not set.
            const isWhole = k > 0 && !takesCode && QUOTED_PATH.test(raw[placedAt[k] ?? -1] ?? '')
            const pieces = GLUED.test(word) && !DEFAULT_PATH.test(word) && !state.bodies.includes(word) ? word.split(EXPANSION).filter(Boolean) : []

            // A word that is all expansion (${PLAN:-${DEFAULT}}) stays one.
            return pieces.length === 0 ? [word] : isWhole ? [pieces.join('').replace(/([\\/])[\\/]+/g, '$1')] : pieces
          }),
        )
      }

      const isVariable = HAS_VARIABLE.test
      const lastVariable = kept.findLastIndex(word => isVariable(word))

      const runs =
        isNamed ||
        isVariable(kept[0] ?? '') ||
        // An eval or iex with a variable anywhere after it; the last variable is found once, so many iex words stay linear.
        kept.some((word, k) => k < lastVariable && EVAL_WORD.test(word))
      const isWrapping = WRAPPER_NAME.test(kept[0] ?? '') && lastVariable > 0

      evaluates ||= isRunAsCode || runs || isWrapping

      if (runs || isWrapping) {
        // Of a wrapper's words, the program (sudo $c) and those of a shell or the like it runs (sudo bash -c "$c"), not another
        // program's (sudo cp "$f" x), ssh's host or a trap's text, which is read as a line of its own.
        const at = runs ? 0 : programAt(kept)
        const program = kept[at] ?? ''
        const host = /^(.*[\\/])?ssh(\.exe)?$/i.test(program) ? kept.slice(at + 1).findIndex(word => !word.startsWith('-')) + 1 : 0

        state.runsText ||= runs || isVariable(program) || (WRAPPER_NAME.test(program) && program !== 'trap' && lastVariable > at + host)
        state.runsWords ||= raw.some(word => /^\$[\w{]|\$[@*]|[[{][@*]/.test(word))
      }

      for (let k = 0; k < words.length; k++) {
        const word = words[k] ?? ''
        // An array's item, whatever its key holds, a blank too ([b[0]]=, ["a]b"]=, [1 + 1]=): what stands after each ]= outside quotes.
        const written = raw[k] ?? word

        for (const match of written.includes(']') ? written.matchAll(ITEM) : []) {
          if (match[1] !== undefined) {
            const string = cookedWord(written.slice(match.index + match[0].length))

            spend(state, written.length)
            strings.add(string)

            if (!state.isEvaluated) {
              state.strings.add(string)
            }
          }
        }

        if (HAS_BLANK.test(word) || SETS_VALUE.test(word)) {
          const string = word.replace(ASSIGNMENT, '').replace(/^\d*<<</, '')

          strings.add(string)

          if (!state.isEvaluated && ASSIGNMENT.test(word)) {
            state.strings.add(string)
          }
        }
      }

      // The input read into a variable (read -r c <<EOF, while read ...; done <<EOF, x=$(tee log <<EOF ...)), and what a command
      // prints into a pipe or a < <( ). One with no blank is a command line only where the line splits it.
      // shortcut: a line that is one wildcard is taken for a path in a list (infra/*/prod), not a program; drop it if that bites.
      if (state.isFilled && !state.isEvaluated && readerAt < 0 && !keepsInput(kept, raw)) {
        const isSent = isPiped || /^\d*<$/.test(before?.raw.at(-1) ?? '')

        for (const one of [...stdinOf(commands[i]), (isSent ? printed(kept) : undefined) ?? '']) {
          if (/\S\s+\S/.test(one) || splits !== undefined) {
            state.texts.add(one.split('\n').filter(line => /\S\s+\S/.test(line) || !/[*?[]/.test(line)).join('\n').trim())
          }
        }
      }
    }

    if (readsFd) {
      for (const command of commands) {
        for (const one of stdinOf(command)) {
          nested(one)
        }
      }
    }
  }

  // A reading inside this line that runs a variable (bash <<< 'eval "$c"') may run any string the line holds, however it was set
  // (read -r c <<< '...', printf -v c ...): this reading's strings, at any depth (bash -c "read ...; bash <<< ..."), are read as
  // command lines too. The line itself, read last, takes those of every reading in it that sets a variable: one read before the
  // variable was run (trap '$c' EXIT; eval "read -r c <<< '...'") passed over its own.
  state.runsVariable ||= evaluates

  if (!state.isEvaluated && (depth === 0 || SETS_BY_NAME.test(source))) {
    strings.forEach(one => state.strings.add(one))
  }

  if ((evaluates || state.runsVariable) && !state.isEvaluated) {
    state.isEvaluated = true

    for (const one of depth > 0 ? strings : new Set([...state.strings, ...(state.runsText ? state.texts : [])])) {
      nested(one)

      if (splits !== undefined) {
        nested(one.replace(splits, ' '))
      }

      // mapfile and read -a make a word of each line, and an unquoted $c splits there: one command, not one a line.
      if (state.runsWords && /\S\s*\n\s*\S/.test(one)) {
        nested(one.trim().replace(/\s+/g, ' '))
      }
    }

    // PowerShell's 'a ' + 'b' is one string.
    const joined = source.replace(/['"][ \t]*\+[ \t]*['"]/g, '')

    if (joined !== source) {
      nested(joined)
    }

    state.isEvaluated = false
  }

  state.seen.set(key, found)

  return found
}

// The commands with a # last given to the terminal tool, which types them into the user's own shell: an interactive zsh, or cmd, takes
// a # for a plain character, so what follows it on the line runs. Kept by commandOf and inUnknownFolder, which see the tool's input.
const typed = new Set<string>()
const noteTyped = (input: ShellInput) => {
  const command = String(input.command)

  typed.delete(command)

  if (command.includes('#') && (input.tool === 'mcp__terminal__run_in_terminal' || input.cwd !== undefined || input.tab_id !== undefined)) {
    typed.add(command)

    if (typed.size > 16) {
      typed.delete([...typed][0] ?? '')
    }
  }
}

// A guard asks about one line many times, once for each program it knows, and about other spellings and parts of it in between: the
// last ones read are kept, up to 64 of them and 256 KB of text.
type Asked = { commands?: string[][]; why?: string }
const asked = new Map<string, Asked>()
const MOST_ASKED = 64
let askedLength = 0

// The line read with a mark in place of each body no shell reads, and the body put back where an interpreter is handed it: as it is,
// with its joined strings ('a' + 'b') as one, and with the values it gives its own names. A mark that stands anywhere but as a whole
// word after a program was read by a shell after all: then the line is read as it is.
const MARK = 'ccgdata'
// A body's code as written and in each other reading: its strings joined and edited, its names put in. Each of those is read again, so
// a name built in steps (x = 'a'; y = x + 'ws') is followed.
// shortcut: 16 readings of one body at most; one with more is not set apart where it may start a program (isMixed). Raise it if that
// refuses everyday code.
const MOST_FORMS = 16
const formsOf = new Map<string, string[]>()
const codeForms = (code: string): string[] => {
  const known = formsOf.get(code)

  if (known !== undefined) {
    return known
  }

  const state = { left: WORK } as State
  const joined = (one: string) => one.replace(/['"][ \t]*\+[ \t]*['"]/g, '')
  const forms = new Set([code])

  for (const one of forms) {
    for (const make of [joined, (text: string) => joined(withCodeValues(`python -c ${text}`).slice(10)), (text: string) => withStringEdits(text, state), (text: string) => withNamesSet(text, state)]) {
      if (forms.size <= MOST_FORMS) {
        forms.add(make(one))
      }
    }
  }

  // Asked for twice for a line, so the last line's are kept.
  if (formsOf.size >= MOST_FILES) {
    formsOf.clear()
  }

  const all = [...forms]

  formsOf.set(code, all)

  return all
}
const readApart = (source: string, bodies: readonly { from: number; to: number; file?: string }[], readAll: (text: string, marks: ReadonlySet<string>) => string[][]): string[][] => {
  if (bodies.length === 0) {
    return readAll(source, new Set())
  }

  const written = new Map<string, string>()
  const files = new Set<string>()
  let text = ''
  let last = 0

  for (const { from, to, file } of bodies) {
    const code = source.slice(from, to)
    const mark = `${MARK}${written.size}x`

    written.set(mark, code)
    text += source.slice(last, from) + mark

    if (file !== undefined) {
      files.add(mark)
    }

    last = to
  }

  const commands = readAll(text + source.slice(last), new Set(written.keys()))
  const marked = commands.filter(words => words.some(word => word.includes(MARK)))

  if (marked.some(words => words.some((word, at) => word.includes(MARK) && (at === 0 || !written.has(word))))) {
    return readAll(source, new Set())
  }

  // Read only where a program is handed it: a document's readings are never looked at.
  const codes = new Map([...written].filter(([mark]) => marked.some(words => words.includes(mark))).map(([mark, code]) => [mark, codeForms(code)] as const))
  const most = Math.max(...[...codes.values()].map(all => all.length))
  // The code of a file goes in twice, as a file's body does where it is read in place: a guard follows a name one step a copy.
  const twice = (code: string | undefined, word: string) => (code === undefined ? [word] : files.has(word) ? [code, code] : [code])

  return commands.flatMap(words => (marked.includes(words) ? Array.from({ length: most }, (_, i) => words.flatMap(word => twice(codes.get(word)?.[i] ?? codes.get(word)?.[0], word))) : [words]))
}

const commandsOf = (source: string): string[][] => {
  // A guard may put a cd before the command.
  const isTyped = typed.size > 0 && [...typed].some(command => source.endsWith(command))

  const isBash = bashLines.has(source)
  const key = `${isTyped}${isBash}${source}`
  let last = asked.get(key)

  // Put last again, so the first one is the one not asked about for longest.
  asked.delete(key)

  if (last === undefined) {
    askedLength += key.length

    try {
      if (source.length > MOST) {
        throw new Unreadable('the command is longer than 64 KB')
      }

      if (/[\0\uFDD0-\uFDD2\uFDD5]/.test(source)) {
        throw new Unreadable('the command holds a character no command line uses')
      }

      const hasData = !isMixed(source)
      const own = hasData ? withoutData(source) : source
      const plain = plainNames(own)
      // Both ways a name may be written, each name of either sought in both.
      const forms = /\\|\$['"]/.test(own) ? [plain, cookedNames(own)] : [plain]
      const lists = forms.map(form => writtenNames(form))
      const globs = forms.map(wildNames)
      const runsFound = RUNS_FOUND.test(plain) || globs.includes(undefined)
      const written = lists.includes(undefined) ? undefined : [...new Set(lists.flatMap(names => names ?? []))].filter(name => runsFound || forms.some((form, at) => isRun(form, name, globs[at] ?? [])))
      const defines = definesReader(own)
      const isFollowed = hasData && own !== source && !runsFound && written !== undefined && !source.includes(MARK) && !forms.some(form => OWN_PROGRAM.test(form)) && !SETS_PATH.test(own.replace(/["'\\]/g, ''))
      // The bodies no shell reads. One that is run as code and may hold encoded text is left in place, as that text is looked for in the line.
      const isReader = defines || written === undefined || written.some(name => !forms.every(form => isCodeOnly(form, name)))
      const all = isFollowed ? dataBodies(source) : []
      // python -m x, python -c 'import x' and pytest name no x.py.
      const isCodeRun = (file: string | undefined) => file === undefined || written?.includes(nameOf(file)) === true || forms.some(form => isImported(form, nameOf(file)) || (CODE_FILE.test(nameOf(file)) && /(?<![\w-])pytest(?![\w-]|\.\w)/.test(form)))
      // Code may write, print or rename what the line then runs under a name nobody wrote: beside such a line no body is set apart.
      const run = all.filter(({ file }) => isCodeRun(file))
      const isQuiet = run.length === 0 || (runsNothing(own) && !run.some(({ from, to }) => MAKES_PROGRAM.test(source.slice(from, to))))
      const apart = (isQuiet ? all : []).filter(({ from, to, file }) => {
        const name = file === undefined ? undefined : nameOf(file)

        // Where the line runs a file it writes, that one may hold or run the body of another by a name nobody wrote (cat *.md > y; ./y).
        if (isReader && name !== undefined) {
          return false
        }

        const isRunAsCode = isCodeRun(file)

        const body = source.slice(from, to)

        // Code may be run by a name that is not the file's (python -m x, pytest).
        if (WRITTEN_OUT.test(body) || (mayStart(body) && DECODING.test(body))) {
          return false
        }

        // Code that is run and holds a command line put together the shell's way: read as before.
        if (isRunAsCode && MADE_BY_SHELL.test(body)) {
          return false
        }

        // One that is copied may be run under its other name.
        return (!isRunAsCode && !forms.some(form => COPIES.test(form) && form.split(name).length > 2)) || ((name === undefined || forms.every(form => isOwnCode(form, name) && !STARTS_SHELL.test(form) && !OWN_SHELL.test(form))) && isDataFile(file))
      })

      const outer = hasData ? own : withoutData(source)
      const inner = outer.search(OPENS_INNER)
      const isInside = inner >= 0 && outer.lastIndexOf('<<') > inner
      const numbers = !source.includes('sed') || RENAMES.test(source) || RENAMES.test(plain) ? undefined : numbersOf(source)
      // A line read once more, without its marks, has what the first reading left of the work to do.
      let spent = 0
      let used = 0
      const readAll = (text: string, marks: ReadonlySet<string>) =>
        (isTyped ? [text, text.replace(/(^|[\s;|&(){}])#/g, '$1\\#')] : [text]).flatMap(one => {
          const state: State = { left: WORK - spent, seen: new Map(), isAnsi: false, isExact: false, isCmd: false, isPiece: false, hasExtglob: source.replace(/['"\\\r\n]/g, '').includes('extglob'), isReader, isInside, pipesRead: defines || written === undefined, written, bodies: [], isNamed: false, isEvaluated: false, runsVariable: false, runsText: false, runsWords: false, isFilled: false, isWrittenOut: isSedWrittenOut(source), strings: new Set(), texts: new Set(), ran: new Set(), dropped: 0, numbers, apart: marks }
          const commands = read(one, 0, state)

          used = Math.max(used, WORK - state.left)

          return commands
        })

      last = {
        commands: readApart(source, apart, (text, marks) => {
          spent = used

          return readAll(text, marks)
        }),
      }
    } catch (error) {
      last = { why: error instanceof Unreadable ? error.message : 'the command could not be read' }

      const calm = last.why === SED_REASON && isBash ? calmSeds(source) : source

      if (calm !== source) {
        try {
          last = { commands: commandsOf(calm) }
        } catch {
          // Refused for what the first reading found.
        }
      }
    }
  }

  asked.set(key, last)

  for (const [old] of asked) {
    if (old === key || (asked.size <= MOST_ASKED && askedLength <= 4 * MOST)) {
      break
    }

    asked.delete(old)
    askedLength -= old.length
  }

  if (last.commands === undefined) {
    throw new Unreadable(last.why)
  }

  return last.commands
}

// The desktop app's mcp__terminal__run_in_terminal runs its command in the folder `cwd` names, or in the shell of a tab it opened
// before (`tab_id`), whose folder any earlier command there may have moved. The other shell tools take a command only.
type ShellInput = { command?: unknown; cwd?: unknown; tab_id?: unknown; tool?: unknown }

// The lines last given to the Bash tool: no PowerShell takes their quotes.
const bashLines = new Set<string>()
// The Bash tool's command with its line continuations gone: read for PowerShell too, the backslash is a folder (rm -rf dist \).
// Left as written where a break may stay (a heredoc, a comment, a backtick).
const joinedLines = (command: string): string => (/<<|#|`/.test(command) ? command : withoutContinuations(command, { left: WORK } as State))

/**
 * The command line a guard reads for a shell tool's input: a run_in_terminal `cwd` stands before it as a cd (cd 'C:\x' && ...),
 * so a relative path is judged where it runs. A cwd holding a ' goes in double quotes, or as a folder the shell fills in
 * ($TERMINAL_CWD, unknown to a guard) when it also holds a character bash or PowerShell reads there, or a curly quote, which
 * PowerShell takes for a plain one.
 */
export const commandOf = (input: ShellInput): string => {
  noteTyped(input)

  const command = input.tool === 'Bash' ? joinedLines(String(input.command)) : String(input.command)
  const cwd = typeof input.cwd === 'string' ? input.cwd.trim() : ''

  // egress-guard asks of the line with a break behind it too.
  const lines = [command, `${command}\n`]

  lines.forEach(line => bashLines.delete(line))

  if (cwd === '') {
    // egress-guard reads the Bash tool's line as written too, with its tool set to undefined. Refused there alone, it would run.
    if (input.tool === 'Bash' || ('tool' in input && input.tool === undefined)) {
      lines.forEach(line => bashLines.add(line))
      Array.from(bashLines).slice(0, -32).forEach(line => bashLines.delete(line))
    }

    return command
  }

  return `cd ${/^[\w~:./][\w~:./-]*$/.test(cwd) ? cwd : /[\u2018-\u201E]/.test(cwd) ? '"$TERMINAL_CWD"' : cwd.includes("'") ? (/["$`]|\\(?=["$`\\]|$)/.test(cwd) ? '"$TERMINAL_CWD"' : `"${cwd}"`) : /^~[\\/]/.test(cwd) ? `~/'${cwd.slice(2)}'` : `'${cwd}'`} && ${command}`
}

/**
 * Whether the command runs in a folder the guard cannot know: a reused terminal tab (run_in_terminal's `tab_id`). A guard whose
 * decision depends on the folder (a relative path, the repository it is in) must decide as for an unknown one; it must not take
 * the tab for a move away from a guarded folder.
 */
export const inUnknownFolder = (input: ShellInput): boolean => {
  noteTyped(input)

  return (
    (input.tab_id !== undefined && input.tab_id !== null && input.tab_id !== '') ||
    // A cwd that is no string (a number, a list) is a folder commandOf cannot put before the command.
    (input.cwd !== undefined && input.cwd !== null && typeof input.cwd !== 'string')
  )
}

const WORKSPACE = /\$\{workspace(?:Folder|Root)\}/gi
const shellWord = (word: string) => (/^[\w@%+=:,./-]+$/.test(word) ? word : `'${word.replace(/'/g, "'\\''")}'`)

/**
 * The command a Claude_Browser preview_start runs, as a shell line for the guards to read: the named configuration of
 * .claude/launch.json (`launchJson`, that file's text, or undefined when it could not be read) as its cwd, env,
 * runtimeExecutable and runtimeArgs. '' when nothing runs: a url only, or a configuration with a url and no runtimeExecutable.
 * Throws Unreadable, so the guard denies, when a name is given and its configuration cannot be read.
 */
export const launchCommandOf = (input: { name?: unknown; url?: unknown }, launchJson: string | undefined): string => {
  if (input.name === undefined || input.name === null) {
    return ''
  }

  if (typeof input.name !== 'string' || launchJson === undefined) {
    throw new Unreadable('the launch configuration cannot be read')
  }

  let parsed: unknown

  try {
    parsed = JSON.parse(launchJson.replace(/^\uFEFF/, ''))
  } catch {
    throw new Unreadable('.claude/launch.json is not JSON')
  }

  const configurations = (parsed as { configurations?: unknown })?.configurations
  // Matched without case, as the app may match it (Dev, dev): two configurations that differ only in case are refused.
  const wanted = input.name.toLowerCase()
  const matches = Array.isArray(configurations)
    ? configurations.filter(item => {
        const name = (item as { name?: unknown })?.name
        return typeof name === 'string' && name.toLowerCase() === wanted
      })
    : []

  if (matches.length !== 1 || typeof matches[0] !== 'object' || matches[0] === null) {
    throw new Unreadable(`launch.json has no one configuration named ${input.name}`)
  }

  const { runtimeExecutable, runtimeArgs = [], cwd, env = {}, url } = matches[0] as Record<string, unknown>

  if (runtimeExecutable === undefined && typeof url === 'string') {
    return ''
  }

  if (
    typeof runtimeExecutable !== 'string' ||
    !Array.isArray(runtimeArgs) ||
    !runtimeArgs.every(arg => typeof arg === 'string') ||
    (cwd !== undefined && typeof cwd !== 'string') ||
    typeof env !== 'object' ||
    env === null ||
    !Object.entries(env).every(([key, value]) => /^[A-Za-z_]\w*$/.test(key) && typeof value === 'string')
  ) {
    throw new Unreadable('a launch configuration that is not plain strings cannot be read')
  }

  // ${workspaceFolder} is the project's folder: . for the cwd, and the way back to it from there for the rest.
  const folder = (cwd ?? '').replace(WORKSPACE, '.')
  const steps = folder.split(/[\\/]+/).filter(step => step !== '' && step !== '.')
  const isBelow = !/^(?:[\\/~$%]|[A-Za-z]:)/.test(folder) && !steps.includes('..')
  const placed = (word: string) => {
    if (!isBelow && word.search(WORKSPACE) >= 0 && /\.\.(?![.\w])/.test(word)) {
      throw new Unreadable('a launch configuration with a path up from its project cannot be read from another folder')
    }

    return isBelow ? word.replace(WORKSPACE, () => steps.map(() => '..').join('/') || '.') : word
  }
  const values = Object.entries(env as Record<string, string>).map(([key, value]) => [key, placed(value)] as const)
  const words = [runtimeExecutable, ...(runtimeArgs as string[])].map(placed)
  const lineOf = (at: string, set: readonly (readonly [string, string])[], run: readonly string[]) =>
    `${at === '' ? '' : `cd ${shellWord(at)} && `}${set.map(([key, value]) => `${key}=${shellWord(value)} `).join('')}${run.map(shellWord).join(' ')}`
  const quoted = lineOf(folder, values, words)
  // Where the app starts it through cmd.exe (a .cmd such as npm), the words are joined as they are and cmd reads the line, with
  // the config's env in %NAME%: that reading is given too, on a line of its own, so an argument holding & | ^ is not hidden in a
  // quote.
  const joined = values.reduce((text, [key, value]) => text.replace(new RegExp(`%${key}%`, 'gi'), () => value), words.join(' '))

  // Before them the line as written, as a guard may deny a variable it does not know where it allows the folder: in a subshell, so its
  // cd ends with it, and where the app starts, for a cwd it does not fill in.
  const written = (at: string) => `(${lineOf(at, Object.entries(env as Record<string, string>), [runtimeExecutable, ...(runtimeArgs as string[])])})\n`
  const isFilled = [cwd ?? '', ...Object.values(env as Record<string, string>), runtimeExecutable, ...(runtimeArgs as string[])].map(word => word.search(WORKSPACE) >= 0)

  return `${isFilled[0] ? written('') : ''}${isFilled.includes(true) ? written(cwd ?? '') : ''}${quoted}\ncmd /c ${joined}`
}

/** Why `source` cannot be read (too long, nested too deeply, too complex), or undefined. A guard must deny a line that has a reason. */
export const unreadable = (source: string): string | undefined => {
  try {
    commandsOf(source)

    return undefined
  } catch (error) {
    return (error as Error).message
  }
}

// shortcut: a variable, alias or function is followed only where the line itself sets it to written text (withNamesSet), or,
// for a line that runs a variable as code (eval "$c", iex $c, $c), by reading every string the line holds; one from the
// environment or a profile is not ($FLAG stays a word, @args and $args are DYNAMIC), and a heredoc body
// is read only for its substitutions, unless a shell on its opening line or piped to after its end reads it all, or the line reads it
// into a variable (FILLS) and runs one; a body saved to
// a file and run by a later command is not followed (one the same line runs is: writtenNames), nor is input a shell reads from a file or a program (cat x | bash, source <(x)), and
// what xargs or parallel add is only marked DYNAMIC, not read; it errs toward finding a call, so `echo '$(prog …)'`,
// `bash -c echo prog …` and a quoted argument of any wrapper count as calls. Upgrade to a real shell parser if any of these bites.
/**
 * The argument list of every call to `binary` in `source`, wrappers, subshells and substitutions included. A list that ends with
 * DYNAMIC has arguments the shell fills in; with `inPlace`, DYNAMIC stands where each one does and a word that is partly one keeps
 * a NUL. Throws Unreadable for a line it cannot read: deny it.
 */
// What invocations reads of each call, worked out once per call rather than once per program a guard asks about: on a 64 KB
// line of thousands of words, the latter is the bulk of a guard's time.
type Facts = {
  names: string[]
  isContainer: boolean
  isRunner: boolean
  distinct: Map<string, number[]>
  // The first word the shell fills in, and Start-Process's first -ArgumentList: -1 if none.
  unreadAt: number
  listAt: number
  // How a word after a wrapper is split again: at blanks and commas for Start-Process's lists, at blanks from a joining wrapper on
  // (joinAt, Infinity if none).
  isStart: boolean
  joinAt: number
  // Words read past each question's first place, and their sum over every question asked of the call.
  read: Map<string, number>
  extra: number
}
const isStart = (names: readonly string[]) => /^(start-process|saps|start)(\.exe)?$/i.test(names[0] ?? '')
const joinPlace = (names: readonly string[]) => names.findIndex(name => JOINER.test(name)) >>> 0
// The words after a wrapper's program: split at blanks and commas, as a wrapper's word may be a command line of its own, and as the
// program gets them (git -C "/my repo" commit, kubectl delete deploy,ns), where the two differ. A joining wrapper's shell splits
// them at blanks; Start-Process's list is only read split, and so is an interpreter's, whose word is code in another language.
const afterWrapper = (rest: string[], isList: boolean, isJoined: boolean): string[][] => {
  const split = rest.flatMap(word => word.split(/[\s,]+/)).filter(Boolean)
  const whole = isJoined ? rest.flatMap(word => word.split(/\s+/)).filter(Boolean) : rest

  return isList || (whole.length === split.length && whole.every((word, i) => word === split[i])) ? [split] : [split, whole]
}
const callFacts = new WeakMap<string[], Facts>()
// Words a call's places past the first may hand on, summed over every program a guard asks about (dozens), as a multiple of the
// call's length and 1,024 more: past it the rest are not read. Each place hands on the words after it, so a budget of places would not bound the work.
const MOST_REREADS = 2
const factsOf = (placed: string[]) => {
  let facts = callFacts.get(placed)

  if (facts === undefined) {
    // zsh's =prog is prog's path. A quoted substitution's NUL is a blank, so "$(pwd)" and "$(x)/src" name no plain path.
    const names = placed.map(word => (word.includes('\0') || word.startsWith('=') ? word.replaceAll('\0', ' ').replace(/^=(?=[\w./\\])/, '') : word))
    // Each name after the first, with every place it stands: a program is looked for once per name, in the order they stand.
    const distinct = new Map<string, number[]>()

    names.forEach((name, i) => i > 0 && (distinct.has(name) ? distinct.get(name)?.push(i) : distinct.set(name, [i])))
    facts = {
      names,
      isContainer: CONTAINER.test(names[0] ?? ''),
      isRunner: runsAnother(names),
      distinct,
      unreadAt: placed.findIndex(word => word.includes('\0')),
      listAt: /^(start-process|saps|start)(\.exe)?$/i.test(names[0] ?? '') ? names.findIndex((name, i) => i > 0 && /^-a\w*(:|$)/i.test(name)) : -1,
      isStart: isStart(names),
      joinAt: joinPlace(names),
      read: new Map(),
      extra: 0,
    }
    callFacts.set(placed, facts)
  }

  return facts
}

// Every name a line's calls could be read under: a guard asks for dozens of programs, and most are on no call.
const programsRead = new WeakMap<string[][], readonly string[]>()
const programsOf = (commands: string[][]): readonly string[] => {
  let programs = programsRead.get(commands)

  if (programs === undefined) {
    const all = new Set<string>()

    for (const placed of commands) {
      if (placed[0] === DYNAMIC) {
        continue
      }

      const { names, isContainer, isRunner, distinct } = factsOf(placed)

      all.add(names[0] ?? '')

      for (const [name] of isRunner ? distinct : []) {
        all.add(name)

        if (isContainer) {
          all.add(name.replace(/[:@][\w.:-]*$/, ''))
        }
      }
    }

    programs = [...all]
    programsRead.set(commands, programs)
  }

  return programs
}

export const invocations = (source: string, binary: RegExp, inPlace = false): string[][] => {
  const found: string[][] = []

  // A g or y pattern's test moves its lastIndex, so the same name would match one time and not the next.
  if (binary.global || binary.sticky) {
    binary = new RegExp(binary.source, binary.flags.replace(/[gy]/g, ''))
  }

  const commands = commandsOf(source)

  if (!programsOf(commands).some(name => binary.test(name))) {
    return found
  }

  for (const placed of commands) {
    // namedByShell's: a DYNAMIC never stands first in a call read here.
    if (placed[0] === DYNAMIC) {
      continue
    }

    const facts = factsOf(placed)
    const { names, isContainer, isRunner, distinct, unreadAt, isStart, joinAt } = facts

    // A call that runs no other program has only its own name to match.
    if (!isRunner && !binary.test(names[0] ?? '')) {
      continue
    }

    // The program a wrapper runs, and the wrapper's own call when it is the binary asked for (uv add x, poetry add x).
    // A container's image may carry a tag or digest (hashicorp/terraform:1.9). Every place the program is named is read, as the
    // first can be an option's value (kubectl --context terraform exec p -- terraform destroy, ssh -l terraform plan terraform destroy).
    const runAts = isRunner
      ? [...distinct].filter(([name]) => binary.test(name) || (isContainer && binary.test(name.replace(/[:@][\w.:-]*$/, '')))).flatMap(([, at]) => at)
      : []

    // The same question asked again (the same line in a later call of the tool) counts once, so the answer does not change.
    const asked = `${inPlace}/${binary.flags}/${binary.source}`
    const words = runAts.slice(1).reduce((sum, at) => sum + names.length - at, 0)
    const extra = facts.extra - (facts.read.get(asked) ?? 0) + words
    const isTooMany = extra > MOST_REREADS * names.length + 1024

    // Past that, the first place is read and a call whose words are all the shell's stands for the rest: denied unread, so the
    // work stays linear. For a guard that judges the files a call names, so does one of every word but the options, as an option
    // (grep -l) can make a call harmless that the rest do not have.
    if (isTooMany) {
      found.push([DYNAMIC], [...names.slice((runAts[0] ?? 0) + 1).filter(name => !name.startsWith('-')), DYNAMIC])
    } else if (words > 0) {
      facts.extra = extra
      facts.read.set(asked, words)
    }

    const ats = new Set([binary.test(names[0] ?? '') ? 0 : -1, ...(isTooMany ? runAts.slice(0, 1) : runAts)])

    for (const at of ats) {
      if (at < 0) {
        continue
      }

      // Start-Process's -ArgumentList may stand before the program (Start-Process -ArgumentList 'destroy' -FilePath terraform).
      // Its value next or after a colon (-ArgumentList:'destroy').
      const listAt = facts.listAt < at ? facts.listAt : -1
      const listWord = (inPlace ? placed : names)[listAt] ?? ''
      const listed = listAt < 0 ? [] : [listWord.includes(':') ? listWord.slice(listWord.indexOf(':') + 1) : ((inPlace ? placed : names)[listAt + 1] ?? '')]
      const rest = [...(inPlace ? placed.slice(at + 1) : names.slice(at + 1).filter((_, i) => placed[at + 1 + i] !== DYNAMIC)), ...listed]
      // A container's own options (docker run -v $(pwd):/w img prog) add no words to the program.
      const isAfterUnread = !isContainer && unreadAt >= 0 && (!inPlace || unreadAt < at)

      for (const args of at > 0 ? afterWrapper(rest, isStart || CODE_READER.test(names[at] ?? ''), joinAt < at) : [rest]) {
        found.push(isAfterUnread ? [...args, DYNAMIC] : args)
      }
    }
  }

  return found
}

/** The argument list of every call whose program is a variable or a substitution, first or after a wrapper. Throws Unreadable. */
export const namedByShell = (source: string): string[][] => {
  // Any variable in the word counts, glued to other text too ($TF.exe, $T$F, TF_CLI_ARGS$A, terr$@aform).
  const isFilled = (word: string) => FILLED.test(word)

  return commandsOf(source).flatMap(placed => {
    const at =
      isFilled(placed[0] ?? '')
        ? 0
        : WRAPPER_NAME.test((placed[0] ?? '').replaceAll('\0', ''))
          ? placed.findIndex((word, i) => i > 0 && isFilled(word))
          : -1

    // A wrapper's arguments may be a command line in one word (bash -c "$X install"): split, as invocations does.
    return at < 0 ? [] : at > 0 ? afterWrapper(placed.slice(at + 1), isStart(placed), joinPlace(placed) < at) : [placed.slice(1)]
  })
}

// Statements before a construct that hold no bracket and open no substitution: cd src && , d=build; . They stay, so its body reads the same.
// Not past a trap, whose text is code that runs a variable: the body's strings would be read as commands too.
const PLAIN_BEFORE = /^(?:(?![ \t]*(?:if|for|foreach|while|until|try|function|case|trap|eval|iex|invoke-expression|(?:[/\w.]{0,40}\/)?(?:(?:ba|z|da|k)?sh|pwsh|powershell)(?:\.exe)?)\b)(?:[^'"`(){}<;|&\n]|"[^"$`\\\n]*"|'[^'\n]*')*(?:;|&&|\n))*[ \t]*/
const RUNS_QUOTED =
  /^(?:(?:(?:\/usr)?\/bin\/)?(?:ba|z|da|k)?sh(?:[ \t]+-[a-z]+)*[ \t]+-[a-z]*c|eval|(?:pwsh|powershell)(?:\.exe)?(?:[ \t]+-(?!c)\w+(?:[ \t]+[\w.]+)?)*[ \t]+-c(?:ommand)?|iex|invoke-expression)[ \t]+/i
const OPENS_BODY = /^(?:(?:if|foreach|while)[ \t]*(?=\()|(?:&|\.|try|\w[\w-]*[ \t]*\(\)|function[ \t]+[\w-]+(?:[ \t]*\(\))?)[ \t\n]*(?=\{)|(?=[({])|\$?\w+[ \t]*=[ \t]*"?\$(?=\())/i
const LONGEST_BODY = 8000

// Where the bracket at `from` closes, past quoted text; -1 where it does not.
const closes = (text: string, from: number): number => {
  let depth = 0

  for (let i = from; i < text.length; i++) {
    const c = text[i] ?? ''

    if (c === '\\' || c === '`') {
      i++
    } else if (c === "'" || c === '"') {
      for (i++; i < text.length && text[i] !== c; i++) {
        i += c === '"' && (text[i] === '\\' || text[i] === '`') ? 1 : 0
      }
    } else if (c === '(' || c === '{') {
      depth++
    } else if ((c === ')' || c === '}') && --depth === 0) {
      return i
    }
  }

  return -1
}

const bodyIn = (rest: string): string | undefined => {
  const uses = (body: string, names: readonly string[]) => names.some(name => new RegExp(String.raw`\$\{?${name}\b`, 'i').test(body))
  const handed = RUNS_QUOTED.exec(rest)?.[0]

  if (handed !== undefined) {
    const [, single, double, after = ''] = /^(?:'((?:[^']|'\\''|'')*)'|"((?:[^"\\`]|[\\`][\s\S]|"")*)")([ \t]*[^ \t]?)/.exec(rest.slice(handed.length)) ?? []

    // Words after the quoted script are its $1, $2.
    return !/^[ \t]*(?:$|[;&|<>)}\n\d])/.test(after) ? undefined : single !== undefined ? single.replace(/'\\''|''/g, "'") : double?.replace(/[\\`](["$\\`])|""/g, (_, c?: string) => c ?? '"')
  }

  const [, when = '', then] = /^((?:if|while|until)\b[^\n;]*)[;\n]\s*(?:then|do)\b([\s\S]*)[;\n][ \t]*(?:fi|done)\b/.exec(rest) ?? []

  if (then !== undefined) {
    const read = /\bread\b(.*)/.exec(when)?.[1]?.match(/\b[a-z_]\w*/gi) ?? []

    return uses(then, read) ? undefined : then.replace(/([;\n][ \t]*)else\b/g, '$1')
  }

  const [, name = '', list = '', loop] = /^for[ \t]+(\w+)[ \t]+in\b([^\n;]*)[;\n]\s*do\b([\s\S]*)[;\n][ \t]*done\b/.exec(rest) ?? []

  if (loop !== undefined) {
    const first = /^[ \t]+([\w./-]+)/.exec(list)?.[1]

    // Read with the loop's first word; a loop over what the shell fills in is left to the guard's own reading.
    return !uses(loop, [name]) ? loop : first === undefined ? undefined : `${name}=${first}; ${loop.trim()}`
  }

  const opener = OPENS_BODY.exec(rest)?.[0]

  if (opener === undefined) {
    return undefined
  }

  let from = opener.length
  let to = closes(rest, from)
  let given: readonly string[] = /^(?:function\b|\w[\w-]*[ \t]*\(\))/i.test(opener) && !/\bset[ \t]+--/.test(rest) ? [String.raw`[1-9]`, String.raw`(?=[@*])\W`, 'args'] : []

  // if (cond) { body }
  if (/^(?:if|foreach|while)/i.test(opener) && to >= 0) {
    given = /^foreach/i.test(opener) ? (/\$(\w+)/.exec(rest.slice(from, to))?.slice(1) ?? []) : given
    from = to + 1 + (/^\s*/.exec(rest.slice(to + 1))?.[0].length ?? 0)
    to = rest[from] === '{' ? closes(rest, from) : -1
  }

  const body = to < 0 ? undefined : rest.slice(from + 1, to)

  // A function's body that reads its arguments, or a loop's its item, says nothing without them.
  return body === undefined || given.some(word => new RegExp(String.raw`\$\{?${word}`, 'i').test(body)) ? undefined : body
}

/**
 * The command with the shell construct it stands in taken off, or undefined where there is none: bash -c '...', eval, iex, ( ), { },
 * & { }, if, for, while, try, a function's body and X=$( ). A guard reads this besides the command itself, so a rule that reads the
 * start of a statement holds inside one too. The statements before it stay, where plain. `isCaptured`: also what X=$( ) runs.
 * shortcut: the first construct of the line, up to 8,000 characters; upgrade if a second one is seen to hide a command.
 */
export const insideOf = (source: string, isCaptured = true): string | undefined => {
  let text = source
  let found: string | undefined

  for (let depth = 0; depth < 3 && text.length <= LONGEST_BODY; depth++) {
    const before = PLAIN_BEFORE.exec(text)?.[0] ?? ''
    const rest = text.slice(before.length)
    const body = !isCaptured && /^\$?\w+[ \t]*=/.test(rest) ? undefined : bodyIn(rest)

    if (body === undefined) {
      break
    }

    found = text = `${before}${body.trim()}`
  }

  // One the parser cannot read on its own adds nothing: the command itself was read.
  return found === undefined || found === source || unreadable(found) !== undefined ? undefined : found
}
