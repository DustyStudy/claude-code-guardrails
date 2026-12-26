import { expect, test } from 'claude-code/testing'

// Dec 26 review: a quoted, escaped or patterned ) that ended a $( ) early, a # in arithmetic taken for a comment, an array item
// run by eval, and encoded text in pieces.
const RUN = 'terraform destroy -auto-approve'
const hex = [...RUN].map(char => char.charCodeAt(0).toString(16)).join('')
const codes = [...RUN].map(char => char.charCodeAt(0)).join(',')
const list = codes.split(',')
const pairs = hex.match(/../g) ?? []

const DENIED_BASH: readonly string[] = [
  // In a heredoc's body, where quotes are plain text outside the $( ) and bash's own inside it.
  `cat <<EOF\n$(a=("x)" ')'); ${RUN})\nEOF`,
  `cat <<EOF\n"$(echo ")"; ${RUN})"\nEOF`,
  `cat <<EOF\nit's $(echo "it's )"; ${RUN})\nEOF`,
  `cat <<EOF\n$(# )\n${RUN}\n)\nEOF`,
  `cat <<EOF\n$(cat <<Z\n)\nZ\n${RUN}\n)\nEOF`,
  // An escaped ), and one on a string's second line.
  `echo "$([[ a =~ \\) ]]; ${RUN})"`,
  `echo "$(x=\\); ${RUN})"`,
  `echo \${y:-$(x=\\); ${RUN})}`,
  `echo \${y:-$(echo "a\n("; ${RUN})}`,
  // A case pattern's ).
  `cat <<EOF\n$(case ")" in ")") echo 1;; esac; ${RUN})\nEOF`,
  `cat <<EOF\n$(# it's\ncase "')" in "')") echo 1;; esac; ${RUN})\nEOF`,
  `echo "$(case \\) in \\)) echo 1;; esac; ${RUN})"`,
  // A # in arithmetic is an operator.
  `(( 1 # 2 )) || ${RUN}`,
  `echo $((1 # 2)) & ${RUN}`,
  `x=$(( 1 # 2 )) | ${RUN}`,
  `echo $[ 1 # 2 ] | ${RUN}`,
  `a[1 # 2]=1 | ${RUN}`,
  `declare -A m=([x]='${RUN}'); eval "\${m[x]}"`,
  `m=([1]='${RUN}'); bash -c "\${m[1]}"`,
  // A quoted, escaped or substituted ) in it does not end it.
  `(( ")" # 2 )) || ${RUN}`,
  `(( \\) # 2 )) || ${RUN}`,
  `(( '(' # 2 )) || ${RUN}`,
  `(( 1 + $(echo ")" | wc -c) # 2 )) || ${RUN}`,
  `for (( i=$(: ")"; echo 0) # 1; i<1; i++ )); do :; done || ${RUN}`,
  `if (( ")" # 2 )); then :; else ${RUN}; fi`,
  `(( 1 # $(echo ")"; ${RUN}) ))`,
  `((# 2)) || ${RUN}`,
  `(\\\n( 1 # 2 )) || ${RUN}`,
  `echo $((1 # 2)) | ${RUN}\necho a))`,
  `echo $( (( 1 # ")" )) ; ${RUN})`,
  `(( <<E\n # )) || ${RUN}`,
  `a[1 #${' '.repeat(300)}2]=1 | ${RUN}`,
  `m=([1 # 2]=x) | ${RUN}`,
  // Nor is one a comment in a regular expression or a pattern.
  `[[ "x ]]" =~ (a # b) ]] || ${RUN}`,
  `[[\\\n a =~ (")" # b) ]] || ${RUN}`,
  `shopt -s extglob\necho @(")" # b); ${RUN}`,
  `shopt -s extglob\necho !(<<E\n #) | ${RUN}`,
  `[[ a =~ ${' '.repeat(300)}(")" # b) ]] || ${RUN}`,
  `shopt -s ext''glob\necho @(")" # b); ${RUN}`,
  // A case in a $( ), its words glued or split.
  `echo $(case x in(y) :;; x) ${RUN};; esac)`,
  `echo "$(case x in(y) :;; x) ${RUN};; esac)"`,
  `cat <<EOF\n$(case x in(y) :;; x) ${RUN};; esac)\nEOF`,
  `bash -c 'echo $(case x in(y) :;; x) ${RUN};; esac)'`,
  `echo $(case x i\\\nn x) ${RUN};; esac)`,
  `echo $(c\\\nase x in x) ${RUN};; esac)`,
  `echo "$(echo ")" # a'\ncase "'" in "'") ${RUN};; esac)"`,
  `echo "$(cat <<'E'\nit's )\nE\ncase "'" in "'") ${RUN};; esac)"`,
  // bash fills in an unquoted body before the shell it feeds reads its comments.
  `bash <<EOF\n# $(${RUN}; : "(")\nEOF`,
  `((( 1 )); cat <<E1\n# $(echo ")"; ${RUN})\nE1\n)`,
  `echo "$(cat <<E\${x:-)}; ${RUN})"`,
  // An array item under any key.
  `m=([$((1))]='${RUN}'); eval "\${m[@]}"`,
  `m=([1+a[0]]='${RUN}'); eval "\${m[@]}"`,
  `b=(0); m[b[0]]='${RUN}'; eval "\${m[0]}"`,
  `declare -A m=(["a]b"]='${RUN}'); eval "\${m["a]b"]}"`,
  `declare -A m=(["a]=b"]='${RUN}'); eval "\${m[@]}"`,
  `i=0; m=([b[i]]='${RUN}'); eval "\${m[0]}"`,
  `m=([1 + 1]='${RUN}'); eval "\${m[@]}"`,
  `m[1<<2]='${RUN}'; eval "\${m[4]}"`,
]

// Read the same way whichever tool the line is typed into.
const DENIED: readonly string[] = [
  `(echo ${btoa(RUN.slice(0, 9))}; echo ${btoa(RUN.slice(9))}) | base64 -d | sh`,
  `{ printf ${btoa(RUN).slice(0, 15)}; printf ${btoa(RUN).slice(15)}; } | base64 -d | sh`,
  `python3 -c "import os;os.system(bytes([${codes}]).decode())"`,
  `python3 -c "import os;os.system(${list.map(code => `chr(${code})`).join('+')})"`,
  `python3 -c "import os;os.system(chr(116)+'erraform destroy -auto-approve')"`,
  `python3 -c "import os;os.system('%c'*31 % (${codes}))"`,
  `python3 -c "import os;os.system('\\x74erraform destroy -auto-approve')"`,
  `node -e "require('child_process').execSync(Buffer.from([${codes}]).toString())"`,
  `node -e "require('child_process').execSync(decodeURIComponent('${pairs.map(pair => `%${pair}`).join('')}'))"`,
  `perl -e 'system(${list.map(code => `chr(${code})`).join('.')})'`,
  `awk 'BEGIN{printf "${'%c'.repeat(list.length)}", ${codes}}' | sh`,
  `awk 'BEGIN{k=split("${list.join(' ')}",a," ");for(i=1;i<=k;i++)printf "%c",a[i]}' | sh`,
  `for c in ${list.join(' ')}; do printf "\\\\$(printf %o $c)"; done | sh`,
  `for c in ${pairs.join(' ')}; do printf "\\\\x$c"; done | sh`,
  `iex "${list.map(code => `$([char]${code})`).join('')}"`,
  `iex "$([char]116)erraform destroy -auto-approve"`,
  `iex ('' + ${list.map(code => `[char]${code}`).join(' + ')})`,
  `iex (-join ('${pairs.join('-')}' -split '-' | % { [char][convert]::ToInt32($_,16) }))`,
  `iex (-join ('${list.join('.')}' -split '[.]' | % { [char][int]$_ }))`,
  `iex ([regex]::Unescape('${pairs.map(pair => `\\x${pair}`).join('')}'))`,
  `iex ('${pairs.map(pair => `%${pair}`).join('')}' | % { [uri]::UnescapeDataString($_) })`,
  `iex (-join ('terraform ', 'destroy', ' -auto-approve'))`,
  `perl -e 'print pack("H*","${hex}")' | sh`,
  `ruby -e 'system("${btoa(RUN)}".unpack1("m"))'`,
  `python3 -c "import os; os.system(''.join(map(chr,[${codes}])))"`,
  `node -e "require('child_process').execSync(String.fromCharCode(${codes}))"`,
  `iex (-join [char[]](${codes}))`,
  `iex ([string]::Join('', (${codes} | % { [char]$_ })))`,
  `iex ([Text.Encoding]::ASCII.GetString((${codes})))`,
  `iex (-join ('${(hex.match(/../g) ?? []).join(' ')}' -split ' ' | % { [char][Convert]::ToInt32($_,16) }))`,
]

const ALLOWED: readonly string[] = [
  `cat <<EOF > notes.md\nBuilt $(date "+(%s)") by it's "owner"; ${RUN} is denied.\nEOF`,
  `cat <<'EOF' > notes.md\n$(echo in) case ")" in: terraform plan\nEOF`,
  `(( x > 1 )) && echo a # ${RUN}`,
  `((echo a) # note, ${RUN}\n)`,
  `echo $((1 + 2)) # ${RUN} ))`,
  `a[1]=2 # ${RUN} ]`,
  `m=([x]='${RUN}'); echo "\${m[x]}"`,
  // Everyday lines with a # where a word starts.
  'while read -r line; do [[ $line =~ ^[[:space:]]*(#|$) ]] && continue; echo "$line"; done < hosts.txt # skip notes',
  'out="$([[ "$a" =~ (#|x) ]] && echo "a)")"; terraform plan # it is fine',
  '[[ $line =~ ^(#.*|[[:space:]]*;.*)$ ]] || echo "$line"',
  '[[ $line == @(#*|b*) ]] && terraform plan',
  '(( $# > 0 )) && terraform plan # (one arg)',
  'x=$(( 16#ff + ${#a[@]} )); terraform validate # it\'s ok',
  '(cd infra && terraform plan) # see [the docs](x)',
  'a=(\n  one # first (old)\n  two # it is\n)\nterraform plan',
  `((echo a) # ${RUN}\n)`,
  'echo $((1<<2)); a[1<<2]=x; terraform plan',
  'bash <<EOF\n# $(date) build\nterraform plan\nEOF',
  'echo "$(printf "(just in case) we are in (time)")"; terraform plan',
  `m=([1+a[0]]='${RUN}'); echo "\${m[@]}"`,
  `python3 -c "import os; print(chr(65)+chr(66)); os.system('ls')" && printf '%c\\n' a | sh -c cat`,
  `for p in 8080 8081 8082 8083 8084 8085 8086 8087 8088; do printf '%o\\n' $p; done | sh scripts/ports.sh`,
  `npm pack && git pack-refs --all && bash scripts/check.sh`,
  `python3 -c "import os; print(chr(65)); os.system('ls')" 100,101,102,103,104,105,106,107,108`,
]

const judged = (tool: string, command: string, isDenied: boolean) =>
  test(`${tool} ${isDenied ? 'is denied' : 'runs'}: ${command}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))

    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true
      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    if (isDenied) {
      expect(hasRun ? 'it ran' : answer).toContain('terraform-guard: ')
      expect(answer).not.toContain('guard failed')
    } else {
      expect(hasRun ? '' : answer).toBe('')
    }
  })

DENIED_BASH.forEach(command => judged('Bash', command, true))
ALLOWED.forEach(command => judged('Bash', command, false))

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
}

judged('PowerShell', `-join [char[]](${codes})`, false)
judged('PowerShell', '$files = @(\n  "a.tf" # main (required)\n  "b.tf" # it\'s old\n)\nif ((Test-Path a.tf) -and # both\n  (Test-Path b.tf)) { terraform plan }', false)
judged('PowerShell', "'10-20-30-40-50-60-70-80-90' -split '-' | % { [char][int]$_ }; terraform plan", false)
judged('PowerShell', `$x = [char[]](65..90); terraform plan -out=tfplan`, false)
