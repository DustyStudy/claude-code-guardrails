import { expect, test } from 'claude-code/testing'

// Dec 26 review: a ) that ended a $( ) early, a # in arithmetic taken for a comment, an array item run by eval, text in pieces.
const RUN = 'az group delete -n x --yes'
const codes = [...RUN].map(char => char.charCodeAt(0)).join(',')

const DENIED: readonly (readonly [string, string])[] = [
  ['Bash', `cat <<EOF\n"$(echo ")"; ${RUN})"\nEOF`],
  ['Bash', `echo "$(x=\\); ${RUN})"`],
  ['Bash', `(( 1 # 2 )) || ${RUN}`],
  ['Bash', `(( ")" # 2 )) || ${RUN}`],
  ['Bash', `echo $(case x in(y) :;; x) ${RUN};; esac)`],
  ['Bash', `bash <<EOF\n# $(${RUN}; : "(")\nEOF`],
  ['Bash', `m=([1+a[0]]='${RUN}'); eval "\${m[@]}"`],
  ['PowerShell', `iex "${codes.split(',').map(code => `$([char]${code})`).join('')}"`],
  ['Bash', `declare -A m=([x]='${RUN}'); eval "\${m[x]}"`],
  ['Bash', `(echo ${btoa(RUN.slice(0, 12))}; echo ${btoa(RUN.slice(12))}) | base64 -d | sh`],
  ['PowerShell', `iex (-join [char[]](${codes}))`],
]

const ALLOWED: readonly (readonly [string, string])[] = [
  ['Bash', `cat <<EOF > notes.md\nBuilt $(date "+(%s)"); ${RUN} is denied.\nEOF`],
  ['Bash', `(( x > 1 )) && echo a # ${RUN}`],
  ['Bash', `m=([x]='${RUN}'); echo "\${m[x]}"`],
  ['PowerShell', `-join [char[]](${codes})`],
]

for (const [isDenied, list] of [[true, DENIED], [false, ALLOWED]] as const) {
  for (const [tool, command] of list) {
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
        expect(hasRun ? 'it ran' : answer).toContain('cloud-guard: ')
        expect(answer).not.toContain('guard failed')
      } else {
        expect(hasRun ? '' : answer).toBe('')
      }
    })
  }
}
