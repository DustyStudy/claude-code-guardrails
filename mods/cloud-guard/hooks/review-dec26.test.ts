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
  ['Bash', `rtk ${RUN}`],
  ['PowerShell', `rtk proxy ${RUN}`],
  ['Bash', 'rtk -v kubectl delete namespace prod'],
  ['PowerShell', 'rtk -v kubectl delete namespace prod'],
  ['PowerShell', "& @('gcloud','x')[0] projects delete p --quiet"],
  ['PowerShell', "& @('kubectl','x')[0] delete namespace prod"],
  ['Bash', "& @('kubectl','x')[0] delete namespace prod"],
  ['Bash', `printf '%s\\0' ${RUN} | xargs -0 env`],
  ['PowerShell', `$b = '${RUN}'\nSet-Content x.ps1 $b; ./x.ps1`],
  ['PowerShell', `@{ a = ${RUN} }`],
]

const ALLOWED: readonly (readonly [string, string])[] = [
  ['Bash', `cat <<EOF > notes.md\nBuilt $(date "+(%s)"); ${RUN} is denied.\nEOF`],
  ['Bash', `(( x > 1 )) && echo a # ${RUN}`],
  ['Bash', `m=([x]='${RUN}'); echo "\${m[x]}"`],
  ['PowerShell', `-join [char[]](${codes})`],
  ['Bash', 'rtk kubectl get pods'],
  ['Bash', 'rtk -v kubectl get pods'],
  ['PowerShell', `$body = @'\nif ($a) {\n    Set-Content -Path $f -Value (ConvertTo-Json 3)\n}\nWrite-Output "done $count"\n'@\nSet-Content -Path tools.ps1 -Value $body`],
  ['Bash', `python3 -c "import os; h=os.environ['HOME']; print(h)"`],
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
