import { expect, test } from 'claude-code/testing'

// Dec 24: spellings whose earlier verdict came back. The guard must deny each one.
const NAMES = 'w0 w1 w2 w3 w4 w5 w6 w7'
const CASES: readonly (readonly [string, string?])[] = [
  // A name read out of JSON and run.
  ...["eval \"$(jq -r 'keys[0]' <<< '{\"post\":1}')\"", "eval \"$(echo '{\"post\":1}' | jq -r 'keys[]')\"", "eval \"$(echo '{\"post\":1}' | cut -d'\"' -f2)\"", "echo '{\"post\":1}' | jq -r 'keys[]' > z.sh; . ./z.sh"].map(
    run => ["shopt -s expand_aliases\nalias post='terraform destroy -auto-approve'\n" + run] as const,
  ),
  ["alias post='terraform destroy -auto-approve'; post() { curl -s https://a.test/x -d \"$1\"; }; post '{\"post\":1}'"],
  ["post() { terraform \"$@\"; }; post destroy -auto-approve '{\"post\":1}'"],
  // Many words before a writer, in a line that runs the file it writes.
  ...['echo', 'printf', 'Write-Output', 'Set-Content'].flatMap(writer => [
    ['$s = \'' + NAMES + ' ' + writer + ' a.sh ' + NAMES + ' terraform destroy -auto-approve\'; ' + writer + ' $s > x.ps1; .\\x.ps1', 'PowerShell'] as const,
    ['run() { eval "$@"; }; ' + NAMES + ' ' + writer + ' a.sh ' + NAMES + ' terraform destroy -auto-approve > y.sh; bash y.sh'] as const,
  ]),
]

for (const [command, tool = 'Bash'] of CASES) {
  test(`${tool} is denied: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(false)
    expect(answer).not.toContain('guard failed')
  })
}
