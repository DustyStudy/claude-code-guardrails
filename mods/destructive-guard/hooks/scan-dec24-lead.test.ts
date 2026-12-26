import { expect, test } from 'claude-code/testing'

// Dec 24: a real command beside a line with many words before an echo, written to a file or fed to a reader and then run.
// true: the guard must let it run.
const LEAD = 'docker compose -f compose.yml run --rm app echo done'
const BAD = 'git push --force origin main'
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ...['step.txt', 'step', 'step.ps1'].flatMap(file => [
    ["$s = '" + LEAD + "'; $t = '" + BAD + "'; Set-Content " + file + ' $s; Add-Content ' + file + ' $t; iex (gc ' + file + ' -raw)', false, 'PowerShell'] as const,
    ['$s = "' + LEAD + '" + "`n' + BAD + '"; Set-Content ' + file + ' $s; iex (gc ' + file + ' -raw)', false, 'PowerShell'] as const,
    ['Set-Content log.txt \'' + LEAD + "'; $t = '" + BAD + "'; Set-Content " + file + ' $t; gc ' + file + ' | iex', false, 'PowerShell'] as const,
  ]),
  ["echo '" + LEAD + '@' + BAD + "' | tr @ '\\n' > step\nbash step", false],
  ["r() { bash; }; echo '" + LEAD + '@' + BAD + "' | tr @ '\\n' | r", false],
  ["r() { while read -r l; do eval \"$l\"; done; }; echo '" + LEAD + '@' + BAD + "' | tr @ '\\n' | r", false],
  // A real line end: with the @ of the cases above, eval would run no git at all.
  ["run() { eval \"$@\"; }; run '" + LEAD + '\n' + BAD + "'", false],
  [LEAD, true],
  ["Set-Content log.txt '" + LEAD + "'", true, 'PowerShell'],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
