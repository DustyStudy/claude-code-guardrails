import { expect, test } from 'claude-code/testing'

// Text edits that grow a line, or whose pattern repeats, stop at the parser's work limit here too.
const GROWS = `s/a/${'a'.repeat(16)}/g`
const times = (count: number, part: string, between: string) => Array.from({ length: count }, () => part).join(between)

const COMMANDS: readonly (readonly [tool: string, command: string])[] = [
  ['Bash', `echo a | ${times(16, `sed '${GROWS}'`, ' | ')} | sh`],
  ['Bash', times(12, `echo '${'a'.repeat(4_000)}' | ${times(7, "sed 's/a*b/x/g'", ' | ')} | sh`, '; ')],
  ['PowerShell', times(13, `& ('${'a'.repeat(4_000)}'${" -replace 'a*b','x'".repeat(15)})`, '; ')],
]

for (const [tool, command] of COMMANDS) {
  test(`${tool} is judged in time: ${command.slice(0, 60)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: [tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(Date.now() - start).toBeLessThan(5_000)
    expect(answer).not.toContain('guard failed')
  })
}
