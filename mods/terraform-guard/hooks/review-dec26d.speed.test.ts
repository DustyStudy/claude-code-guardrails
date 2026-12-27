import { expect, test } from 'claude-code/testing'

// Text edits that grow a line, or whose pattern repeats, stop at the parser's work limit: each is judged well inside the hook's 10 s
// and in little memory.
const GROWS = `s/a/${'a'.repeat(16)}/g`
const times = (count: number, part: string, between: string) => Array.from({ length: count }, () => part).join(between)
const slowEchoes = times(12, `echo '${'a'.repeat(4_000)}' | ${times(7, "sed 's/a*b/x/g'", ' | ')} | sh`, '; ')

const COMMANDS: readonly (readonly [tool: string, command: string])[] = [
  ['Bash', `echo a | ${times(8, `sed '${GROWS}'`, ' | ')} | sh`],
  ['Bash', `echo a | ${times(16, `sed '${GROWS}'`, ' | ')} | sh`],
  ['Bash', `echo a | sed '${times(16, GROWS, ';')}' | sh`],
  ['Bash', slowEchoes],
  ['Bash', `${'echo a '.repeat(9_000)}| xargs a`],
  ['Bash', `${'echo "a" '.repeat(7_000)}| rev`],
  ['Bash', `${"printf 'a' ".repeat(5_800)}| rev | sh`],
  ['Bash', `echo "${'echo a '.repeat(9_000)}" | rev`],
  ['Bash', `P=dev; aws --profile $P sts x; ${slowEchoes}`],
  ['Bash', `${'('.repeat(20_000)}echo a${')'.repeat(20_000)} | rev | sh`],
  ['Bash', `${'{ '.repeat(20_000)}echo a | rev | sh`],
  ['Bash', `npm pkg set ${'"scripts.x=terraform plan" '.repeat(2_000)}; npm run x`],
  ['Bash', `cat "a${'/$X'.repeat(15_000)}/"`],
  ['Bash', `python3 -c "a='${'x'.repeat(200)}'; ${'x(a); '.repeat(9_000)}"`],
  ['PowerShell', times(13, `& ('${'a'.repeat(4_000)}'${" -replace 'a*b','x'".repeat(15)})`, '; ')],
  ['PowerShell', `& ('a'${`.Replace('a','${'a'.repeat(16)}')`.repeat(16)})`],
  ['PowerShell', `& ('a'${` -replace 'a','${'a'.repeat(16)}'`.repeat(16)})`],
  ['PowerShell', `[string]::Concat(${"'a',".repeat(12_000)}'b') | iex`],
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
