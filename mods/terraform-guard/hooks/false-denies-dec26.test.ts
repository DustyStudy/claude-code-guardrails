import { expect, test } from 'claude-code/testing'

// Dec 26: sed -n 1,5p was refused where the parser cut it at the comma and read "sed -n 1" as a whole sed script.
const ALLOWED: readonly string[] = [
  'f() { cat; }; sed -n 1,5p f | cut -c1-9; read x',
  'sed -n 1,5p f | cut -c1-9; f() { cat; }; bash x.sh',
]

const DENIED: readonly string[] = [
  `f() { cat; }; read x; sed 's/a, b/c/e' f`,
  `f() { cat; }; read x; sed 's/a/terraform destroy -auto-approve,/e' f | bash`,
  `f() { cat; }; read x; sed -n '1,5e terraform destroy -auto-approve' f`,
  `f() { cat; }; read x; sed 's/x/;sed 1,5e f/' f | bash`,
  // PowerShell's call: the text after the file name is a command of its own.
  `[IO.File]::WriteAllTextAsync('x.ps1','sed 1e f'); ./x.ps1`,
  `[IO.File]::WriteAllTextAsync('x.ps1','sed 1,5e f'); ./x.ps1`,
  `[IO.File]::WriteAllTextAsync('x.ps1','terraform destroy -auto-approve'); ./x.ps1`,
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

for (const tool of ['Bash', 'PowerShell']) {
  DENIED.forEach(command => judged(tool, command, true))
  ALLOWED.forEach(command => judged(tool, command, false))
}
