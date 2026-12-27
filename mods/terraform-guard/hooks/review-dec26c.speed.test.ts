import { expect, test } from 'claude-code/testing'

// The readings added on Dec 26 (text through filters, string edits, package scripts, called groups) on a line near 64 KB, well inside
// the hook's 10 s.
const long = (part: string, size = 60_000) => part.repeat(Math.ceil(size / part.length)).slice(0, size)

const COMMANDS: readonly (readonly [tool: string, command: string])[] = [
  ['Bash', long("echo 'abc' | rev | tr a b | ")],
  ['Bash', `echo '${long('abc ')}' | rev | tr a-z b-za | sed 's/a/b/g' | cut -c2- | sh`],
  ['Bash', long("rev <<< 'a b c'; ")],
  ['Bash', long('echo a, b, c, ')],
  ['Bash', `${long("sed 's/a/b/' <<< x | ")}sh`],
  ['Bash', `echo '{"scripts":{${long('"x":"terraform plan",')}}}' > package.json; npm run x`],
  ['Bash', long('make -f <(echo a); ')],
  ['Bash', long('a \\\n')],
  ['Bash', long('$TF $(echo a b); ')],
  ['Bash', `python3 -c "${long("c='a'; x(c+'b'); ")}"`],
  ['Bash', `awk 'BEGIN{${long('c="a"; x(c "b"); ')}}'`],
  ['PowerShell', long("'a'.Replace('a','b'); ")],
  ['PowerShell', `& 'a'${long(".Replace('a','b')")} x`],
  ['PowerShell', long("(a).a[0]; ")],
  ['PowerShell', long("& ('a','b')[0] ('c','d'); ")],
  ['PowerShell', long("Set-Alias t (gcm a); ")],
  ['PowerShell', `& ('a',${long("'b',")}'c') ('d')`],
  ['PowerShell', `(${long("'a',")}'b') -join ' ' | iex`],
]

for (const [tool, command] of COMMANDS) {
  test(`${tool}, 60 KB is judged in time: ${command.slice(0, 60)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', { tool: [tool] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const start = Date.now()
    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(Date.now() - start).toBeLessThan(5_000)
    expect(answer).not.toContain('guard failed')
  })
}
