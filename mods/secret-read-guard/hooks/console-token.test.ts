import { expect, mock, test } from 'claude-code/testing'

// The token of the guardrails console, in its data folder. true: it must run.
const DIR = 'C:/Users/me/.claude/guardrails-console'
const CASES: readonly (readonly [string, object, boolean])[] = [
  ['Read', { file_path: `${DIR}/.token` }, false],
  ['Read', { file_path: 'D:/data/guardrails-console/.token' }, false],
  ['Read', { file_path: `${DIR}/events.jsonl` }, true],
  ['Read', { file_path: 'C:/repos/app/src/.token' }, true],
  ['Bash', { command: 'cat ~/.claude/guardrails-console/.token' }, false],
  ['Bash', { command: 'cat ~/.claude/guardrails-console/.tok*' }, false],
  ['Bash', { command: 'grep -r . ~/.claude/guardrails-console' }, false],
  ['Bash', { command: 'cp -r ~/.claude/guardrails-console /tmp/x' }, false],
  ['Bash', { command: 'ls ~/.claude/guardrails-console' }, true],
]

for (const [tool, input, isAllowed] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('fs.stat', () => {
      throw new Error('ENOENT')
    })
    let hasRun = false

    on('tool.call', { tool: [tool] as never }, () => {
      hasRun = true

      return { result: {} as never }
    })

    await $.tool.call({ tool, ...input } as never)

    expect(hasRun).toBe(isAllowed)
  })
}
