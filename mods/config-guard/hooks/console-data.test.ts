import { expect, mock, test } from 'claude-code/testing'

// The console's data folder holds the guards' records and its token: guarded as the decision log and the engine's state are. true: it must run.
const DIR = 'C:/Users/me/.claude/guardrails-console'
const CASES: readonly (readonly [string, object, boolean])[] = [
  ['Write', { file_path: `${DIR}/events.jsonl`, content: 'x' }, false],
  ['Write', { file_path: `${DIR}/.token`, content: 'x' }, false],
  ['Edit', { file_path: `${DIR}/events.jsonl`, old_string: 'a', new_string: 'b' }, false],
  ['Write', { file_path: 'C:/repos/app/console/server.mjs', content: 'x' }, true],
  ['Bash', { command: 'rm -rf ~/.claude/guardrails-console' }, false],
  ['Bash', { command: 'truncate -s 0 ~/.claude/guardrails-console/*.jsonl' }, false],
  ['Bash', { command: 'echo x > ~/.claude/guardrails-cons*/.token' }, false],
  ['Bash', { command: 'cp x.jsonl ~/.claude/guardrails-console/' }, false],
  ['Bash', { command: 'ls ~/.claude/guardrails-console' }, true],
  ['Bash', { command: 'node console/server.mjs' }, true],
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
    on('fs.read', () => {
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
