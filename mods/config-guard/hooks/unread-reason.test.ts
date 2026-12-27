import { expect, mock, test } from 'claude-code/testing'

// Dec 26: a command that only a second reading could not read was denied as "its guard failed", which names nothing to change.
// It is still denied, now with what could not be read.
const COMMAND = "cd poc; sed -i 's/s = Session(); d = .*/s = Session(); d = g.evaluate(__import__(\"agentsec.sandbox\", fromlist=[\"ToolCall\"]).ToolCall(tool, args), s); d = (d.verdict.value, d.reasons)/' policies.py; python.exe policies.py 2>&1 | cut -c1-230"

test('a command a second reading cannot read is denied with the reason', async ($, on) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/home/me' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  let hasRun = false

  on('tool.call', { tool: ['Bash'] }, () => {
    hasRun = true

    return { result: {} as never }
  })

  const said = JSON.stringify(await $.tool.call({ tool: 'Bash', command: COMMAND } as never))

  expect(hasRun).toBe(false)
  expect(said).toContain('cannot be read')
  expect(said).not.toContain('guard failed')
})
