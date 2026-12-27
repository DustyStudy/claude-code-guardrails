import { expect, mock, test } from 'claude-code/testing'

// Dec 26: a command that only a second reading could not read was denied as "its guard failed", which names nothing to change.
// It is still denied, now with what could not be read.
const COMMAND = "P=probe1.py && sed -i 's/\\.encode() + b\"\\\\n\")/.encode())/; s/^for v in sys.argv\\[1:\\]:/CMDS = [c for c in CMDS if c in ([\"checkout\", \"side\"])]\\nfor v in sys.argv[1:]:/' $P && python.exe $P utf16"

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
