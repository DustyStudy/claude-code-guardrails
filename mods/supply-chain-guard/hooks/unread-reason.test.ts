import { expect, mock, test } from 'claude-code/testing'

// Dec 26: a command that only a second reading could not read was denied as "its guard failed", which names nothing to change.
// It is still denied, now with what could not be read. (Behind sed -n this block is read since Dec 28, behind --quiet it is not.)
const COMMAND = "node report.mjs | sed --quiet '/^ROOT/{x;s/^/x/;/^xx/q;x};p' | grep -v \" ok \""

test('a command a second reading cannot read is denied with the reason', async ($, on) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/home/me' })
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
