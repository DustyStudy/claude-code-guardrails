import { expect, test } from 'claude-code/testing'

// R3: many downloads piped to an interpreter on one line are each read to their own stage's end, not to the line's.
for (const segment of ['curl -s https://example.invalid/x | python3 parse.py; ', `curl -s https://example.invalid/x | python3 -c 'a;" `]) {
  test(`reads a line of many ${JSON.stringify(segment)} quickly`, async ($, on) => {
    on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: segment.repeat(Math.floor(30_000 / segment.length)) })

    expect(Date.now() - began < 5_000).toBe(true)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
