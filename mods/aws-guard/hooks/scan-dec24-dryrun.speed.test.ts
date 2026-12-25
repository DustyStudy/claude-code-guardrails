import { expect, test } from 'claude-code/testing'

// A dry run given on a condition: runs of the expression's own pieces, unclosed.
const PIECES = ['aws s3 rm ', '--profile a ', '--profile ', ' ', '${R:+', ' ${R:+--dryrun}', 'a ${R:+--dryrun', '; do ', 'aws s3 rm a ${R:+--dryrun} ']

for (const piece of PIECES) {
  for (const size of [100, 1_500, 60_000]) {
    test('judged quickly: ' + JSON.stringify(piece) + ' (' + size + ')', async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

      const began = Date.now()
      const ran = await $.tool.call({ tool: 'Bash', command: 'aws s3 rm ' + piece.repeat(Math.floor(size / piece.length)) + '${R:+--dryrun}' })

      expect(Date.now() - began).toBeLessThan(4_000)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
