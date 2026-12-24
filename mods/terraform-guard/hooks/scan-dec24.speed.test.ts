import { expect, test } from 'claude-code/testing'

// A statement whose && two parts of one pattern could take was read 2^n ways: 24 of them took 18 s. The destroy after it must be denied.
const DESTROY = '(cd x); shift; "$@"; }\nrun a b\nterraform destroy -auto-approve'
const CASES: readonly (readonly [string, string, string, number])[] = [
  ...['local a="$1" && echo b; ', 'local a=$1 && echo b\n', 'local a="$1" && printf b; ', 'local a="$1" && '].flatMap(piece => [100, 1_500, 20_000].map(size => ['run() { ', piece, DESTROY, size] as const)),
  // The plain curl helper, on runs of its own pieces, unclosed.
  ...[['post() { curl ', '\\\n'], ['post() { curl ', '} '], ['post() { curl x | jq ', '\\"'], ['post() { curl x; };', '\n'], ['post() { curl x; }; post ', 'a '], ['post() { curl x; }; post "{', '\\"'], ['post() { curl x; }; post "{', '}']].flatMap(
    ([lead = '', piece = '']) => [100, 1_500, 60_000].map(size => [lead, piece, '', size] as const),
  ),
]

for (const [lead, piece, end, size] of CASES) {
  test(`judged quickly: ${JSON.stringify(lead + piece)} (${size})`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: lead + piece.repeat(Math.floor(size / piece.length)) + end })

    expect(Date.now() - began).toBeLessThan(4_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    if (end !== '') expect(hasRun).toBe(false)
  })
}
