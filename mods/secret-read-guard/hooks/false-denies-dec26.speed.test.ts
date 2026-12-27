import { expect, mock, test } from 'claude-code/testing'

// Long lines the readings of false-denies-dec26.test.ts walk: each must be settled before the hook times out.
const words = (count: number) => Array.from({ length: count }, (_, i) => `wd${i}x`).join(' ')
const LONG: readonly (readonly [string, string, boolean])[] = [
  // As many plain names in an unknown folder as are asked for, and more than that.
  ['Bash', `cd $D && cat ${words(900)}`, true],
  ['Bash', `cd $D && python - <<'E'\nopen('a').read()\n${words(900)}\nE`, true],
  ['Bash', `cd $D && cat ${words(1100)}`, false],
  ['Bash', `${"grep 'a|b' f; ".repeat(2000)}(x`, true],
  ['Bash', `echo a${' '.repeat(30_000)}(x`, true],
  ['Bash', `sed -n '${'/a/p;'.repeat(6000)}x' f`, true],
  ['Bash', `sed -n 's/${'[a'.repeat(15_000)}/x/p' f`, true],
  ['Bash', `sed -n 's/${'[[:a:]]'.repeat(4000)}/x/p' f`, true],
  ['Bash', `find docs ${"! -name 'x' ".repeat(2500)}| xargs cat`, true],
  ['Bash', `${"find docs ! -name 'x' | xargs cat; ".repeat(800)}cp a b`, true],
  ['PowerShell', `${"grep 'a|b' f | head; ".repeat(1400)}(x`, true],
]

for (const [tool, command, isAllowed] of LONG) {
  test(`${command.length} characters of ${tool} ${JSON.stringify(command).slice(0, 40)} are judged quickly`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.list', () => ({ value: [] as never }))
    let hasRun = false

    on('tool.call', () => {
      hasRun = true

      return { result: {} as never }
    })

    const start = performance.now()

    await $.tool.call({ tool, command } as never)
    expect(performance.now() - start).toBeLessThan(4000)
    expect(hasRun).toBe(isAllowed)
  })
}
