import { expect, test } from 'claude-code/testing'
import { unreadable } from './shell'

// Dec 28: the search for heredoc bodies no shell reads, and for sed's line numbers, on long lines made to be searched again and again.
const fill = (one: (i: number) => string, length = 60_000) => {
  let text = ''

  for (let i = 0; text.length < length; i++) {
    text += one(i)
  }

  return text
}
const LINES: Record<string, string> = {
  'blanks behind sed': `sed ${' '.repeat(60_000)}x`,
  'options behind sed': `sed${' -n'.repeat(20_000)} x`,
  'names set to numbers': `${fill(i => `a${i}=1; `)}sed -n "$a1,5p" f`,
  'sed after sed': fill(i => `sed -n "$((n+${i})),$((n+1))p" f; `, 20_000),
  'files with no extension': fill(i => `cat > f${i} <<'E'\nx\nE\n`),
  'files that are run': fill(i => `cat > f${i}.py <<'E'\nx = 1\nE\npython f${i}.py\n`, 20_000),
  'names in a body': `cat > x.py <<'E'\n${fill(i => `> a${i} `)}\nE\nbash y; python x.py`,
  'heredocs never closed': fill(() => `cat > x.py <<'E'\n`),
}

for (const [name, line] of Object.entries(LINES)) {
  test(`is read quickly: ${name}`, () => {
    const start = performance.now()

    unreadable(line)
    expect(performance.now() - start).toBeLessThan(2_000)
  })
}
