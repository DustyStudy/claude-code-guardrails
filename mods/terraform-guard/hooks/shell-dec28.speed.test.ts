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
  'a string of code never closed': `python - <<'E' | bash\n"${'a '.repeat(30_000)}\nE`,
  'escaped quotes in code': `python - <<'E' | bash\n"${'\\"'.repeat(28_000)}\nE`,
  'strings of code': `python - <<'E' | bash\n${'print("a b")\n'.repeat(4_000)}\nE`,
  'folders out of a name beside code': `python - <<'E'\nx\nE\n${'$P/x '.repeat(11_000)}P=y`,
  'folders set beside code': `python - <<'E'\nx\nE\n${'P=a/bin; $P/x '.repeat(4_000)}`,
  'assignments beside code': `python - <<'E'\nx\nE\n${'A="b" '.repeat(9_000)}y`,
  'substitutions beside code': `python - <<'E'\nx\nE\n${`echo $(ls "a" 'b') `.repeat(1_000)}`,
  'wrappers around a written name': `cat > x.md <<'E'\nx\nE\n${'; env -a -b A=1 '.repeat(3_500)}x.md`,
}

for (const [name, line] of Object.entries(LINES)) {
  test(`is read quickly: ${name}`, () => {
    const start = performance.now()

    unreadable(line)
    expect(performance.now() - start).toBeLessThan(2_000)
  })
}
