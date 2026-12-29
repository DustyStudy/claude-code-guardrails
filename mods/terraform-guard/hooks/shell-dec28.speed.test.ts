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
  'awk after awk beside a written name': `cat > x.md <<'E'\nx\nE\n${'; awk system | sh '.repeat(3_300)}\nx.md`,
  'a written name piped to awk': `cat > x.md <<'E'\nx\nE\n${'x.md | awk system '.repeat(3_300)}`,
  'folders behind an assignment': `cat > x.md <<'E'\nx\nE\nA=${'a/'.repeat(28_000)} x.md`,
  'options of a wrapper': `cat > x.md <<'E'\nx\nE\n${'; sudo -u a -u b -- -k 5 '.repeat(2_200)}x.md`,
  'encoded words beside code that decodes': `python - <<'E'\nimport base64\n${fill(i => `a('${btoa(`some words ${i}`)}')\n`, 50_000)}\nE`,
  'code files that may be imported': `${fill(i => `cat > f${i}.py <<'E'\nx\nE\n`, 40_000)}python -m z`,
  'words a shell puts together': `python - <<'E'\n${'${a `'.repeat(12_000)}\nE`,
  'shells beside a document': `cat > x.md <<'E'\nx\nE\n${'sh a '.repeat(12_000)}`,
  'made words beside a document': `cat > x.md <<'E'\nx\nE\n${'$a {b '.repeat(10_000)}`,
  'options of sed beside code': `python - <<'E'\nx\nE\nsed ${'-n '.repeat(18_000)}f`,
  'names built from names in code': `python - <<'E'\na0 = 'x'\n${fill(i => `a${i + 1} = a${i} + 'x'\n`, 50_000)}\nE`,
  'edited strings in code': `python - <<'E'\n${"f('a b'.replace('a', 'b'))\n".repeat(2_000)}\nE`,
  'strings joined in code': `python - <<'E'\n${"'a' + ".repeat(9_000)}'b'\nE`,
  'files of code beside a runner': `${fill(i => `cat > f${i}.py <<'E'\nsh x\nE\n`, 40_000)}make x`,
  'lines that end a body in a substitution': `cat <(cat > x.md <<'E'\n${'E)\n'.repeat(18_000)}\nE\n)`,
  'lines that end a body behind a substitution': `x=$(y)\n${fill(i => `cat > f${i}.md <<'E'\nE)\nE\n`, 40_000)}`,
  'code files that start a program beside inline code': `${fill(i => `cat > f${i}.py <<'E'\nexec(1)\nE\n`, 40_000)}python -c 'import z'`,
  'thirty code files beside a long line of inline code': `${fill(i => `cat > f${i}.py <<'E'\nexec(1)\nE\n`, 850)}python -c 'import z'${'; python f1.py'.repeat(3_500)}`,
  'names that read fills': `cat > x.md <<'E'\nx\nE\n${'read a < y; $b '.repeat(4_000)}x.md`,
  'wrappers around a written name':`cat > x.md <<'E'\nx\nE\n${'; env -a -b A=1 '.repeat(3_500)}x.md`,
}

for (const [name, line] of Object.entries(LINES)) {
  test(`is read quickly: ${name}`, () => {
    const start = performance.now()

    unreadable(line)
    expect(performance.now() - start).toBeLessThan(2_000)
  })
}
