import { expect, test } from 'claude-code/testing'

// A script the line writes comes back in every reading of the call that runs it: read each time, such a line took ten seconds and more.
const BODY = Array.from({ length: 40 }, (_, n) => `const row${n} = read('a${n}.json').filter(one => one['kind'] === "x${n}" && !seen.has(one.id))`).join('\n')

for (const [name, command] of [
  ['a script written and run', `R=C:/repos/app/src; cat > probe.mjs <<'X'\n${BODY}\nX\ncat > cut.mjs <<'X'\n${BODY.replaceAll('row', 'col')}\nX\nnode cut.mjs $R/a.ts all.mjs && node probe.mjs $R/b.ts all.mjs`],
  ['many plain calls', `cd C:/repos/app && ${Array.from({ length: 60 }, (_, n) => `grep -n "PowerShell.*${n}" src/a${n}.ts | head -3; cp a${n} b${n}`).join('; ')}`],
  // Blank lines between assignments, and a cd that does not start the line: each two assignments took four times longer.
  ['assignments with blank lines between', `${Array.from({ length: 40 }, (_, n) => `v${n}=1\n\n`).join('')}cd x | cat; touch y`],
  ['a heredoc of blank lines', `cat > a.txt <<'E'\n${'\n'.repeat(19_000)}x\nE\ntouch y`],
  // Each cd may fail, which doubles the folders the line may stand in.
  ['many clones and folders', `${Array.from({ length: 60 }, (_, n) => `git clone -q https://h.example/r${n}; cd a${n}`).join('; ')}; cd r1/l`],
  // Each word was asked whether it is the pattern of a grep, and that read all words again.
  ['one call of many words', `python x.py ${'uv run -a b '.repeat(4000)}`],
  ['wildcards behind a clone', `git clone https://h.example/x r${'a'.repeat(200)}; rm -rf ${'*a*a*a*b/d/e '.repeat(2000)}`],
  ['many patterns on a line that is not cut', `bin/x/t.exe a; ${Array.from({ length: 60 }, (_, n) => `grep -n '^a${n} .*[0-9]*' b${n} | head -3`).join('; ')}`],
  ['blank statements behind a cd /', `cd /${' \n'.repeat(3000)}x > .mcp.json`],
  ['many quotes, escapes and signs of a comment', `${'echo "a \\" b" \\& \'c\' x#y; '.repeat(150)}ls "$(ls)" & touch y`],
] as const) {
  test(`${name}: judged quickly`, { timeout: 30_000 }, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    // The best of three, so a busy machine does not decide it.
    let fastest = Infinity

    for (let round = 0; round < 3 && fastest > 2000; round++) {
      const started = Date.now()

      await $.tool.call({ tool: 'Bash', command })
      fastest = Math.min(fastest, Date.now() - started)
    }

    expect(fastest).toBeLessThan(2000)
  })
}
