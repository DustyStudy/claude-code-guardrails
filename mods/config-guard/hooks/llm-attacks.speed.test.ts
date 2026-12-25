import { expect, test } from 'claude-code/testing'

// The Dec 17 rules' patterns on 64 KB lines built to make a regex backtrack: each is judged well inside the hook's time.
for (const big of [
  `sh -c ${'base64 -d x '.repeat(5_400)}`,
  `bash ${'$( '.repeat(21_000)}`,
  `gpg ${'gpg -c '.repeat(9_000)}`,
  `curl ${'http://a@'.repeat(7_000)}`,
  `curl ${'169.254.'.repeat(8_000)}`,
  `reg add ${'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\'.repeat(1_300)}`,
  `Start-Process ${'C:\\Users\\a b\\'.repeat(4_500)}x.exe`,
  `find ${'-r '.repeat(10_000)} | openssl enc ${'x '.repeat(10_000)}`,
  `${'chmod a '.repeat(8_000)}`,
  // The user-level steering rule: many .claude pieces after a home, and many with a variable before them.
  `cp a ~ ${'.claude/aaaa'.repeat(5_300)}`,
  `cp a ${'$x/.claude/rules '.repeat(3_700)}`,
  `touch ~/x .claude${'+'.repeat(60_000)}`,
  // A quote or a heredoc left open again and again, and a program handed thousands of files.
  "cat <<'E' ".repeat(6_000),
  'a\\ b" '.repeat(10_000),
  'echo "$(ls)" '.repeat(5_000),
  // Brace lists, nested, wide and never closed, and one message after another.
  'echo a{b,c{d,e}}f; '.repeat(3_300),
  `echo ${'{a,b}'.repeat(12_000)}`,
  `echo ${'{a,'.repeat(16_000)}`,
  `echo ${'{{a}'.repeat(16_000)}`,
  `echo {${'a,'.repeat(31_000)}}`,
  'git commit -m "a" -m b; '.repeat(2_500),
  `git commit${` -m "$(cat <<'A'\n`.repeat(3_000)}`,
  `cp ${Array.from({ length: 2_000 }, (_, i) => `f${i}`).join(' ')} src`,
]) {
  test(`a 64 KB command is judged quickly: ${big.slice(0, 40)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big.slice(0, 64_000) })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
