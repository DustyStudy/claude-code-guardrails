import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the fifth Dec 26 review backtrack or read the line again.
const LINES: string[] = [
  `echo --hard | ${'while read f; do '.repeat(3_700)}`,
  `echo --hard | ${'while true; do read f; '.repeat(2_700)}`,
  `echo --hard | ${'{ read f; '.repeat(6_200)}`,
  `echo --hard | while read ${'-r '.repeat(20_000)}`,
  `echo --hard | while read ${'a '.repeat(30_000)}; do git add $a; done`,
  `echo --hard | while ${'read '.repeat(12_000)}`,
  `echo --hard | while ${' '.repeat(60_000)}read f`,
  `while read f; do git add $f; done <<EOF\n${'a b c\n'.repeat(10_000)}EOF`,
  `${'read f <<< x; '.repeat(4_500)}`,
  `${'done < <(sort <<< x | '.repeat(2_800)}read f`,
  `${Array.from({ length: 6_000 }, (_, i) => `read f${i}; `).join('')}done <<EOF\na\nEOF`,
  `read f; ${'echo a '.repeat(9_000)}; done <<EOF\na\nEOF`,
  `read f; ${'done '.repeat(12_000)}`,
  `read f; ${') > x '.repeat(10_000)}`,
  `read f; ${'<< x | '.repeat(9_000)}`,
  `dirname ${'a '.repeat(30_000)}| xargs ls`,
  `${'dirname a b '.repeat(5_300)}`,
  `git rev-parse ${"'a' ".repeat(15_000)}| xargs ls`,
  `${'a/'.repeat(31_000)}git rev-parse x | xargs ls`,
  `${';a/a/a'.repeat(10_000)} | xargs ls`,
  `curl -X DELETE ${'http://localhost/a '.repeat(3_300)}`,
  `${'gh api "repos/$A/a"; '.repeat(3_000)}`,
  `${Array.from({ length: 2_200 }, (_, i) => `gh api "repos/$A/${i}"; `).join('')}`,
  `curl -X DELETE https://x.test/${'/'.repeat(60_000)}`,
  `curl -X DELETE ${'/rest/api/1.0/projects/a'.repeat(2_600)}`,
  `python3 -c "import gitlab; ${'p = gl.projects.get(1); '.repeat(2_600)}"`,
  `python3 -c "import gitlab; ${'p.groups.get('.repeat(4_800)}"`,
  `${'pnpm wrangler d1 a; '.repeat(3_100)}`,
  `npx wrangler ${'d1 a a a a a '.repeat(5_000)}`,
  `glab alias set x "${'alias set x '.repeat(5_000)}"`,
  `echo '${'@'.repeat(60_000)}'${" | sed 's/@/@@/g'".repeat(12)} | sh`,
  `${'echo a.b | tr . @; '.repeat(3_000)}sh`,
]

for (const line of LINES) {
  const command = line.slice(0, 64_000)

  test(`a long command is judged quickly: ${command.slice(0, 60)} ... ${command.slice(-40)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
