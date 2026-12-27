import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the fifth Dec 26 review backtrack or read the line again.
const GET = 'curl https://x.test/i '
const KEEP = 'x=$(curl https://x.test/i); '
const LINES: string[] = [
  `${GET}${'| { a; '.repeat(8_000)}`,
  `${GET}| ${'if a; then '.repeat(5_500)}`,
  `${GET}| ${'{ a; } | '.repeat(6_500)}`,
  `${GET}| if a; then ${'b; '.repeat(20_000)} fi`,
  `${GET}| if a; then ${'read a b; '.repeat(6_000)} fi`,
  `${GET}| if a; then ${'x=$(cat) '.repeat(6_500)} fi`,
  `${GET}| if a; then ${"echo 'a "}${'" '.repeat(29_000)} fi`,
  `${GET}| if a; then ${'$('.repeat(30_000)}`,
  `${GET}| if a; then ${'('.repeat(61_000)}`,
  `${GET}| if a; then ${'# a '.repeat(15_000)}`,
  `${GET}| case ${'a in b) c;; '.repeat(5_000)}`,
  `${GET}| if a; then ${'bash -x '.repeat(7_500)}`,
  `${GET}| if a; then ${'sudo '.repeat(12_000)}`,
  `${'f() { a; }; '.repeat(5_000)}${GET}| f`,
  `${GET}${'| X=1 '.repeat(10_000)}`,
  `${GET}| ${'X=1 '.repeat(15_000)}`,
  `${KEEP}${'exec 3> a; echo $x >&3; '.repeat(2_500)}`,
  `${KEEP}${'tee a <<< $x; '.repeat(4_400)}`,
  `${KEEP}${'read a < <(curl x); '.repeat(3_100)}`,
  `${KEEP}${'printf -v a %s $(curl x); '.repeat(2_400)}`,
  `${KEEP}cat > a.sh <<EOF\n${'$x; '.repeat(15_000)}\nEOF\nsh a.sh`,
  `${'bash -c "curl x | if a; then b; fi"; '.repeat(1_700)}`,
  `$r = 'build'; ${'& $r $r; '.repeat(6_500)}`,
  `$r = 'build'\n${'& $r a\n'.repeat(8_000)}`,
  `${"V='!npm ci' GIT_CONFIG_KEY_0=alias.a git z; ".repeat(1_300)}`,
  `${"git rebase -x 'npm ci' a; ".repeat(2_300)}`,
  `mix do ${'a, '.repeat(20_000)}`,
  `echo '${'@'.repeat(60_000)}'${" | sed 's/@/@@/g'".repeat(12)} | sh`,
  `echo '${'@'.repeat(60_000)}' | sh`,
  `echo '${'@'.repeat(60_000)}'${" | sed 's/@/#/g;s/#/@/g'".repeat(49)} | sh`,
  `echo a${' | tr . @'.repeat(6_000)} | sh`,
  `${'echo a.b | tr . @; '.repeat(3_000)}sh`,
  `${'V=a.b; echo $V | tr . @; '.repeat(2_400)}sh`,
]

for (const line of LINES) {
  const command = line.slice(0, 64_000)

  test(`a long command is judged quickly: ${command.slice(0, 60)} ... ${command.slice(-40)} (${command.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command })

    expect(Date.now() - began).toBeLessThan(5_000)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
