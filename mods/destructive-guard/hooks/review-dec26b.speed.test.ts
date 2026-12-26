import { expect, test } from 'claude-code/testing'

// Lines built to make the xargs reader and the rules of the second Dec 26 review backtrack, rescan or read the line again.
const LINES: string[] = [
  `echo a ${'| xargs echo b '.repeat(4_200)}`,
  `echo a ${'| cat '.repeat(9_000)}| xargs rm`,
  `${'('.repeat(60_000)}echo a | xargs rm`,
  `${'{ echo a; '.repeat(6_000)}`,
  `${'(echo a) | '.repeat(5_500)}xargs rm`,
  `echo ${'a '.repeat(30_000)}| xargs -n1 rm`,
  `echo ${'a '.repeat(20_000)}| xargs -I{} rm ${'{}'.repeat(10_000)}`,
  `printf '${'%s '.repeat(400)}' ${'a '.repeat(28_000)}| xargs rm`,
  `printf '%s\\n' ${'a '.repeat(28_000)}| parallel rm {}`,
  `echo ${`"a'`.repeat(20_000)} | xargs rm`,
  `echo a | xargs sh -c "${`echo a | xargs sh -c '`.repeat(2_800)}`,
  'timeout 5 xargs '.repeat(4_000),
  `gh repo list ${'| xargs -I@ gh api -X DELETE repos/@ '.repeat(1_700)}`,
  'gh repo list '.repeat(4_900),
  `gh api ${'a/repos '.repeat(8_000)}`,
  '${GITHUB_API_URL:'.repeat(3_600),
  `curl "https://api.github.com/${'" + "a'.repeat(8_000)}"`,
  `irm ${'https://api.github.com/a'.repeat(2_600)}`,
  '$((Get-Item '.repeat(5_000),
  '$($global:HOME '.repeat(4_000),
  `rm -rf ${'${global:HOME}/a '.repeat(3_500)}`,
]

for (const line of LINES) {
  const command = line.slice(0, 64_000)

  test(`a long or nested command is judged quickly: ${command.slice(0, 80)} (${command.length})`, async ($, on) => {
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
