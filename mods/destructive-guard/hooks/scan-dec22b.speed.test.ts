import { expect, test } from 'claude-code/testing'

const chain = (count: number) => Array.from({ length: count }, (_, i) => `git config alias.${'abcd'[i % 4]} '${['b', 'c', 'd', 'status'][i % 4]} ${i}'; `).join('')
const long = 'a'.repeat(44)

// Lines built to make the second batch of Dec 22 rules backtrack or rescan.
for (const big of [
  // F566: every alias of a chain with many bodies, followed at every level.
  `${chain(160)}git a`,
  `${chain(1_600)}git a`,
  `git config alias.a status;${'git a;'.repeat(9_000)}`,
  // F615: a -regex of the command's own against a path of its own.
  `find ${long} -regex '(a|a)*b' -delete`,
  `find ${long} -regex '${'(a|a)'.repeat(40)}b' -delete`,
  `find ${long} -regex '${'a?'.repeat(44)}${'a'.repeat(44)}b' -delete`,
  `find ${long} -regex '${'.*'.repeat(200)}b' -delete`,
  `find /${long} ${"-regex 'a*a*a*b' ".repeat(3_000)}-delete`,
  `find /${long} -path '${'*a'.repeat(240)}b' -delete`,
  `find ${'a'.repeat(30_000)} -path '${'*a'.repeat(240)}b' -delete`,
  `fd '(a|a)*b' ${long} -x rm -rf`,
  `find . -name '${'*'.repeat(60_000)}x' -delete`,
  // The listings, folders, config and dashed programs.
  `git checkout -- $(x);${'git ls-files|sort;'.repeat(3_400)}`,
  `${'git rm -f $(x);'.repeat(4_200)}`,
  `${'git-push -f o x;'.repeat(3_900)}`,
  `${'cd a;rm -r b;'.repeat(4_800)}`,
  `cd /;${'rm -r b'.repeat(1)}${' b'.repeat(31_000)}`,
  `${'cd /srv/a;rm -r b;'.repeat(3_500)}`,
  `git x ${'GIT_CONFIG_KEY_0=core.pager '.repeat(2_300)}`,
  `git x ${'"GIT_CONFIG_GLOBAL='.repeat(3_300)}`,
  `rm -rf ${'$(ls '.repeat(2_000)}`,
  `${'rm -rf $(ls a);'.repeat(2_000)}`,
  `git clone ${'-c a=b '.repeat(9_000)}`,
]) {
  test(`a long or nested command is judged quickly: ${big.slice(0, 40)} (${big.length})`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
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
