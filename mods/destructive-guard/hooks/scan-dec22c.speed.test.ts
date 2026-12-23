import { expect, test } from 'claude-code/testing'

// Lines built to make the third batch of Dec 22 rules backtrack or rescan.
for (const big of [
  // F369: a find's tests worked out for each guarded folder.
  `find ${Array.from({ length: 60 }, (_, i) => `/${'./'.repeat(i)}`).join(' ')} ${'-name home '.repeat(5_000)}-exec rm -rf {} +`,
  `find / ${'-name x -o '.repeat(5_500)}-name y -exec rm -rf {} +`,
  `find / ${Array.from({ length: 2_500 }, (_, i) => `-name x${i} -o `).join('')}-name y -exec rm -rf {} +`,
  `find / ${Array.from({ length: 2_500 }, (_, i) => `-name x${i}* -o `).join('')}-name y -exec rm -rf {} +`,
  `find / ${"'(' -name x -o ".repeat(4_000)}-exec rm -rf {} +`,
  `find / ${"-path '*/x*/y' ".repeat(4_000)}-delete`,
  `find / -name x ${'-delete '.repeat(8_500)}`,
  `cd /;${'cd /a;'.repeat(400)}find . ${'-name x '.repeat(7_000)}-exec rm -rf {} +`,
  // F366, F367, F278: long pipelines.
  `find ~ ${'| sort '.repeat(9_000)}| xargs ls`,
  `ls ~ ${'| sort '.repeat(9_000)}| xargs rm`,
  `${'git ls-files | xargs rm x;'.repeat(2_400)}`,
  `${"'a' | ".repeat(10_000)}ri`,
  `ls | grep ${'-a '.repeat(20_000)}| xargs rm`,
  `ls | xargs ${'-a '.repeat(20_000)}| xargs rm`,
  `ls | uniq ${'-a'.repeat(30_000)}| parallel x`,
  `${'ls a | parallel x '.repeat(3_000)}`,
  `${'@('.repeat(30_000)} | ri`,
  // The mirrors.
  `rsync --delete ${'a@b:c '.repeat(10_000)}`,
  `rsync --remove-source-files ${'x.git/ '.repeat(8_000)}`,
  // F483, F368: literals in code.
  `python3 -c "${"rmtree('a', ".repeat(5_000)}"`,
  `python3 -c "rmtree(${"'a' / ".repeat(9_000)}"`,
  `python3 -c "${"rmtree(Path('a') / 'b');".repeat(2_500)}"`,
  `ruby -e "${"rm_rf ['a'];".repeat(4_500)}"`,
  // F362, F380, F290
  `rd /s /q $(x) ${'%a!b'.repeat(15_000)}`,
  `claude ${'read '.repeat(12_000)}`,
  `claude ${'"\\'.repeat(20_000)}`,
  `${'gh api graphql;'.repeat(4_000)}`,
  `gh api graphql -f query='${'updateRef force:false '.repeat(2_800)}'`,
  // F373
  `${'echo a 2>&1 |& '.repeat(4_000)}psql`,
  // F480, F284
  `perl -e 'system ${'qx/'.repeat(20_000)}'`,
  `perl -e 'system ${'qx('.repeat(20_000)}'`,
  `perl -e 'system ${'q'.repeat(60_000)}'`,
  `perl -e 'system ${'q  '.repeat(20_000)}'`,
  `vim -c '${'!'.repeat(60_000)}'`,
  `expect -c '${'exec -a '.repeat(7_000)}'`,
  `expect -c '${'spawn x;'.repeat(7_000)}'`,
  `${'\n'.repeat(60_000)}|R`,
  `${'(/'.repeat(30_000)}|R`,
  `${"echo 'x' | R;".repeat(4_500)}`,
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
