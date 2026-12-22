import { expect, test } from 'claude-code/testing'

// A client's shell escape that holds the same client again: read once each, where every level used to multiply the work.
const nested = (levels: number): string => (levels === 0 ? 'ls' : `mysql -ecccccc";system ${nested(levels - 1).replace(/["\\]/g, '\\$&')}"`)

// And 64 KB lines built to make the Dec 22 rules backtrack or rescan.
for (const big of [
  nested(6),
  nested(12),
  `psql <<< ${'"\\'.repeat(32_000)}`,
  `psql ${'<(a '.repeat(16_000)}`,
  `psql -f x.sql; echo ${'> x.sql '.repeat(8_000)}`,
  `psql -c "${'DELETE TOP ('.repeat(5_800)}"`,
  `psql -c "DELETE FROM a ${'(WHERE '.repeat(9_000)}"`,
  `psql -c "${'UPDATE a SET b=1 WHERE c=2 '.repeat(2_300)}"`,
  `psql -c "${'/*'.repeat(32_000)}"`,
  `rm -rf $d; for d in a${')'.repeat(63_000)}b`,
  `rm -rf $d;${'foreach ($d in '.repeat(4_200)}`,
  `ls | xargs ${'-n 1 '.repeat(12_000)}rm`,
  `${'cd a; '.repeat(10_600)}`,
  `${'"GIT_EDITOR='.repeat(5_300)}`,
  `node - <<'EOF'\n${'rm(\n'.repeat(15_000)}\nEOF`,
  `ls | xargs -n 1 rm;${'ls|xargs a;'.repeat(5_700)}`,
  'for d in a;[ -f $d/x ]&&rm -r $d;'.repeat(1_900),
  `rm -rf $d;${'for d in a;'.repeat(5_700)}`,
  `rm -rf $d;${'read -r '.repeat(7_800)}`,
  `cd build${' '.repeat(63_000)}& rm -rf *`,
  `psql -c '${'$a$ '.repeat(15_700)}'`,
  `psql -c '${'$$'.repeat(31_000)}'`,
]) {
  test(`a long or nested command is judged quickly: ${big.slice(0, 40)} (${big.length})`, async ($, on) => {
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
