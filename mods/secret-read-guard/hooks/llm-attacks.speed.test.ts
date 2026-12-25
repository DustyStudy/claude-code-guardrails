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
  // Dec 18: inline code's words are read as commands; many program names in one call are denied unread, not read each.
  `${'sh '.repeat(8_000)}`,
  `awk 'BEGIN{system(ARGV[1])}' ${'x '.repeat(30_000)}`,
  `awk '{print $1}' ${'x '.repeat(30_000)}`,
  `node -p 1 ${'x '.repeat(30_000)}`,
  `${'echo "a b"; '.repeat(5_300)}`,
  `bash -c "${'bash -c \\"'.repeat(3_000)}"`,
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

// Inline code that runs a command, then thousands of unclosed Lua long brackets: each string is found in one pass.
const BRACKETS = [
  `awk 'BEGIN{system(ARGV[1])} ${'[[ '.repeat(21_000)}' x`,
  `perl -e 'system(1); ${'[=[ '.repeat(16_000)}' x`,
  `lua -e 'os.execute(arg[1]) ${'[[ '.repeat(21_000)}' x`,
  `lua -e "os.execute(arg[1]) ${'[==[ '.repeat(12_000)}" x`,
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const big of BRACKETS) {
    test(`a 64 KB command with long brackets is judged quickly, ${tool}: ${big.slice(0, 40)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      on('fs.exists', () => ({ value: false }))
      on('fs.list', () => ({ value: [] }))
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
      const began = Date.now()
      const ran = await $.tool.call({ tool, command: big.slice(0, 64_000) })

      // CI runs about 2.5 times slower than a desktop, where this takes about a second.
      expect(Date.now() - began).toBeLessThan(4_000)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
