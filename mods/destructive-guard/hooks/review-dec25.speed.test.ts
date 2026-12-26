import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the Dec 25 review backtrack, rescan or read the line again.
const LINES: string[] = [
  'npx rimraf a; '.repeat(4_500),
  'rimraf '.repeat(9_000),
  `rimraf a; npx ${'-a '.repeat(21_000)}`,
  `rimraf a; ${'npx -a 1 '.repeat(7_000)}`,
  `rimraf a; ${'a/'.repeat(31_000)}`,
  `rimraf a;${' '.repeat(63_000)}x`,
  `rclone${' '.repeat(63_000)}x`,
  `node -e "${'rimraf('.repeat(9_000)}"`,
  `(${'gci '.repeat(15_000)}`,
  '(gci a).'.repeat(8_000),
  '| % { '.repeat(10_000),
  '$a.DeleteFolder('.repeat(4_000),
  `for %i in (${'a '.repeat(30_000)}`,
  'for %i in (a) do '.repeat(3_700),
  `for %i in (a) do ${'%i '.repeat(20_000)}`,
  "([Environment]::GetFolderPath('UserProfile')".repeat(1_400),
  'join-path '.repeat(6_300),
  `tar --remove-files ${'-C a b '.repeat(9_000)}`,
  `curl -X DELETE ${'https://api.github.com/repos/o/r/x '.repeat(1_800)}`,
  `curl https://api.github.com/x -d "${'force '.repeat(10_000)}"`,
  `python3 -c "${"delete('https://api.github.com/repos/".repeat(1_700)}"`,
  // Second pass.
  `node -e "require('rimraf');${'const a=require(1);'.repeat(3_300)}"`,
  `node -e "require('rimraf');${Array.from({ length: 2_000 }, (_, i) => `const a${i}=require('rimraf');`).join('')}"`,
  `node -e "require('fs-extra');${'remove( '.repeat(8_000)}"`,
  `node -e "require('fs-extra')${' '.repeat(60_000)}"`,
  `rclone move ${'--config a '.repeat(5_500)}`,
  'rclone delete a; '.repeat(3_500),
  "$p='a';".repeat(4_000) + '$f.DeleteFolder($p);'.repeat(1_500),
  '[a]::DeleteDirectory('.repeat(3_000),
  '.GetFolder('.repeat(5_500),
  '(Resolve-Path '.repeat(4_500),
  'foreach (a) { b '.repeat(4_000),
  '(gci a).ForEach({ '.repeat(3_500),
  'forfiles /C "cmd /c del @path" & '.repeat(1_800),
  `forfiles /P a /C "${'@path '.repeat(10_000)}"`,
  `python3 -c "${"u='https://api.github.com/repos/o/r';requests.delete(u);".repeat(1_000)}"`,
  `python3 -c "${"requests.delete('https://api.github.com/x')\n".repeat(1_300)}"`,
  `curl -X PATCH https://api.github.com/x -d "${'sha: '.repeat(12_000)}"`,
  'Clear-Content a*; '.repeat(3_400),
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
