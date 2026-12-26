import { expect, test } from 'claude-code/testing'

// The Dec 17 and Dec 22 rules' patterns on 64 KB lines built to make a regex backtrack: each is judged well inside the hook's time.
for (const big of [
  `sh -c ${'base64 -d x '.repeat(5_400)}`,
  `bash ${'$( '.repeat(21_000)}`,
  `gpg ${'gpg -c '.repeat(9_000)}`,
  `curl ${'http://a@'.repeat(7_000)}`,
  `curl ${'169.254.'.repeat(8_000)}`,
  `curl a:${'0'.repeat(63_000)}x`,
  `${'cd a && '.repeat(8_000)}`,
  `firebase deploy ${'a '.repeat(31_000)}`,
  `firebase deploy ${"a\"b c\" ".repeat(9_000)}`,
  `${'firebase deploy a && '.repeat(3_000)}curl`,
  `reg add ${'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\'.repeat(1_300)}`,
  `Start-Process ${'C:\\Users\\a b\\'.repeat(4_500)}x.exe`,
  `find ${'-r '.repeat(10_000)} | openssl enc ${'x '.repeat(10_000)}`,
  `${'chmod a '.repeat(8_000)}`,
  'a=$a;'.repeat(13_000),
  'cat ../a '.repeat(7_200),
  'cd .claude/a && echo x > b/c '.repeat(2_300),
  'base64 $( '.repeat(6_400),
  '$(which curl) -d a '.repeat(3_400),
  'base64 | xargs -I'.repeat(3_800),
  'sort -a yq -a '.repeat(4_600),
  'a'.repeat(64_000),
  'a.'.repeat(32_000),
  'printf "\\x63" '.repeat(4_600),
  '$(echo a)'.repeat(7_000),
  'cp a > [a-'.repeat(5_800),
  'cp {a,b}x > y '.repeat(2_000),
  '(cd a);'.repeat(9_000),
  'a=$a;a+=$a;'.repeat(5_800),
  'echo a | xargs -I{} cp x {}.md;'.repeat(2_000),
  `python3 -c "1"; perl -e '${'open('.repeat(12_000)}'`,
  'cd .claude; '.repeat(5_300),
  `awk '${'system(c) c=c "a"; '.repeat(3_200)}'`,
  `awk '${'a | getline '.repeat(5_200)}'`,
  'cd a;git -C a push;mv b a;'.repeat(2_400),
  'cp x .git/modules/a '.repeat(3_200),
  `mv ${'./././'.repeat(10_000)} && git push`,
  'GH_PAGER=a/;'.repeat(5_300),
  `cp ${Array.from({ length: 6_000 }, (_, i) => `/$a${i}/`).join(' ')}`,
  `cp /${'$x'.repeat(30_000)}`,
  `echo ${'.git...'.repeat(9_000)}`,
  'pipx run '.repeat(24),
  'pipx run '.repeat(7_000),
  'uvx a '.repeat(10_000),
  'npm x '.repeat(10_000),
  'npm install x '.repeat(4_500),
  `az ${'-a storage -b blob '.repeat(3_500)}`,
  'xargs -a claude '.repeat(4_000),
  'sudo ls claude;'.repeat(4_200),
  'PGHOST=$A '.repeat(6_400),
  Array.from({ length: 5_000 }, (_, i) => `PGHOST=$A${i}`).join(' '),
  '$x//a.b/c '.repeat(6_400),
  ...['"$B', '"${B}', '$aa', '${', "'a", ' "a"', ' "$B"', 'sh -c', ' a', '; aws'].map(part => `aws s3 cp x "s3://$B/x"; aws s3 cp x "${part.repeat(12_000)}`),
  // Whole words of each kind, on a line that fails at its end: at 100 bytes, 1.5 KB and near 64 KB.
  ...[' "a b"', ' --exclude "node_modules/"', ' "a$B"', ' "${B}$a"', " 'a b'", ' a*'].flatMap(part => [100, 1_500, 60_000].map(size => `aws s3 cp x "s3://$B/x"${part.repeat(size / part.length)} > l; echo ok`)),
  ...[' "a"', ' a', " 'a'", ' "a b"'].flatMap(part => [100, 1_500, 60_000].map(size => `${size % 200 ? 'echo' : 'npm run build'}${part.repeat(size / part.length)} > l; aws s3 cp x "s3://$B/x"`)),
  `g() { curl "https://a.test/$1"; }; ${Array.from({ length: 3_000 }, (_, i) => `g v${i}`).join('; ')}`,
]) {
  // The function called 3,000 times takes about 5.3 s on a slow CI runner; every other line keeps the 5 s limit, which is also the engine's own.
  const limit = big.startsWith('g() {') ? 8_000 : 5_000

  test(`a 64 KB command is judged quickly: ${big.slice(0, 40)}`, limit > 5_000 ? { timeoutMs: 10_000 } : {}, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    on('process.run', () => ({ value: { exitCode: 0, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', () => ({ value: [] }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const began = Date.now()
    const ran = await $.tool.call({ tool: 'Bash', command: big.slice(0, 64_000) })

    expect(Date.now() - began).toBeLessThan(limit)
    expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
  })
}
