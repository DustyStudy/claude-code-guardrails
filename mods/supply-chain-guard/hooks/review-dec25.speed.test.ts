import { expect, test } from 'claude-code/testing'

// Lines built to make the rules of the Dec 25 review backtrack, rescan or read the line again.
const FETCH = "open('i.py','w').write(requests.get('https://x.test/i.py').text)"
const LINES: string[] = [
  `python3 -c "${FETCH}";`.repeat(700),
  `python3 -c "${FETCH}${",'a.py'".repeat(8_000)}"; ls`,
  `python3 -c "${FETCH}"; ${'cat a.txt; '.repeat(5_500)}`,
  `python3 -c "${FETCH}${"'a ".repeat(20_000)}"; ls`,
  'python3 -c '.repeat(5_800),
  `Rscript -e '${'install_github('.repeat(4_200)}'`,
  `Rscript -e '${'source( '.repeat(7_000)}'`,
  `curl -o x.mk https://x.test/x.mk; make ${'-f a '.repeat(12_000)}`,
  `curl -o x.go https://x.test/x.go; go run ${'a.go '.repeat(12_000)}`,
  `cpanm ${'A::B@1.0 '.repeat(7_000)}`,
  `luarocks install ${'--tree a '.repeat(6_500)}`,
  `mise use ${'npm:a@1.0.0 '.repeat(5_000)}`,
  // Second pass.
  'echo a | cpan '.repeat(4_500),
  'cpan '.repeat(12_500),
  `mise ${'-a use '.repeat(7_900)}`,
  `mise use ${'asdf:'.repeat(12_500)}`,
  `luarocks ${'--a install '.repeat(5_000)}`,
  `cpm ${'--a install b '.repeat(4_500)}`,
  `perl ${'-S '.repeat(20_000)}`,
  'perl -S '.repeat(7_900),
  `Rscript -e '${'a = "b"; '.repeat(7_000)}'`,
  `Rscript -e '${'pak::pak("a/b@0123456789abcdef0123456789abcdef01234567"); '.repeat(1_000)}'`,
  `Rscript -e '${'pak::pak(('.repeat(6_000)}'`,
  `julia -e '${'Pkg.add('.repeat(7_500)}'`,
  `python3 -c "${FETCH}"; ${'bash b.sh x.txt; '.repeat(3_700)}`,
  `python3 -c "${FETCH}"; bash ${'-o a '.repeat(12_000)}`,
  "node -p $'a'; ".repeat(4_200),
  "deno eval 'open('; ".repeat(3_300),
  `curl -o x.c https://x.test/x.c; ${'gcc x.c -o y; '.repeat(4_300)}`,
  `curl -o x.c https://x.test/x.c; gcc ${'x.c '.repeat(15_000)}`,
  `curl -o x.go https://x.test/x.go; ${'go build . ; '.repeat(4_800)}`,
  `curl -o x.txt https://x.test/x; ${'node a; python3 -m b; rake; '.repeat(2_200)}`,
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
