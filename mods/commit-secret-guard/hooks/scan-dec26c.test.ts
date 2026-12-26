import { expect, mock, test } from 'claude-code/testing'

// Dec 26, third round: text gh and glab publish (pull requests, issues, releases, gists), and more tools that commit. Fake values built
// at run time, so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const STAGED = `diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -0,0 +1 @@\n+k = '${AWS}'\n`
const FILES: Record<string, string> = { 'body.md': `Deploy with ${AWS}`, 'out/log.txt': `x\n${AWS}\n`, 'ok.md': 'Adds a check', 'a b.md': `uses ${AWS}` }

const HOST_DENIED = [
  `gh pr create --title x --body "${AWS}"`,
  `gh pr create -t x -b"${AWS}"`,
  `gh pr edit 1 --body ${AWS}`,
  `gh pr comment 1 --body "see ${AWS}"`,
  `gh pr review 1 -c -b ${AWS}`,
  `gh pr merge 1 --squash --body ${AWS}`,
  `gh issue create --title "${AWS}"`,
  `gh issue comment 1 -b "${AWS}"`,
  `gh -R o/r issue comment 1 -b "${AWS}"`,
  `gh issue close 1 -c "${AWS}"`,
  `gh release create v1 --notes ${AWS}`,
  `glab mr create --description ${AWS}`,
  `glab mr note 1 -m ${AWS}`,
  `cd app && gh pr create --body "${AWS}"`,
  'gh pr create --title x --body-file body.md',
  'gh pr create --title x --body-file=body.md',
  'gh pr comment 1 -F body.md',
  'gh pr comment 1 -Fbody.md',
  'gh pr comment 1 -F "a b.md"',
  'gh issue create -t x -F ./body.md',
  'gh release create v1 -F body.md',
  'gh release create v1 out/log.txt',
  'gh release upload v1 "out/log.txt#Log"',
  'cd out && gh release upload v1 log.txt',
  'gh gist create body.md',
  'gh gist create ok.md body.md -d notes',
  'gh gist edit abc body.md',
  'glab snippet create -t x body.md',
  'cat body.md | gh gist create -',
  'gh pr create --title x --body "$(cat body.md)"',
  // Read by another reader, with options, or beside another file.
  'gh pr comment 1 -b "$(tail -n 50 out/log.txt)"',
  'gh pr comment 1 -b "$(head -20 body.md)"',
  'gh pr comment 1 -b "$(sed -n 1,50p body.md)"',
  'tail -50 out/log.txt | gh pr comment 1 -F -',
  'cat ok.md out/log.txt | gh pr comment 1 -F -',
  'cat body.md | head -5 | gh pr comment 1 -F -',
  'gh pr comment 1 --body "$(cat ok.md body.md)"',
  'gh pr comment 1 --body "$(cat "a b.md")"',
  // gh api and glab api post the same text.
  `gh api repos/o/r/issues/1/comments -f body="${AWS}"`,
  `gh api repos/o/r/issues/1/comments -fbody=${AWS}`,
  `gh api repos/o/r/pulls/1/comments/2/replies -f body="${AWS}"`,
  `gh api -X PATCH repos/o/r/pulls/1 -f body="see ${AWS}"`,
  `gh api repos/o/r/releases -f tag_name=v1 -f body=${AWS}`,
  `gh api gists -f 'files[a][content]=${AWS}'`,
  `gh api -H 'Accept: a' repos/o/r/issues/1/comments --raw-field body=${AWS}`,
  `glab api projects/1/issues/2/notes -f body=${AWS}`,
  'gh api repos/o/r/issues/1/comments -F body=@body.md',
  'gh api repos/o/r/issues/1/comments --input body.md',
  'gh api repos/o/r/issues/1/comments -f body="$(tail -n 5 out/log.txt)"',
]
const POWERSHELL_DENIED = [
  'Get-Content -Raw body.md | gh pr comment 1 -F -',
  'gh pr comment 1 -b (gc -Raw body.md)',
  'gh pr comment 1 -b (Get-Content -Path body.md)',
  'gh pr comment 1 -b (Get-Content -Path:body.md)',
  'gh pr comment 1 -b (gc ok.md,body.md)',
  'gh pr comment 1 -b (Get-Content body.md -Tail 20 | Out-String)',
]
// Bash's own redirection and here-document.
const BASH_DENIED = ['gh pr comment 1 -F <(tail -5 body.md)', 'tail -5 body.md 2>/dev/null | gh pr comment 1 -F -', `gh api repos/o/r/issues/1/comments -f body="$(cat <<'EOF'\nuse ${AWS}\nEOF\n)"`, 'gh gist create - < body.md', 'gh pr comment 1 -F - < body.md', `gh pr create --title x --body "$(cat <<'EOF'\nuse ${AWS}\nEOF\n)"`]
const HOST_ALLOWED = [
  'gh pr create --fill',
  'gh pr create --title x --body "Adds a check"',
  `gh pr create --title x --body "AKIA${'IOSFODNN7'}EXAMPLE is the sample key"`,
  'gh pr create --title x --body-file ok.md',
  'gh pr create --title x --body-file missing.md',
  'gh pr create --title x --body "$(cat ok.md)"',
  'gh gist create ok.md',
  'gh release create v1 dist/*',
  'gh release create v1 --generate-notes',
  'gh pr view 1',
  'gh pr list --search body.md',
  'gh issue list',
  'gh gist view abc',
  'gh pr checkout 1',
  'gh pr create --help',
  'cat ok.md; gh pr view 1',
  `gh search code ${AWS}`,
  // A file read for something else on the line: a login, a count, a search.
  'GH_TOKEN=$(cat body.md) gh pr create --fill',
  'cat body.md | gh auth login --with-token && gh pr create --fill',
  'tail -n 5 body.md; gh pr create --fill',
  'gh pr comment 1 -b "$(wc -l body.md)"',
  'gh pr comment 1 -b "$(tail -n 50 ok.md)"',
  'gh pr comment 1 -b "$(head -20 missing.md)"',
  'gh api repos/o/r/issues/1/comments -f body="Adds a check"',
  'gh api repos/o/r/issues/1/comments -F body=@ok.md',
  'gh api repos/o/r/issues/1/comments --jq ".[].body"',
  'gh api -X GET search/code -f q=body.md',
  `gh api -X GET search/code -f q=${AWS}`,
  `gh api -H "Authorization: Bearer ${AWS}" repos/o/r/issues/1/comments -f body=ok`,
]
const COMMITS = ['cog commit feat "add x"', 'cog bump --auto', 'bump2version patch', 'bump-my-version bump patch', 'tbump 1.2.3', 'cargo release patch --execute', 'cargo release patch -x', 'bun pm version patch', 'sapling commit -m x']
const NO_COMMITS = ['cog check', 'cog bump --auto --dry-run', 'bump2version --dry-run patch', 'bump-my-version show current_version', 'cargo release patch', 'cargo build --release', 'bun pm ls', 'bun pm version', 'bun install', 'sapling status']

for (const tool of ['Bash', 'PowerShell']) {
  for (const [name, commands, staged, isDenied] of [
    ['text a host publishes', [...HOST_DENIED, ...(tool === 'Bash' ? BASH_DENIED : POWERSHELL_DENIED)], '', true],
    ['text with no secret, and reads', HOST_ALLOWED, '', false],
    ['tools that commit', COMMITS, STAGED, true],
    ['the same tools when they commit nothing', NO_COMMITS, STAGED, false],
    ['a publish of clean text beside a staged key', ['gh pr create --fill', 'gh pr comment 1 -F ok.md'], STAGED, false],
  ] as const) {
    test(`${isDenied ? 'denies' : 'allows'} ${tool}: ${name}`, async ($, on) => {
      const wrong: string[] = []
      let hasRun = false
      const file = (path: string) => FILES[path.replaceAll('\\', '/').replace(/\/\.\//g, '/').split('/repo/')[1] ?? '']

      mock.env(on, { USERPROFILE: '/home/me' })
      on('session.cwd', () => ({ value: '/repo' }))
      on('process.run', (_, e) => {
        const has = (word: string) => e.argv.includes(word)
        const stdout = has('--cached') ? staged : has('--absolute-git-dir') ? '/repo/.git\n' : has('--show-toplevel') ? '/repo\n' : has('rev-parse') ? '1111111\n' : ''

        return { value: { exitCode: has('config') ? 1 : 0, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
      })
      on('fs.stat', (_, e) => {
        const text = file(e.path)

        if (text === undefined) {
          throw new Error('ENOENT')
        }

        return { value: { kind: 'file' as const, size: text.length, mtimeMs: 0, isLink: false } }
      })
      on('fs.read', (_, e) => ({ value: file(e.path) ?? '' }))
      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: {} as never }
      })

      for (const command of commands) {
        hasRun = false
        const { deny = '' } = (await $.tool.call({ tool, command } as never)) as { deny?: string }

        if (hasRun === isDenied || deny.includes('guard failed') || deny.includes(AWS)) {
          wrong.push(`${command.replaceAll(AWS, 'KEY')} ${deny.replaceAll(AWS, 'KEY')}`)
        }
      }

      expect(wrong).toEqual([])
    })
  }
}
