import { expect, mock, test } from 'claude-code/testing'

// Dec 26, fifth round: published text handed on by a program nobody listed, message files the line makes, inline code that hides its
// git call, wildcards in folders, and more script runners. Fake values built at run time, so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const STAGED = `diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -0,0 +1 @@\n+k = '${AWS}'\n`
const SCRIPTS = { ship: 'git commit -am x', 'rel:one': 'git commit -am x', build: 'tsc', prepublishOnly: 'npm run ship', lint: 'eslint .' }
const FILES: Record<string, string> = {
  'body.md': `Deploy with ${AWS}`,
  'out/log.txt': `x\n${AWS}\n`,
  'ok.md': 'Adds a check',
  'a/dist/key.txt': AWS,
  'pub/a.js': 'ok',
  'pub/sub/b.js': 'ok',
  'package.json': JSON.stringify({ scripts: SCRIPTS }),
  'pre/package.json': JSON.stringify({ scripts: { prepare: 'git commit -am x' } }),
  'tasks/deno.json': JSON.stringify({ tasks: { ship: 'git commit -am x' } }),
  ...Object.fromEntries(Array.from({ length: 210 }, (_, i) => [`many/a${i}.txt`, 'ok'])),
  'many/zkey.txt': AWS,
}

const PUBLISHED = [
  // Text a reader prints that a later stage keeps.
  'cat body.md | sort -o c.md; gh pr comment 1 -F c.md',
  'cat body.md | tail -n 5 | sponge c.md && gh pr edit 1 -F c.md',
  'cat body.md | dd of=c.md; gh gist create c.md',
  'cat body.md | pandoc -o c.md; gh pr create --body-file c.md',
  'cat body.md | install /dev/stdin c.md; gh gist create c.md',
  // A pattern that looks like the count option.
  'grep -e -c out/log.txt | gh pr comment 1 -F -',
  'grep -e -l body.md | gh pr comment 1 -F -',
  'grep -- -c body.md | gh pr comment 1 -F -',
  'gh pr comment 1 -b "$(grep -- -c body.md)"',
  'rg -L KIA body.md | gh pr comment 1 -F -',
  'rg -r -c KIA body.md | gh pr comment 1 -F -',
  // More steps in a substitution, a group or a loop.
  'gh pr comment 1 -b "$(cat body.md; echo hi)"',
  'gh pr comment 1 -b "$(cat body.md && echo hi)"',
  '{ cat body.md; } | gh pr comment 1 -F -',
  '{ cat body.md; } > c.md; gh pr comment 1 -F c.md',
  // Files made from others.
  'install body.md c.md && gh gist create c.md',
  'ln body.md c.md && gh gist create c.md',
  'ln -s body.md c.md && gh gist create c.md',
  'rsync body.md c.md && gh gist create c.md',
  'dd if=body.md of=c.md && gh gist create c.md',
  'sort body.md -o c.md && gh gist create c.md',
  'cp body.md b.md; cp b.md c.md; gh gist create c.md',
  'cp -r out c && gh gist create c/log.txt',
  'cat body.md | tee c.md | wc -l > d.md; gh gist create c.md',
  // More programs that print a file.
  ...['paste', 'fold', 'diff ok.md', 'strings', 'pr', 'less', 'base64'].map(reader => `${reader} body.md | gh gist create -`),
  // Wildcards in folders, past 200 files, and in brackets.
  'gh release upload v1 */dist/key.txt',
  'gh release upload v1 **/key.txt',
  'gh release create v1 many/*',
  'gh release upload v1 "a/dist/[z-a]*"',
  'gh release upload v1 many/*[a*[b*[c',
]
const PUBLISHED_BASH = [
  'cat body.md | read B; gh pr comment 1 -b "$B"',
  'for f in body.md; do cat body.md; done | gh pr comment 1 -F -',
  'for f in body.md; do cat "$f"; done | gh pr comment 1 -F -',
  'F=body.md; cat "$F" | gh pr comment 1 -F -',
  'B=`cat body.md`; gh pr comment 1 -b "$B"',
  'f() { cat body.md; }; f | gh pr comment 1 -F -',
]
const PUBLISHED_POWERSHELL = [
  '$b = Get-Content body.md | Out-String; gh pr comment 1 -b $b',
  '$b = Get-Content body.md | Select-Object -First 5; gh pr comment 1 -b $b',
  '$b = gc body.md | sort; gh pr comment 1 -b $b',
  '$b = cat body.md | tail -5; gh issue create -t x -b $b',
  'Get-Content body.md | Set-Variable b; gh pr comment 1 -b $b',
  'gc body.md | Out-String -OutVariable b; gh pr comment 1 -b $b',
  'gc body.md -ov b; gh pr comment 1 -b $b',
  'gc body.md -ov b | wc -l; gh pr comment 1 -b $b',
  '$env:B = gc body.md -Raw; gh pr comment 1 -b $env:B',
  '$script:b = gc body.md; gh pr comment 1 -b $script:b',
  '$b = gc body.md; gh pr comment 1 -b $B',
  '[string]$b = gc body.md; gh pr comment 1 -b "${b}"',
  '$h.x = gc body.md; gh pr comment 1 -b $h.x',
  '$b = [IO.File]::ReadAllText("body.md"); gh pr comment 1 -b $b',
]
const CLEAN = [
  'cat body.md | wc -l; gh pr create --fill',
  'cat body.md | head -n 5; gh pr create --fill',
  'cat body.md | grep "a check" | sort -u && gh pr create --fill',
  'grep -rc k out/log.txt | gh pr comment 1 -F -',
  'rg -n --hidden -c k out/log.txt | gh pr comment 1 -F -',
  'cat body.md && gh pr create --fill',
  'gh pr comment 1 -b "$(cat ok.md; echo hi)"',
  '{ cat ok.md; } | gh pr comment 1 -F -',
  'cp ok.md b.md; cp b.md c.md; gh gist create c.md',
  'cp -r pub c && gh gist create c/a.js',
  'cp -r out c && gh gist create pub/a.js',
  'gh release create v1 pub/*',
  'gh release create v1 pub/**/*.js',
  'gh release create v1 "pub/[ab]*"',
  'git diff ok.md | gh pr comment 1 -F -',
]
const CLEAN_POWERSHELL = ['$b = gc body.md; gh pr create --fill', '$b = gc body.md | select -First 5; gh pr create --fill', '$b = gc ok.md | Out-String; gh pr comment 1 -b $b']

const MESSAGES = [
  // A message file the line writes first.
  'cat out/log.txt > c.md; git commit --allow-empty -F c.md',
  'cp body.md ok.md; git tag -a v1 -F ok.md',
  'cp body.md b.md; cp b.md c.md; git commit --allow-empty -F c.md',
]
const MESSAGES_BASH = [
  'NOTES=ok.md; cp body.md ok.md; git tag -a v1 -F "$NOTES"',
  'N=c.md; grep KIA out/log.txt > $N; git tag -a v1 -F $N',
  'N=c.md; cp body.md $N; git tag -a v1 -F "$N"',
  'N=c.md\ncat out/log.txt > "$N"\ngit commit --allow-empty -F "$N"',
  'N=ok.md; cat body.md > ok.md; git commit --allow-empty -F "$N"',
  'N=ok.md; python gen.py; git commit --allow-empty -F "$N"',
  'N=ok.md; git log --output=ok.md; git tag -a v1 -F "$N"',
  'N=ok.md; echo x | tee ok.md; git tag -a v1 -F "$N"',
]
const MESSAGES_CLEAN = ['cat ok.md > c.md; git commit --allow-empty -F c.md', 'cp ok.md c.md; git tag -a v1 -F c.md', 'cat body.md; git commit --allow-empty -F ok.md']
const MESSAGES_CLEAN_BASH = ['N=ok.md; git add a.ts && git commit --allow-empty -F "$N"; git push', 'N=ok.md; git status; git tag -a v1 -F $N && gh release create v1 --notes x']

const COMMITS = [
  // Inline code.
  'python3 -c "import subprocess,shlex; subprocess.run(shlex.split(\'git commit -m x\'))"',
  'python3 - <<\'EOF\'\nimport os\nos.system(\'git commit -m "fix the exec path"\')\nEOF',
  'python3 - <<\'EOF\'\nimport os\n# it\'s time\nos.system("git commit -m x")\nEOF',
  'node -e "require(\'child_process\').execSync(\'git commit -m \\"spawn fix\\"\')"',
  ...['GIT_AUTHOR_NAME=x git', 'sudo git', 'env A=1 git', 'time git', '! git'].map(git => `python3 -c "import os; os.system('${git} commit -m x')"`),
  'python3 -c "import os; os.system(\'(git commit -m x)\')"',
  'python3 -c "import os; os.system(\'if true; then git commit -m x; fi\')"',
  "perl -e 'qx(git commit -m x)'",
  "ruby -e '%x(git commit -m x)'",
  'deno eval \'new Deno.Command("git",{args:["commit","-m","x"]}).outputSync()\'',
  'awk \'BEGIN{system("git commit -m x")}\'',
  "expect -c 'spawn git commit -m x'",
  'python3 -c "from git import Repo; Repo(\'.\').index.commit(\'x\')"',
  // Runners of package scripts.
  'node --run ship',
  'npx run-s ship',
  'npx run-s "rel:*"',
  'bunx npm-run-all ship',
  'turbo run ship',
  'nr ship',
  'cd tasks && deno task ship',
  'echo ship | xargs npm run',
  'npm publish',
  'cd pre && npm install',
  'python3 -mbumpversion patch',
]
const NO_COMMITS = [
  'python3 -c "import shlex; print(shlex.split(\'git commit -m x\'))"',
  'python3 -c "from git import Repo; print(Repo(\'.\').head.commit)"',
  'awk \'{print $1}\' a.txt',
  'awk \'BEGIN{system("git status")}\'',
  "ruby -e '%x(git status)'",
  'node --run build',
  'npx run-s build lint',
  'turbo run build',
  'npm install',
  'npm pack',
  'echo build | xargs npm run',
  'python3 -mpytest',
]

for (const tool of ['Bash', 'PowerShell']) {
  const isBash = tool === 'Bash'

  for (const [name, commands, staged, isDenied] of [
    ['text a host publishes', [...PUBLISHED, ...(isBash ? PUBLISHED_BASH : PUBLISHED_POWERSHELL)], '', true],
    ['files read beside a publish', [...CLEAN, ...(isBash ? [] : CLEAN_POWERSHELL)], '', false],
    ['a message file the line makes from a key', [...MESSAGES, ...(isBash ? MESSAGES_BASH : [])], '', true],
    ['a message file the line makes from plain text', [...MESSAGES_CLEAN, ...(isBash ? MESSAGES_CLEAN_BASH : [])], '', false],
    ['other ways to commit', COMMITS, STAGED, true],
    ['the same programs when they commit nothing', NO_COMMITS, STAGED, false],
  ] as const) {
    test(`${isDenied ? 'denies' : 'allows'} ${tool}: ${name}`, async ($, on) => {
      const wrong: string[] = []
      let hasRun = false
      const placed = (path: string) => path.replaceAll('\\', '/').replace(/\/\.(?=\/)/g, '').split('/repo/')[1] ?? ''

      mock.env(on, { USERPROFILE: '/home/me' })
      on('session.cwd', () => ({ value: '/repo' }))
      on('process.run', (_, e) => {
        const has = (word: string) => e.argv.includes(word)
        const stdout = has('--cached') ? staged : has('--absolute-git-dir') ? '/repo/.git\n' : has('--show-toplevel') ? '/repo\n' : has('rev-parse') ? '1111111\n' : ''

        return { value: { exitCode: has('config') ? 1 : 0, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
      })
      on('fs.stat', (_, e) => {
        const text = FILES[placed(e.path)]

        if (text === undefined) {
          throw new Error('ENOENT')
        }

        return { value: { kind: 'file' as const, size: text.length, mtimeMs: 0, isLink: false } }
      })
      on('fs.read', (_, e) => ({ value: FILES[placed(e.path)] ?? '' }))
      on('fs.list', (_, e) => {
        const dir = placed(`${e.path}/`.replace(/\/+$/, '/'))
        const names = Object.keys(FILES).filter(one => one.startsWith(dir)).map(one => one.slice(dir.length))

        return {
          value: [...new Set(names.map(one => one.split('/')[0] ?? ''))].map(one => ({ name: one, kind: names.includes(one) ? ('file' as const) : ('dir' as const), size: 1, mtimeMs: 0, isLink: false })),
        }
      })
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
