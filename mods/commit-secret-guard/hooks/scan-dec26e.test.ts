import { expect, mock, test } from 'claude-code/testing'

// Dec 26, fourth round: commits made by inline code, package scripts, xargs and more release tools; published text that is filtered, built
// from another file, named by a wildcard, or only counted; and a message file named by a plain variable. Fake values built at run time,
// so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const STAGED = `diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -0,0 +1 @@\n+k = '${AWS}'\n`
const SCRIPTS = { ship: 'git commit -am x', prerel: 'git add -A && git commit -m x', rel: 'echo hi', all: 'npm run ship', build: 'tsc', loop: 'npm run loop', test: 'node --test', msg: 'cz', version: 'git add -A dist' }
const FILES: Record<string, string> = {
  'body.md': `Deploy with ${AWS}`,
  'out/log.txt': `x\n${AWS}\n`,
  'ok.md': 'Adds a check',
  'dist/app.js': 'ok',
  'dist/key.txt': AWS,
  'pub/a.js': 'ok',
  'new.ts': `k = '${AWS}'`,
  'package.json': JSON.stringify({ scripts: SCRIPTS }),
  'app/package.json': JSON.stringify({ scripts: { go: 'git commit -m x' } }),
}

const COMMITS = [
  // Inline code that runs git.
  `python -c "import subprocess; subprocess.run(['git','commit','-m','x'])"`,
  `python -c "import os; os.system('git commit -m x')"`,
  `python -c "import subprocess; c=['git','commit','-m','x']; subprocess.run(c)"`,
  `python -c "import subprocess; subprocess.run(['git','commit']+['-m','x'])"`,
  `python3 - <<'EOF'\nimport subprocess\nsubprocess.run(["git", "commit", "-m", "x"])\nEOF`,
  `node -e "require('child_process').execSync('git commit -m x')"`,
  `node -e "require('child_process').spawnSync('git', ['commit', '-m', 'x'])"`,
  `node -e "const {execFileSync:e}=require('child_process'); e('git',['-C','.','commit','-m','x'])"`,
  `ruby -e "system('git', 'commit', '-m', 'x')"`,
  `perl -e "system('git commit -m x')"`,
  // Package scripts, one that runs another, and those that stand before and after.
  'npm run ship',
  'npm run all',
  'npm --silent run ship',
  'npm run-script ship',
  'npm run rel',
  'npm run msg',
  'yarn ship',
  'pnpm ship',
  'pnpm run ship',
  'bun run ship',
  'npm --prefix app run go',
  'cd app && npm run go',
  // Tools that commit.
  'git branchless record -m x',
  'git-branchless record -m x',
  'changeset version',
  'npx @changesets/cli version',
  'semantic-release',
  'npx semantic-release',
  'python -m semantic_release version',
  'np patch',
  'npx np',
  'git-town commit -m x',
  'git town ship',
  'git flow release finish 1.0',
  'git release 1.0',
  'etckeeper commit x',
  'mvn release:prepare',
  'cargo release -xv patch',
  'cargo +nightly release patch -x',
  'cargo workspaces version patch',
  'python -m bumpversion patch',
  'python3 -m bumpversion patch',
  'echo commit -m x | xargs git',
]
const ADDS = [
  'echo add new.ts | xargs git && git commit -m x',
  'npm run prerel',
  'npm version patch',
  `python -c "import os; os.system('git add -A && git commit -m x')"`,
  `python -c "import subprocess as s; s.run(['git','add','-A']); s.run(['git','commit','-m','x'])"`,
  `node -e "const r=require('child_process').execSync; r('git add new.ts'); r('git commit -m x')"`,
]
const NO_COMMITS = [
  `python -c "import subprocess; subprocess.run(['git','status'])"`,
  `python -c "print('git commit -m x')"`,
  `node -e "console.log('run git commit')"`,
  `node -e "require('child_process').execSync('git log --oneline')"`,
  'npm run build',
  'npm run',
  'npm test',
  'npm install',
  'npm run loop',
  'npm run missing',
  'yarn build',
  'changeset add',
  'semantic-release --dry-run',
  'semantic-release --version',
  'np --preview',
  'git flow init',
  'git flow feature start x',
  'git branchless sl',
  'etckeeper vcs status',
  'mvn package',
  'cargo release patch',
  'cargo +nightly build',
  'python -m bumpversion --dry-run patch',
  'python -m pytest',
  'echo status | xargs git',
  'echo new.ts | xargs git log --',
  'git ls-files | xargs git check-ignore',
]
const PUBLISHED = [
  'gh pr comment 1 -b "$(grep -n k out/log.txt)"',
  'grep k out/log.txt | gh pr comment 1 -F -',
  'gh pr comment 1 -b "$(jq -r .a body.md)"',
  'awk 1 out/log.txt | gh gist create -',
  'gh release create v1 dist/*',
  'gh release upload v1 dist/*.txt',
  'echo body.md | xargs gh gist create',
  'cp body.md c.md && gh pr comment 1 -F c.md',
  'tail -5 out/log.txt > c.md; gh pr comment 1 -F c.md',
  'cat body.md >> c.md && gh gist create c.md',
  'cat body.md | tee c.md; gh gist create c.md',
  // -eql is a pattern, and so is a -c that stands after -e.
  'grep -eKIA out/log.txt | gh pr comment 1 -F -',
  'grep -eql out/log.txt | gh pr comment 1 -F -',
  'grep k -e -c out/log.txt | gh pr comment 1 -F -',
  // A group or loop pipes its last line on, and a count beside the text does not hide it.
  '{ cat body.md | head -5; } | gh pr comment 1 -F -',
  '(cat body.md | head -5) | gh pr comment 1 -F -',
  'for f in body.md; do cat body.md | head -5; done | gh pr comment 1 -F -',
  'cat body.md | wc -l; cat body.md | gh pr comment 1 -F -',
  'cat body.md | wc -l - body.md; cat body.md | head | gh pr comment 1 -F -',
]
const PUBLISHED_BASH = ['F=body.md; gh pr comment 1 -F "$F"', 'gh release create v1 dist/{app.js,key.txt}', 'B=$(cat body.md); gh pr comment 1 -b "$B"']
const PUBLISHED_POWERSHELL = [
  "$f = 'body.md'; gh pr comment 1 -F $f",
  '$b = Get-Content -Raw body.md; gh pr comment 1 -b $b',
  'Select-String k out/log.txt | gh pr comment 1 -F -',
  'Get-Content body.md | Set-Content c.md; gh pr comment 1 -F c.md',
  'Copy-Item body.md c.md; gh pr comment 1 -F c.md',
]
const CLEAN = [
  'cat body.md | wc -l; gh pr create --fill',
  'cat body.md | head -5; gh pr create --fill',
  'tail -5 out/log.txt | grep x && gh pr create --fill',
  'gh pr comment 1 -b "$(cat body.md | wc -l)"',
  'gh pr comment 1 -b "$(grep -c k out/log.txt)"',
  'grep -l k out/log.txt | gh pr comment 1 -F -',
  'grep k out/log.txt; gh pr create --fill',
  'gh release create v1 pub/*',
  'gh release create v1 none/*',
  'cp body.md c.md && gh pr create --fill',
  'tail -5 out/log.txt > c.md; gh pr create --fill',
]
// A value set first and never again; whatever else can change it is still refused.
const TAGS = ['NOTES=ok.md; git tag -a v1 -F "$NOTES"', 'NOTES=ok.md && git commit -F $NOTES', 'NOTES="ok.md"\ngit tag -a v1 -F "${NOTES}"']
const TAGS_DENIED = [
  'NOTES=body.md; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; NOTES=body.md; git tag -a v1 -F "$NOTES"',
  'git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; read NOTES < x; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; for NOTES in body.md; do git tag -a v1 -F "$NOTES"; done',
  'NOTES=ok.md; NOTES+=x; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; . ./x.sh; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; source x.sh; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md; eval "$X"; git tag -a v1 -F "$NOTES"',
  'NOTES=a/body.md; IFS=/; git tag -a v1 -F $NOTES',
  '(NOTES=ok.md); git tag -a v1 -F "$NOTES"',
  'false && NOTES=ok.md; git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md git tag -a v1 -F "$NOTES"',
  'NOTES=ok.md | true; git tag -a v1 -F "$NOTES"',
  'RANDOM=ok.md; git tag -a v1 -F "$RANDOM"',
  "NOTES=ok.md; git tag -a v1 -F '$NOTES'",
]

for (const tool of ['Bash', 'PowerShell']) {
  const isBash = tool === 'Bash'

  for (const [name, commands, staged, isDenied] of [
    ['other ways to commit', COMMITS, STAGED, true],
    ['other ways to add a new file and commit', ADDS, '', true],
    ['the same programs when they commit nothing', NO_COMMITS, STAGED, false],
    ['text a host publishes, filtered or copied first', [...PUBLISHED, ...(isBash ? PUBLISHED_BASH : PUBLISHED_POWERSHELL)], '', true],
    ['files read beside a publish', CLEAN, '', false],
    ['a message file named by a plain variable', isBash ? TAGS : [], '', false],
    ['a message file the shell fills in', isBash ? TAGS_DENIED : [], '', true],
  ] as const) {
    test(`${isDenied ? 'denies' : 'allows'} ${tool}: ${name}`, async ($, on) => {
      const wrong: string[] = []
      let hasRun = false
      const placed = (path: string) => path.replaceAll('\\', '/').replace(/\/\.(?=\/)/g, '').split('/repo/')[1] ?? ''

      mock.env(on, { USERPROFILE: '/home/me' })
      on('session.cwd', () => ({ value: '/repo' }))
      on('process.run', (_, e) => {
        const has = (word: string) => e.argv.includes(word)
        const stdout = has('--cached') ? staged : has('ls-files') ? 'new.ts\0' : has('--absolute-git-dir') ? '/repo/.git\n' : has('--show-toplevel') ? '/repo\n' : has('rev-parse') ? '1111111\n' : ''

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
        const dir = placed(`${e.path}/`).replace(/\/+$/, '/')

        return { value: Object.keys(FILES).filter(one => one.startsWith(dir) && !one.slice(dir.length).includes('/')).map(one => ({ name: one.slice(dir.length), kind: 'file' as const, size: 1, mtimeMs: 0, isLink: false })) }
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
