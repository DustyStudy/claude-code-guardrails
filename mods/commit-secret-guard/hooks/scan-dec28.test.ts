import { expect, mock, test } from 'claude-code/testing'

// Dec 28 replay of everyday commands: a cd behind the last commit does not move it, and git is asked each question once.
// A fake key, built at run time so no fixture reads as a real one to a scanner.
const KEY = `AKIA${Array.from({ length: 16 }, (_, i) => 'Q7MZ2PL9XR4TB8VK1NW6'[(i * 7) % 20]).join('')}`
const STAGED = `diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -0,0 +1 @@\n+k = '${KEY}'\n`

// A fake git: /repo and /repo/web/other are repos of their own; the folders in `bad` have a key staged. Returns what was asked.
const gitOf = (on: any, bad: readonly string[]) => {
  const asked: string[] = []
  const ran = { count: 0 }

  mock.env(on, { USERPROFILE: '/home/me' })
  on('session.cwd', () => ({ value: '/repo' }))
  on('process.run', (_: unknown, e: { argv: readonly string[] }) => {
    const has = (word: string) => e.argv.includes(word)
    const folder = e.argv.reduce((at, word, i) => (e.argv[i - 1] === '-C' ? (/^([a-z]:)?[\\/]/i.test(word) ? word : `${at}/${word}`) : at), '/repo').replaceAll('\\', '/')
    const stdout = has('--cached') ? (bad.some(one => folder.endsWith(one)) ? STAGED : '') : has('--absolute-git-dir') ? `${folder}/.git\n` : has('--show-toplevel') ? `${folder}\n` : has('rev-parse') ? '1111111\n' : ''

    asked.push(JSON.stringify(e.argv))

    return { value: { exitCode: has('config') ? 1 : 0, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }
  })
  on('fs.stat', () => {
    throw new Error('ENOENT')
  })
  on('fs.read', () => ({ value: '' }))
  on('fs.list', () => ({ value: [] }))
  on('tool.call', () => {
    ran.count += 1

    return { result: {} as never }
  })

  return { asked, ran }
}

// A line the parser cannot read is denied with what could not be read, not as a guard that failed.
test('an unreadable line says why', async ($, on) => {
  const { ran } = gitOf(on, [])
  const answer = JSON.stringify(await $.tool.call({ tool: 'Bash', command: 'git commit -m x; /usr/bin/gi? commit -m y' }))

  expect(ran.count).toBe(0)
  expect(answer).toContain('cannot be read')
  expect(answer).not.toContain('guard failed')
})

const RUNS = [
  'git commit -qm x; cd "$S"; ls',
  'git commit -qm x; S=/tmp/old; mkdir -p "$S"; (cd "$S" && python -m unittest -q 2>&1 | tail -3)',
  'git add a.ts && git commit -qm "Fix (a) & b" ; git status -sb\nS=/tmp/old; cd "$S" && ls',
  "git commit -qm 'x; $y'\ncd $(mktemp -d)\nls",
  'cd web && git commit -qm x && cd - && ls',
]
// A commit that the cd may move, or that is not known to have run before it.
const STILL_DENIED = [
  'cd "$S"; git commit -qm x',
  'cd "$S"; git commit -qm x; ls',
  'cd "$S" && ls; git commit -qm x; ls',
  'git commit -qm x; cd "$S"; git commit -qm y',
  'git commit -qm x; cd "$S"; git -C . commit -qm y; ls',
  'git commit -qm x; cd "$S" && git add -A && "git" "com""mit" -m y',
  'git commit -qm x; cd "$S"; c=com; git ${c}mit -m y',
  'git commit -qm x; cd "$S"; bash -c "git commit -m y"',
  'git commit -qm x; cd "$S"; git merge --continue',
  'git commit -qm x; cd "$S"; npm run release',
  "git commit -qm x; cd \"$S\"; python3 -c \"import os; os.system('git commit -m y')\"",
  'for d in a b; do git commit -qm x; cd "$S"; done',
  'while git commit -qm x; cd "$S"; do ls; done',
  'if true; then cd "$S"; fi; git commit -qm x; ls',
  'f() { git commit -qm x; }; cd "$S"; f',
  'f() { cd "$S"; }; f; git commit -qm x; ls',
  'trap "git commit -m x" EXIT; git commit -m y; cd "$S"; ls',
  'git commit -qm x & cd "$S"; ls',
  '{ git commit -qm x; cd "$S"; ls; }',
  '(git commit -qm x); cd "$S"; ls',
  'eval "cd \\"$S\\""; git commit -qm x; ls',
  'cd "$S" # ; git commit -m a;\ngit commit -qm x; ls',
  'git commit -qm "x" "$(cd "$S"; git commit -m y)"; ls',
  'cd -; git commit -qm x; ls',
]

for (const [name, commands, isDenied] of [['runs', RUNS, false], ['is denied', STILL_DENIED, true]] as const) {
  for (const command of commands) {
    test(`a commit and a cd the shell fills in: ${name}: ${command}`, async ($, on) => {
      const { ran } = gitOf(on, [])
      const { deny = '' } = (await $.tool.call({ tool: 'Bash', command } as never)) as { deny?: string }

      expect(ran.count).toBe(isDenied ? 0 : 1)
      expect(deny).not.toContain('guard failed')
    })
  }
}

test('PowerShell reads the whole line as before', async ($, on) => {
  const { ran } = gitOf(on, [])

  await $.tool.call({ tool: 'PowerShell', command: 'git commit -qm x; cd $S; ls' } as never)
  expect(ran.count).toBe(0)
})

for (const [command, bad] of [
  ['git commit -qm x; cd "$S"; ls', '/repo'],
  ['cd web/other && git commit -qm x; cd "$S"; ls', 'web/other'],
  ['git commit -qm x; git -C web/other commit -qm x', 'web/other'],
  ['git -C web/other commit -qm x; git commit -qm x', '/repo'],
  ['git -C web/a commit -qm x; git -C web/b commit -qm x; git -C web/c commit -qm x', 'web/c'],
] as const) {
  test(`a key staged in one of the folders is found: ${command}`, async ($, on) => {
    const { ran } = gitOf(on, [bad])
    const { deny = '' } = (await $.tool.call({ tool: 'Bash', command } as never)) as { deny?: string }

    expect(ran.count).toBe(0)
    expect(deny).toMatch(/AWS/)
    expect(deny).not.toContain(KEY)
  })
}

test('no question is asked twice in one check, and each check asks anew', async ($, on) => {
  const { asked } = gitOf(on, [])
  const command = 'git ship; git ship; git -C web/a ship; git commit -qm x; git commit -qm y'

  await $.tool.call({ tool: 'Bash', command } as never)
  const first = asked.length
  expect(new Set(asked).size).toBe(first)

  await $.tool.call({ tool: 'Bash', command } as never)
  expect(asked.length).toBe(2 * first)
})
