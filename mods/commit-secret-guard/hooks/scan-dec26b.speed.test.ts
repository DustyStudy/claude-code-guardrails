import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scans of a long line end well inside the time a hook has: one that runs out lets the commit through.
const LIMIT_MS = 4_000
const fill = (part: string, tail = '') => `${part.repeat(Math.ceil(30_000 / part.length))}${tail}`
const LONG = [
  fill('git fast-import '),
  fill('git fast-import | '),
  fill('git fast-export HEAD | ', 'git fast-import'),
  fill('< a ', '| git fast-import'),
  fill('"', ' | git fast-import'),
  fill("'\\", ' | git fast-import'),
  fill('# ', '\ngit fast-import'),
  `git log ${fill('a ')}| git tag -a v1 -F -`,
  `git log ${fill('"a ')}| git tag -a v1 -F -`,
  fill('git log -3 | ', 'git tag -a v1 -F -'),
  `uv add ${fill('--a ')}commitizen`,
  `uv add ${fill('--group a ')}`,
  fill('uv tool add '),
  fill('node node_modules/', 'cz'),
  `cz ${fill('-n a ')}commit`,
  `npm ${fill('--prefix a ')}version patch`,
]

for (const command of LONG) {
  test(`a long line is judged quickly: ${command.slice(0, 40)}`, async ($, on) => {
    mock.env(on, { USERPROFILE: '/home/me' })
    on('session.cwd', () => ({ value: '/repo' }))
    on('process.run', () => ({ value: { exitCode: 1, stdout: '', stderr: 'fatal: not a git repository', isStdoutTruncated: false, isStderrTruncated: false } }))
    on('tool.call', { tool: ['Bash'] }, () => ({ result: {} as never }))

    const from = performance.now()
    await $.tool.call({ tool: 'Bash', command } as never)

    expect(performance.now() - from).toBeLessThan(LIMIT_MS)
  })
}

// Files gh publishes are read up to a total, so 12 of them are settled as one is; a commit's diff has no such total.
const ROWS = '1042,2026-12-26,383.20,19\n'
const HOLDS: readonly (readonly [string, string, string])[] = [
  ['a 4 MB CSV', 'gh release create v1 d.csv', ROWS.repeat(161_000)],
  ['a CSV under the total', 'gh release create v1 d.csv', ROWS.repeat(40_000)],
  ['a CSV with an SSN column', 'gh release create v1 d.csv', `ssn,day\n${ROWS.repeat(40_000)}`],
  ['card-like groups', 'gh release create v1 d.csv', '4111 1111 '.repeat(104_000)],
  ['twelve files', `gh release create v1 ${Array.from({ length: 12 }, (_, i) => `d${i}.csv`).join(' ')}`, ROWS.repeat(40_000)],
  ['a long reader line', `${'cat a '.repeat(5_000)}| gh pr comment 1 -F -`, ROWS],
  ['many readers', `${'cat a | '.repeat(3_000)} gh pr comment 1 -F -`, ROWS],
]

for (const [name, command, text] of HOLDS) {
  test(`what gh publishes is read quickly: ${name}`, async ($, on) => {
    mock.env(on, { USERPROFILE: '/home/me' })
    on('session.cwd', () => ({ value: '/repo' }))
    on('process.run', () => ({ value: { exitCode: 1, stdout: '', stderr: 'fatal: not a git repository', isStdoutTruncated: false, isStderrTruncated: false } }))
    on('fs.stat', () => ({ value: { kind: 'file' as const, size: text.length, mtimeMs: 0, isLink: false } }))
    on('fs.read', () => ({ value: text }))
    on('tool.call', { tool: ['Bash'] }, () => ({ result: {} as never }))

    const from = performance.now()
    await $.tool.call({ tool: 'Bash', command } as never)

    expect(performance.now() - from).toBeLessThan(LIMIT_MS)
  })
}
