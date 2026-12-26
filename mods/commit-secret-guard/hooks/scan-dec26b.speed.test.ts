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
