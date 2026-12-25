import { expect, mock, test } from 'claude-code/testing'

// A project whose path has capitals, on a disk that minds case.
const APP = '/home/me/Work/MyApp'
const FOLDERS: Record<string, string[]> = { [APP]: ['Src', 'Config', 'README.md'], [`${APP}/Src`]: ['a.ts'], [`${APP}/Config`]: ['.env', 'b.ts'], '/home/me/Work': ['MyApp'], '/home/me': ['Work'] }

for (const [input, isAllowed] of [
  [{ tool: 'Grep', pattern: 'x', path: 'Src', glob: '*.ts' }, true],
  [{ tool: 'Grep', pattern: 'x', path: `${APP}/Src`, glob: '*.ts' }, true],
  [{ tool: 'Grep', pattern: 'x', path: 'Src' }, true],
  [{ tool: 'Grep', pattern: 'x', path: 'Config' }, false],
  [{ tool: 'Grep', pattern: 'x', path: 'Config', glob: '.e*' }, false],
  [{ tool: 'Grep', pattern: 'x', glob: 'Src/*.ts' }, true],
  [{ tool: 'Grep', pattern: 'x', glob: 'Src/*' }, true],
  [{ tool: 'Grep', pattern: 'x', glob: 'Config/*' }, false],
  [{ tool: 'Bash', command: 'cat Src/*' }, true],
  [{ tool: 'Bash', command: 'cat Config/*' }, false],
  [{ tool: 'Bash', command: 'cd Src && cat *' }, true],
  [{ tool: 'Bash', command: 'cd Config && cat *' }, false],
  [{ tool: 'Bash', command: 'grep -r x Src' }, true],
  [{ tool: 'Bash', command: 'grep -r x Config' }, false],
  [{ tool: 'Bash', command: 'tar -czf o.tgz -C Src .' }, true],
  [{ tool: 'Bash', command: 'tar -czf o.tgz -C Config .' }, false],
  [{ tool: 'Bash', command: 'cd Src/../Config && cat *' }, false],
  [{ tool: 'Bash', command: 'cd .. && cd MyApp/Config && cat *' }, false],
  // No such folder on this disk: it cannot be listed, so the call stays denied.
  [{ tool: 'Bash', command: 'cd src && cat *' }, false],
] as const) {
  test(`a path with capitals: ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    mock.env(on, { HOME: '/home/me' })
    on('session.cwd', () => ({ value: APP }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', (_, e) => {
      const names = FOLDERS[e.path.replace(/\\/g, '/').replace(/^[a-z]:(?=\/)/i, '').replace(/(?<=.)\/$/, '')]

      if (names === undefined) throw new Error('ENOENT')

      return { value: names.map(name => ({ name, kind: name.includes('.') ? 'file' : 'dir' })) as never }
    })
    let hasRun = false

    on('tool.call', () => {
      hasRun = true

      return { result: {} as never }
    })
    await $.tool.call(input as never)
    expect(hasRun).toBe(isAllowed)
  })
}
