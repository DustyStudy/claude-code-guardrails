import { expect, mock, test } from 'claude-code/testing'

// Two folders whose names differ only by case, on a disk that minds it: the harmless one must not answer for the other.
const APP = '/home/me/Work/MyApp'
const FOLDERS: Record<string, string[]> = { [APP]: ['Config', 'config', 'README.md'], [`${APP}/Config`]: ['.env', 'prod.tfvars'], [`${APP}/config`]: ['ok.ts'], '/home/me/Work': ['MyApp'], '/home/me': ['Work'] }
const NL = '\n'.repeat(120)

for (const [input, isAllowed] of [
  [{ tool: 'Bash', command: `cd ${APP}/config; cd ${APP}/Config; grep -r x .` }, false],
  [{ tool: 'Bash', command: `cd ${APP}/Config; cd ${APP}/config; grep -r x .` }, false],
  [{ tool: 'Bash', command: `cd ${APP}/config; cd ${APP}/Config; cat *` }, false],
  [{ tool: 'Bash', command: `cd ${APP}/Config; cd ${APP}/config; cat *` }, false],
  [{ tool: 'Bash', command: 'cat Config/* config/*' }, false],
  [{ tool: 'Bash', command: 'cat config/* Config/*' }, false],
  [{ tool: 'Bash', command: 'grep -r x config Config' }, false],
  [{ tool: 'Bash', command: 'grep -r x Config config' }, false],
  [{ tool: 'Grep', pattern: 'x', path: 'Config', glob: '../config/* *' }, false],
  [{ tool: 'Grep', pattern: 'x', path: 'Config', glob: '* ../config/*' }, false],
  [{ tool: 'Bash', command: 'cat config/*' }, true],
  [{ tool: 'Bash', command: 'cd config && cat *' }, true],
  [{ tool: 'Grep', pattern: 'x', path: 'config', glob: '*' }, true],
  [{ tool: 'Bash', command: `x='${NL}zzid_rsa'; cat \${x:122}` }, false],
] as const) {
  test(`folders that differ by case: ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).replace(/(\\n){9,}/g, '<lines>')}`, async ($, on) => {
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
