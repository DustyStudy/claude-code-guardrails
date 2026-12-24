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

// The session's own folder as the twin, a second spelling that names nothing there, and a disk that does not mind case.
const TREE: Record<string, string[]> = {
  '/': ['srv'],
  '/srv': ['Lib', 'lib', 'php', 'big'],
  '/srv/Lib': ['a.ts', 'sub'],
  '/srv/Lib/sub': ['ok.ts'],
  '/srv/lib': ['prod.tfvars', '.env', 'sub'],
  '/srv/lib/sub': ['prod.tfvars'],
  '/srv/php': ['docs', 'app'],
  '/srv/php/docs': ['api'],
  '/srv/php/docs/api': ['i.md'],
  '/srv/php/app': ['Models'],
  '/srv/php/app/Models': ['User.php'],
  '/srv/big': ['src'],
  '/srv/big/src': Array.from({ length: 1100 }, (_, i) => `f${i}.ts`),
}
const search = (input: object) => ({ tool: 'mcp__fs__search_content', pattern: 'x', ...input })

for (const [cwd, input, isAllowed] of [
  ['/srv/Lib', { tool: 'Bash', command: 'cat ../lib/*' }, false],
  ['/srv/Lib', { tool: 'Bash', command: 'grep -r x ../lib' }, false],
  ['/srv/Lib', { tool: 'Bash', command: 'cd ../lib && cat *' }, false],
  ['/srv/Lib', { tool: 'PowerShell', command: 'Get-Content ../lib/*' }, false],
  ['/srv/Lib', { tool: 'Grep', pattern: 'x', path: '../lib' }, false],
  ['/srv/Lib/sub', { tool: 'Bash', command: 'cat ../../lib/sub/*' }, false],
  ['/srv/Lib', search({ path: '/srv/lib' }), false],
  ['/srv', search({ paths: ['lib', 'Lib'] }), false],
  ['/srv', search({ paths: ['Lib', 'lib'] }), false],
  ['/srv/Lib', { tool: 'Bash', command: 'cat *' }, true],
  ['/srv', search({ path: '/srv/Lib' }), true],
  ['/srv/php', { tool: 'Bash', command: 'scp -r docs/api me@host:Docs/Api' }, true],
  ['/srv/php', { tool: 'Bash', command: 'mkdir -p Docs/Api && cp docs/api/* Docs/Api/ && cat docs/api/*' }, true],
  ['/srv/php', { tool: 'Bash', command: "rg -g 'App/Models/*.php' x app/Models" }, true],
  ['/srv/php', { tool: 'Bash', command: 'cat App/Models/* 2>/dev/null || cat app/Models/*' }, true],
  ['/srv/big', { tool: 'Bash', command: 'cat src/* Src/f1.ts' }, true],
] as const) {
  test(`in ${cwd}: ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    mock.env(on, { HOME: '/home/me' })
    on('session.cwd', () => ({ value: cwd }))
    on('fs.exists', () => ({ value: false }))
    on('fs.list', (_, e) => {
      const path = e.path.replace(/\\/g, '/').replace(/^[a-z]:(?=\/)/i, '').replace(/(?<=.)\/$/, '')
      const names = TREE[cwd === '/srv/big' ? path.toLowerCase() : path]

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
