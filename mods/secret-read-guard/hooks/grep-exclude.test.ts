import { expect, mock, test } from 'claude-code/testing'

// Dec 26: a Grep glob that only leaves files out (!tests/**) was denied when a folder it names is missing. It opens no folder, so it is
// judged as the same search with no glob, which still looks in the folder searched.
const DISK: Record<string, string[] | 'EACCES'> = {
  'c:/work/guard': ['adapters', 'secrets', 'shut'],
  'c:/work/guard/adapters': ['a.ts'],
  'c:/work/guard/secrets': ['server.key'],
  'c:/work/guard/shut': 'EACCES',
}

const grep = (path: string, glob: string, isAllowed: boolean) =>
  test(`Grep ${isAllowed ? 'runs' : 'is denied'}: ${path} ${glob}`, async ($, on) => {
    const at = (e: unknown) => String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '').toLowerCase()

    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.stat', (_, e) => {
      if (DISK[at(e)] === undefined) {
        throw new Error('ENOENT')
      }

      return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: false, realPath: at(e) } }
    })
    on('fs.list', (_, e) => {
      const names = DISK[at(e)]

      if (names === undefined || names === 'EACCES') {
        throw new Error(names ?? 'ENOENT')
      }

      return { value: names.map(name => ({ name, kind: DISK[`${at(e)}/${name}`] === undefined ? 'file' : 'dir', isLink: false })) as never }
    })
    let hasRun = false

    on('tool.call', { tool: ['Grep'] }, () => {
      hasRun = true

      return { result: {} as never }
    })
    await $.tool.call({ tool: 'Grep', pattern: 'foo', path, glob } as never)
    expect(hasRun).toBe(isAllowed)
  })

for (const glob of ['!nosuch/**', '!{nosuch,secrets}/**', '!**/*.test.ts']) {
  grep('C:/work/guard', glob, true)
}
// The folder searched holds a credential, or could not be listed.
grep('C:/work/guard/secrets', '!nosuch/**', false)
grep('C:/work/guard/shut', '!nosuch/**', false)
grep("C:/work/it's", '!nosuch/**', false)
// Another glob beside the one that leaves out may open a folder.
for (const glob of ['!nosuch/** nosuch/*', '!nosuch/** secrets/*', '!nosuch/**,secrets/*', '!{nosuch,x},secrets/*', '!nosuch/** #y', 'nosuch/*.ts', '{nosuch,secrets}/**', '{adapters,secrets}/**', 'shut/**', '!!secrets/*']) {
  grep('C:/work/guard', glob, false)
}
