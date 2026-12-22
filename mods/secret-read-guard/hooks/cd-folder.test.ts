import { expect, mock, test } from 'claude-code/testing'

// Dec 22: cd src && grep x config/*.ts was denied, since config is also looked for in the folder the command starts in, where it
// is not. A folder is passed over there only when the command is a plain cd && read and the folder above it was listed without it.
type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = Record<string, string[] | 'EACCES'>

const DISK: Disk = {
  'c:/repos/app': ['src', 'README.md', 'locked', 'Lib', 'package.json'],
  'c:/repos/app/src': ['config', 'main.ts', 'vault', 'locked', 'my docs', 'lib', 'app', 'empty', 'deep'],
  'c:/repos/app/src/config': ['a.ts', 'b.ts'],
  'c:/repos/app/src/deep': ['one'],
  'c:/repos/app/src/deep/one': ['a.ts'],
  'c:/repos/app/src/vault': ['a.ts', '.env', 'prod.tfvars'],
  'c:/repos/app/src/locked': ['a.ts'],
  'c:/repos/app/src/my docs': ['config'],
  'c:/repos/app/src/my docs/config': ['a.ts'],
  'c:/repos/app/src/lib': ['two'],
  'c:/repos/app/src/lib/two': ['a.ts'],
  'c:/repos/app/src/link': 'EACCES',
  'c:/repos/app/locked': 'EACCES',
  'c:/repos/app/lib': ['one'],
  'c:/work/guard': ['adapters', 'secrets'],
  'c:/work/guard/adapters': ['a.ts', 'b.ts'],
  'c:/work/guard/secrets': ['server.key'],
}

const world = (on: On, disk: Disk, env: Record<string, string> = {}, cwd = 'C:\\repos\\app') => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', ...env })
  on('session.cwd', () => ({ value: cwd }))
  // The host can answer false for a folder it may not read: what it says is not to be used.
  on('fs.exists', () => ({ value: false }))
  // A disk with a folder in capitals is a case-sensitive one. A path under LINK lands in the .aws folder.
  const isCased = Object.keys(disk).some(path => path !== path.toLowerCase())
  const pathOf = (e: unknown) => {
    // From the drive on: a host on Linux may read C:/x as a name in its own folder.
    const path = String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '')

    return isCased ? path : path.toLowerCase()
  }

  on('fs.stat', (_, e) => {
    const path = pathOf(e)
    const at = path.lastIndexOf('/')
    const beside = disk[path.slice(0, at)]
    const isFile = Array.isArray(beside) && beside.some(name => (isCased ? name : name.toLowerCase()) === path.slice(at + 1))

    if (disk[path] === undefined && !isFile) {
      throw new Error('ENOENT')
    }

    return { value: { kind: disk[path] === undefined ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: path.endsWith('/linked'), realPath: path.replace(/^.*\/linked(?=\/|$)/, 'c:/users/me/.aws') } }
  })
  on('fs.list', (_, e) => {
    const path = pathOf(e)
    const names = disk[path]

    if (names === undefined || names === 'EACCES') {
      throw new Error(names ?? 'ENOENT')
    }

    return { value: names.map(name => {
        const isDir = disk[`${path}/${isCased ? name : name.toLowerCase()}`] !== undefined

        return { name, kind: name === 'linked' ? 'other' : isDir ? 'dir' : 'file', isLink: name === 'linked' }
      }) as never }
  })
}

const check = (tool: string, command: string, isAllowed: boolean, disk: Disk = DISK, env: Record<string, string> = {}, more: Record<string, unknown> = {}, note = '', cwd?: string) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}${note}: ${JSON.stringify(command)}`, async ($, on) => {
    world(on, disk, env, cwd)
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const said = JSON.stringify(await $.tool.call({ tool, command, ...more } as never))

    expect(hasRun).toBe(isAllowed)
    expect(said).not.toContain('guard failed')
  })

for (const command of [
  'cd src && grep -rn foo config',
  'cd src && grep -n foo config/*.ts',
  'cd src && cat config/*.ts',
  'cd C:/work/guard && cat adapters/*.ts',
  "cd 'C:/work/guard' && cat adapters/*.ts",
  'cd "src/my docs" && cat config/*.ts',
  'cd ./src && cat ./config/*.ts',
  'cd src && rg foo config',
  'cd src && cat deep/one/*.ts',
  // The start has a Lib folder, which was listed, and no two in it.
  'cd src && cat lib/two/*.ts',
  'cd src && grep -rnE "foo\\(|bar" config 2>/dev/null | head -20',
  "cd src && grep -rn 'a|b' config 2>&1 | wc -l",
  'cd src && cat config/a.ts && cat config/*.ts',
]) {
  for (const tool of ['Bash', 'PowerShell', 'Monitor', 'mcp__workspace__bash']) {
    check(tool, command, true)
  }
}

check('Bash', 'cd /c/work/guard && cat adapters/*.ts', true)
check('PowerShell', 'cd C:\\work\\guard && gc adapters\\*.ts | Select-Object -First 5', true)
check('PowerShell', 'cd src && sls foo config\\*.ts', true)

const DENIED = [
  // A credential in the folder moved to, by its name or by the folder's list.
  'cd src && cat vault/*',
  'cd src && cat vault/p*',
  'cd src && grep -rn foo vault',
  'cd src && cat vault/.env',
  'cd src && cat config/*.ts vault/p*',
  'cd C:/work/guard && cat secrets/s*',
  'cd C:/work/guard && cat adapters/*.ts && cat secrets/*',
  'cd C:/Users/me && cat .ssh/*',
  // A folder that is there and cannot be listed, at the start, above, or where the cd leads.
  'cd src && cat locked/*.ts',
  'cd src && cat LOCKED/*.ts',
  'cd src && cat locked./*.ts',
  'cd src && cat locked/deeper/*.ts',
  'cd src && cat link/*.ts',
  'cd src && cat nosuch/*.ts',
  'cd nosuch && cat config/*.ts',
  // No cd first, or a cd that may not have moved the read.
  'cat config/*.ts',
  'cat config/*.ts && cd src',
  'cat config/*.ts; cd src && cat config/*.ts',
  'cd src; cat config/*.ts',
  'cd src || cat config/*.ts',
  'cd src & cat config/*.ts',
  'cd src | cat config/*.ts',
  'cd src\ncat config/*.ts',
  'cd src && cat main.ts; cat config/*.ts',
  'cd src && cat main.ts || cat config/*.ts',
  'cd src && cat main.ts & cat config/*.ts',
  'cd src && cat main.ts\ncat config/*.ts',
  '(cd src && cat main.ts) && cat config/*.ts',
  '(cd src) && cat config/*.ts',
  'true && cd src && cat config/*.ts',
  'cd src extra && cat config/*.ts',
  'cd -P src && cat config/*.ts',
  'cd - && cat config/*.ts',
  'cd "-" && cat config/*.ts',
  'cd && cat config/*.ts',
  'cd $DIR && cat config/*.ts',
  'cd "$(pwd)" && cat config/*.ts',
  'cd `pwd` && cat config/*.ts',
  'cd s* && cat config/*.ts',
  'cd {src,src} && cat config/*.ts',
  'CDPATH=/c/repos cd src && cat config/*.ts',
  'cd src && cd - && cat config/*.ts',
  'cd src && cd .. && cat config/*.ts',
  'pushd src && popd && cat config/*.ts',
  // Out of the folder again: through a link, .. is not the folder the guard thinks of.
  'cd src && cat ../config/*.ts',
  'cd src && cat ".."/config/*.ts',
  'cd src/../src && cat config/*.ts',
  // Something that could make or link the folder first, write, or run another program.
  'cd src && ln -s ~/.aws ../config && cat config/*.ts',
  'cd src && cat main.ts > config/x && cat config/*.ts',
  'cd src && cat main.ts >config/x && cat config/*.ts',
  'cd src && mkdir -p x && cat config/*.ts',
  'cd src && cp -r x config && cat config/*.ts',
  'cd src && tar xf a.tar && cat config/*.ts',
  'cd src && git -C .. checkout x && cat config/*.ts',
  'cd src && node x.js && cat config/*.ts',
  'cd src && sort -o x config/*.ts',
  'cd src && rg --p"r"e=main.ts foo config',
  'cd src && rg --pre=main.ts foo config',
  'cd src && rg --hostname-bin=main.ts foo config',
  'cd src && ./cat config/*.ts',
  'cd src && cat main.ts | xargs cat config/*.ts',
  'cd src && cat main.ts | sh && cat config/*.ts',
  'cd src && cat $(x) config/*.ts',
  'cd src && cat "$(x)" config/*.ts',
  'cd src && cat "`x`" config/*.ts',
  'cd src && cat <(x) config/*.ts',
  'cd src && cat {config,config}/*.ts',
  'cd src && grep "a\\" config/*.ts; ln -s x config; cat "b" config/*.ts',
  // Quotes PowerShell ends a string at.
  'cd src && grep \u2018a\u2019 config/*.ts',
  "cd src && grep 'a\u2019; mklink x; \u2018b' config/*.ts",
]

for (const command of DENIED) {
  for (const tool of ['Bash', 'PowerShell']) {
    check(tool, command, false)
  }
}

// PowerShell's backslashes, which the parser also reads as dropped (C:workguard): a folder of that name is judged when it is there.
check('PowerShell', 'cd C:\\work\\guard && gc secrets\\s*', false)
check('PowerShell', 'cd C:\\work\\guard && gc nosuch\\*.ts', false)
check('Bash', 'cd C:\\work\\guard && cat adapters/*.ts', false, { ...DISK, 'c:/repos/app': ['workguard'], 'c:/repos/app/workguard': ['adapters'], 'c:/repos/app/workguard/adapters': 'EACCES' })

// The folder above could not be listed: what it holds is unknown.
check('Bash', 'cd src && cat config/*.ts', false, { ...DISK, 'c:/repos/app': 'EACCES' }, {}, {}, ' with the start unreadable')
// A case-sensitive disk: each folder is listed as it is written.
const CASED: Disk = {
  'C:/work/MyRepo': ['Src', 'README.md'],
  'C:/work/MyRepo/Src': ['Config', 'Vault'],
  'C:/work/MyRepo/Src/Config': ['a.ts'],
  'C:/work/MyRepo/Src/Vault': ['.env'],
}

for (const [command, isAllowed] of [
  ['cd Src && cat Config/*.ts', true],
  ['cd C:/work/MyRepo/Src && grep -rn foo Config', true],
  ['cd Src && cat Vault/*', false],
  ['cd Src && cat Nosuch/*', false],
] as const) {
  check('Bash', command, isAllowed, CASED, {}, {}, ' on a case-sensitive disk', 'C:/work/MyRepo')
}

// Folders that differ only in case: the one the cd leads to is listed, and a read that names both is not followed.
const TWINS: Disk = {
  'c:/work/app': ['Src', 'src'],
  'c:/work/app/Src': ['vault', 'Config', 'config'],
  'c:/work/app/Src/vault': ['prod.tfvars', '.env'],
  'c:/work/app/Src/Config': ['prod.tfvars'],
  'c:/work/app/Src/config': ['a.ts'],
  'c:/work/app/src': ['vault'],
  'c:/work/app/src/vault': ['a.ts'],
}

for (const [command, isAllowed] of [
  ['cd Src && cat vault/*', false],
  ['cd Src && grep -rn foo vault', false],
  ['cd c:/work/app/Src && grep -rn foo vault', false],
  ['cd Src && cat Config/* config/*', false],
  ['cd Src && cat Config/p* config/a*', false],
  ['cd Src && grep -n -r foo Config config', false],
  ['cd src && cat vault/*', true],
  ['cd Src && cat config/*', true],
] as const) {
  for (const tool of ['Bash', 'PowerShell']) {
    check(tool, command, isAllowed, TWINS, {}, {}, ' beside a folder that differs in case', 'c:/work/app')
  }
}

// Through a link the files are judged by the names they have there, so the read stays denied: a link to ~/.aws, to sso/cache in it.
const LINKED: Disk = {
  ...DISK,
  'c:/repos/app/tools': ['linked'],
  'c:/repos/app/tools/linked': ['sso'],
  'c:/repos/app/tools/linked/sso': ['cache'],
  'c:/repos/app/tools/linked/sso/cache': ['0a1b.json'],
  'c:/repos/app/src': ['linked'],
  'c:/repos/app/src/linked': ['0a1b.json'],
}

check('Bash', 'cd tools/linked && cat sso/cache/*', false, LINKED)
check('Bash', 'cd tools/linked/sso && cat cache/*.json', false, LINKED)
check('Bash', 'cd src && cat linked/*.json', false, LINKED)
check('PowerShell', 'cd src && gci linked -Recurse | sls x', false, LINKED)
// Dec 22 review: a file, or a folder on the way to it, named through a link beside a plain wildcard, and a link among the files read.
const BESIDE: Disk = { ...DISK, 'c:/repos/app/src': ['config', 'linked'], 'c:/repos/app/src/linked': ['credentials', 'sso'], 'c:/repos/app/src/linked/sso': ['0a1b.json'] }

for (const tool of ['Bash', 'PowerShell']) {
  for (const command of [
    'cd src && cat config/*.ts linked/credentials',
    'cd src && cat config/*.ts linked/sso/0a1b.json',
    'cd src && grep -h foo config/*.ts linked/credentials',
    'cd src && cat config/*.ts && head linked/credentials',
  ]) {
    check(tool, command, false, BESIDE, {}, {}, ' through a link')
  }

  for (const command of ['cd src && cat config/*', 'cd src && grep -rn foo config']) {
    check(tool, command, false, { ...DISK, 'c:/repos/app/src/config': ['a.ts', 'linked'] }, {}, {}, ' with a link in the folder')
  }
}

// A credential further down, which a recursive read reaches, or behind a wildcard in a folder's name.
const DEEP: Disk = {
  ...DISK,
  'c:/repos/app/src': ['config', 'vault', '.hidden', 'clean'],
  'c:/repos/app/src/.hidden': ['id_rsa'],
  'c:/repos/app/src/vault': ['prod.tfvars'],
  'c:/repos/app/src/config': ['a.ts', 'one'],
  'c:/repos/app/src/config/one': ['two'],
  'c:/repos/app/src/config/one/two': ['.env'],
  'c:/repos/app/src/clean': ['a.ts', 'one'],
  'c:/repos/app/src/clean/one': ['b.ts'],
}

for (const [tool, command, isAllowed] of [
  ...['Bash', 'PowerShell'].flatMap(tool =>
    [
      'cd src && grep -rn foo config',
      'cd src && grep -R foo config',
      'cd src && grep -n -"r" foo config/*',
      'cd src && grep --recursive foo config',
      'cd src && grep -d recurse foo config/*',
      'cd src && egrep -nr foo config',
      'cd src && rg foo config',
      'cd src && rg foo config/*',
      'cd src && cat config/*.ts | grep -r foo',
      'cd src && cat config/*.ts */p*',
      'cd src && cat config/*.ts vaul?/*',
      'cd src && cat config/*.ts v*/*',
      'cd src && cat config/*.ts vaul[t]/p*',
      'cd src && cat config/*.ts "v*"/p*',
    ].map(command => [tool, command, false] as const),
  ),
  ['PowerShell', 'cd src && gci config -Recurse | gc', false],
  ['PowerShell', 'cd src && gci config\\* -Recurse | gc', false],
  ['PowerShell', 'cd src && findstr /s foo config\\*', false],
  // A read that stays in the folder, and one whose subfolders are clean.
  ['Bash', 'cd src && cat config/*.ts', true],
  ['Bash', 'cd src && grep -n foo config/*.ts | head -20', true],
  ['PowerShell', 'cd src && gc clean/*.ts | Select-Object -First 5', true],
  ['Bash', 'cd src && grep -rn foo clean', true],
  ['PowerShell', 'cd src && gci clean -Recurse | sls foo', true],
  ['Bash', 'cd src && cat clean/one/b.ts clean/*.ts', true],
] as const) {
  check(tool, command, isAllowed, DEEP, {}, {}, ' with a credential further down')
}

// A folder further down that cannot be listed, and more folders than are followed.
const MANY: Disk = {
  ...DEEP,
  'c:/repos/app/src/clean': ['a.ts', ...Array.from({ length: 300 }, (_, at) => `d${at}`)],
  ...Object.fromEntries(Array.from({ length: 300 }, (_, at) => [`c:/repos/app/src/clean/d${at}`, ['a.ts']])),
}

check('Bash', 'cd src && grep -rn foo clean', false, { ...DEEP, 'c:/repos/app/src/clean/one': 'EACCES' }, {}, {}, ' with a subfolder unreadable')
check('Bash', 'cd src && grep -rn foo clean', false, MANY, {}, {}, ' with 300 subfolders')
check('Bash', 'cd src && grep -n foo clean/*.ts', true, MANY, {}, {}, ' with 300 subfolders')
// Few folders with many files: 2,000 names in all are judged, over every path of the command.
const filled = (folders: number, files: number): Disk => ({
  ...DISK,
  'c:/repos/app/src': ['left', 'right'],
  ...Object.fromEntries(
    ['left', 'right'].flatMap(side => [
      [`c:/repos/app/src/${side}`, Array.from({ length: folders }, (_, at) => `d${at}`)],
      ...Array.from({ length: folders }, (_, at) => [`c:/repos/app/src/${side}/d${at}`, Array.from({ length: files }, (_, i) => `f${i}.ts`)]),
    ]),
  ),
})

for (const tool of ['Bash', 'PowerShell']) {
  check(tool, 'cd src && grep -rn foo left', false, filled(7, 300), {}, {}, ' with 2,100 files in subfolders')
  check(tool, 'cd src && grep -rn foo left', true, filled(4, 300), {}, {}, ' with 1,200 files in subfolders')
  check(tool, 'cd src && grep -rn foo left right', false, filled(4, 300), {}, {}, ' with 1,200 files in each')
  check(tool, 'cd src && grep -rn foo left right', false, filled(150, 1), {}, {}, ' with 150 subfolders in each')
}
for (const [files, isAllowed] of [[2001, false], [1500, true]] as const) {
  check('Bash', 'cd src && cat config/*.ts', isAllowed, { ...DISK, 'c:/repos/app': ['src', ...Array.from({ length: files - 1 }, (_, i) => `f${i}.ts`)] }, {}, {}, ` with ${files} entries in the start`)
}
// CDPATH may send cd src elsewhere.
check('Bash', 'cd src && cat config/*.ts', false, DISK, { CDPATH: '/c/repos/app/other' }, {}, ' with CDPATH set')
// The start's own credential is still judged by name and by its list, as before.
check('Bash', 'cd src && cat config/*', false, { ...DISK, 'c:/repos/app/config': ['prod.tfvars'] }, {}, {}, ' with a credential in the start')
// The terminal tool's shell is unknown (cmd stays where it is on a cd to another drive, and reads no single quotes).
check('mcp__terminal__run_in_terminal', 'cd src && cat config/*.ts', false)
check('mcp__terminal__run_in_terminal', 'cat adapters/*.ts', false, DISK, {}, { cwd: 'C:\\work\\guard' }, ' in a cwd')
check('mcp__terminal__run_in_terminal', 'cd src && cat config/*.ts', false, DISK, {}, { tab_id: '1' }, ' in a reused tab')
