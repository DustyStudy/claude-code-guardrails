import { expect, mock, test } from 'claude-code/testing'

// Dec 26 reviews: reads of a credential file that ran, each with everyday commands beside it that must keep running.
type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = Record<string, string[] | 'EACCES'>

const DISK: Disk = {
  'c:/work/app': ['a.ts', 'b.ts', 'README.md', 'package.json', 'src', 'adapters', 'vault', 'secrets', 'deep', 'env=vault2', 'adapters,vault2', 'vault2', 'docs', 'jl', 'okl', 'lnk', 'jf'],
  'c:/work/app/src': ['a.ts', 'z.ts', 'lib'],
  'c:/work/app/src/lib': ['a.ts'],
  'c:/work/app/adapters': ['a.ts'],
  'c:/work/app/docs': ['conf.d', 'a.md'],
  'c:/work/app/docs/conf.d': ['a.txt'],
  'c:/work/app/vault': ['prod.tfvars', 'a.ts'],
  'c:/work/app/vault2': ['a.ts'],
  'c:/work/app/secrets': ['server.key'],
  'c:/work/app/deep': ['conf.d', 'conf'],
  'c:/work/app/deep/conf.d': ['prod.tfvars'],
  'c:/work/app/deep/conf': ['a.ts'],
  'c:/work/app/env=vault2': ['prod.tfvars'],
  'c:/work/app/adapters,vault2': ['prod.tfvars'],
  'c:/work/app/jl': ['config', 'credentials'],
  'c:/work/app/okl': ['a.ts', 'z.ts'],
  'c:/work/app/lnk': ['a.ts'],
  // Beside the folder lnk leads to.
  'c:/far/in': ['a.ts'],
  'c:/far': ['in', 'vault2', 'docs', 'server.key'],
  'c:/far/vault2': ['prod.tfvars'],
  'c:/far/docs': ['a.md'],
  'c:/work/b': ['.env', 'a.ts'],
  'c:/work/c': ['a.ts'],
  'c:/work/vault2': ['a.ts'],
  // No credential and no link of its own: gci with no name is judged as listing it.
  'c:/work/pipe': ['src', 'vault', 'a.ts'],
  'c:/work/pipe/src': ['a.ts'],
  'c:/work/pipe/vault': ['prod.tfvars'],
  // A folder whose own files a wildcard takes in.
  'c:/work/keys': ['a.ts', 'server.key', 's1.txt', 'args.txt', '.env', 'adapters', 'x'],
  'c:/work/keys/adapters': ['a.ts'],
  'c:/work/keys/x': ['a.ts'],
  'c:/users/me/.aws': ['config', 'credentials'],
  // Not the home folder's.
  'c:/far/h/.aws': ['config', 'credentials'],
  'c:/work/app/jf': ['config', 'credentials'],
  'c:/work': ['app', 'b', 'c', 'keys', 'pipe', 'web', 'web2', 'types'],
  // Two checkouts of an everyday project.
  'c:/work/web': ['.env', 'prod.tfvars', 'server.key', 'README.md', 'a.json', 'b.json', 'package.json', 'src', 'test', 'infra'],
  'c:/work/web/src': ['app.ts'],
  'c:/work/web/test': ['app.test.ts'],
  'c:/work/web/infra': ['.env', 'prod.tfvars', 'main.tf'],
  'c:/work/web2': ['.env', 'package.json', 'src'],
  'c:/work/web2/src': ['app.ts'],
  'c:/work/types': ['@types', 'types'],
  'c:/work/types/@types': ['index.d.ts'],
  'c:/work/types/types': ['index.d.ts'],
}
const LINKS: Record<string, string> = { 'c:/work/app/jl': 'c:/users/me/.aws', 'c:/work/app/okl': 'c:/work/app/src', 'c:/work/app/lnk': 'c:/far/in', 'c:/work/app/jf': 'c:/far/h/.aws' }

const world = (on: On, cwd: string) => {
  const pathOf = (e: unknown) => String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '').toLowerCase()

  mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
  on('session.cwd', () => ({ value: cwd }))
  on('fs.stat', (_, e) => {
    // An empty path is the session's folder.
    const path = pathOf(e) || cwd.replace(/\\/g, '/').toLowerCase()
    const at = path.lastIndexOf('/')
    const beside = DISK[path.slice(0, at)]

    if (DISK[path] === undefined && !(Array.isArray(beside) && beside.some(name => name.toLowerCase() === path.slice(at + 1)))) {
      throw new Error('ENOENT')
    }

    const link = Object.keys(LINKS).find(one => path === one || path.startsWith(`${one}/`))

    return { value: { kind: DISK[path] === undefined ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: path === link, realPath: link === undefined ? path : LINKS[link] + path.slice(link.length) } }
  })
  on('fs.list', (_, e) => {
    const path = pathOf(e)
    const names = DISK[path]

    if (names === undefined || names === 'EACCES') {
      throw new Error(names ?? 'ENOENT')
    }

    return { value: names.map(name => ({ name, kind: LINKS[`${path}/${name}`] !== undefined ? 'other' : DISK[`${path}/${name}`] !== undefined ? 'dir' : 'file', isLink: LINKS[`${path}/${name}`] !== undefined })) as never }
  })
}

const check = (tool: string, input: Record<string, unknown>, isAllowed: boolean, cwd: string) =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'} in ${cwd}: ${JSON.stringify(input)}`, async ($, on) => {
    world(on, cwd)
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const said = JSON.stringify(await $.tool.call({ tool, ...input } as never))

    expect(hasRun).toBe(isAllowed)
    expect(said).not.toContain('guard failed')
    // Denied for the file, not for a folder this disk does not have.
    expect(said).not.toContain('could not be listed')
  })

const both = (cwd: string, isAllowed: boolean, commands: readonly string[], tools = ['Bash', 'PowerShell']) => {
  for (const command of commands) {
    for (const tool of tools) {
      check(tool, { command }, isAllowed, cwd)
    }
  }
}
const APP = 'C:\\work\\app'
const KEYS = 'C:\\work\\keys'
const WEB = 'C:\\work\\web'

// 1. An option that names a file whose lines are printed, or echoed in an error.
both(APP, false, [
  'wc --files0-from=.env',
  'wc -l --files0-from .env',
  'wc --files0-f secrets/server.key',
  'wc --files0-f=secrets/server.key',
  'wc --files0-from=/c/work/app/secrets/server.key',
  'du --files0-from=.env',
  'sort --files0-from=.env',
  'find -files0-from .env',
  'find -files0-from secrets/server.key -name x',
  'git blame --contents=.env a.ts',
  'git blame --cont=.env a.ts',
  'git blame --contents .env a.ts',
  'git blame --ignore-revs-file=.env a.ts',
  'git blame --ignore-revs-file=secrets/server.key a.ts',
  'git blame -S.env a.ts',
  'git blame -wSsecrets/server.key a.ts',
  'git annotate --contents=.env a.ts',
  'git -c blame.ignoreRevsFile=.env blame a.ts',
])
both(APP, true, ['wc -l a.ts', 'wc --files0-from=names.txt', 'du -sh src', 'sort -f a.ts', 'git blame a.ts', 'git blame -L 1,5 a.ts', 'git blame --ignore-revs-file=.git-blame-ignore-revs a.ts', 'git log -Sfoo'])

// 2. Two folders compared file by file, written as two plain words: what both hold.
both('C:\\work\\b', false, ['diff . ../keys', 'diff ../keys .', 'diff -u . ../keys', 'diff ./ ../keys/', 'gdiff . ../keys'], ['Bash'])
// PowerShell's own diff compares the two names.
both('C:\\work\\b', true, ['diff . ..\\keys'], ['PowerShell'])
both(APP, true, [
  // Only one of the two holds the credential: diff names it and prints none of it.
  'diff vault ../c',
  'diff src ../c',
  'diff a.ts b.ts',
  'diff -u a.ts ../c/a.ts',
  'diff nosuch ../c',
  'git diff',
  'git diff a.ts b.ts',
  'git diff HEAD~1 -- src',
  'git diff main..x',
  'git diff main x',
  'git diff HEAD ../b',
  'git diff src ../c',
])

// 3. Brace lists that hold find's option or its command.
both(
  APP,
  false,
  [
    'find vault {-exec,cat,"{}",";"}',
    "find vault {-exec,cat,'{}',';'}",
    'find vault {-exec,cat,{},+}',
    'find vault {-type,f,-exec,cat,"{}",";"}',
    'find {vault,-exec,cat,"{}",";"}',
    'find vault -exec {cat,"{}",";"}',
    'find vault -{exec,x} cat "{}" ";"',
    'find vault -{x,exec} cat "{}" ";"',
    'find vault -exe{c..c} cat "{}" ";"',
    'find . -{exec,x} cat .env ";"',
    'find . -{exec,x} cat secrets/server.key ";"',
    'find {src,vault} -type f -exec cat "{}" ";"',
    'find {src,vault} -type f | xargs cat',
    '{find,vault,-exec,cat,"{}",";"}',
    'cd src && find ../vault {-exec,cat,"{}",";"}',
  ],
  ['Bash'],
)
both(
  APP,
  true,
  ['find . -name "*.ts"', 'find . -name "*.{ts,tsx}"', 'find src -name {a,z}.ts', 'find src {-exec,cat,"{}",";"}', 'find {src,adapters} -type f -exec cat "{}" ";"', 'find {src,vault} -name "*.ts" -exec grep -n foo {} +', 'find {src,vault} -type f'],
  ['Bash'],
)

// find compares -path with the whole path: a pattern that starts with neither * nor the folder searched leaves nothing out.
both('C:\\work\\b', false, ["find . -type f ! -path '.env' | xargs cat", "find . ! -path '.e*' | xargs cat"], ['Bash'])
both(APP, false, ["find vault ! -path 'prod.tfvars' | xargs cat", "find vault ! -path 'prod*' | xargs cat", `find secrets ! -path 'server*' | while read f; do cat "$f"; done`], ['Bash'])
both(APP, true, ["find vault -type f ! -path '*/prod*' | xargs cat"], ['Bash'])

// 4. Windows' find.exe prints the lines.
both(APP, false, [`find '"foo"' vault/prod.tfvars`, `find '"foo"' secrets\\server.key`, `find '"foo"' vault/*`, `find /i '"foo"' vault/prod.tfvars`, `find "\`"foo\`"" vault/prod.tfvars`], ['PowerShell'])
both(APP, true, [`find '"foo"' a.ts`, `find '"foo"' src/*.ts`, 'find src', `ls | find '".env"'`], ['PowerShell'])

// 5. Everyday patterns with a wildcard in them.
both(KEYS, true, [
  'grep -v "s*" a.ts',
  "grep -v 's*' a.ts",
  "rg -v 's*' adapters",
  "rg -e 's*' adapters",
  'grep -v z* a.ts',
  'grep foo.*bar a.ts',
  "grep -E '^s*$' a.ts",
  'grep -n [0-9] a.ts',
  'grep -l s* a.ts',
  'git grep "s*" -- adapters',
])
both(KEYS, true, ['grep \\* a.ts', 'grep s\\* a.ts'], ['Bash'])
both(APP, true, ['grep -v "a*b" a.ts', 'grep -v a*b a.ts', 'grep foo *.ts', 'grep -rn foo* src', 'grep nosuch/*.x a.ts', 'grep foo a.ts', "rg 'foo' src", 'echo x', 'echo *'])

// 6. rg's glued options that end in e or f.
both(APP, false, ['rg -uu adapters -ttf vault', 'rg -uu adapters -Ttf vault', 'rg -utf adapters vault', 'rg adapters -tf vault', 'rg -ttf foo vault'])
both(APP, true, ['rg -tts foo src', 'rg -ttf foo src','rg -tpdf foo src', 'rg -uu foo src', 'rg -e foo src'])

// 7. One name with = or , in it.
both(APP, false, ['grep -rn foo env=vault2', 'grep -rn foo ./env=vault2', 'rg foo env=vault2', 'cat env=vault2/*', 'cat env=vault2/p*', 'cp -r env=vault2 x && cat env=vault2/p*'])
both(APP, false, ['grep -rn foo adapters,vault2', 'rg foo adapters,vault2', 'cat adapters,vault2/*', 'cat adapters,vault2/p*'])
both(APP, true, ['grep -rn foo src', 'grep -rn --include=*.ts foo src', 'cat a.ts b.ts', 'cat env=vault2/a.ts', 'LANG=C grep -rn foo src', "awk -v x=1 '{print x}' a.ts"])
both(APP, true, ['gc a.ts,b.ts', 'sls foo src/*.ts,adapters/*.ts', 'gci src,adapters -Recurse | sls foo'], ['PowerShell'])
check('Grep', { pattern: 'foo', path: 'C:/work/app/env=vault2' }, false, APP)
check('Grep', { pattern: 'foo', path: 'src', glob: '*.ts,*.md' }, true, APP)

// 8. Everyday folders named with a wildcard.
both(APP, true, ['grep -rn foo do*/conf.d', 'grep -rn foo d*/conf', 'rg foo */package.json', 'grep -rn foo src/*/a.ts', 'grep -rn foo z*/conf.d'])

// 9. A folder that is a link, read through a wildcard.
both(APP, false, ['grep -v x jl/c*', 'cat jl/c*', 'cat jl/cred*', 'cat ./jl/c*', 'head -3 jl/*'])
both(APP, true, ['cat okl/*.ts', 'grep -v x okl/a*', 'grep -rn foo okl', 'cat jl/z*'])

// After a cd to a folder that is not known, . is no link to the session's own folder and its .env.
both(WEB, true, ['cd "$REPO" && git add . && git commit -m x', 'cd "$REPO" && git diff -- .', 'cd "$REPO" && cut -d . -f1 a.json', `cd "$REPO" && python -c "print(open('package.json').read().split('.'))"`], ['Bash'])

// 10. A link followed by .. : beside what the link leads to.
both(APP, false, ['grep -rn foo lnk/../vault2', 'rg foo lnk/../vault2', 'cat lnk/../vault2/p*', 'cat lnk/../vault2/*', 'cat lnk/../s*', 'cd lnk && grep -rn foo ../vault2', 'grep -rn foo src/../lnk/../vault2', `cat ${'src/../'.repeat(40)}a.ts`])
both(APP, true, ['grep -rn foo src/../vault2', 'cat src/../a.ts', 'cat lnk/../docs/a.md', 'grep -rn foo lnk/../docs', 'grep -rn foo ../c', 'cat ../c/*.ts'])

// 11. PowerShell: what echo writes, listed.
both('C:\\work\\pipe', false, ["echo 'vault' | gci | gc", 'echo vault | gci | gc', "Write-Output 'vault' | gci | gc", 'write "vault" | Get-ChildItem | Get-Content', "echo 'src','vault' | gci | gc", 'echo src vault | gci | gc', "'vault' | gci | gc"], ['PowerShell'])
both('C:\\work\\pipe', true, ["echo 'src' | gci | gc", 'echo src | gci | gc', 'echo src | gci', "echo 'hello world'", "echo 'a.ts' | gc", 'echo x | sls x'], ['PowerShell'])

// 12. Words PowerShell or Git's programs change on the way.
both(APP, false, ['rg -n. secrets/server.key src', 'grep -n. secrets/server.key a.ts', "rg 'foo'--pre=prog secrets/server.key", "rg 'foo'secrets/server.key"], ['PowerShell'])
both(APP, true, ["grep -rn '' src", "rg -n '' src", 'rg -n. src', "grep '@types/node' package.json", "grep '@app.route' a.ts", "grep -E 'a{2,3}' a.ts", "grep -rnE '(x|{a,b})' src", "(gc a.ts) -replace 'x', ''", 'rg -n foo ./src'], ['PowerShell'])
both(KEYS, true, ["grep -n '' a.ts", "grep '@args.txt' a.ts"], ['Bash'])

// What earlier versions of the above denied for nothing.
const BASH = ['Bash', 'Monitor']
const PS = ['PowerShell']

both(
  WEB,
  true,
  [
    'diff <(jq . a.json) <(jq . b.json)',
    'diff -u <(jq -S . package.json) <(jq -S . ../web2/package.json)',
    'diff <(ls .) <(ls ../web2)',
    'diff <(git ls-files .) <(git -C ../web2 ls-files .)',
    'diff <(cd . && npm ls) <(cd ../web2 && npm ls)',
    'ls -a | grep .env*',
    'git status | grep .env*',
    'grep -rn .env* src',
    'ls | grep prod*',
    'ps aux | grep server*',
    'ls -la | grep *.key',
    'git grep -n prod* -- src',
    'grep -n prod.* README.md',
    'grep -oP \\d* README.md',
    'grep -oP \\d*\\.\\d* README.md',
    'git log --oneline | grep -oP \\d*',
    'git branch | grep \\*.*',
    'grep -n \\[.*\\] README.md',
    'grep -n //.* src/app.ts',
    'grep -n /\\*.* src/app.ts',
    'grep -oE [A-Z]* README.md',
    'grep -oE [A-Z][a-z]* README.md',
    'echo v1.2 | grep -oE [0-9]*',
    'git log --oneline | grep -oE [0-9a-f]*',
    'rg -o [0-9]* src/app.ts',
  ],
  BASH,
)
both(WEB, true, ['diff -q . ../web2', 'diff --brief . ../web2', 'git diff --name-only src ../web2', 'git diff --stat . ../web2', 'git diff --name-only .. ../web2', 'rg foo */src', 'rg foo ../*/src'])
both('C:\\work\\web\\infra', true, ['git diff --stat main ..', 'git diff main ..', 'git diff origin/main ../', 'git diff v1.0 ..'])
both(APP, true, ['git -C ../web diff main infra', 'git -C ../web diff dev .', 'git -C ../web diff --name-only main .', 'git -C ../web diff --stat main infra', 'git -C C:/work/web diff --stat main infra'])
both(WEB, true, ['rg -n .* src', 'rg .* README.md', 'grep .* README.md', 'git grep -n .* -- src', 'rg -n server.* src', "rg --count-matches '' src", "grep -rn '@test' src", "grep -n '@test' README.md", "grep -rn '@src/lib' src", 'grep -rn "@src" test', "grep -rn -e '@test' src", "grep -rl '' src", "grep -rc '' src", 'grep -rL "" src'], PS)
both('C:\\work\\types', true, ["gc '@types/index.d.ts'", "cat '@types/index.d.ts'"], PS)

