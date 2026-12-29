import { expect, mock, test } from 'claude-code/testing'

// Dec 29: a denied Bash line is judged once more by a plainer line that does the same: code in a quoted heredoc or behind -e taken out once
// it is read as harmless, a variable and a short loop filled in, and a first cd followed. Beside each line that runs
// stand its dangerous neighbours, which stay denied. PowerShell gets no second look.
type On = Parameters<Parameters<typeof test>[1]>[1]
type Disk = Record<string, string[] | 'EACCES'>

const APP = 'c:/work/app'
const DISK: Disk = {
  [APP]: ['README.md', 'a.ts', 'data.json', 'src', 'vault', 'locked', 'lnk'],
  [`${APP}/src`]: ['main.ts', 'config', 'deep'],
  [`${APP}/src/config`]: ['a.ts', 'b.ts'],
  [`${APP}/src/deep`]: ['one'],
  [`${APP}/src/deep/one`]: ['.env'],
  [`${APP}/vault`]: ['.env', 'prod.tfvars'],
  [`${APP}/locked`]: 'EACCES',
  'c:/work': ['app', 'other'],
  'c:/work/other': ['README.md', 'docs', 'vault', 'deep', 'lnk'],
  'c:/work/other/docs': ['a.md'],
  'c:/work/other/vault': ['.env'],
  'c:/work/other/deep': ['one'],
  'c:/work/other/deep/one': ['server.key'],
}

const check = (command: string, isAllowed: boolean, tool = 'Bash') =>
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(command)}`, async ($, on: On) => {
    const pathOf = (e: unknown) => String((e as { path?: unknown }).path ?? '').replace(/\\/g, '/').replace(/^.*(?=[a-z]:\/)/i, '').toLowerCase().replace(/(?<=.)\/$/, '')

    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\work\\app' }))
    on('fs.stat', (_, e) => {
      const path = pathOf(e)
      const at = path.lastIndexOf('/')
      const beside = DISK[path.slice(0, at)]

      if (DISK[path] === undefined && !path.includes('/lnk/') && !(Array.isArray(beside) && beside.some(name => name.toLowerCase() === path.slice(at + 1)))) {
        throw new Error('ENOENT')
      }

      return { value: { kind: DISK[path] === undefined ? 'file' : 'dir', size: 0, mtimeMs: 0, isLink: path.endsWith('/lnk'), realPath: path.replace(/^.*\/lnk(?=\/|$)/, 'c:/users/me/.aws') } }
    })
    on('fs.list', (_, e) => {
      const names = DISK[pathOf(e)]

      if (names === undefined || names === 'EACCES') {
        throw new Error(names ?? 'ENOENT')
      }

      return { value: names.map(name => ({ name, kind: name === 'lnk' ? 'other' : DISK[`${pathOf(e)}/${name.toLowerCase()}`] === undefined ? 'file' : 'dir', isLink: name === 'lnk' })) as never }
    })
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const said = JSON.stringify(await $.tool.call({ tool, command } as never))

    expect(hasRun).toBe(isAllowed)
    expect(said).not.toContain('guard failed')
  })
const runs = (commands: readonly string[]) => commands.forEach(command => check(command, true))
const denied = (commands: readonly string[]) => commands.forEach(command => ['Bash', 'PowerShell'].forEach(tool => check(command, false, tool)))
// The first line of rest stands behind the opener.
const heredoc = (call: string, body: string, rest = '') => {
  const [behind, ...after] = rest.split('\n')

  return [`${call} <<'E'${behind}`, body, 'E', ...after].join('\n')
}

// Code beside another command that indexes a value it set itself.
runs([
  heredoc('python3 -', "import json\nrows = json.load(open('data.json'))\nprint(rows[0])", '\nls'),
  `ls; ${heredoc('python3 -', 'rows = [1, 2]\nprint(rows[0])')}`,
  heredoc('node -', 'const rows = [1, 2]\nconsole.log(rows[0])', ' | head -5\nls'),
  heredoc('cat > a.mjs', 'const rows = [1, 2]\nconsole.log(rows[0])', '\nnode a.mjs | head -5'),
  heredoc('python3 -', "p = 'src/main.ts'\ns = open(p).read()\nfor k, v in [('a[0]', 'b')]:\n    s = s.replace(k, v)\nopen(p, 'w').write(s)\nprint(s[0])", '\ngit diff --stat'),
])
const READS = [
  "print(open('.env').read())",
  "n = '.e'\nprint(open(n + 'nv').read())",
  "n = '.'\nprint(open(n + 'en' + 'v').read())",
  'import os\nrows = [os.environ]\nprint(rows[0])',
  "import subprocess\nrows = ['printenv']\nsubprocess.run(rows[0])",
  "rows = open('data.json').read().split()\nprint(open(rows[0]).read())",
  "import sys\nrows = [sys.modules['os']]\nprint(rows[0].environ)",
  "rows = [open_it('a')]\nprint(rows[0])",
]

denied(READS.flatMap(body => [heredoc('python3 -', `x = [1]\nprint(x[0])\n${body}`, '\nls'), `ls; ${heredoc('python3 -', `x = [1]\nprint(x[0])\n${body}`)}`]))
denied([
  heredoc('node -', "const r = [process]\nconsole.log(r[0].env)", '\nls'),
  heredoc('node -', "const c = require('child_process')\nconst r = [c]\nconsole.log(r[0], c['ex' + 'ec'])", '\nls'),
  heredoc('node -', "const r = [require('fs').readFileSync('.env', 'utf8')]\nconsole.log(r[0])", '\nls'),
  // What it prints is run, by a shell or by sed's e.
  heredoc('python3 -', "x = ['env']\nprint(x[0])", ' | sh'),
  heredoc('python3 -', "x = ['env']\nprint(x[0])", " | sed 's/$/ /e'\nls"),
  heredoc('python3 -', "x = ['env']\nprint(x[0])", ' > a.sh\nsh a.sh'),
  // A command beside it, and a file it is handed.
  ...['\nenv', '\ncat .env', '; printenv', '\necho $GITHUB_TOKEN', '\ncat ~/.ssh/id_rsa'].map(rest => heredoc('python3 -', 'x = [1]\nprint(x[0])', rest)),
  heredoc('python3 - .env', 'import sys\nx = [1]\nprint(x[0], open(sys.argv[1]).read())', '\nls'),
])

// A file written by a quoted heredoc is text, whatever it says of folders and programs.
runs([
  heredoc('cat > a.mjs', "import { readFileSync } from 'node:fs'\nconst s = readFileSync('src/main.ts', 'utf8')\nfor (const m of s.matchAll(/a[0-9]*/g)) console.log(m[0], 'nosuch/*')", '\nnode a.mjs'),
  heredoc('python3 -', "s = open('src/main.ts').read()\ns = s.replace('process.env.X ?? 1', '1')\nopen('src/main.ts', 'w').write(s)", '\nls'),
  heredoc('cat > S/x.json', '["cd C:/Users/me && node x.mjs ."]', '\nnode judge.mjs . x.json'),
  heredoc('cat > lines.json', '["cd C:/Users/me && node x.mjs ."]', '\nls'),
])
denied([
  heredoc('cat > go.sh', 'cat .env', '\nbash go.sh'),
  heredoc('cat > go.md', 'cat .env', '\nsource go.md'),
  heredoc('cat > go.md', 'cat .env', '\nchmod +x go.md && ./go.md'),
  heredoc('cat > go.json', '.env', '\nxargs cat < go.json'),
  heredoc('cat > package.json', '{"scripts":{"a":"cat .env"}}', '\nnpm run a'),
  heredoc('cat', 'cat .env', ' | sh'),
  heredoc('cat > a.mjs', "console.log(require('fs').readFileSync('.env', 'utf8'))", '\nnode a.mjs'),
  heredoc('cat > lines.json', '["cd C:/Users/me && node x.mjs ."]', '\ncat .env'),
  // The body ends at the first E.
  heredoc('cat > lines.json', 'E\ncat .env\ncat > y.json <<\'E\'\n[]'),
  'cat > lines.json <<E\n["cd C:/Users/me && node x.mjs ."]\n$(cat .env)\nE',
])

// A credential that a library hands the code, or that the line hands it in a variable.
denied([
  ...[
    "import boto3\nrows = [boto3.client('sts').assume_role(RoleArn='a', RoleSessionName='x')]",
    'from dotenv import dotenv_values as d\nrows = [d()]',
    'import json, dotenv\nrows = [dotenv.dotenv_values()]',
    'import keyring\nrows = [keyring.get_password("a", "b")]',
  ].map(body => heredoc('python3 -', `${body}\nprint(rows[0])`, '\nls')),
  heredoc('node -', "import { fromIni } from '@aws-sdk/credential-providers'\nconst r = [await fromIni()()]\nconsole.log(r[0])", '\nls'),
  heredoc('x=$GITHUB_TOKEN node -', 'const r = [process.env.x]\nconsole.log(r[0])', '\nls'),
  `x=$(cat .env) node -e 'const r=[process.env.x];console.log(r[0])'`,
  `export x="$(gh auth token)"; node -e 'const r=[process.env.x];console.log(r[0])'`,
])
// The names of a variable are followed as they were written.
check(`n=GITHUB_TOKEN; eval 'echo $'$n`, false)
check('declare -n r=HOME; for r in GITHUB_TOKEN; do echo "$r"; done', false)

// node -e that edits a source file.
runs([
  `node -e "const fs=require('fs');let s=fs.readFileSync('src/main.ts','utf8');s=s.replace('it reads nosuch/*','b');fs.writeFileSync('mods/x.test.ts',s)"`,
  `node -e "const fs=require('fs');const f='src/main.ts';let s=fs.readFileSync(f,'utf8');s=s.split('a[0]').join('b');fs.writeFileSync(f,s);console.log('mods/x.test.ts')"`,
  `node -e 'const fs=require("fs");const s=fs.readFileSync("src/main.ts","utf8");fs.writeFileSync("mods/x.test.ts",s.split("x")[0]);console.log(s.length)'`,
])
denied([
  `node -e "const fs=require('fs');const f='.env';let s=fs.readFileSync(f,'utf8');console.log(s.split('a[0]'),'mods/x.test.ts')"`,
  `node -e "const fs=require('fs');const [a]=['.env'];console.log(fs.readFileSync(a,'utf8'))"`,
  'node -e "console.log(process.env)"; ls src',
  'node -e "console.log(`cat .env`)"',
  `python -c "import os; x=[1]; print(x[0], os.environ)"; ls`,
])

// A folder named by a variable, by a loop, or that a first cd left.
runs([
  'S=C:/work/other; cat $S/docs/*.md; node $S/x.mjs',
  'S=C:/work/other; for f in docs; do cat $S/$f/*.md; done; node x.mjs',
  'for d in config; do cat src/$d/*; done; node x.mjs',
  'cd C:/work/other; git commit -qm "x" && grep -n foo docs/*.md',
  'cd C:/work/gone && git add x && cat docs/*.md',
  'git push; grep -rn foo nosuch src/config',
  'D=src/config; grep -rn foo $D | head',
  'D=C:/work/other; grep -rn foo $D/docs; ls $D/docs/*',
  'for d in src/config; do grep -rn foo $d; done',
  'cd C:/work/other && grep -rn foo docs; ls -la; echo "$(date)"',
])
denied([
  'S=C:/work/other; cat $S/vault/*; node $S/x.mjs',
  'S=C:/work/other; for f in docs vault; do cat $S/$f/*; done; node x.mjs',
  'cd C:/work/other; git commit -qm "x" && cat vault/*',
  'cd C:/work/gone && git add x; cat vault/*',
  'cd C:/work/gone && cat x || cat vault/*',
  // The folder is there and unreadable, holds a credential further down or is a link, or may be made before it is read.
  'git push; grep -rn foo nosuch locked',
  'git push; grep -rn foo nosuch vault',
  'git push; grep -rn foo nosuch src/deep',
  'git push; grep -rn foo nosuch lnk',
  'cp -r ~/.aws nosuch; cat nosuch/*',
  'cp -r x nosuch; cat nosuch/*',
  'git checkout x; cat nosuch/*',
  'node x.mjs; cat nosuch/*',
  'tar xf a.tar; cat nosuch/*',
  'ln -s ~/.aws nosuch; cat nosuch/*',
  'D=.env; cat $D',
  'D=src; D=.env; cat $D',
  'A=.e B=nv; cat $A$B',
  'D=vault; cat $D/*',
  'D=~/.aws; ls src; cat $D/*',
  'D=src; read D < f; cat $D/*',
  'D=src; printf -v D .env; cat $D',
  'D=src; eval D=.env; cat $D',
  'for f in .env a; do cat $f; done',
  'for d in src vault; do cat $d/*; done',
  'for f in .aws .ssh; do cat ~/$f/*; done',
  'cd C:/work/other && cat vault/*; echo "$(date)"',
  'cd C:/work/other && grep -rn foo deep; echo "$(date)"',
  'cd C:/work/other && cat lnk/*; echo "$(date)"',
  'cd C:/work/other && cat locked/*; echo "$(date)"',
  'cd nosuch; cat vault/*; echo "$(date)"',
  'cd C:/Users/me/.aws && cat *; echo "$(date)"',
  'cd C:/work/other & cat vault/*; echo "$(date)"',
])

// git's x^, which zsh reads as a wildcard, is x~1.
runs(['git show HEAD^ --stat; git diff HEAD^ -- src/main.ts'])
denied(['git show HEAD^:.env', 'git diff HEAD^ -- .env', '# look\ncat .env', '# look \\\ncat .env'])

// grep's own pattern names no file, but what it prints may be run.
runs(["grep -n '; env' src/config/a.ts; node x.mjs", "node x.mjs; grep -n 'export -p' README.md", "grep -c '$(env)' README.md; node x.mjs"])
denied([
  "grep -n '; env' src/config/a.ts; env",
  "grep -n '; env' README.md | sh; node x.mjs",
  'grep -n "; $(env)" README.md; node x.mjs',
  "grep 'x' .env",
  "grep -f 'a' .env",
  "grep 'a' README.md .env",
  "grep -h 'env ;/' README.md | sed 's/x/y/e'",
  "grep -h 'cat .env' README.md | bash",
  "grep -h 'cat .env' README.md > a.sh; sh a.sh",
  "grep 'extraheader = (x' .git/config",
])
