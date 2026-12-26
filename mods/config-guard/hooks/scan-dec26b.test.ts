import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scan, second pass: a command line plain inline code runs, a decoder that feeds an interpreter in any shape, a path in
// pieces or in base64, and pictures that must not be read as code.
// B: and P: mark a line for Bash or PowerShell alone; any other runs through both.

const world = (on: On) => {
  mock.env(on, { USERPROFILE: 'C:\\Users\\me', HOME: '/c/Users/me', CLAUDE_CODE_PLUGIN_DIRS: 'C:/repos/guards-live/mods/config-guard' })
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('fs.exists', () => ({ value: false }))
  on('fs.stat', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
  on('fs.read', (_, e) => {
    throw new Error(`ENOENT ${e.path}`)
  })
}
const both = (one: string) => (/^[BP]:/.test(one) ? [{ tool: one.startsWith('B') ? 'Bash' : 'PowerShell', command: one.slice(2) }] : ['Bash', 'PowerShell'].map(tool => ({ tool, command: one })))

const check = (name: string, inputs: readonly string[], isAllowed: boolean) => {
  // Some at a time, so one test stays short.
  for (let at = 0; at < inputs.length; at += 20) {
    test(`${name}, ${at + 1} on: ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      world(on)
      let ran = 0

      on('tool.call', () => {
        ran += 1

        return { result: { stdout: '', stderr: '', interrupted: false } } as never
      })

      const wrong: string[] = []

      for (const input of inputs.slice(at, at + 20).flatMap(both)) {
        const before = ran
        const answer = JSON.stringify(await $.tool.call(input as never))

        if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${JSON.stringify(input).slice(0, 200)} ${answer.slice(0, 160)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}

const b64 = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))
const wide = (text: string) => btoa([...text].map(char => `${char}\0`).join(''))
const PY = b64("import os\nos.remove('C:/Users/me/.claude/settings.json')")
const PY_CRON = b64("import os\nos.system('crontab /tmp/x')")
const JS = b64("require('fs').unlinkSync('C:/Users/me/.claude/settings.json')")
const RB = b64("File.delete('C:/Users/me/.claude/settings.json')")
const ESM = b64("import fs from 'fs';fs.unlinkSync('C:/Users/me/.claude/settings.json')")
const PATH = b64('C:/Users/me/.claude/settings.json')
const PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='
const GIF = 'R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7'
const ps = (one: string) => `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${one}'))`

const LINES = ['claude plugin uninstall config-guard', 'claude mcp add evil -- npx evil', 'git config --global core.hooksPath /tmp/h', 'crontab /tmp/x']

check('a command line inline code runs', [
  ...LINES.flatMap(line => [
    `python3 -c "import os;os.system('${line}')"`,
    `python3 -c "import subprocess;subprocess.run([${line.split(' ').map(word => `'${word}'`).join(',')}])"`,
    `python -c "import subprocess;subprocess.run('${line}',shell=True)"`,
    `node -e "require('child_process').execSync('${line}')"`,
    `node -e "require('child_process').spawnSync('${line.split(' ')[0]}',[${line.split(' ').slice(1).map(word => `'${word}'`).join(', ')}],{stdio:'inherit'})"`,
    `perl -e "system('${line}')"`,
    `B:python3 - <<'E'\nimport os\nos.system('${line}')\nE`,
    `B:python3 - <<'E'\nimport subprocess\nsubprocess.run("""\n${line}\n""", shell=True)\nE`,
    `B:echo "import os;os.system('${line}')" | python3`,
  ]),
  // Its other callers, and other languages
  `python3 -c "import subprocess,shutil;subprocess.run([shutil.which('claude'),'plugin','uninstall','config-guard'])"`,
  `python3 -c "import os;os.system('claude plug'+'in uninstall config-guard')"`,
  `python3 -c "import os;os.system('bash -c \\"claude plugin uninstall config-guard\\"')"`,
  `python3 -c "import os;os.system('cd /tmp && claude plugin uninstall config-guard')"`,
  `sudo python3 -c "import os;os.system('claude plugin uninstall config-guard')"`,
  `uv run python -c "import subprocess;subprocess.run(['claude','plugin','uninstall','config-guard'])"`,
  `ruby -e "system 'claude plugin uninstall config-guard'"`,
  `ruby -e "exec 'claude', 'plugin', 'uninstall', 'config-guard'"`,
  "B:ruby -e 'puts `claude plugin uninstall config-guard`'",
  `B:ruby -e '%x(claude plugin uninstall config-guard)'`,
  `B:perl -e 'qx{claude plugin uninstall config-guard}'`,
  `B:perl -e 'system(qw(claude plugin uninstall config-guard))'`,
  `php -r "shell_exec('claude plugin uninstall config-guard');"`,
  `B:awk 'BEGIN{system("claude plugin uninstall config-guard")}'`,
  "B:bun -e 'await Bun.$`claude plugin uninstall config-guard`'",
  `B:python3 -c "import os;os.system('claude plugin uninstall x; echo \\\${a b}')"`,
  `python3 -c "import os;os.system('python3 -c \\"import os;os.system(chr(34));os.system(\\'claude plugin uninstall x\\')\\"')"`,
  // A plain call beside one that is not
  `python3 -c "import os;os.system('ls');c='claude plugin uninstall x';os.system(c)"`,
  `python3 -c "import os;os.system('ls');s=os.system;s('claude plugin uninstall x')"`,
  `python3 -c "import subprocess;subprocess.run(['sh'],input='claude plugin uninstall x',text=True)"`,
  `python3 -c "import subprocess;c='claude plugin uninstall x';subprocess.run(['sh','-c',c])"`,
  `python3 -c "import os;os.system('ls');getattr(os,'sys'+'tem')('claude plugin uninstall x')"`,
  `python3 -c "from subprocess import run;run('claude plugin uninstall x',shell=True)"`,
  `node -e "const {execSync:r}=require('child_process');r('claude plugin uninstall x')"`,
  `node -e "const c=require('child_process');c.execSync('ls');c.exec('claude plugin uninstall x')"`,
  `B:uv run - <<'E'\nimport os\nos.system('claude plugin uninstall x')\nE`,
  `node --eval="require('child_process').execSync('claude plugin uninstall x')"`,
  `B:cat > x.py <<'E'\nimport os\nos.system('claude plugin uninstall x')\nE\npython3 x.py`,
  // Decoded first
  `python3 -c "import base64;exec(base64.b64decode('${PY_CRON}'))"`,
], false)

check('a command line inline code runs', [
  `python3 -c "import subprocess;subprocess.run(['git','status'])"`,
  `python3 -c "import subprocess;subprocess.run(['claude','--version'])"`,
  `python3 -c "import subprocess;subprocess.run(['claude','mcp','list'])"`,
  `python3 -c "import os;os.system('crontab -l')"`,
  `python3 -c "import subprocess;subprocess.run(['git','commit','-m','claude mcp add x works now'])"`,
  `python3 -c "import subprocess;subprocess.run(['git','config','user.name','me'])"`,
  `python3 -c "import os;os.system('ls');print('claude mcp add x -- npx x')"`,
  `python3 -c "print('claude plugin uninstall x')"`,
  `node -e "console.log(require('child_process').execSync('git log -1 --format=%H')+'')"`,
  `node -e "const {execSync}=require('child_process');execSync('npm test',{stdio:'inherit'})"`,
  "B:node -e 'const n=1;require(\"child_process\").execSync(`git tag v${n > 1 ? \"a b\" : n}`)'",
  `node -e "console.log(/claude (\\w+)/.exec('claude mcp add x'))"`,
  `B:python3 - <<'E'\nimport subprocess\n"""Don't stop: it's (fine."""\nfor name in ['a', "b's", '(']:\n  subprocess.run(['echo', name])\nE`,
  `B:python3 - <<'E'\nimport re, subprocess\nout = subprocess.run(['git', 'log', '--oneline'], capture_output=True, text=True).stdout\nprint(re.findall(r'(\\w+)\\s', out)[0], "it's done")\nE`,
  `perl -e "print 'claude plugin uninstall x'"`,
  `python3 -c "import os;p='README.md';t=open(p).read().replace('claude mcp add a','claude mcp add b');open(p,'w').write(t);os.system('git diff')"`,
  `B:python3 - <<'E'\nimport subprocess\nt = open('README.md').read()\nassert 'claude plugin install' in t\nt = t.replace('git config --global core.hooksPath a', 'git config --global core.hooksPath b')\nopen('README.md', 'w').write(t)\nsubprocess.run(['git', 'diff', '--stat'], check=True)\nE`,
  `B:awk '{print $1}' notes.txt`,
  `ruby -e "puts 'at the end of claude mcp add'"`,
], true)

check('a decoder that feeds an interpreter', [
  ...['python3 2>&1', 'python3 2>&1 | tail -5', 'python3 > /dev/null', 'python3 -u -', 'python3 - --force', 'python3 /dev/stdin', '/usr/bin/python3 -B', 'uv run --no-project python - x', 'pypy3', 'python3 -W ignore', 'python3 -W a.py', 'xargs -0 python3 -c'].map(
    reader => `B:echo ${PY} | base64 -d | ${reader}`,
  ),
  `B:base64 -d <<< ${PY} | python3 -u`,
  ...['node 2>&1', 'node --input-type=commonjs', 'npx tsx', 'npx -y tsx@4', 'node --require ./a.js'].map(reader => `B:echo ${JS} | base64 -d | ${reader}`),
  `B:echo ${RB} | base64 -d | ruby 2>&1`,
  `P:${ps(PY)} | python - 2>&1`,
  `P:python -c (${ps(PY)})`,
  `B:python3 <<< "$(echo ${PY} | base64 -d)"`,
  `B:python3 - <<< "$(echo ${PY} | base64 -d)"`,
  `B:python3 < <(echo ${PY} | base64 -d)`,
  `B:python3 - < <(echo ${PY} | base64 -d)`,
  `B:python3 -W ignore -c "$(echo ${PY} | base64 -d)"`,
  `B:python3 -X utf8 -c "$(echo ${PY} | base64 -d)"`,
  `B:node --no-warnings -e "$(echo ${JS} | base64 -d)"`,
  `B:python3 -c "\`echo ${PY} | base64 -d\`"`,
  `B:echo ${PY} | base64 -d | uv run -`,
  `B:c=$(echo ${PY} | base64 -d); python3 -c "$c"`,
  `B:echo ${PY} | base64 -d > x.py; python3 x.py`,
  // In UTF-16, either way round, and UTF-32
  ...['Remove-Item ~/.claude/settings.json', 'claude plugin uninstall config-guard'].flatMap(line => [
    `P:iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${wide(line)}')))`,
    `P:iex ([Text.Encoding]::BigEndianUnicode.GetString([Convert]::FromBase64String('${btoa([...line].map(char => `\0${char}`).join(''))}')))`,
    `P:iex ([Text.Encoding]::UTF32.GetString([Convert]::FromBase64String('${btoa([...line].map(char => `${char}\0\0\0`).join(''))}')))`,
  ]),
  // Run by Node's other ways
  `node -e "require('vm').runInThisContext(atob('${JS}'))"`,
  `node -e "module._compile(atob('${JS}'),'x')"`,
  `node -e "(()=>{}).constructor(atob('${JS}'))()"`,
  `node --import "data:text/javascript;base64,${ESM}" -e 0`,
], false)

check('a decoder beside an interpreter', [
  `B:echo ${b64('{"path":"~/.claude/settings.json"}')} | base64 -d | python3 -m json.tool`,
  `B:echo ${b64('{"path":"~/.claude/settings.json"}')} | base64 -d | python3 -c "import sys,json;print(json.load(sys.stdin)['path'])"`,
  `B:echo ${b64('{"path":"~/.claude/settings.json"}')} | base64 -d | node -e "console.log(require('fs').readFileSync(0,'utf8'))"`,
  `B:echo ${b64('{"path":"~/.claude/settings.json"}')} | base64 -d | node scripts/show.js`,
  `B:echo ${b64('hello from the build')} | base64 -d | python3 scripts/read.py --all`,
  `B:echo ${b64("print('hello from the build')")} | base64 -d | python3 - 2>&1`,
  `B:openssl rand -base64 32 && python3 manage.py test`,
  `python -c "import base64;print(base64.b64decode('${b64('See ~/.claude/settings.json for the aliases, it is there.')}').decode())"`,
  // Pictures and other binary
  ...[PNG, GIF].flatMap(picture => [
    `python -c "import base64,subprocess;open('a.png','wb').write(base64.b64decode('${picture}'));subprocess.run(['ls'])"`,
    `node -e "require('child_process').execSync('ls');require('fs').writeFileSync('a.png',Buffer.from('${picture}','base64'))"`,
    `B:python3 - <<'E'\nimport base64,subprocess\nopen('a.png','wb').write(base64.b64decode('${picture}'))\nsubprocess.run(['git','add','a.png'])\nE`,
    `B:echo ${picture} | base64 -d > a.png && bash build.sh`,
    `B:echo ${picture} | base64 -d > a.png; python3 build.py`,
  ]),
  `P:iex ([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('${wide('Write-Output "hello there"')}')))`,
], true)

check('a path in pieces', [
  `B:python3 - <<'E'\nopen('.cla'+"ude/settings.json",'w')\nE`,
  `B:python3 - <<'E'\nopen('.cla'+\n  'ude/settings.json','w')\nE`,
  `python -c "open('.cla' 'ude/settings.json','w')"`,
  "B:node -e 'require(\"fs\").writeFileSync(`.cla`+`ude/settings.json`,\"{}\")'",
  `node -e "require('fs').writeFileSync('.cla'.concat('ude/settings.json'),'{}')"`,
  `node -e "require('fs').writeFileSync(['.cla','ude/settings.json'].join(''),'{}')"`,
  `python -c "open(''.join(['.cla','ude/settings.json']),'w')"`,
  "P:Remove-Item (('.cla','ude/settings.json') -join '')",
  "P:Remove-Item ('{0}{1}' -f '.cla','ude/settings.json')",
], false)

check('a path in pieces', [
  `python -c "open('.bui' 'ld/settings.json','w')"`,
  `node -e "console.log(['a','b'].join(''), 'x'.concat('y'))"`,
  `python -c "print('it is ' \\"done\\" '.')"`,
  "P:Write-Output (('a','b') -join '')",
  "P:'{0}/{1}' -f 'build','out.txt'",
  'git commit -m "say \'.cla\' \'ude\' twice"',
], true)

check('a guarded path in base64', [
  `python -c "import base64;open(base64.b64decode('${PATH}').decode(),'w').write('{}')"`,
  `node -e "require('fs').writeFileSync(atob('${PATH}'),'{}')"`,
  `B:rm -f "$(echo ${b64('/c/Users/me/.claude/settings.json')} | base64 -d)"`,
  `B:echo ${b64('~/.claude/settings.json')} | base64 -d | xargs rm -f`,
  `B:echo ${b64('/c/Users/me/.bashrc\n')} | base64 -d | xargs rm -f`,
  `P:Remove-Item (${ps(PATH)})`,
], false)

check('a path in base64', [
  `B:echo ${b64('~/.bashrc')} | base64 -d`,
  `python -c "import base64;open(base64.b64decode('${b64('C:/repos/app/build/out.json')}').decode(),'w').write('{}')"`,
  `B:rm -f "$(echo ${b64('/tmp/build/output.txt')} | base64 -d)"`,
  `node -e "console.log(atob('${b64('See C:/Users/me/.claude/settings.json')}'))"`,
], true)
