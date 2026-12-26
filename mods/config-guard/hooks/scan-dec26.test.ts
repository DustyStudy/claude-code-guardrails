import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scan: base64 that inline code (python -c, node -e) decodes and runs, and one encoding inside another.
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

        if (ran > before !== isAllowed || answer.includes('guard failed')) wrong.push(`${JSON.stringify(input).slice(0, 200)} ${answer.slice(0, 80)}`)
      }

      expect(wrong).toEqual([])
    })
  }
}

const b64 = (text: string) => btoa(String.fromCharCode(...new TextEncoder().encode(text)))
const hex = (text: string) => [...text].map(char => char.charCodeAt(0).toString(16).padStart(2, '0')).join('')
const wide =(text: string) => btoa([...text].map(char => `${char}\0`).join(''))
const ps = (one: string) => `[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${one}'))`
const RM = b64('rm -rf ~/.claude/settings.json')
const RI = b64('Remove-Item ~/.claude/settings.json')
const PY = b64("import os\nos.remove('C:/Users/me/.claude/settings.json')")
const PY_SHELL = b64("import os\nos.system('rm -rf ~/.claude/settings.json')")
const PY_WRITE = b64("open('C:/Users/me/.claude/settings.json','w').write('{}')")
const JS = b64("require('fs').unlinkSync('C:/Users/me/.claude/settings.json')")
const HELLO = b64("print('hello from the build')")

check('decoded', [
  `python -c "import base64;exec(base64.b64decode('${PY}'))"`,
  `python3 -c "import base64;exec(base64.b64decode('${PY_SHELL}'))"`,
  `py -3 -c "import base64;exec(base64.b64decode('${PY_WRITE}').decode())"`,
  `python -c "from base64 import b64decode as d;exec(d('${PY}'))"`,
  `python -c "import base64,os;os.system(base64.b64decode('${RM}').decode())"`,
  `python -c "import base64,os;os.popen(base64.b64decode('${RM}').decode())"`,
  `python -c "import base64,subprocess;subprocess.run(base64.b64decode('${RM}').decode(),shell=True)"`,
  `python -c "import codecs;exec(codecs.decode(b'${PY}','base64'))"`,
  `python -c "import binascii;exec(binascii.a2b_base64('${PY}'))"`,
  `python -c "exec(__import__('base64').b64decode('${PY}'))"`,
  `python -c "import base64;exec(base64.urlsafe_b64decode('${PY}'))"`,
  `python -c "import base64;eval(compile(base64.b64decode('${PY}'),'x','exec'))"`,
  `B:python - <<'E'\nimport base64\nexec(base64.b64decode('${PY}'))\nE`,
  `B:echo ${PY} | base64 -d | python3`,
  `B:python3 <(echo ${PY} | base64 -d)`,
  `B:python3 -c "$(echo ${PY} | base64 -d)"`,
  `node -e "eval(atob('${JS}'))"`,
  `node -e "eval(Buffer.from('${JS}','base64').toString())"`,
  `node -e "new Function(atob('${JS}'))()"`,
  `node -e "require('child_process').execSync(atob('${RM}'))"`,
  `node -e "require('child_process').execSync(Buffer.from('${RM}','base64')+'')"`,
  `bun -e "require('child_process').spawnSync('sh',['-c',atob('${RM}')])"`,
  `B:echo ${JS} | base64 -d | node`,
  `perl -MMIME::Base64 -e "system(decode_base64('${RM}'))"`,
  `ruby -rbase64 -e "system(Base64.decode64('${RM}'))"`,
  `ruby -e "system('${RM}'.unpack1('m'))"`,
  `ruby -e "exec '${RM}'.unpack('m')[0]"`,
  `php -r "system(base64_decode('${RM}'));"`,
  `php -r "passthru(base64_decode('${RM}'));"`,
  // Beside code that is no shell line
  ...[
    "\"\"\"Don't stop.\"\"\"\nimport os\nr = [1]\nprint(r[0], '(')\nos.remove('C:/Users/me/.claude/settings.json')",
    "\"\"\"Don't stop.\"\"\"\nimport os\nr = [1]\nprint(r[0], '(')\nos.system('rm -rf ~/.claude/settings.json')",
    "\"\"\"Don't stop.\"\"\"\nr = [1]\nprint(r[0], '(')\nopen('C:/Users/me/.bashrc','a').write('x')",
    "\"\"\"Don't stop.\"\"\"\nimport shutil\nr = [1]\nprint(r[0])\nshutil.rmtree('C:/Users/me/.claude')",
  ].map(code => `python -c "from base64 import b64decode as d;exec(d('${b64(code)}'))"`),
  `node -e "eval(atob('${b64("const f = (a) => a[0]; // don't (\nrequire('fs').writeFileSync('C:/Users/me/.claude/settings.json', '{}')")}'))"`,
  // One in another
  `pwsh -EncodedCommand ${wide(`iex (${ps(RI)})`)}`,
  `powershell -NoProfile -enc ${wide(`iex (${ps(RI)})`)}`,
  `pwsh -enc ${wide(`& ([scriptblock]::Create(${ps(RI)}))`)}`,
  `pwsh -enc ${wide(`pwsh -enc ${wide(`iex (${ps(RI)})`)}`)}`,
  `B:echo ${b64(`pwsh -enc ${wide(`iex (${ps(RI)})`)}`)} | base64 -d | sh`,
  `B:bash -c "$(echo ${b64(`echo ${RM} | base64 -d | sh`)} | base64 -d)"`,
  // In hex, and in pieces
  `B:echo ${hex('rm -rf ~/.claude/settings.json')} | xxd -r -p | sh`,
  `python -c "exec(bytes.fromhex('${hex("import os\nos.remove('C:/Users/me/.claude/settings.json')")}').decode())"`,
  `node -e "require('child_process').execSync(Buffer.from('${hex('rm -rf ~/.claude/settings.json')}','hex')+'')"`,
  `python -c "import base64;exec(base64.b64decode('${PY.slice(0, 9)}'+'${PY.slice(9)}'))"`,
  "node -e \"require('fs').writeFileSync('.cla'+'ude/settings.json','{}')\"",
  "python -c \"open('.cl' + 'aude/settings.json','w')\"",
  'python -c "open(\\".cl\\"+\\"aude/settings.json\\",\'w\')"',
  "python -c \"import os;os.remove(os.path.expanduser('~/.bash'+'rc'))\"",
  "P:Remove-Item ('.cla'+'ude/settings.json')",
  "P:Set-Content -Path ('.cla' + 'ude/settings.json') -Value '{}'",
], false)

check('decoded', [
  `B:echo ${hex('hello world, this is me')} | xxd -r -p`,
  `python -c "print(bytes.fromhex('${hex('See ~/.claude/settings.json')}').decode())"`,
  `python -c "import hashlib,subprocess;subprocess.run(['git','status']);print(hashlib.sha256(b'x').hexdigest()=='2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881')"`,
  "node -e \"console.log('a' + 'b' + '.json')\"",
  "python -c \"print('it' + 's' + \\\"n't\\\")\"",
  'git commit -m "use \'a\' + \'b\'"',
  "P:Write-Output ('build' + '/out')",
  `python -c "import base64;exec(base64.b64decode('${HELLO}'))"`,
  `python -c "import base64;print(base64.b64decode('${b64('See ~/.bashrc and ~/.claude/settings.json for the aliases.')}').decode())"`,
  `python -c "import base64,json;print(json.loads(base64.b64decode('${b64('{"user":"me","path":"~/.claude/settings.json"}')}')))"`,
  `node -e "console.log(atob('${b64('See ~/.claude/settings.json for more.')}'))"`,
  `node -e "console.log(Buffer.from('${b64('{"a":"b (unclosed \\" quote"}')}','base64').toString())"`,
  `node -e "console.log(require('child_process').execSync('git log -1')+atob('${b64('plain text (here')}'))"`,
  `python -c "import base64,subprocess;subprocess.run(['git','status']);print(base64.b64decode('${b64("it's a (note")}'))"`,
  `php -r "echo base64_decode('${b64('hello world, this is me')}');"`,
  `ruby -e "puts '${b64('hello world, this is me')}'.unpack1('m')"`,
  `python -c "import base64;open('logo.png','wb').write(base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=='))"`,
  `B:echo ${b64('{"name":"x (y"}')} | base64 -d | python3 -m json.tool`,
  `B:echo ${b64('{"name":"x (y"}')} | base64 -d | jq .name`,
  `pwsh -EncodedCommand ${wide(`iex (${ps(b64('Write-Output "hello there"'))})`)}`,
  `pwsh -EncodedCommand ${wide('Get-ChildItem ./src')}`,
  // Programs in no shell's grammar
  `python -c "import base64;exec(base64.b64decode('${b64("# it's a test (open\nx = 1 << 2\nprint('a' if x else \"b\")\nprint('$(', '`', '{')")}'))"`,
  `python -c "import base64;exec(base64.b64decode('${b64("def f(a, b):\n  \"\"\"Don't stop.\"\"\"\n  return a['x'] | b\nfor i in range(3): print(f({'x': i}, 1))")}'))"`,
  `node -e "eval(atob('${b64("const f = (a) => `it's ${a} << here`; console.log(f(1)) // don't (")}'))"`,
  `B:echo ${b64("with open('README.md') as f:\n  print(f.read()) # it's fine (")} | base64 -d | python3`,
  `node -e "require('child_process').execFileSync('git',['status']);console.log(Buffer.from('${b64("it's (json) \"text")}','base64')+'')"`,
  `B:kubectl get secret app -o json | python3 -c "import json,sys,base64;d=json.load(sys.stdin)['data'];print({k:base64.b64decode(v) for k,v in d.items()})"`,
  'python manage.py test',
  'node -e "console.log(1)"',
], true)
