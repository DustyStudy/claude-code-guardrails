import type { On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

// The Dec 26 scan, last pass: scripts started without their interpreter's name, argument lists put together in inline code,
// here-strings that are only text, and what rsync and scp copy from.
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

const RUN = "import subprocess\nsubprocess.run(['claude','mcp','add','x'])"
const HARMLESS = "import subprocess\nsubprocess.run(['git','status'])"
const JS = "require('child_process').execSync('claude mcp add x')"
const file = (name: string, body: string, after: string) => [`P:Set-Content ${name} @'\n${body}\n'@\n${after}`, `B:cat > ${name} <<'EOF'\n${body}\nEOF\n${after}`]

check('a script the line writes and starts without its interpreter', [
  ...file('t.py', RUN, 'python t.py'),
  ...file('t.py', RUN, 'uv run t.py'),
  ...file('t.py', RUN, 'uv run ./t.py'),
  ...file('t.py', RUN, 'uv run --with requests t.py'),
  ...file('t.py', RUN, 'uv run --with requests --python=3.12 -q t.py --flag'),
  ...file('t.py', RUN, 'uv --directory . run --script t.py'),
  ...file('t.py', RUN, 'pipx run t.py'),
  ...file('t.py', RUN, './t.py'),
  ...file('t.js', JS, './t.js'),
  ...file('t.ts', JS, 'npx tsx t.ts'),
  `B:cat > t.py <<'EOF'\n${RUN}\nEOF\nchmod +x t.py && ./t.py`,
  `B:cat > t.py <<'EOF'\n${RUN}\nEOF\nsudo ./t.py`,
  `P:Set-Content t.py @'\n${RUN}\n'@; & .\\t.py`,
  `P:@'\n${RUN}\n'@ | Set-Content t.py; uv run t.py`,
  `B:uv run --with requests - <<'EOF'\n${RUN}\nEOF`,
], false)

check('a harmless script the line writes and starts', [
  ...file('t.py', HARMLESS, 'uv run t.py'),
  ...file('t.py', HARMLESS, 'uv run --with requests t.py'),
  ...file('t.py', HARMLESS, './t.py'),
  'uv run pytest tests/test_a.py -q',
  'uv run --with requests scripts/x.py',
  './scripts/x.py --out y.json',
], true)

check('an argument list put together', [
  `python -c "import subprocess; a=['mcp','add','x']; subprocess.run(['claude']+a)"`,
  `python -c "import subprocess; a=['claude']; a+=['mcp','add','x']; subprocess.run(a)"`,
  `python -c "import subprocess; a = []; a += ['claude']; a.extend(['mcp','add','x']); subprocess.run(a)"`,
  `python -c "import subprocess; a=['claude','mcp']; a.append('add'); a.append('x'); subprocess.run(a)"`,
  `python -c "import subprocess; subprocess.run(['claude',*['mcp','add','x']])"`,
  `python -c "import subprocess; a=['mcp','add','x']; subprocess.run(['claude', *a])"`,
  `python -c "import subprocess; subprocess.run(['claude']+'mcp add x'.split())"`,
  `python -c "import subprocess; subprocess.run(('claude',)+('mcp','add','x'))"`,
  `python -c "import subprocess; p='claude'; subprocess.run([p,'plugin','uninstall','x'])"`,
  `python -c "import os; p='claude '; p+='mcp add x'; os.system(p)"`,
  `node -e "require('child_process').spawn('claude',['mcp'].concat(['add','x']))"`,
  `node -e "const a=['add','x']; require('child_process').spawn('claude',['mcp',...a])"`,
  // One name set twice is what it is where it is used.
  `python -c "import subprocess; a=['mcp','add','x']; subprocess.run(['claude']+a); a=['x']"`,
], false)

check('another argument list put together', [
  `python -c "import subprocess; a=['status']; subprocess.run(['git']+a)"`,
  `python -c "import subprocess; a=['claude']; a+=['mcp','list']; subprocess.run(a)"`,
  `python -c "a=['mcp','add','x']; print(['claude']+a)"`,
  `node -e "const a=['--version']; require('child_process').spawn('claude',[...a])"`,
  `python -c "print('a b'.split(), [1]+[2], *['x','y'])"`,
], true)

const COMMIT = "fix: tests write ~/.claude/settings.json with writeFileSync('x' + 'y')"

check('a here-string that is a message or a page', [
  `P:git commit -m @'\n${COMMIT}\n'@; node scripts/x.mjs`,
  `P:node scripts/x.mjs; git commit -m @'\n${RUN}\n'@`,
  `P:git commit -m "fix" -m @'\n${RUN}\n'@; python scripts/x.py`,
  `P:gh pr create --title t --body @'\n${RUN}\n'@; node scripts/x.mjs`,
  `P:gh release create v1 --notes @'\n${RUN}\n'@; python -m build`,
  `P:@'\n${RUN}\n'@ | git commit -F -; node scripts/x.mjs`,
  `P:Set-Content docs/a.md @'\n${RUN}\n'@; python scripts/x.py`,
  `P:@'\n${RUN}\n'@ | Set-Content docs/a.md; uv run scripts/x.py`,
  `P:@'\n${RUN}\n'@ > notes.txt; node scripts/x.mjs`,
], true)

check('a here-string beside a message that an interpreter may read', [
  `P:git commit -m x; @'\n${RUN}\n'@ | python -`,
  `P:git commit -m @'\nfix: x\n'@; @'\n${RUN}\n'@ | python -`,
  `P:git commit -m @'\n${RUN}\n'@; git log -1 --format=%B | python -`,
  `P:git commit -m x; Set-Content t.py @'\n${RUN}\n'@; python t.py`,
  `P:Set-Content a.md @'\n${RUN}\n'@; python a.md`,
  `P:Set-Content a.md @'\n${RUN}\n'@; Get-Content -Raw a.md | python -`,
  `P:Set-Content a.md @'\n${RUN}\n'@; mv a.md t.py; python t.py`,
  `P:Set-Content a.md @'\n${RUN}\n'@; python -c (Get-Content -Raw a.md)`,
  `P:$s = @'\n${RUN}\n'@; Set-Content a.md x; python -c $s`,
  `P:python -m @'\n${RUN}\n'@`,
  `P:git status; python -c @'\n${RUN}\n'@`,
], false)

check('a folder below a named one that rsync or scp copies from', [
  'rsync -a "d/$O/" "$H:/srv/"',
  'rsync -a --delete "build/$V/" "deploy@$HOST:/srv/$APP/"',
  'scp -r "build/$V/" "deploy@$HOST:/srv/app/"',
  'scp -r ./out/$V/ "$HOST:/srv/"',
  'B:rsync -a "d/${O}/" "$H:/srv/" 2>&1 | tail -3',
], true)

check('a guarded folder beside one rsync or scp copies from', [
  'rsync -a "d/$O/" ~/',
  'rsync -a "d/$O/" "$HOME/"',
  'rsync -a "d/$O/" ~/.claude/',
  'rsync -a "d/$O/" /',
  'scp -r "$H:/x" "d/$O/"',
  'rsync -a "$H:/x/" "d/$O/" --delete',
  'rsync -a "$H:/x/" "d/$O/" 2>/dev/null',
  'rsync -a "$H:/x/" "d/$O/"; echo done',
  'rsync -a --backup-dir "d/$O/" x "$H:/y"',
  'rsync -a --remove-source-files "d/$O/" "$H:/y/"',
  'X=~; rsync -a "d/$O/" "$X/"',
  'rsync -a "d/$(rm -rf ~/.claude)/" "$H:/srv/"',
], false)

// Bash joins a line that ends in \ to the next; the parser also reads that \ as the root folder, as PowerShell would.
check('a copy or sync continued on the next line', [
  'B:aws s3 sync dist \\\n  s3://bucket/app',
  'B:aws s3 sync s3://bucket/app \\\n  dist \\\n  --delete',
  'B:gsutil -m rsync -r dist \\\n  gs://bucket/app',
  'B:rclone sync dist \\\n  r:b/app',
  'B:kubectl cp app/pod:/tmp/x \\\n  ./x',
  'B:wget -r -np \\\n  https://docs.example.com/x/',
  'B:s5cmd sync docs \\\n  s3://bucket/',
], true)
check('the same with the home, the settings or the root as its end', [
  'aws s3 sync s3://bucket/app \\\n  ~',
  'aws s3 sync s3://bucket/app \\\n  ~/.claude',
  'aws s3 sync s3://bucket/app \\\n  "$HOME"',
  'aws s3 sync s3://bucket/app \\\n  /',
  'aws s3 sync s3://bucket/app \\',
  "aws s3 sync s3://bucket/app '\\' \\\n  --delete",
  "pwsh -c 'aws s3 sync s3://bucket/app \\\n'",
  'P:aws s3 sync s3://bucket/app \\\n',
], false)
