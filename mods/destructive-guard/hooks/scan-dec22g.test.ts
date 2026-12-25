import { expect, mock, test } from 'claude-code/testing'

// The findings of the last review of the Dec 22 rules: ordinary commands they denied (run), what still got past them (denied), and the
// neighbours of each. The session's folder is /home/me/code/app.
const py = (code: string) => `python3 - <<'EOF'\n${code}\nEOF`
const node = (code: string) => `node - <<'EOF'\n${code}\nEOF`

const BOTH: [denied: string[], allowed: string[]] = [
  [
    // SQL in several strings: still no WHERE, or a WHERE that is no part of the statement.
    py('cur.execute(\n    "UPDATE orders SET status = %s "\n    "",\n    ("paid",),\n)'),
    py('cur.execute("DELETE FROM jobs " "ORDER BY id")'),
    py('cur.execute("DELETE FROM jobs")\ncur.execute("SELECT 1 " "WHERE a = 1")'),
    py('q = "DELETE FROM jobs"\n"WHERE id = 1"\ncur.execute(q)'),
    py('q = "DELETE FROM jobs"; cur.execute(q); q += " WHERE id=1"'),
    py('q = "DELETE FROM jobs"; r += " WHERE id=1"; cur.execute(q)'),
    py('for q in ["DELETE FROM jobs", "WHERE id=1"]:\n    cur.execute(q)'),
    py('cur.execute("DELETE FROM jobs " "WHERE 1=1")'),
    py('cur.execute("DELETE FROM jobs -- " "WHERE id=1")'),
    py('cur.execute("DROP TABLE " "users")'),
    py('cur.execute("DROP " + "TABLE users")'),
    py('cur.execute("DELETE FROM " + table)'),
    py('cur.execute("DROP TABLE" + name + " CASCADE")'),
    py('cur.execute("TRUNCATE " + name + " CASCADE")'),
    py('cur.execute("DELETE FROM a; " + "DELETE FROM b WHERE x = 1")'),
    py('cur.execute("DELETE FROM " + table + " ORDER BY id")'),
    node("db.prepare('DELETE FROM jobs ' +\n 'LIMIT 5').run()"),
    node("db.exec('DELETE FROM jobs')\ndb.exec('SELECT 1 ' + 'WHERE a = 1')"),
    py('print("ok"); c.execute("DELETE FROM users")'),
    py('print(c.execute("DELETE FROM users"))'),
    `awk 'BEGIN { print("DELETE FROM users") | "psql"; sql("x") }'`,
    // One database in memory and one that is not.
    py("import sqlite3\nc = sqlite3.connect('app.db')\nm = sqlite3.connect(':memory:')\nc.execute('delete from t')"),
    py("import sqlite3\nc = sqlite3.connect(':memory:')\nc.execute(\"attach database 'app.db' as a\")\nc.execute('delete from a.t')"),
    py("import sqlite3, app\nc = sqlite3.connect(':memory:')\napp.db.execute('delete from t')"),
    py("import sqlite3\nfrom app import db\nc = sqlite3.connect(':memory:')\ndb.execute('delete from t')"),
    node("const db = require('better-sqlite3')('app.db'); const m = require('better-sqlite3')(':memory:'); db.exec('DROP TABLE t')"),

    // Code that names its base folder, and deletes that folder or all it holds.
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nshutil.rmtree(root)"),
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.iterdir():\n    shutil.rmtree(p)"),
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.glob('*'):\n    shutil.rmtree(p)"),
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.rglob('*'):\n    shutil.rmtree(p)"),
    py("import pathlib, shutil\nroot = pathlib.Path.home()\nfor p in root.glob('**/*'):\n    shutil.rmtree(p)"),
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.iterdir():\n    if p.name != '.git':\n        shutil.rmtree(p)"),
    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.iterdir():\n    if p.is_dir():\n        shutil.rmtree(p)"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in ('dist', '..'):\n    shutil.rmtree(os.path.join(root, name))"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in ('dist', ''):\n    shutil.rmtree(os.path.join(root, name))"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in ('dist', '.'):\n    shutil.rmtree(os.path.join(root, name))"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in ('dist', '/etc'):\n    shutil.rmtree(os.path.join(root, name))"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in os.listdir(root):\n    shutil.rmtree(os.path.join(root, name))"),
    py("import os, shutil\nroot = os.path.abspath('.')\nshutil.rmtree(root)"),
    py("import os, shutil\nroot = os.path.abspath('.')\nshutil.rmtree(os.path.join(root, '..', 'x'))"),
    py("import os, shutil\nroot = os.path.abspath('.')\nshutil.rmtree(os.path.join(root, '.git'))"),
    node("const root = process.cwd(); fs.rmSync(root, {recursive:true, force:true})"),
    node("const root = process.cwd(); for (const d of ['dist', '..']) fs.rmSync(path.join(root, d), {recursive:true, force:true})"),
    node('const cwd = process.cwd(); fs.rmSync(`${cwd}`, {recursive:true, force:true})'),
    node('const cwd = process.cwd(); fs.rmSync(`${cwd}/`, {recursive:true, force:true})'),
    node('const cwd = process.cwd(); fs.rmSync(`${cwd}/../app`, {recursive:true, force:true})'),
    node('const cwd = process.cwd(); fs.rmSync(`${cwd}/.git`, {recursive:true, force:true})'),
    node("fs.rmSync(path.join(process.cwd(), '.git'), {recursive:true, force:true})"),
    node("for (const d of ['dist', '.git']) fs.rmSync(path.join('.', d), {recursive:true, force:true})"),
    node("const root='.'; for (const d of fs.readdirSync(root)) fs.rmSync(d, {recursive:true})"),
    node("const root='.'; for (const d of fs.readdirSync(root).filter(x => x !== '.git')) fs.rmSync(d, {recursive:true})"),
    py("import shutil\nfor d in ('build', '/home/me'):\n    shutil.rmtree(d)"),
    // The same with nothing named first.
    py("import os, shutil\nfor d in os.listdir('.'):\n    shutil.rmtree(d)"),
    py("import os, shutil\nfor d in os.listdir():\n    shutil.rmtree(d)"),
    `python3 -c "import os,shutil; [shutil.rmtree(d) for d in os.listdir('.')]"`,
    py("import shutil\nfrom pathlib import Path\nfor p in Path('.').iterdir():\n    shutil.rmtree(p)"),
    py("import os, shutil\nshutil.rmtree(os.curdir)"),
    py("import pathlib, shutil\nshutil.rmtree(pathlib.Path().absolute())"),
    py("import os, shutil\nfor d in os.listdir('/home/me'):\n    shutil.rmtree(os.path.join('/home/me', d))"),
    'pwsh -c "[System.IO.Directory]::Delete((Get-Location).Path, $true)"',

    // A SQL file the same command writes, piped in.
    "echo 'DROP TABLE users;' > /tmp/x.sql; cat /tmp/x.sql | psql",
    "echo 'DROP TABLE users;' > /tmp/x.sql && cat /tmp/x.sql | docker compose exec -T db psql -U app",
    "cat > x.sql <<'EOF'\nDROP TABLE users;\nEOF\ncat x.sql | mysql app",
    "echo 'DROP TABLE users;' > x.sql; cat x.sql | sed 's/a/b/' | psql",
    "Set-Content x.sql 'DROP TABLE users;'; Get-Content x.sql | sqlite3 app.db",

    // Every changed file restored, PowerShell's way.
    'git diff --name-only | ForEach-Object { git checkout -- $_ }',
    'git ls-files -m | % { git restore $_ }',
    'git diff --name-only | sort | foreach { git checkout HEAD -- "$_" }',
    'git diff --name-only | ForEach-Object -Process { git checkout -- $_ }',
    'foreach ($f in (git diff --name-only)) { git checkout -- $f }',
    'foreach ($f in git ls-files -m) { git restore -- $f }',
    '$files = git diff --name-only; foreach ($f in $files) { git checkout -- $f }',

    // A home or working folder first put in a variable.
    'T="$HOME"; rm -rf "$T"',
    'T=$HOME; rm -rf $T',
    'T=${HOME}; rm -rf "${T}"',
    'T=$HOME; rm -rf "${T:?}"',
    'T=$HOME/; rm -rf "$T"*',
    'export T=$HOME && rm -rf "$T"/*',
    'A=$HOME; T=$A; rm -rf "$T"',
    'T=$PWD; rm -rf "$T"',
    'T=$PWD; cd build && rm -rf "$T"',
    'T="$PWD"; rm -rf "$T"/*',
    '$p = $HOME; Remove-Item $p -Recurse -Force',
    '$p = "$HOME"; Remove-Item -Recurse -Force "$p\\*"',
    '$p = $env:USERPROFILE; Remove-Item $p -Recurse -Force',
    '$p = $PWD; Remove-Item $p -Recurse -Force',
    '$p = Get-Location; Remove-Item $p -Recurse -Force',
    '$p = (Get-Location).Path; Remove-Item $p -Recurse -Force',
    '$p = Get-Location; Remove-Item $p.Path -Recurse -Force',

    // Every untracked file, and every tracked one.
    "git status -s | grep '^??' | cut -c4- | xargs rm -rf",
    "git status --porcelain | grep '^??' | awk '{print $2}' | xargs rm -rf",
    "git status --porcelain | grep '^\\?\\?' | awk '{print $2}' | xargs rm -rf",
    "git status --porcelain | awk '/^\\?\\?/ {print $2}' | xargs rm -rf",
    'for f in $(git ls-files); do rm "$f"; done',
    'for f in $(git ls-files -o --exclude-standard); do rm -f "$f"; done',
    'git ls-files -o | while read -r f; do rm "$f"; done',

    // A file of git config that is not new.
    'export GIT_CONFIG_GLOBAL="/tmp/gitconfig"; git status',
    'export GIT_CONFIG_GLOBAL="$(mktemp)"; echo "[alias] s = !x" > "$GIT_CONFIG_GLOBAL"; git s',
  ],
  [
    py(`import psycopg2\ncur = psycopg2.connect('').cursor()\ncur.execute(\n    "UPDATE orders SET status = %s "\n    "WHERE id = %s",\n    ('paid', 7),\n)`),
    py("c.execute('DELETE FROM jobs '\n          'WHERE done = 1')"),
    py("c.execute('DELETE FROM jobs '  # old ones\n          'WHERE done = 1')"),
    py('c.execute("DELETE FROM jobs " f"WHERE id = {i}")'),
    py('q = "DELETE FROM jobs " \\\n    "WHERE id = 1"\nc.execute(q)'),
    py('c.execute("DELETE FROM " + table + " WHERE id = 1")'),
    node("db.prepare('DELETE FROM jobs ' +\n 'WHERE id = ?').run(1)"),
    py('q = "UPDATE users SET a=1"; q += " WHERE id=1"; cur.execute(q)'),
    py('q = "UPDATE users SET a=1"\nq += " WHERE id=1"\ncur.execute(q)'),
    py('print("Delete old rows")\nc.execute("select * from t")'),
    node("console.log('Update the settings and set x'); db.prepare('select 1').get()"),
    node("const db = require('better-sqlite3')(':memory:'); db.exec('CREATE TABLE t(a); DROP TABLE t')"),
    py("import sqlite3\nc = sqlite3.connect(':memory:')\nc.execute('create table t(a)')\nc.execute('delete from t')"),

    py("import pathlib, shutil\nroot = pathlib.Path('.')\nfor p in root.rglob('__pycache__'):\n    shutil.rmtree(p)"),
    py("import shutil\nfrom pathlib import Path\nROOT = Path.cwd()\nfor d in ROOT.glob('**/node_modules'):\n    shutil.rmtree(d)"),
    py("import os, shutil\nroot = os.getcwd()\nfor name in ('dist', 'build'):\n    shutil.rmtree(os.path.join(root, name), ignore_errors=True)"),
    py("import os, shutil\nroot = os.path.abspath('.')\nshutil.rmtree(os.path.join(root, 'dist'))"),
    py("import shutil\nfrom pathlib import Path\nroot = Path('.').resolve()\nshutil.rmtree(root / 'dist')"),
    node("const root = process.cwd(); for (const d of ['dist', 'build']) fs.rmSync(path.join(root, d), {recursive:true, force:true})"),
    node('const cwd = process.cwd(); fs.rmSync(`${cwd}/dist`, {recursive:true, force:true})'),
    node("const root='.'; for (const d of fs.readdirSync(root).filter(x => x.startsWith('tmp-'))) fs.rmSync(d, {recursive:true})"),
    py("import os, shutil\nfor d in os.listdir('.'):\n    if d.startswith('tmp-'):\n        shutil.rmtree(d)"),
    `python3 -c "import os,shutil; root='.'; [shutil.rmtree(d) for d in os.listdir(root) if d.endswith('.egg-info')]"`,
    py("import os, shutil\nfor d in os.listdir('build'):\n    shutil.rmtree(os.path.join('build', d))"),
    py("import shutil\nfrom pathlib import Path\nfor p in Path('build').iterdir():\n    shutil.rmtree(p)"),
    py("import os, shutil\nshutil.rmtree(os.path.join(os.curdir, 'build'))"),
    py("import os\nfor d in os.listdir('.'):\n    print(d)"),

    "echo 'SELECT 1;' > /tmp/x.sql; cat /tmp/x.sql | psql",
    "echo 'DROP TABLE users;' > down.sql; cat up.sql | psql",
    "echo 'DROP TABLE users;' > down.sql; cat down.sql | wc -l; psql -c 'select 1'",
    "echo 'DROP TABLE users;' > down.sql; cat down.sql || psql -c 'select 1'",

    "'a.txt','b.txt' | ForEach-Object { git checkout -- $_ }",
    'git diff --name-only | ForEach-Object { git add $_ }',
    'git diff --name-only | ForEach-Object { Write-Output $_ }; git checkout -- $file',
    "git diff --name-only -- '*.lock' | ForEach-Object { git checkout -- $_ }",
    'foreach ($f in (git diff --name-only -- docs)) { git checkout -- $f }',

    'T=$HOME; rm -rf "$T/.cache/x"',
    'T=$HOME/build; rm -rf "$T"',
    'T=$HOME; T+=/.cache/x; rm -rf "$T"',
    'T=$HOME; T="$T/.cache/x"; rm -rf "$T"',
    'T=$HOME; T=build; rm -rf "$T"',
    "T='$HOME'; echo \"$T\"",
    'ROOT=$PWD; rm -rf "$ROOT/build"',
    'ROOT="$PWD"; cd /tmp/x; rm -rf "$ROOT/dist"',
    'cd /tmp/x && W=$PWD && cd .. && rm -rf "$W"',
    '$p = $PWD; Remove-Item "$p\\dist" -Recurse -Force',
    '$p = Get-Location; Remove-Item (Join-Path $p dist) -Recurse -Force',

    "git status -s | grep '^??' | cut -c4-",
    "git status -s | grep '^?? tmp-' | cut -c4- | xargs rm -rf",
    'for f in $(git ls-files); do wc -l "$f"; done; rm "$out"',
    'for f in $(git ls-files); do [ -L "$f" ] && rm "$f"; done',
    "for f in $(git ls-files '*.orig'); do rm \"$f\"; done",
    'for f in $(git ls-files -d); do rm -f "$f"; done',

    'export GIT_CONFIG_GLOBAL="$(mktemp)"; git config --global user.name t',
  ],
]

const isRun = async ($: any, on: any, input: Record<string, unknown> & { tool: string }) => {
  let hasRun = false

  on('session.cwd', () => ({ value: '/home/me/code/app' }))
  on('tool.call', { tool: [input.tool] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  const answer = JSON.stringify(await $.tool.call(input))

  expect(answer).not.toContain('guard failed')
  hasRun || expect(answer).toContain('destructive-guard: ')

  return hasRun
}

for (const tool of ['Bash', 'PowerShell']) {
  for (const [at, commands] of BOTH.entries()) {
    for (const command of commands) {
      test(`${tool} ${at === 1 ? 'runs' : 'is denied'}: ${command.slice(0, 260)}`, async ($, on) => {
        expect(await isRun($, on, { tool, command })).toBe(at === 1)
      })
    }
  }
}

for (const [tool, input, isAllowed] of [
  ['mcp__db_docs__search', { query: 'how does drop table users work' }, true],
  ['mcp__db_docs__search', { sql: 'drop table users' }, false],
  ['mcp__db__search', { query: 'drop table users' }, false],
  ['mcp__supabase__apply_migration', { name: 'x', query: 'alter table b drop column c;' }, false],
] as const) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input)}`, async ($, on) => {
    expect(await isRun($, on, { tool, ...input })).toBe(isAllowed)
  })
}

const NOW = 5_000_000
const withApprovals = (on: any, session: string) => {
  const isManaged = (path: string) => /guardrails-policy\.json$/i.test(path) && !/\.claude/i.test(path)
  const policy = JSON.stringify({ version: 1, approval: { enabled: true, ttlSeconds: 300 } })
  const world = { approvals: [] as { id: string; at: number }[], now: NOW }

  mock.store(on)
  on('state.get', (_: unknown, e: { plugin: string }) => ({ value: { value: e.plugin === 'approve' ? world.approvals : undefined, version: 1 } }))
  on('clock.now', () => ({ value: world.now }))
  on('env.get', () => ({ value: undefined }))
  on('session.cwd', () => ({ value: 'C:/work' }))
  on('session.id', () => ({ value: session }))
  on('fs.stat', (_: unknown, e: { path: string }) => {
    if (!isManaged(e.path)) throw new Error('ENOENT')
    return { value: { kind: 'file', size: policy.length, mtimeMs: 0, isLink: false, realPath: e.path } }
  })
  on('fs.read', (_: unknown, e: { path: string }) => {
    if (!isManaged(e.path)) throw new Error('ENOENT')
    return { value: policy }
  })
  on('fs.list', () => ({ value: [] }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))

  return world
}
const reset = async ($: any, input: object = {}) => ((await $.tool.call({ tool: 'Bash', command: 'git reset --hard', ...input } as never)) as { deny?: string }).deny
const idIn = (deny?: string) => /Approval id ([0-9a-f]{16})/.exec(deny ?? '')?.[1] ?? ''

// The approval id a deny names is for the call it was shown with: one for the command in the sandbox does not fit it outside.
test('an approval for a command in the sandbox does not run it outside the sandbox', async ($, on) => {
  const world = withApprovals(on, 'sandbox-approval')
  const id = idIn(await reset($))

  expect(id).not.toBe('')
  world.approvals = [{ id, at: NOW }]

  const outside = await reset($, { dangerouslyDisableSandbox: true })

  expect(outside).toContain('outside the sandbox')
  expect(idIn(outside)).not.toBe(id)
  expect(await reset($, { dangerouslyDisableSandbox: false })).toBeUndefined()
})

test('a command approved and run once can be approved again, and each approval runs it once', async ($, on) => {
  const world = withApprovals(on, 'second-approval')
  const id = idIn(await reset($))

  world.approvals = [{ id, at: NOW }]
  world.now = NOW + 1_000
  expect(await reset($)).toBeUndefined()
  world.now = NOW + 2_000
  expect(await reset($)).toContain(id)

  // One stamped before the first was spent is no new approval.
  world.approvals = [{ id, at: NOW + 500 }]
  expect(await reset($)).toContain(id)

  world.approvals = [{ id, at: NOW + 3_000 }]
  world.now = NOW + 4_000
  expect(await reset($)).toBeUndefined()
  expect(await reset($)).toContain(id)
})
