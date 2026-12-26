import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { PROJECT } from '../testing.ts'
import { handle, toEvents } from './adapter.ts'

const SECRET = ['wJalrXUtnFEMI', 'K7MDENG', 'bPxRfiCYzQ9mLp2Td8Vs'].join('/').slice(0, 40)

// A folder holding `files`, and what the hook says to a patch of it.
const setup = (files: Record<string, string>) => {
  const cwd = mkdtempSync(join(PROJECT, 'patch-'))
  for (const [name, text] of Object.entries(files)) writeFileSync(join(cwd, name), text)
  const payload = (...lines: string[]) => ({ session_id: cwd, cwd, tool_name: 'apply_patch', tool_input: { command: ['*** Begin Patch', ...lines, '*** End Patch', ''].join('\n') } })
  const answer = async (...lines: string[]) => {
    const { stdout } = await handle(JSON.stringify(payload(...lines)))
    return stdout ? (JSON.parse(stdout).hookSpecificOutput as { permissionDecision: string; permissionDecisionReason: string }) : undefined
  }
  return { cwd, answer, decision: async (...lines: string[]) => (await answer(...lines))?.permissionDecision ?? 'allow', events: (...lines: string[]) => toEvents(payload(...lines)) }
}

test('a config file a patch adds is judged as the file it makes', async () => {
  const { decision } = setup({})
  assert.equal(await decision('*** Add File: .npmrc', '+registry=https://packages.example/'), 'deny')
  assert.equal(await decision('*** Add File: .npmrc', '+package-lock=false'), 'deny')
  assert.equal(await decision('*** Add File: a.txt', '+x', '*** Add File: pip.conf', '+[global]', '+index-url = https://packages.example/simple'), 'deny')
  assert.equal(await decision('*** Add File: .npmrc', '+save-exact=true'), 'allow')
})

test('a patch that changes only a value is judged with the file around it', async () => {
  const { decision } = setup({
    '.npmrc': 'save-exact=true\npackage-lock=true\n',
    'pnpm-workspace.yaml': "packages:\n  - 'a'\nlockfile: true\n",
    'main.tf': 'locals {\n  aws_secret_access_key =\n    "CHANGEME"\n}\n',
  })
  assert.equal(await decision('*** Update File: .npmrc', '@@', ' save-exact=true', '-package-lock=true', '+package-lock=false'), 'deny')
  assert.equal(await decision('*** Update File: pnpm-workspace.yaml', '@@', '-lockfile: true', '+lockfile: false'), 'deny')
  assert.equal(await decision('*** Update File: main.tf', '@@', '-    "CHANGEME"', `+    "${SECRET}"`), 'deny')
  assert.equal(await decision('*** Update File: .npmrc', '@@', '-save-exact=true', '+save-exact=false'), 'allow')
})

test('a file renamed onto a config file is judged as that file', async () => {
  const { decision } = setup({ 'draft.txt': 'registry=https://packages.example/\nx=1\n' })
  assert.equal(await decision('*** Update File: draft.txt', '*** Move to: .npmrc', '@@', '-x=1', '+x=2'), 'deny')
  assert.equal(await decision('*** Update File: draft.txt', '*** Move to: notes.txt', '@@', '-x=1', '+x=2'), 'allow')
})

test('a file a patch deletes or moves away is judged as a delete', async () => {
  const { cwd, decision } = setup({ 'old.txt': 'x\n' })
  mkdirSync(join(cwd, '.git'))
  writeFileSync(join(cwd, '.git', 'HEAD'), 'ref: refs/heads/main\n')
  assert.equal(await decision('*** Delete File: .git/HEAD'), 'deny')
  assert.equal(await decision('*** Update File: .git/HEAD', '*** Move to: head.txt', '@@', ' ref: refs/heads/main'), 'deny')
  // A change first does not make it the patch's own.
  assert.equal(await decision('*** Update File: .git/HEAD', '@@', ' ref: refs/heads/main', '*** Delete File: .git/HEAD'), 'deny')
  assert.equal(await decision('*** Add File: .git/HEAD', '+x', '*** Delete File: .git/HEAD'), 'deny')
  // A ref overwritten is as lost as one removed; the files of .git that hold no history are not.
  assert.equal(await decision('*** Update File: .git/HEAD', '@@', '-ref: refs/heads/main', '+ref: refs/heads/x'), 'deny')
  assert.equal(await decision('*** Add File: .git/HEAD', '+x'), 'deny')
  assert.equal(await decision('*** Update File: old.txt', '*** Move to: .git/refs/heads/main', '@@', '-x', '+y'), 'deny')
  assert.equal(await decision('*** Add File: .git/info/exclude', '+dist'), 'allow')
  assert.equal(await decision('*** Update File: old.txt', '@@', '-x', '+y', '*** Delete File: old.txt'), 'allow')
  assert.equal(await decision('*** Delete File: old.txt'), 'allow')
  assert.equal(await decision('*** Update File: old.txt', '*** Move to: new.txt', '@@', '-x', '+y'), 'allow')
})

test('two changes of one file in a patch are read one after the other', async () => {
  const { decision } = setup({ '.npmrc': 'a=1\n' })
  assert.equal(await decision('*** Update File: .npmrc', '@@', '-a=1', '+b=1', '*** Update File: .npmrc', '@@', '-b=1', '+package-lock=false'), 'deny')
})

test('a change that cannot be placed is denied', async () => {
  const { cwd, decision, answer } = setup({ 'a.ts': 'one\ntwo\n' })
  assert.equal(await decision('*** Update File: a.ts', '@@', '-three', '+four'), 'deny')
  assert.match((await answer('*** Update File: a.ts', '@@', '-three', '+four'))?.permissionDecisionReason ?? '', /does not match a\.ts/)
  assert.equal(await decision('*** Update File: none.ts', '@@', '-three', '+four'), 'deny')
  assert.equal(await decision('*** Update File: a.ts', '@@', '-one', '+1', 'what is this'), 'deny')
  assert.equal(readFileSync(join(cwd, 'a.ts'), 'utf8'), 'one\ntwo\n')
  assert.ok(!existsSync(join(cwd, 'none.ts')))
})

test('ordinary patches pass: several hunks, loose white space, CRLF, a heading, an insert, a delete, the end of the file', async () => {
  const code = ['class A {', '  one() {', '    return 1  ', '  }', '', '  two() {', '    return 1', '  }', '}', ''].join('\n')
  const { decision, events } = setup({ 'a.ts': code, 'crlf.ts': code.replaceAll('\n', '\r\n'), 'empty.txt': '', '.npmrc': 'save-exact=true\n', 'old.txt': 'x\n' })

  for (const file of ['a.ts', 'crlf.ts']) {
    assert.equal(await decision(`*** Update File: ${file}`, '@@ class A {', '   one() {', '-    return 1', '+    return 2', '   }', '@@   two() {', '-    return 1', '+    return 3'), 'allow', file)
    assert.equal(await decision(`*** Update File: ${file}`, '@@', ' }', '+// end', '*** End of File'), 'allow', file)
    assert.equal(await decision(`*** Update File: ${file}`, '@@', '+// end', ''), 'allow', file)
  }

  assert.equal(await decision('*** Update File: a.ts', ' class A {', '+  zero() {}', '', '*** Delete File: old.txt'), 'allow')
  assert.equal(await decision('*** Update File: empty.txt', '@@', '+text'), 'allow')
  assert.equal(await decision('*** Add File: docs.md', '+# Title', '+', '+registry=x is an npm setting'), 'allow')

  // The second return, by its heading; the edit names it with enough of the file to be the only match.
  const edit = events('*** Update File: a.ts', '@@   two() {', '-    return 1', '+    return 3').find(event => event.tool === 'Edit')!
  const { old_string, new_string } = edit.input as { old_string: string; new_string: string }
  assert.equal(code.replace(old_string, () => new_string), code.replace(/return 1\n/, 'return 3\n'))
})

test('a file that already holds a key can still be edited elsewhere', async () => {
  const { decision } = setup({ 'fixture.ts': `const key = '${['AKIA', 'QWERTYUIOPASDFGH'].join('')}'\n\n\n\nconst a = 1\n` })
  assert.equal(await decision('*** Update File: fixture.ts', '@@', '-const a = 1', '+const a = 2'), 'allow')
})

test('a file a patch adds is one event, and one the patch also names otherwise keeps the patch itself', async () => {
  const { events, decision } = setup({ 'a.txt': 'x\n' })
  assert.deepEqual(events('*** Add File: b.txt', '+b', '*** Add File: c.txt', '+c').map(event => event.input), [{ file_path: 'b.txt', content: 'b\n' }, { file_path: 'c.txt', content: 'c\n' }])
  assert.equal(events('*** Add File: b.txt', '+b', '*** Delete File: b.txt').length, 3)
  assert.equal(events('*** Update File: a.txt', '@@', '-x', '+y').length, 2)
  assert.equal(await decision('*** Add File: b.txt', '+b', '*** Add File: .claude/settings.json', '+{}'), 'deny')
  assert.equal(await decision('*** Add File: k.txt', `+aws_secret_access_key = ${SECRET}`), 'deny')
})
