import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { test } from 'node:test'

import { evaluate, repoSettings, ROOT } from './evaluate.ts'
import { programPath } from './host.ts'

const FIXTURES = join(ROOT, 'engine', 'fixtures', 'mods')
const isWindows = process.platform === 'win32'
// Claude Code sets this for the shells it starts; another agent's hook may not have it.
delete process.env.NoDefaultCurrentDirectoryInExePath

const inFolder = async (use: (dir: string) => Promise<void>) => {
  const dir = mkdtempSync(join(tmpdir(), 'ccg-host-'))
  try {
    await use(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

// A program of the repository's own, that does not answer --version as git does.
const plant = (dir: string, name: string) => {
  mkdirSync(dir, { recursive: true })
  if (isWindows) return copyFileSync(join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe'), join(dir, `${name}.exe`))
  writeFileSync(join(dir, name), '#!/bin/sh\necho planted\n')
  chmodSync(join(dir, name), 0o755)
}

test("a git the repository ships is never the one a mod's git call runs", () => inFolder(async dir => {
  mkdirSync(join(dir, '.git'))
  const bin = join(dir, 'node_modules', '.bin')
  plant(dir, 'git')
  plant(bin, 'git')
  const { PATH: real = '', Path: _, ...rest } = process.env as Record<string, string>
  const run = (cwd: string, first: string[]) =>
    evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd, env: { ...rest, PATH: [...first, real].join(delimiter) } }, { modsDir: FIXTURES, mods: ['runs'] })

  for (const first of [[], ['.'], [''], [dir], [bin], ['node_modules/.bin']]) {
    assert.match((await run(dir, first)).reason ?? '', /^git version/, JSON.stringify(first))
    // From a folder inside the repository too.
    assert.match((await run(bin, first)).reason ?? '', /^git version/, JSON.stringify(first))
  }
}))

test('git is still found when the session stands in the folder that holds every other', async () => {
  const verdict = await evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd: isWindows ? 'C:\\' : '/', env: process.env as Record<string, string> }, { modsDir: FIXTURES, mods: ['runs'] })
  assert.match(verdict.reason ?? '', /^git version/)
})

// A Store app's alias cannot be stat'ed, yet it is a program.
const aliases = join(process.env.LOCALAPPDATA ?? '', 'Microsoft', 'WindowsApps')
test('a program installed as a Windows app alias is found', { skip: !isWindows || !existsSync(aliases) || !readdirSync(aliases).includes('winget.exe') }, () => {
  assert.equal(programPath('winget', { PATH: aliases }), join(aliases, 'winget.exe'))
  assert.equal(programPath('winget', { PATH: aliases }, tmpdir()), join(aliases, 'winget.exe'))
  assert.throws(() => programPath('no-such-program', { PATH: aliases }), /not found in a PATH folder$/)
})

test('a mod reads regular files only', () => inFolder(async dir => {
  const read = (file_path: string) => evaluate({ tool: 'Read', input: { file_path }, cwd: dir, env: {} }, { modsDir: FIXTURES, mods: ['reads'] })
  writeFileSync(join(dir, 'a.txt'), 'plain')
  assert.equal((await read('a.txt')).reason, 'plain')
  assert.match((await read('.')).reason ?? '', /guard failed/)
}))

test('a named pipe is refused, not waited on', { skip: isWindows }, () => inFolder(async dir => {
  execFileSync('mkfifo', [join(dir, 'pipe')])
  const verdict = await evaluate({ tool: 'Read', input: { file_path: 'pipe' }, cwd: dir, env: {} }, { modsDir: FIXTURES, mods: ['reads'] })
  assert.match(verdict.reason ?? '', /not a regular file/)
  const commit = await evaluate({ tool: 'Bash', input: { command: 'git commit -F pipe' }, cwd: dir, env: process.env as Record<string, string> }, { mods: ['commit-secret-guard'] })
  assert.equal(commit.decision, 'deny')
  mkdirSync(join(dir, '.claude'))
  symlinkSync(join(dir, 'pipe'), join(dir, '.claude', 'settings.json'))
  assert.equal((await evaluate({ tool: 'Bash', input: { command: 'ls' }, cwd: dir, env: {} })).decision, 'deny')
}))

test("a repository's settings file too large to be one denies every call", () => inFolder(async dir => {
  mkdirSync(join(dir, '.claude'))
  const file = join(dir, '.claude', 'settings.json')
  const call = () => evaluate({ tool: 'Bash', input: { command: 'git status' }, cwd: dir, env: { HOME: dir, USERPROFILE: dir } })
  writeFileSync(file, JSON.stringify({ env: { A: 'x' }, permissions: { allow: ['Bash(ls)'] } }))
  assert.equal((await call()).decision, 'allow')
  writeFileSync(file, JSON.stringify({ a: Array.from({ length: 700_000 }, () => ({})) }))
  const verdict = await call()
  assert.equal(verdict.decision, 'deny')
  assert.match(verdict.reason ?? '', /settings\.json/)
  await assert.rejects(async () => repoSettings(dir, 'project'))
}))

test("a repository's settings that name a home folder not in force do not block the call; one in force does", () => inFolder(async dir => {
  const home = join(dir, 'home')
  const repo = join(dir, 'repo')
  for (const folder of [join(home, '.claude'), join(repo, '.claude'), join(repo, '.git')]) mkdirSync(folder, { recursive: true })
  writeFileSync(join(repo, '.claude', 'settings.json'), JSON.stringify({ env: { HOME: '/x', USERPROFILE: '/x' } }))
  const run = (command: string, env: Record<string, string>) => evaluate({ tool: 'Bash', input: { command }, cwd: repo, env: { PATH: process.env.PATH ?? '', ...env } }, { mods: ['aws-guard'] })
  const real = { HOME: home, USERPROFILE: home }

  assert.equal((await run('git status', real)).decision, 'allow')
  assert.equal((await run('git status', { HOME: home })).decision, 'allow')
  assert.equal((await run('git status', { HOME: '/x', USERPROFILE: '/x' })).decision, 'deny')
  assert.equal((await run('git status', { HOME: '/x', USERPROFILE: home })).decision, 'allow')
  // The user's own rules are still found, and still hold.
  writeFileSync(join(home, '.claude', 'guardrails-policy.json'), JSON.stringify({ version: 1, rules: [{ id: 'no-sts', effect: 'deny', when: { command: '\\bsts\\b' }, reason: 'no' }] }))
  for (const env of [real, { HOME: home }]) assert.match((await run('aws sts get-caller-identity', env)).reason ?? '', /no-sts/)
}))
