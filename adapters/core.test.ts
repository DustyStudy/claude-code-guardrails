import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { pathToFileURL } from 'node:url'
import { ROOT } from '../engine/evaluate.ts'
import { edited } from './core.ts'
import { HOME } from './testing.ts'

// A hook whose check does `body`, with a deadline of its own.
const hook = (body: string, ms = 1_500) => {
  const file = join(mkdtempSync(join(HOME, 'hook-')), 'hook.ts')
  const adapter = pathToFileURL(join(ROOT, 'adapters', 'codex', 'adapter.ts')).href
  const core = pathToFileURL(join(ROOT, 'adapters', 'core.ts')).href
  writeFileSync(file, `import { handle } from ${JSON.stringify(adapter)}\nimport { run } from ${JSON.stringify(core)}\nrun(async stdin => { if (process.argv.includes('--check')) { ${body} }\n return handle(stdin) }, ${ms})\n`)
  const started = performance.now()
  const input = JSON.stringify({ session_id: 'core', cwd: HOME, tool_name: 'Bash', tool_input: { command: 'git status' } })
  const result = spawnSync(process.execPath, [file], { input, encoding: 'utf8', timeout: 30_000 })
  return { ...result, took: performance.now() - started }
}

test('a check that never ends is denied before the agent stops waiting', () => {
  // One blocks the thread, the other only waits.
  for (const body of ['for (;;);', 'await new Promise(() => setInterval(() => undefined, 1000))']) {
    const { status, stdout, took } = hook(body)
    assert.equal(status, 0, body)
    assert.equal(JSON.parse(stdout).hookSpecificOutput.permissionDecision, 'deny', body)
    assert.match(stdout, /did not finish in time/)
    assert.ok(took < 15_000, `${body}: ${Math.round(took)} ms`)
  }
})

test('a check that dies without an answer is denied', () => {
  for (const body of ["process.kill(process.pid, 'SIGKILL')", 'process.exit(134)', 'await new Promise(() => undefined)']) {
    const { status, stdout } = hook(body, 20_000)
    assert.equal(status, 0, body)
    assert.equal(JSON.parse(stdout).hookSpecificOutput.permissionDecision, 'deny', body)
  }
})

test('a check that finishes answers as before', () => {
  const { status, stdout } = hook('', 20_000)
  assert.equal(status, 0)
  assert.equal(stdout, '')
})

test('a payload cut inside a character is read as the agent sent it, by the hooks and the engine CLI', async () => {
  // Every character past ASCII arrives in pieces.
  const sent = async (args: string[], payload: string) => {
    const child = spawn(process.execPath, args)
    let out = ''
    child.stdout.setEncoding('utf8').on('data', text => (out += text))
    await once(child, 'spawn')
    for (const byte of Buffer.from(payload)) {
      child.stdin.write(Buffer.from([byte]))
      if (byte > 127) await new Promise(done => setTimeout(done, 100))
    }
    child.stdin.end()
    await once(child, 'close')
    return out
  }
  const file = join(mkdtempSync(join(HOME, 'hook-')), 'hook.ts')
  writeFileSync(file, `import { run } from ${JSON.stringify(pathToFileURL(join(ROOT, 'adapters', 'core.ts')).href)}\nrun(async stdin => ({ stdout: stdin, exitCode: 0 }))\n`)
  assert.equal(await sent([file], '"C:/Users/Jos\u00e9/\u{1f600}"'), '"C:/Users/Jos\u00e9/\u{1f600}"')
  // The engine's error quotes what it read.
  assert.match(await sent([join(ROOT, 'engine', 'cli.ts')], 'Jos\u00e9'), /Jos\u00e9/)
})

test('an edit made of two texts turns the first into the second, wherever its lines also stand', () => {
  const lines = ['a', 'b', '', '}', 'a']
  // Every pair of texts of up to four of these lines, so repeats, blanks, empty files and changes at either end all come up.
  const texts = Array.from({ length: 5 ** 4 }, (_, n) => [0, 1, 2, 3].map(at => lines[Math.floor(n / 5 ** at) % 5]).slice(0, n % 5).join('\n'))
  for (const [n, before] of texts.entries()) {
    const after = texts[(n * 7 + 3) % texts.length]
    const { old_string, new_string } = edited('x', before, after).input as { old_string: string; new_string: string }
    assert.equal(before.replace(old_string, () => new_string), after, JSON.stringify([before, after]))
  }
})
