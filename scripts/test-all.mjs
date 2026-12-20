// Runs every mod's tests, checks that the copies of the shared shell parser, secret formats and decision log are identical,
// that every mod's plugin.json carries the fields a marketplace listing needs,
// and that examples/managed-settings.json enables only mods the marketplace lists.
import { spawn } from 'node:child_process'
import { cpSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { basename, join } from 'node:path'

const mods = readdirSync('mods', { withFileTypes: true })
  .filter(entry => entry.isDirectory())
  .map(entry => join('mods', entry.name))

// Each mod keeps its own copy of a shared file (the shell parser, the secret formats, the decision log, the injection patterns,
// the personal-data formats), since mods load folder by folder. shared/ holds the source; scripts/sync-shared.mjs copies it out.
for (const shared of readdirSync('shared')) {
  const copies = mods.map(mod => join(mod, 'hooks', shared)).filter(file => existsSync(file))

  if (copies.some(file => readFileSync(file, 'utf8') !== readFileSync(join('shared', shared), 'utf8'))) {
    console.error(`hooks/${shared} differs from shared/${shared} in: ${copies.join(', ')}. Edit shared/ and run node scripts/sync-shared.mjs.`)
    process.exit(1)
  }
}

const required = ['name', 'version', 'description', 'author', 'license']
const badManifests = mods.flatMap(mod => {
  const file = join(mod, '.claude-plugin', 'plugin.json')
  if (!existsSync(file)) return [`${file}: missing`]
  const manifest = JSON.parse(readFileSync(file, 'utf8'))
  const missing = required.filter(key => !manifest[key])
  if (manifest.name && manifest.name !== basename(mod)) missing.push(`name (is "${manifest.name}", folder is "${basename(mod)}")`)
  if (manifest.version && !/^\d+\.\d+\.\d+$/.test(manifest.version)) missing.push(`version (not x.y.z: "${manifest.version}")`)

  return missing.length > 0 ? [`${file}: ${missing.join(', ')}`] : []
})

const listed = JSON.parse(readFileSync(join('.claude-plugin', 'marketplace.json'), 'utf8')).plugins
  .map(entry => `${entry.name} ${entry.source}`).sort().join('\n')
const expected = mods.map(mod => `${basename(mod)} ./mods/${basename(mod)}`).sort().join('\n')
if (listed !== expected) badManifests.push(`.claude-plugin/marketplace.json must list each mod once as { "name": "<folder>", "source": "./mods/<folder>" }`)

// The managed-settings example must parse and may only lock on mods this marketplace ships.
const example = JSON.parse(readFileSync(join('examples', 'managed-settings.json'), 'utf8'))
const enabled = Object.keys(example.enabledPlugins)
const pinned = Object.values(example.extraKnownMarketplaces).map(entry => JSON.stringify(entry.source))
const unknown = [
  ...enabled.filter(id => example.enabledPlugins[id] !== true).map(id => `${id} (not true)`),
  // The allowlist matches a source exactly, ref included, so the two must be written the same.
  ...(JSON.stringify(example.strictKnownMarketplaces.map(source => JSON.stringify(source))) === JSON.stringify(pinned) ? [] : ['strictKnownMarketplaces (differs from the extraKnownMarketplaces sources)']),
  ...enabled.filter(id => !mods.some(mod => id === `${basename(mod)}@claude-code-guardrails`)),
  // A mod left out of prependPlugins does not load under allowManagedHooksOnly, and the built-in guard must stay listed.
  ...enabled.filter(id => !example.prependPlugins.includes(id)),
  ...example.prependPlugins.filter(id => id !== 'sec-default@builtin' && !enabled.includes(id)),
  ...(example.prependPlugins.includes('sec-default@builtin') ? [] : ['sec-default@builtin (missing from prependPlugins)']),
]
if (unknown.length > 0) {
  console.error(`examples/managed-settings.json: enabledPlugins and prependPlugins must name the same mods from .claude-plugin/marketplace.json, each set to true, and the marketplace pins must match: ${unknown.join(', ')}`)
  process.exit(1)
}

if (badManifests.length > 0) {
  console.error(`Manifests need ${required.join(', ')}:\n${badManifests.join('\n')}`)
  process.exit(1)
}

// The Claude Code release pinned in package-lock.json, run directly: no shell, and never a different claude from PATH.
// npm installs only this platform's native package; its binary is used, because npm 11 skips the postinstall that copies it
// over bin/claude.exe unless the script is approved, which leaves a placeholder there (seen on CI with 2.1.332).
const scope = join('node_modules', '@anthropic-ai')
const native = readdirSync(scope)
  .filter(name => name.startsWith('claude-code-'))
  .flatMap(name => ['claude', 'claude.exe'].map(bin => join(scope, name, bin)))
  .find(file => existsSync(file))
const claude = native ?? join(scope, 'claude-code', 'bin', 'claude.exe')
if (!existsSync(claude)) {
  console.error(`${claude} is missing. Run npm ci first.`)
  process.exit(1)
}

// A test with a time limit measures this machine, so it runs only in the second pass, one mod at a time: two mods at once
// on CI pushed a 1 s and a 2 s limit over (Dec 2026). Those tests live in *.speed.test.ts files, every mod has one, and
// a clock read anywhere else is refused, so a time limit cannot slip back into the parallel pass.
const isTest = name => /\.test\.tsx?$/.test(name)
const isSpeed = name => /\.speed\.test\.tsx?$/.test(name)
const CLOCK = /\b(Date\.now|performance\.now|process\.hrtime|Bun\.nanoseconds)\b/
const testFiles = mods.map(mod => readdirSync(mod, { recursive: true, withFileTypes: true })
  .filter(entry => entry.isFile() && isTest(entry.name))
  .map(entry => join(entry.parentPath, entry.name)))
const misplaced = [
  ...mods.filter((_, at) => !testFiles[at].some(file => isSpeed(file))).map(mod => `${mod}: no *.speed.test.ts file`),
  ...testFiles.flat().filter(file => !isSpeed(file) && CLOCK.test(readFileSync(file, 'utf8')))
    .map(file => `${file}: reads the clock; a time limit belongs in a *.speed.test.ts file`),
]
if (misplaced.length > 0) {
  console.error(misplaced.join('\n'))
  process.exit(1)
}

// Each pass tests a copy of the mod, under its own folder name, that leaves out one kind of test file and nothing else.
const scratch = mkdtempSync(join(tmpdir(), 'ccg-test-'))
const copyOf = (mod, pass, keep) => {
  const to = join(scratch, pass, basename(mod))
  cpSync(mod, to, { recursive: true, filter: from => !isTest(from) || keep(from) })
  return to
}

const run = mod =>
  new Promise(resolve => {
    const child = spawn(claude, ['plugin', 'test', mod])
    const result = { stdout: '', stderr: '', status: null }
    child.stdout.setEncoding('utf8').on('data', text => (result.stdout += text))
    child.stderr.setEncoding('utf8').on('data', text => (result.stderr += text))
    child.on('error', error => resolve({ ...result, stderr: `${result.stderr}${error.message}\n`, status: 1 }))
    child.on('close', status => resolve({ ...result, status }))
  })

// The engine now and then ends a run with "the file did not load" and no report (seen on CI, supply-chain-guard,
// three times, once with the mod's other test files passing; more often with several mods running at once). That one
// message is retried once, after the others, on its own; every assertion failure and any other error stays fatal, and the
// retry must pass in full.
const isLoadOnly = result => {
  const lines = `${result.stdout}${result.stderr}`.split('\n').map(line => line.trim())
  // Only when every failure is that load error: one "(fail)" line, and the summary counts one failure.
  const fails = lines.filter(line => line.startsWith('(fail)'))
  return result.status !== 0 && fails.length === 1 && fails[0] === '(fail) the file did not load'
    && lines.some(line => /^1 fail\b/.test(line)) && !lines.some(line => /^([2-9]|\d{2,}) fail\b/.test(line))
}

// A test that only ran out of the engine's 5 s while other mods loaded the runner (64 KB inputs judged in about 3.5 s alone,
// over 5 s on a busy CI runner) is retried the same way: once, alone, and the retry must pass in full. A guard that is slow
// on its own still fails, and any assertion failure stays fatal.
const isTimeoutOnly = result => {
  const lines = `${result.stdout}${result.stderr}`.split('\n').map(line => line.trim())
  const fails = lines.flatMap((line, at) => (line.startsWith('(fail)') ? [lines[at + 1] ?? ''] : []))
  const counted = lines.map(line => /^(\d+) fail\b/.exec(line)).find(Boolean)
  return result.status !== 0 && fails.length > 0 && fails.every(next => next.startsWith('Error: timed out after'))
    && counted !== undefined && Number(counted[1]) === fails.length
}

// Pass 1: the mods without their speed files, two at a time (the suite outgrew a 15-minute CI job run one by one; four at
// a time on a 4-core runner made the engine's load error common). Pass 2: only the speed files, one mod at a time.
// Each report is printed whole, in folder order.
const runPass = async (pass, keep, width) => {
  const folders = mods.map(mod => copyOf(mod, pass, keep))
  const results = new Array(mods.length)
  let next = 0
  const workers = Array.from({ length: width }, async () => {
    while (next < mods.length) {
      const at = next++
      results[at] = await run(folders[at])
    }
  })
  await Promise.all(workers)

  for (const [at, mod] of mods.entries()) {
    if (isLoadOnly(results[at]) || isTimeoutOnly(results[at])) {
      console.error(`retrying ${mod} (${pass}) alone: ${isLoadOnly(results[at]) ? 'the engine did not load its test file' : 'only time-outs failed'}`)
      results[at] = await run(folders[at])
    }
  }

  for (const result of results) {
    process.stdout.write(result.stdout)
    process.stderr.write(result.stderr)
  }

  return mods.filter((_, at) => results[at].status !== 0).map(mod => `${mod} (${pass})`)
}

let failed
try {
  failed = [
    ...await runPass('parallel', file => !isSpeed(file), Math.min(2, availableParallelism())),
    ...await runPass('speed', isSpeed, 1),
  ]
} finally {
  rmSync(scratch, { recursive: true, force: true })
}

// The engine (evaluate, CLI, lint, parity with every mod's CASES table), the adapters that call it, the console, the OCSF export and the red-team corpus,
// under plain Node (22.18 or later: type stripping).
const node = args => new Promise(done => spawn(process.execPath, args, { stdio: 'inherit' }).on('close', done))
for (const [name, args] of [
  ['engine', ['--test', 'engine/**/*.test.ts']],
  ['adapters', ['--test', 'adapters/**/*.test.ts']],
  ['console and OCSF export', ['--test', 'console/server.test.mjs', 'scripts/ocsf-export.test.mjs']],
  ['redteam/corpus.jsonl', ['redteam/run.ts']],
  ['redteam/parser-parity.ts', ['redteam/parser-parity.ts']],
]) {
  if ((await node(args)) !== 0) failed.push(name)
}

if (failed.length > 0) {
  console.error(`Tests failed in: ${failed.join(', ')}`)
  // exitCode, not exit(): a piped stdout is written asynchronously, and exit() cuts off the test reports still queued.
  process.exitCode = 1
} else {
  console.log(`All ${mods.length} mods passed; the shell.ts, secrets.ts, decisionlog.ts, inject.ts and pii.ts copies match.`)
}
