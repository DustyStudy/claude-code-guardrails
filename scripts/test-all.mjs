// Runs every mod's tests, checks that the copies of the shared shell parser, secret formats and decision log are identical,
// that every mod's plugin.json carries the fields a marketplace listing needs,
// and that examples/managed-settings.json enables only mods the marketplace lists.
import { spawn } from 'node:child_process'
import { closeSync, cpSync, existsSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'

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

// A test with a time limit measures this machine, so it runs only in the second pass, one file at a time: two mods at once
// on CI pushed a 1 s and a 2 s limit over, and so did one mod's own files, which the engine runs side by side (Dec 2026). Those tests live in *.speed.test.ts files, every mod has one, and
// a clock read anywhere else is refused, so a time limit cannot slip back into the parallel pass.
// A mod with none of either kind is refused, as nothing would run for it and nothing would fail.
const isTest = name => /\.test\.tsx?$/.test(name)
const isSpeed = name => /\.speed\.test\.tsx?$/.test(name)
const CLOCK = /\b(Date\.now|performance\.now|process\.hrtime|Bun\.nanoseconds)\b/
const testFiles = mods.map(mod => readdirSync(mod, { recursive: true, withFileTypes: true })
  .filter(entry => entry.isFile() && isTest(entry.name))
  .map(entry => join(entry.parentPath, entry.name)))
const misplaced = [
  ...mods.filter((_, at) => !testFiles[at].some(file => isSpeed(file))).map(mod => `${mod}: no *.speed.test.ts file`),
  ...mods.filter((_, at) => testFiles[at].every(file => isSpeed(file))).map(mod => `${mod}: no *.test.ts file but its speed files`),
  ...testFiles.flat().filter(file => !isSpeed(file) && CLOCK.test(readFileSync(file, 'utf8')))
    .map(file => `${file}: reads the clock; a time limit belongs in a *.speed.test.ts file`),
]
if (misplaced.length > 0) {
  console.error(misplaced.join('\n'))
  process.exit(1)
}

// CI runs the suite in several jobs: TEST_SHARD is "<part>/<parts>", the part counted from 0. Each test file belongs to exactly one
// part, and the plain Node suites to part 0. Unset or outside GitHub Actions, everything runs.
const shard = (process.env.GITHUB_ACTIONS === 'true' && process.env.TEST_SHARD) || '0/1'
const [, part, parts] = (/^(\d+)\/(\d+)$/.exec(shard) ?? []).map(Number)
if (!(part < parts)) {
  console.error(`TEST_SHARD must be <part>/<parts>, the part counted from 0: ${shard}`)
  process.exit(1)
}

// Each test file runs in its own copy of the mod, under the mod's folder name, that leaves out the other test files and nothing else.
const scratch = mkdtempSync(join(tmpdir(), 'ccg-test-'))
const copyOf = ({ mod, file }, pass, at) => {
  const to = join(scratch, pass, String(at), basename(mod))
  cpSync(mod, to, { recursive: true, filter: from => !isTest(from) || resolve(from) === resolve(file) })
  return to
}

// The report goes to files: written to a pipe that is read late, the engine exits before all of it is out (seen on CI, Dec 2026).
const run = mod =>
  new Promise(done => {
    const reports = ['stdout', 'stderr'].map(name => join(dirname(mod), name))
    const open = reports.map(file => openSync(file, 'w'))
    const child = spawn(claude, ['plugin', 'test', mod], { stdio: ['pipe', ...open] })
    const end = (status, error = '') => {
      const [stdout, stderr] = reports.map(file => readFileSync(file, 'utf8'))
      // A run that passes must have run its one file: a copy without it would pass with nothing tested.
      const isEmpty = status === 0 && !/^Ran [1-9]\d* tests? across 1 file\b/m.test(`${stdout}\n${stderr}`)
      done({ stdout, stderr: `${stderr}${error}${isEmpty ? `${mod}: the report does not name one test file that ran\n` : ''}`, status: isEmpty ? 1 : status })
    }
    open.forEach(file => closeSync(file))
    child.on('error', error => end(1, `${error.message}\n`))
    child.on('close', status => end(status))
  })

// The engine now and then ends a run with "the file did not load": it loses the report of a large file, about one in ten at 2,000
// tests and none seen under 1,000 (Dec 2026). That one message is retried after the others, on its own, up to three times where
// the report was lost and once for any other cause; every assertion failure and any other error stays fatal, and the retry must
// pass in full.
const isLoadOnly = result => {
  const lines = `${result.stdout}${result.stderr}`.split('\n').map(line => line.trim())
  // Only when every failure is that load error: one "(fail)" line, and the summary counts one failure.
  const fails = lines.filter(line => line.startsWith('(fail)'))
  return result.status !== 0 && fails.length === 1 && fails[0] === '(fail) the file did not load'
    && lines.some(line => /^1 fail\b/.test(line)) && !lines.some(line => /^([2-9]|\d{2,}) fail\b/.test(line))
}

// The file ran to its end and only its report is missing.
const isReportLost = result => isLoadOnly(result) && /^\s*its run ended without a report \(exit code 0\)\s*$/m.test(result.stdout)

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

// Pass 1: every test file but the speed files, one per core and at most eight, the largest first. The engine runs a mod's files
// side by side, so whole mods run together put up to eight files on a 4-core runner, and one passed the engine's ten minutes
// for a file (Dec 2026). Pass 2: the speed files, one at a time. Each report is printed whole, in folder order.
const runPass = async (pass, keep, width) => {
  // Dealt out by size, so the parts take about as long; then back in folder order.
  const all = mods.flatMap((mod, at) => testFiles[at].filter(keep).map(file => ({ mod, file, size: statSync(file).size })))
  const mine = new Set(all.toSorted((a, b) => b.size - a.size || (a.file < b.file ? -1 : 1)).filter((_, at) => at % parts === part))
  const jobs = all.filter(job => mine.has(job))
  const order = jobs.map(({ size }, at) => ({ at, size })).sort((a, b) => b.size - a.size)
  console.log(`${pass}: ${jobs.length} of ${all.length} test files${parts > 1 ? ` (part ${part} of 0-${parts - 1})` : ''}`)
  const folders = jobs.map((job, at) => copyOf(job, pass, at))
  const results = new Array(jobs.length)
  let next = 0
  const workers = Array.from({ length: width }, async () => {
    while (next < jobs.length) {
      const { at } = order[next++]
      results[at] = await run(folders[at])
    }
  })
  await Promise.all(workers)

  for (const [at, { file }] of jobs.entries()) {
    for (let tries = 0; tries < (isReportLost(results[at]) ? 3 : 1) && (isLoadOnly(results[at]) || isTimeoutOnly(results[at])); tries++) {
      console.error(`retrying ${file} alone: ${isReportLost(results[at]) ? 'the engine lost its report' : isLoadOnly(results[at]) ? 'the engine did not load it' : 'only time-outs failed'}`)
      results[at] = await run(folders[at])
    }
  }

  for (const result of results) {
    process.stdout.write(result.stdout)
    process.stderr.write(result.stderr)
  }

  return jobs.filter((_, at) => results[at].status !== 0).map(({ file }) => file)
}

let failed
try {
  failed = [
    ...await runPass('parallel', file => !isSpeed(file), Math.min(8, availableParallelism())),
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
].filter(() => part === 0)) {
  if ((await node(args)) !== 0) failed.push(name)
}

if (failed.length > 0) {
  console.error(`Tests failed in: ${failed.join(', ')}`)
  // exitCode, not exit(): a piped stdout is written asynchronously, and exit() cuts off the test reports still queued.
  process.exitCode = 1
} else {
  console.log(parts > 1 ? `Part ${part} of 0-${parts - 1} passed.` : `All ${mods.length} mods passed; every copy of a shared/ file matches.`)
}
