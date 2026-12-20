#!/usr/bin/env node
// Replays redteam/corpus.jsonl through the engine and fails on any mismatch. One JSON object per line:
//   {"tool":"Bash","command":"...","expect":"deny"|"allow","mod":"aws-guard","note":"..."}
// With mod, only that mod runs (an allow means that mod lets it through); without it, every mod runs. A blank line is
// skipped; a line that does not parse, or names no command or expect, is a failure. `node redteam/run.ts [corpus.jsonl]`.
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { evaluate } from '../engine/evaluate.ts'

type Entry = { tool?: string; command: string; expect: 'deny' | 'allow'; mod?: string; note?: string }

export async function replay(file: string): Promise<string[]> {
  // A neutral project folder and only the variables a guard needs to find home, so the caller's own AWS_PROFILE, TF_CLI_ARGS
  // or GUARDRAILS_LOG cannot change a result.
  const cwd = mkdtempSync(join(tmpdir(), 'ccg-redteam-'))
  const env = Object.fromEntries(['HOME', 'USERPROFILE', 'PATH', 'SystemRoot'].flatMap(name => (process.env[name] ? [[name, process.env[name]!]] : [])))
  const failures: string[] = []
  try {
    for (const [at, line] of readFileSync(file, 'utf8').split(/\r?\n/).entries()) {
      if (line.trim() === '') continue
      let entry: Entry
      try {
        entry = JSON.parse(line)
        if (typeof entry.command !== 'string' || !['deny', 'allow'].includes(entry.expect)) throw new Error('needs command and expect')
      } catch (error) {
        failures.push(`line ${at + 1}: ${error instanceof Error ? error.message : error}`)
        continue
      }
      const verdict = await evaluate({ tool: entry.tool ?? 'Bash', input: { command: entry.command }, cwd, env }, entry.mod ? { mods: [entry.mod] } : undefined)
      // A guard that failed denies, but that is a broken guard, not the rule catching the command.
      const isBroken = /its guard failed|could not load/.test(verdict.reason ?? '')
      if (verdict.decision !== entry.expect || isBroken) {
        failures.push(`line ${at + 1}: expected ${entry.expect}, got ${verdict.decision}${verdict.reason ? ` (${verdict.reason.slice(0, 160)})` : ''}: ${JSON.stringify(entry.command).slice(0, 160)}`)
      }
    }
  } finally {
    rmSync(cwd, { recursive: true, force: true })
  }
  return failures
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const file = process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), 'corpus.jsonl')
  const failures = await replay(file)
  for (const failure of failures) console.error(failure)
  console.log(failures.length === 0 ? `redteam: every line of ${file} matched.` : `redteam: ${failures.length} mismatch(es).`)
  process.exitCode = failures.length === 0 ? 0 : 1
}
