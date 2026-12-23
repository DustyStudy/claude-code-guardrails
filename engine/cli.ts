#!/usr/bin/env node
// Reads one ToolEvent as JSON on stdin and prints its Verdict as JSON. Exit 0: allow. Exit 2: deny. Exit 1: the engine
// itself failed (bad JSON, a crash); callers treat that as a deny too, and a deny verdict is still printed.
import { evaluate, liveEnv } from './evaluate.ts'

const fail = (reason: string) => {
  process.stdout.write(`${JSON.stringify({ decision: 'deny', reason: `engine: ${reason}` })}\n`)
  process.exitCode = 1
}

// A malformed event is passed on as it is: evaluate() denies it.
const withEnv = (event: any) => (event !== null && typeof event === 'object' && event.env === undefined ? { ...event, env: liveEnv() } : event)

try {
  let text = ''
  // Not chunk by chunk: a character cut in two would name another path than the agent's.
  process.stdin.setEncoding('utf8')
  for await (const chunk of process.stdin) text += chunk
  const mods = process.argv.includes('--mods') ? process.argv[process.argv.indexOf('--mods') + 1]?.split(',').filter(Boolean) : undefined
  const verdict = await evaluate(withEnv(JSON.parse(text)), mods ? { mods } : undefined)
  process.stdout.write(`${JSON.stringify(verdict)}\n`)
  process.exitCode = verdict.decision === 'deny' ? 2 : 0
} catch (error) {
  fail(error instanceof Error ? error.message : String(error))
}
