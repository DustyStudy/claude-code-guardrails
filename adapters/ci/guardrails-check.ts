// guardrails-check: run a headless agent in CI with the guardrails engine as its pre-tool hook, or check one command.
//   node adapters/ci/guardrails-check.ts -- claude -p "<prompt>" [args...]
//   node adapters/ci/guardrails-check.ts -- codex exec "<prompt>" [args...]
//   node adapters/ci/guardrails-check.ts --command "<shell command>"     exit 2 and the reason when it would be denied
// How the hook is added to each agent: wrap.ts.
import { spawnSync } from 'node:child_process'
import { programPath } from '../../engine/host.ts'
import { check, shellEvent } from '../core.ts'
import { UNHOOKING_ENV, withHook } from './wrap.ts'

async function main(args: string[]): Promise<number> {
  if (args[0] === '--command' && args.length === 2) {
    // An agent wrote the command, after reading what is not known here: it sends only to the repository's remotes and EGRESS_GUARD_ALLOW.
    const verdict = await check(shellEvent({ cwd: process.cwd(), isResumed: true }, { command: args[1] }))
    if (verdict.decision === 'allow') return 0
    process.stderr.write(`${verdict.reason}\n`)
    return 2
  }
  if (args[0] !== '--' || args.length < 2) {
    process.stderr.write('usage: guardrails-check -- claude -p "<prompt>" ... | -- codex exec "<prompt>" ... | --command "<shell command>"\n')
    return 2
  }
  const [program, ...rest] = withHook(args.slice(1))
  // shortcut: no shell, so a .cmd launcher on Windows needs `cmd /c`-style wrapping by the caller; CI runners are Linux.
  // A bare name is looked up in PATH here: Windows would run a claude.exe in the checked-out repository first.
  const result = spawnSync(/[\\/]/.test(program) ? program : programPath(program, process.env), rest, { stdio: 'inherit', env: { ...process.env, ...Object.fromEntries(UNHOOKING_ENV.map(name => [name, undefined])) } })
  if (result.error) throw result.error
  return result.status ?? 1
}

main(process.argv.slice(2)).then(code => (process.exitCode = code), error => {
  process.stderr.write(`guardrails-check: ${error instanceof Error ? error.message : error}\n`)
  process.exitCode = 2
})
