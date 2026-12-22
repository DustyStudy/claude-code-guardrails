// Test helper: runs adapters/<agent>/hook.ts the way the agent does, payload on stdin.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

// Session records and logs go under a home of the test run's own, for hooks run here and for handle() called in process.
export const HOME = mkdtempSync(join(tmpdir(), 'ccg-adapters-'))
Object.assign(process.env, { HOME, USERPROFILE: HOME })
// The agent's project. Not this repository: the adapters guard the folder they are installed in.
export const PROJECT = mkdtempSync(join(HOME, 'project-'))
process.on('exit', () => rmSync(HOME, { recursive: true, force: true }))

export function runHook(agent: string, payload: unknown): { stdout: string; stderr: string; status: number | null } {
  const hook = fileURLToPath(new URL(`./${agent}/hook.ts`, import.meta.url))
  const input = typeof payload === 'string' ? payload : JSON.stringify(payload)
  const result = spawnSync(process.execPath, [hook], { input, encoding: 'utf8', timeout: 60_000 })
  return { stdout: result.stdout, stderr: result.stderr, status: result.status }
}

// Commands every lane's engine must deny or allow; the same ones the mods' own tests list.
export const DENY_COMMAND = 'terraform destroy -auto-approve'
export const ALLOW_COMMAND = 'git status'
export const SECRET_FILE = '.env'
export const PLAIN_FILE = 'README.md'
export const CONFIG_FILE = '.claude/settings.json'
