// Reads the must-deny / must-allow table (`const CASES: readonly (readonly [string, boolean])[] = [ ... ]`) that a mod's
// hooks/register.test.ts runs through `claude plugin test`, so the engine's tests replay the very same commands.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { runInNewContext } from 'node:vm'

import { MODS_DIR } from './evaluate.ts'

/** The mods whose register.test.ts has a [command, isAllowed] CASES table run through Bash and PowerShell. */
export const CASE_MODS = ['aws-guard', 'destructive-guard', 'supply-chain-guard', 'terraform-guard']

export const casesOf = (mod: string): [string, boolean][] => {
  const text = readFileSync(join(MODS_DIR, mod, 'hooks', 'register.test.ts'), 'utf8')
  const start = text.indexOf('const CASES: readonly (readonly [string, boolean])[] = [')
  if (start < 0) throw new Error(`${mod}: no CASES table`)
  const open = text.indexOf('[\n', start)
  const close = text.indexOf('\n]\n', open)
  // The table is plain JavaScript: string and boolean literals, comments, String.raw and template literals.
  const cases = runInNewContext(text.slice(open, close + 2), {}) as [string, boolean][]
  if (!Array.isArray(cases) || cases.length === 0 || cases.some(c => typeof c[0] !== 'string' || typeof c[1] !== 'boolean')) {
    throw new Error(`${mod}: CASES is not a list of [string, boolean]`)
  }
  return cases
}
