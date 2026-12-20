// Parity: every [command, isAllowed] case that `claude plugin test` checks in a mod's register.test.ts must get the same
// answer from evaluate(), through Bash and PowerShell, with the same working directory those tests set. A difference means
// the engine's runtime shim no longer behaves like Claude Code's, and every non-Claude enforcement point would drift.
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { CASE_MODS, casesOf } from './cases.ts'
import { evaluate } from './evaluate.ts'

const env = Object.fromEntries(['HOME', 'USERPROFILE', 'PATH', 'SystemRoot'].flatMap(name => (process.env[name] ? [[name, process.env[name]!]] : [])))

for (const mod of CASE_MODS) {
  test(`${mod}: evaluate() matches its CASES table`, async () => {
    const cases = casesOf(mod)
    // A table that shrank to nothing would pass vacuously.
    assert.ok(cases.some(([, isAllowed]) => isAllowed) && cases.some(([, isAllowed]) => !isAllowed), `${mod}: CASES needs both kinds`)
    const differ: string[] = []
    for (const tool of ['Bash', 'PowerShell']) {
      for (const [command, isAllowed] of cases) {
        const verdict = await evaluate({ tool, input: { command }, cwd: 'C:\\repos\\app', env }, { mods: [mod] })
        if ((verdict.decision === 'allow') !== isAllowed || /its guard failed|could not load/.test(verdict.reason ?? '')) {
          differ.push(`${tool} ${isAllowed ? 'must run' : 'must be denied'}, engine says ${verdict.decision}: ${JSON.stringify(command).slice(0, 200)}`)
        }
      }
    }
    assert.deepEqual(differ, [])
  })
}
