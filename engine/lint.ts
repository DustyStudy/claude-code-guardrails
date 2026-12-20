#!/usr/bin/env node
// tf-lint's write checks with no agent: each file named on the command line (pre-commit passes the staged ones) is run
// through evaluate() as a Write of its whole content. Exit 1 when any file is denied (a secret) or has findings (Terraform
// and workflow rules), 0 when every file is clean. A file that cannot be read is a failure, never a skip.
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

import { evaluate } from './evaluate.ts'

const files = process.argv.slice(2)
let failed = 0

for (const name of files) {
  const file = resolve(name)
  let content: string
  try {
    content = readFileSync(file, 'utf8')
  } catch (error) {
    console.error(`${name}: cannot read (${error instanceof Error ? error.message : error})`)
    failed++
    continue
  }
  const verdict = await evaluate({ tool: 'Write', input: { file_path: file, content }, cwd: process.cwd() }, { mods: ['tf-lint'] })
  const problems = verdict.decision === 'deny' ? [verdict.reason ?? 'denied'] : verdict.warnings ?? []
  if (problems.length > 0) {
    failed++
    for (const problem of problems) console.error(`${name}: ${problem}`)
  }
}

process.exitCode = failed > 0 ? 1 : 0
