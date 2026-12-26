// A redirection's & could be read two ways, which made the parser's program-place test exponential (CodeQL js/redos).
import { test, expect } from 'claude-code/test'
import { invocations } from './shell.ts'

test('a run of redirections before a substitution is read quickly', () => {
  const line = `\n${'<&!\t'.repeat(30)}x $(echo terraform plan)`
  const start = performance.now()
  invocations(line, /^terraform$/)
  expect(performance.now() - start).toBeLessThan(1000)
})
