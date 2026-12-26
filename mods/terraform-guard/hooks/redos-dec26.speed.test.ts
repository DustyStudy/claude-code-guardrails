// A redirection's & could be read two ways, which made the parser's program-place test exponential (CodeQL js/redos).
import { expect, test } from 'claude-code/testing'

import { invocations } from './shell'

test('a run of redirections before a substitution is read quickly', async () => {
  const start = Date.now()
  invocations(`\n${'<&!\t'.repeat(30)}x $(echo terraform plan)`, /^terraform$/)
  expect(Date.now() - start).toBeLessThan(1_000)
})
