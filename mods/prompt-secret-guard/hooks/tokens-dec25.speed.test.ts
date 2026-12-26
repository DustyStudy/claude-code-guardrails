import { expect, test } from 'claude-code/testing'

import { secretsAt } from './secrets'

// The Dec 25 formats on text made to be walked over and over.
for (const piece of [`${'ghs'}_eyJ`, `${'ghs'}_1_eyJa`, `${'cfut'}_`, `${'cfk'}_a1`, `${'ghp'}_${'x'.repeat(40)}`, 'xxxxxxxxy', `${'ghs'}_a_`, `${'ghp'}_${'x0'.repeat(30)} `]) {
  test(`300 KB of ${piece.slice(0, 12)} is read quickly`, () => {
    const start = performance.now()

    secretsAt(piece.repeat(Math.ceil(300_000 / piece.length)))
    expect(performance.now() - start).toBeLessThan(3000)
  })
}
