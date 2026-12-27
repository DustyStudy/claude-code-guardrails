import assert from 'node:assert/strict'
import { test } from 'node:test'
import { shellPatchEvents } from './codex/patch.ts'
import { leftOpenIn, typedText } from './core.ts'
import { earlierFor, startsShell, withText, type Typed } from './shells.ts'
import { PROJECT } from './testing.ts'

// A hook has 30 s in all, and every guard still has to read the text.
const MOST_MS = 3_000
const taken = (run: () => unknown): number => {
  const started = performance.now()
  try {
    run()
  } catch {
    // Refused: only the time counts here.
  }
  return performance.now() - started
}

test('typed text is read in linear time', () => {
  for (const part of ['<#', '<# #>', '<# #>#', '\u201c', '"a"', 'a\u2019', '<<-a ', '<<-a\n', '<<\\E\nE\n', '<<-E\n\t', '\n\t', '<<E <<E\nE\nE\n', 'iex -x (', 'iex ', '<!--', '<!doctype ', 'and !~ ', '(!$?', 'a!!', ',!!', 'bind ', 'bind -m ', 'bind a:', 'alias ', 'x=1 ', '> ', 'fc -r ', '<<a ', '<<a\n', '<<E\nE\n', '(', '( | ', '| `', ') ', '{ ', '| {', 'if ', ' "', "$'", 'case ','!', '! ', '"', "'", '\\', '"\\', '|', '| ', '| (', '#', ' #', '# |', 'fc ', 'fc -', ';fc', ';r a', 'r ', '{ ', '$!', '[!', '\n', '^', ') ', '`', '`"', '"`', '""', "''", "@'\n", "@'\n'@", '@"\n', "\n'@ @'\n", '$(', '<(', 'iex (', '"$(', '"$("', '"$(<<E ', '"${', '"`']) {
    for (const isPowerShell of [false, true]) {
      const text = `x${part.repeat(65_000 / part.length)}\n`
      const ms = taken(() => typedText(text, { isPowerShell }))
      assert.ok(ms < MOST_MS, `${JSON.stringify(part)} ${isPowerShell}: ${Math.round(ms)} ms`)
    }
  }
})

test('longer typed text is refused, as the guards refuse it', () => {
  assert.throws(() => typedText(`${'a '.repeat(40_000)}\n`), /64 KB/)
})

test('a shell that was given much is still read in time', () => {
  // Read as either shell, the most work.
  const leftOpen = leftOpenIn(undefined)
  // A thousand texts, 128 KB in all: names set one from the other, a bracket that never closes, and the shapes the names are found by.
  const shells = [
    (at: number) => `x${at}=$x${at - 1} ${'a '.repeat(50)}\n`,
    (at: number) => `(${'x=1 '.repeat(30)}${at}\n`,
    (at: number) => `export A${at}=1 ${'cd a;'.repeat(20)}\n`,
    () => `${'a[a['.repeat(30)}\n`,
    () => `${'alias '.repeat(20)}\n`,
    (at: number) => (at === 1 ? 'ls "\\"\n' : `x=1 ${'a "b" '.repeat(18)}\n`),
    (at: number) => (at === 1 ? 'cat <<E (\n' : `{ x=1 ${'<<a b '.repeat(18)}\n`),
  ]
  for (const line of shells) {
    const typed: Typed[] = Array.from({ length: 990 }, (_, at) => ({ id: String(at), text: line(at + 1), open: leftOpen(line(1)) }))
    const ms = taken(() => {
      withText(typed, 'n', 'cd infra\n', { cwd: PROJECT, isPowerShell: false, leftOpen })
      earlierFor([], typed, 'echo $x990\n', PROJECT)
    })
    assert.ok(ms < MOST_MS, `${JSON.stringify(line(1)).slice(0, 40)}: ${Math.round(ms)} ms`)
  }
  for (const part of ['a', 'a[', 'a ', '=', ' =', 'x=', 'alias ', '(', '"', '$', '-ov ', 'cd ', 'env:', 'a(', ' ', '\n', "'", 'set ', 'set -e ', 'tee ', 'tee -va ', '$a', '$', '${', '${a', 'a:', 'sh ', 'sh -a ', 'bash -O ', 'pwsh -', 'env -C ', 'env ', ' -C a', '--chdir ', 'f()', 'a-', 'cat <<', 'cd ; ', 'cd a && ', 'cd;', 'x=cd ', 'alias a=cd;', '> ', 'mkdir a;', 'for a ', 'function ', 'HOME ', '\t', 'exec ']) {
    const [long, text] = [120_000, 60_000].map(size => `${part.repeat(size / part.length)}\n`)
    for (const isPowerShell of [false, true]) {
      const ms = taken(() => {
        earlierFor([], [{ id: '1', text: long }], text, PROJECT)
        startsShell(text)
        earlierFor([`cd a && bash ${text}`], [], text, PROJECT)
        leftOpenIn(isPowerShell)(text)
        withText([{ id: '1', text }], 'n', text, { cwd: PROJECT, isPowerShell, leftOpen: () => undefined })
      })
      assert.ok(ms < MOST_MS, `${JSON.stringify(part)} ${isPowerShell}: ${Math.round(ms)} ms`)
    }
  }
})

test('a long command is read for a patch in linear time', () => {
  for (const part of ['\n', ' ', ';', ' cd ', "cd '", '"', 'a/', '/', '*** Add File: a\n']) {
    const ms = taken(() => assert.deepEqual(shellPatchEvents(part.repeat(200_000), { cwd: PROJECT }), []))
    assert.ok(ms < 5_000, `${JSON.stringify(part)}: ${Math.round(ms)} ms`)
  }
})
