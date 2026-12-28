import { expect, test } from 'claude-code/testing'

// The usual call only reads: thirty of them, and the longest line the quick reading takes, stay cheap.
for (const [name, command, times] of [
  ['thirty everyday lines', 'cd web && git status --short; grep -rn "foo" src | head -20; cat a.txt b.txt | wc -l', 30],
  ['a long line of folders', `${'cd web; '.repeat(1_200)}cat a.txt`, 1],
  ['a long line of files', `cat ${'src/a.ts '.repeat(2_000)}`, 1],
  ['a long line of slashes and variables', `cat ${'/$a '.repeat(4_000)}`, 1],
] as const) {
  test(`${name} (${command.length} characters)`, async ($, on) => {
    on('env.get', () => ({ value: undefined }))
    on('settings.read', () => ({ value: {} }))
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('process.run', () => ({ value: { exitCode: 0, stdout: '', stderr: '', isStdoutTruncated: false, isStderrTruncated: false } }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const start = performance.now()

    for (let i = 0; i < times; i++) await $.tool.call({ tool: 'Bash', command })
    expect(performance.now() - start).toBeLessThan(5_000)
  })
}
