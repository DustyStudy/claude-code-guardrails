import { expect, test } from 'claude-code/testing'

// Dec 28 replay: a script that names claude took up to 30 s, as each word of each call behind a variable was parsed as JSON.
const COMMANDS = [
  `claude --version; ${`$a ${'b '.repeat(60)}; `.repeat(120)}`,
  `cat > run.sh <<'E'\nclaude -p x\n${`"$a" ${'--b=c '.repeat(40)}\n`.repeat(60)}E`,
]

for (const command of COMMANDS) {
  test(`a line that names claude is judged quickly: ${command.slice(0, 40)} (${command.length} characters)`, async ($, on) => {
    on('session.cwd', () => ({ value: '/home/me/code/app' }))
    on('env.get', () => ({ value: undefined }))
    on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
    const start = performance.now()

    await $.tool.call({ tool: 'Bash', command })
    expect(performance.now() - start).toBeLessThan(4_000)
  }, 60_000)
}
