import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, third round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Programs that run another, and tools with a verb that does.
  ['ip netns exec red rm -rf /', false],
  ["echo | pee 'rm -rf ~'", false],
  ['rg --pre rm x ~', true],
  ['bundle exec rake clean', true],
  ['cmake --build build --target clean', true],
  ['pnpm exec eslint src', true],
  ['pnpm install && pnpm run clean', true],
  ['yarn workspace app exec rimraf dist', true],
  // Programs that start a shell on their input.
  ['chroot / <<EOF\nrm -rf /home\nEOF', false],
  // Programs that run another, and tools with a verb that does.
  ['pnpm -r exec rm -rf dist node_modules', true],
  ['pnpm -r exec rm -rf ~', false],
  ['git submodule foreach --recursive git status', true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, command }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
