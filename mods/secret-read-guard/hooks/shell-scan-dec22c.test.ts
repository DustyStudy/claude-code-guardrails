import { expect, mock, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, third round: more lines a shell reads one way and the parser read another. true: the guard must let it run.
const CASES: readonly (readonly [string, boolean])[] = [
  // Programs that run another, and tools with a verb that does.
  ['bundle exec cat .env', false],
  ['pnpm exec cat .env', false],
  ['npm exec -- cat .env', false],
  ['npm exec cat .env', false],
  ['yarn exec cat .env', false],
  ['pnpm dlx cat .env', false],
  ['git bisect run cat .env', false],
  ["git submodule foreach 'cat .env'", false],
  ['git submodule foreach --recursive cat .env', false],
  ['pnpm exec prettier --check src/index.ts', true],
  ['npm run build', true],
  ['git bisect run npm test', true],
  ['git submodule foreach git pull', true],
  ['pnpm add dotenv', true],
  ['pnpm exec tsc -p src/*.json', true],
  ['bundle exec rspec spec/*_spec.rb', true],
  ['yarn workspaces foreach -A exec cat .env', false],
  ['yarn workspace app exec cat .env', false],
  ['pnpm --filter web exec cat .env', false],
  ['npm exec --package=x -- cat .env', false],
  ['CI=1 bundle exec cat .env', false],
  ['time bundle exec cat .env', false],
  ['bundle exec npm exec -- cat .env', false],
  ['rustup run nightly cat .env', false],
  ['pnpm exec dotenv -e .env -- next dev', true],
  ['pnpm exec env-cmd -f .env next dev', true],
  ['npm exec -- vitest run', true],
  ['bun x prettier -w .', true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
      on('fs.exists', () => ({ value: false }))
      on('fs.list', () => ({ value: [] }))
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
