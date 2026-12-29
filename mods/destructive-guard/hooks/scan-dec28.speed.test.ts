import { expect, test } from 'claude-code/testing'

// Dec 28 replay: a line that writes a script naming claude took up to 30 s, as each word of its many readings was parsed as JSON.
const SCRIPT = `cat > out/run.sh <<'E'\nfor f in $(cd "$1/src" && ls | grep -v '\\.test\\.ts$'); do cp "$1/src/$f" "$S/src/"; done\ncd web && npx --no-install claude plugin 2>&1 | grep -E '^\\((pass|fail)|Received'\nE\npython -c "\nf='src/app.ts'\nbash out/run.sh /tmp/a/b/c/d`

test('a line that writes a script naming claude is judged quickly', async ($, on) => {
  on('session.cwd', () => ({ value: '/home/me/code/app' }))
  on('env.get', () => ({ value: undefined }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  const start = performance.now()

  for (const name of ['NEW', 'OLD', 'A', 'B', 'C']) await $.tool.call({ tool: 'Bash', command: `${SCRIPT} ${name}; bash out/run.sh /tmp/a/b/c/d OLD` })
  expect(performance.now() - start).toBeLessThan(3_000)
})
