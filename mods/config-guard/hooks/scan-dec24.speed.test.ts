import { expect, test } from 'claude-code/testing'

// 15 KB of different case patterns, each matched against every guarded path (5 s before their patterns were kept).
test('a long case statement is judged quickly', async ($, on) => {
  on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
  on('env.get', () => ({ value: undefined }))
  on('fs.exists', () => ({ value: false }))
  on('fs.list', () => ({ value: [] }))
  on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  const patterns = Array.from({ length: 750 }, (_, i) => "*'.a" + i + "') echo ;;").join('\n')
  const began = Date.now()
  const ran = await $.tool.call({ tool: 'Bash', command: "cat > x.sh <<'EOF'\ncase \"$1\" in\n" + patterns + '\nesac\nEOF\nbash x.sh a' })

  expect(Date.now() - began).toBeLessThan(4_000)
  expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
})
