import { expect, test } from 'claude-code/testing'

// The label helper's patterns on 60 KB of their own pieces, unclosed, and words before a writer read again and again.
for (const piece of ['\\"', '"$(', "$('a'", '| tee ', '&& echo ', '\necho "', 'local a="$1" && ', ';set -eux', '; echo "a" ']) {
  for (const command of [`run() { ${piece.repeat(Math.floor(58_000 / piece.length))}; shift; "$@"; }\nrun a b`, `f() { bash; }; ${piece.repeat(200)} a Write-Output b > c`]) {
    test(`a long helper is judged quickly: ${JSON.stringify(piece)} (${command.length})`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      on('tool.call', () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
      const began = Date.now()
      const ran = await $.tool.call({ tool: 'Bash', command })

      expect(Date.now() - began).toBeLessThan(5_000)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
