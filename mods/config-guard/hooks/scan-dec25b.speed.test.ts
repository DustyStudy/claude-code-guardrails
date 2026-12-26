import { expect, mock, test } from 'claude-code/testing'

// The Dec 25 scan's second round stays linear on 32 KB.
for (const text of [
  'rclone copy r:x y; ',
  'echo a | xargs -I{} aws s3 sync {} b; ',
  '{} ',
  'npm i "@anthropic-ai/claude-code@>=2.2 <3"; ',
  '/claude-code-releases/2.2.1/',
  'npm i @anthropic-ai/claude-code@^2.2.0 ',
  'cp ~/x/claude ~/y; ',
  'Remove-Item HKLM:\\SOFTWARE\\x; ',
  'plutil -p x ',
  '-m',
]) {
  test(`a 32 KB line is judged quickly: ${JSON.stringify(text)}`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.exists', () => ({ value: false }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('fs.read', () => ({ deny: 'ENOENT' }))
    on('fs.list', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const command = `echo claude | xargs rclone copy {} ${text.repeat(Math.ceil(32_000 / text.length))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
