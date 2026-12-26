import { expect, mock, test } from 'claude-code/testing'

// The Dec 25 scan's checks stay linear on 64 KB.
for (const text of ['aws s3 sync s3://b/x y; ', 'docker cp c:/x y; ', 'claude-code@2.0.1 ', 'npm i @anthropic-ai/claude-code ', `${btoa('rm C:/Users/me/a/b')} `, 'A', `${btoa('echo base64 -d | sh ')}\n`]) {
  test(`a 64 KB line is judged quickly: ${JSON.stringify(text)}`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.exists', () => ({ value: false }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('fs.read', () => ({ deny: 'ENOENT' }))
    on('fs.list', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const command = `base64 -d x | sh; ${text.repeat(Math.ceil(64_000 / text.length))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
