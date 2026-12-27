import { expect, test } from 'claude-code/testing'

// The Dec 25 scan's second round stays linear on 60 KB.
for (const [program, text] of [
  ['restic backup', 'RESTIC_REPOSITORY=/x '],
  ['restic backup', 'b2:x '],
  ['kcat', '-X a=b '],
  ['cqlsh', '-e x '],
  ['cp', 'scheduled-tasks/x '],
  ['kubectl apply', '--kubeconfig x '],
  ['ipfs add -n', '-n x '],
  ['docker build', 'DOCKER_HOST=$a a=b '],
  ['docker run', '-e SONAR_HOST_URL -D '],
  ['ffmpeg', '-i tcp://x '],
  ['python -c boto3', '.file(new x.'],
] as const) {
  test(`a long command is judged quickly: ${program} ${JSON.stringify(text)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('session.id', () => ({ value: 'own-session' }))
    on('env.get', () => ({ value: undefined }))
    on('settings.read', () => ({ value: {} }))
    on('process.run', () => ({ deny: 'no git' }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('state.get', () => ({ value: { value: undefined, version: 0 } }))
    on('state.set', () => ({ value: { isSet: true } }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const command = `${program} ${text.repeat(Math.ceil(60_000 / text.length))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
