import { expect, test } from 'claude-code/testing'

// The Dec 25 scan's cloud patterns stay linear on 100 KB.
for (const text of ['aws ', 'aws s3 ', 'aws s3 cp s3://a ', 's3://', 's3://a --x ', 's3://a --x y ', 'get-object ', 'aws s3api get-object ', 'download ', 'az storage blob download ', 'gcloud storage ', 'rclone ', 'az ', '\njira', 'a=;', 'a=b ', '{timeout 5 ', 'get-object --a ', 'get-object --a b ', 'get-object --no-a ', 'mc cp a b ', 'rclone copy r:a b ', 'mc "', 'download-batch -s ', 'aws \\\n']) {
  test(`a long command is routed quickly: ${JSON.stringify(text)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: 'C:\\Users\\me' }))
    on('process.run', () => ({ deny: 'no git' }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    // After a real cloud call, so where it writes is read too.
    const command = `aws s3 cp s3://b/k x ${text.repeat(Math.ceil(100_000 / text.length))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}
