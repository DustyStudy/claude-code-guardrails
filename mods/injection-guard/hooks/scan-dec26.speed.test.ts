import { expect, test } from 'claude-code/testing'

// The Dec 26 scan's patterns stay linear on 100 KB.
for (const text of ['psql ', 'psql -h', 'psql x ', 'hg ', 'hg https', 'svn co x ', 'degit ', 'degit -a ', 'degit@', 'degit@x', 'chrome ', 'chrome -', 'tea', '\ntea', 'linear x ', 'hub pr ', 'duckdb x', 'crwl ', 'pandoc h ', '\ndocker ', '\ndocker@', '{kubectl x ', 'npx ', '\nnpx docker ', 'aws logs ', 'gcloud x ', 'az x ', '\nwrangler ', 'a=b{ ', 'a={ a={ -a={ ', '{a=', '{-u -u ', '{sudo -u sudo ', '{docker -a compose ', '{docker compose up ', '{vercel inspect ', '{a/', '{bash -c "', '({-a=']) {
  test(`a long command is routed quickly: ${JSON.stringify(text)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: 'C:\\Users\\me' }))
    on('process.run', () => ({ deny: 'no git' }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const command = `echo x ${text.repeat(Math.ceil(100_000 / text.length))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(4_000)
  })
}
