import { expect, mock, test } from 'claude-code/testing'

const wide = (text: string) => btoa([...text].map(char => `${char}\0`).join(''))
const nested = (levels: number): string => (levels === 0 ? 'Get-Date' : `pwsh -enc ${wide(nested(levels - 1))}`)

// The Dec 26 scan's decoding stays linear on 12 KB, whatever it is made of.
for (const [name, text] of [
  ['calls', "exec(b64decode('cHJpbnQoMSkgIyBoZWxsbw=='));"],
  ['pipes', '| python - x base64 '],
  ['flags', 'python -c -c -c base64 '],
  ['blanks', '| python base64          '],
  ['openings', 'python x(python x('],
  ['one text', 'cHJpbnQoMSkg'],
  ['pieces', "'a' + 'b' + "],
  ['hex', "unhexlify('6869206869206869206869206869') "],
  ['strings', "system('git log -1'),"],
  ['lists', "['claude', 'mcp', 'list'], "],
  ['quotes', "\\'"],
  ['joins', "['a', 'b'].join('') + "],
  ['escaped blanks', "'a' \\\n   "],
  ['added lists', "['a'] + ['b'] + "],
  ['named lists', "a=['b','c'];a+=['d'];subprocess.run(a);"],
  ['a list named over and over', "a+=a;a=['b'];[*a]+a+"],
  ['split lists', "['a']+'b c'.split()+"],
  ['open lists', "['a',"],
  ['scripts', './t.py; uv run --with x '],
  ['script options', 'uv run -a b '],
  ['messages', "git commit -m @'\nx\n'@; node x.mjs; "],
  ['copied folders', '; rsync -a --delete "d/$O/" "$H:/x/"'],
  ['one copied folder', 'rsync d/$O/$O/ '],
  ['here-strings', "@'\nx\n'@\n"],
  ['buckets', '; rsync a "s3://$B/$(x)/$a$b:/"'],
  ['six levels',`${nested(6)}; `],
] as const) {
  test(`a 12 KB line is judged quickly: ${name}`, async ($, on) => {
    mock.env(on, { USERPROFILE: 'C:\\Users\\me' })
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('fs.exists', () => ({ value: false }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    on('fs.read', () => ({ deny: 'ENOENT' }))
    on('fs.list', () => ({ deny: 'ENOENT' }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const command = `python -c "exec(b64decode('x'))" ${text.repeat(Math.max(1, Math.floor(12_000 / text.length)))}`
    const started = Date.now()

    await $.tool.call({ tool: 'Bash', command } as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
