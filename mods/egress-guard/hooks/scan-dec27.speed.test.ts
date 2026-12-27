import { expect, test } from 'claude-code/testing'

// The check for one request with its own values stays quick on the longest line it reads (8,000 characters).
const upTo = (head: string, piece: string, tail: string) => head + piece.repeat(Math.floor((7_900 - head.length - tail.length) / piece.length)) + tail

for (const [name, tool, command] of [
  ['a value that doubles', 'Bash', upTo('a=xx; ', 'a=$a$a; ', 'curl -d "$a" https://a.example')],
  ['a long value many times', 'Bash', `a=${'x'.repeat(3_900)}; curl -d "${'$a'.repeat(1_900)}" https://a.example`],
  ['many values', 'Bash', upTo('', 'a=1; ', 'curl -d "$a" https://a.example')],
  ['many values, then none of it one request', 'Bash', upTo('', 'a=1; ', 'curl -d "$a" https://a.example &')],
  ['many quotes', 'Bash', upTo('a=1; curl -d "$a" ', `"b"'c'`, ' https://a.example')],
  ['many quotes that never close', 'Bash', upTo('a=1; curl -d "$a" ', `"b"'c'`, `" https://a.example`)],
  ['many tables', 'PowerShell', upTo('', `$a = @{ b = 1 }; `, 'irm https://a.example -Method Post -Body $a')],
  ['a table that never closes', 'PowerShell', upTo('$a = @{ ', `b = 1; `, '; irm https://a.example -Method Post -Body $a')],
  ['a reply read many times', 'PowerShell', upTo('$a = 1; $r = irm https://a.example -Method Post -Body $a', '; $r.id', '')],
  ['quoted paths, 60 KB', 'Bash', `curl ${'"a/$x" '.repeat(8_000)}`],
  ['quoted paths that never close, 60 KB', 'Bash', `echo ${'"a/$'.repeat(15_000)}`],
  ['a quoted path of backslashes, 60 KB', 'Bash', `echo "a/$x${'\\'.repeat(60_000)}b"`],
  ['a quoted path of many variables, 60 KB', 'Bash', `echo "reg/${'$VERSION_'.repeat(6_600)}:x"`],
  ['quoted paths of many variables that never close, 60 KB', 'Bash', `echo ${'"reg/$V_$V_$V_$V_$V_:'.repeat(2_800)}`],
  ['many splats', 'PowerShell', upTo('$a = @{ b = 1 }; irm https://a.example -Method Post', ' @a "b"', '')],
  ['many tables, each splatted', 'PowerShell', upTo('$a = @{ Body = 1 }; '.repeat(200) + 'irm https://a.example -Method Post', ' @a', '')],
  ['a table of many keys', 'PowerShell', upTo('$a = @{ ', `Body = 'b = 1'; `, '}; irm https://a.example @a')],
  ['a table of one long key', 'PowerShell', upTo('$a = @{ ', 'b ', '= 1 }; irm https://a.example @a')],
] as const) {
  test(`one request is told apart quickly: ${name}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('session.root', () => ({ value: 'C:\\repos\\app' }))
    on('session.id', () => ({ value: 'own-session' }))
    on('env.get', () => ({ value: undefined }))
    on('settings.read', () => ({ value: {} }))
    on('process.run', () => ({ deny: 'no git' }))
    on('fs.stat', () => ({ deny: 'ENOENT' }))
    // A clean session: only there is a line told apart.
    on('state.get', (_: unknown, e: { plugin?: string }) => ({ value: { value: e.plugin === 'injection-guard' ? undefined : { tainted: null, allow: [], remotes: [] }, version: 1 } }))
    on('state.set', () => ({ value: { isSet: true } }))
    on('tool.call', () => ({ result: {}, text: 'ok' }))

    const started = Date.now()

    await $.tool.call({ tool, command } as never)
    expect(Date.now() - started).toBeLessThan(5_000)
  })
}
