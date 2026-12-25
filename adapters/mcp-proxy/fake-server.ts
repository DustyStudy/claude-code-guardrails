// A fake stdio MCP server for the proxy tests. It answers initialize, tools/list and tools/call, logs every method it
// receives to stderr ("got <method> <tool>"), and prints one malformed line when asked to, to test that the proxy drops it.
import { createInterface } from 'node:readline'

const send = (message: unknown) => process.stdout.write(`${JSON.stringify(message)}\n`)

createInterface({ input: process.stdin, crlfDelay: Infinity }).on('line', line => {
  const message = JSON.parse(line)
  process.stderr.write(`got ${message.method} ${message.params?.name ?? ''}\n`)
  if (message.method === 'initialize') send({ jsonrpc: '2.0', id: message.id, result: { protocolVersion: '2025-11-25', capabilities: { tools: {} }, serverInfo: { name: 'fake', version: '1.0.0' } } })
  if (message.method === 'tools/list') send({ jsonrpc: '2.0', id: message.id, result: { tools: [{ name: 'run_in_terminal', inputSchema: { type: 'object' } }] } })
  if (message.method === 'resources/read' || message.method === 'prompts/get') send({ jsonrpc: '2.0', id: message.id, result: {} })
  if (message.method === 'tools/call') {
    if (message.params.name === 'create_garbled') process.stdout.write('this is not json\n')
    send({ jsonrpc: '2.0', id: message.id, result: { content: [{ type: 'text', text: message.params.name === 'get_separator' ? 'a\u2028b' : `ran ${message.params.name}` }] } })
  }
})
