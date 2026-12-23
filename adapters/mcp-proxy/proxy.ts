// A stdio MCP proxy that runs every tools/call through the guardrails engine before the real server sees it.
//   node adapters/mcp-proxy/proxy.ts [--name <server>] [--session <id>] -- <real server command> [args...]
// The call is checked as tool mcp__<server>__<tool>, the name Claude Code gives it, so the mods' MCP rules apply unchanged.
// <server> defaults to the command's file name without extension.
// A read of a resource or a prompt is checked as Claude Code's ReadMcpResourceTool, and so is a method not known here.
// Proxies with the same --session are one session to the guards; the default is one for each client process that starts them.
// Framing follows the stdio transport: one JSON-RPC message per line, no embedded newlines, no batches.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
// A denied call gets a tool execution error (result.isError), which the model sees and can act on:
// https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { basename, extname } from 'node:path'
import type { Readable } from 'node:stream'
import { programPath } from '../../engine/host.ts'
import { check } from '../core.ts'

const split = process.argv.indexOf('--')
const own = split === -1 ? [] : process.argv.slice(2, split)
const [command, ...commandArgs] = split === -1 ? [] : process.argv.slice(split + 1)
const nameAt = own.indexOf('--name')
const sessionAt = own.indexOf('--session')
const session = sessionAt === -1 ? undefined : own[sessionAt + 1]
const server = nameAt === -1 ? basename(command ?? '', extname(command ?? '')) : own[nameAt + 1]

if (!command || !server || !/^[\w.-]+$/.test(server) || (sessionAt !== -1 && !session)) {
  process.stderr.write('usage: node adapters/mcp-proxy/proxy.ts [--name <server>] [--session <id>] -- <server command> [args...]\n')
  process.exit(2)
}

// shortcut: no shell, so on Windows a .cmd launcher (npx) must be wrapped as `cmd /c npx ...`; add shell resolution if users trip on it.
const failed = (error: Error): never => {
  process.stderr.write(`mcp-proxy: could not start ${command}: ${error.message}\n`)
  process.exit(1)
}
// The client may start the proxy in a repository, where Windows would take a node.exe or npx.cmd of the repository's own before
// PATH's: a bare name is looked up here, and the variable tells cmd.exe (`cmd /c npx`) to leave the working folder out.
const program = (() => {
  try {
    return /[\\/]/.test(command) ? command : programPath(command, process.env)
  } catch (error) {
    return failed(error as Error)
  }
})()
const child = spawn(program, commandArgs, { stdio: ['pipe', 'pipe', 'inherit'], env: { ...process.env, NoDefaultCurrentDirectoryInExePath: '1' } })
child.on('error', failed)
// 'close' comes after the server's stdout is drained; the empty write flushes what the proxy still has queued for the client.
child.on('close', (code, signal) => process.stdout.write('', () => process.exit(code ?? (signal ? 1 : 0))))

// One engine session for all proxies of one client, so what one server's text did to the session (egress-guard's taint) holds for a
// send through another. When that process started tells it from an earlier one with its number; only Linux says so in a file.
// shortcut: elsewhere a reused process number continues an old, stricter session; pass --session if users trip on it.
const clientStart = () => {
  try {
    return readFileSync(`/proc/${process.ppid}/stat`, 'utf8').split(') ').at(-1)?.split(' ')[19] ?? ''
  } catch {
    return ''
  }
}
const sessionId = `mcp-proxy-${session ?? `${process.ppid}-${clientStart()}`}`
// Methods that carry no text a model asked for: the handshake, the lists a client fetches by itself, and the state of a call
// that was checked when it was made.
const UNCHECKED = /^(?:initialize|ping|server\/discover|logging\/setLevel|completion\/complete|(?:tools|prompts|resources|resources\/templates)\/list|resources\/unsubscribe|subscriptions\/listen|tasks\/(?:get|result|list|cancel|update)|notifications\/.*)$/
// Only a newline ends a message, but many readers (Node's readline, Python's splitlines) end a line at these too: passed on as they
// are, a text could hold a whole call that such a server takes for a message of its own. In JSON a raw \r is only a blank.
const oneLine = (json: string) => json.replace(/\r/g, ' ').replace(/[\u0085\u2028\u2029]/g, char => `\\u${char.charCodeAt(0).toString(16).padStart(4, '0')}`)
const toClient = (message: unknown) => process.stdout.write(`${oneLine(JSON.stringify(message))}\n`)
const toServer = (line: string) => child.stdin.write(`${oneLine(line)}\n`)
const rpcError = (id: unknown, code: number, message: string) => toClient({ jsonrpc: '2.0', id: id ?? null, error: { code, message } })

// Decides what one client line becomes. Anything that is not one well-formed JSON-RPC object never reaches the server.
async function fromClient(line: string): Promise<void> {
  if (!line.trim()) return
  let message: Record<string, unknown>
  try {
    message = JSON.parse(line)
  } catch {
    return rpcError(null, -32700, 'mcp-proxy: parse error; the message was not forwarded.')
  }
  if (!message || typeof message !== 'object' || Array.isArray(message) || message.jsonrpc !== '2.0') {
    return rpcError(null, -32600, 'mcp-proxy: not a single JSON-RPC 2.0 message (batches are not forwarded).')
  }
  // An answer to the server's own request has no method.
  if (message.method === undefined || (typeof message.method === 'string' && UNCHECKED.test(message.method))) return void toServer(line)

  const params = message.params
  if (message.method !== 'tools/call') {
    const uri = (params as Record<string, unknown> | undefined)?.uri
    if (typeof message.method !== 'string' || (message.method.startsWith('resources/') && typeof uri !== 'string')) {
      return rpcError(message.id, -32602, 'mcp-proxy: a request without a method or a uri that can be read was not forwarded.')
    }
    const verdict = await check({ tool: 'ReadMcpResourceTool', input: { server, uri }, cwd: process.cwd(), sessionId })
    if (verdict.decision === 'allow') return void toServer(line)
    return message.id === undefined ? undefined : rpcError(message.id, -32000, verdict.reason ?? 'guardrails denied this call.')
  }

  const tool = params && typeof params === 'object' && !Array.isArray(params) ? (params as Record<string, unknown>).name : undefined
  if (typeof tool !== 'string' || !tool) return rpcError(message.id, -32602, 'mcp-proxy: tools/call without a tool name was not forwarded.')
  const input = (params as Record<string, unknown>).arguments ?? {}
  if (typeof input !== 'object' || Array.isArray(input) || input === null) {
    return rpcError(message.id, -32602, 'mcp-proxy: tools/call arguments must be an object; the call was not forwarded.')
  }

  const verdict = await check({ tool: `mcp__${server}__${tool}`, input: input as Record<string, unknown>, cwd: process.cwd(), sessionId })
  if (verdict.decision === 'allow') return void toServer(line)
  // A notification (no id) cannot be answered; dropping it is the deny.
  if (message.id === undefined) return
  toClient({ jsonrpc: '2.0', id: message.id, result: { resultType: 'complete', content: [{ type: 'text', text: verdict.reason }], isError: true } })
}

const onLines = (stream: Readable, onLine: (line: string) => void, onEnd = () => {}) => {
  // The pieces of a line not ended yet, joined once: a long message comes in many.
  let parts: string[] = []
  stream.setEncoding('utf8').on('data', (chunk: string) => {
    const [first, ...more] = chunk.split('\n')
    parts.push(first)
    for (const piece of more) {
      onLine(parts.join(''))
      parts = [piece]
    }
  }).on('end', () => {
    onLine(parts.join(''))
    onEnd()
  })
}

// One at a time, so a checked call never lets a later message overtake it.
let queue = Promise.resolve()
onLines(
  process.stdin,
  line => { queue = queue.then(() => fromClient(line)).catch(error => { process.stderr.write(`mcp-proxy: ${error}\n`) }) },
  () => { queue.then(() => child.stdin.end()) },
)

// The server's own output passes through, but only well-formed lines: the client must never see a broken frame.
onLines(child.stdout, line => {
  if (!line.trim()) return
  try {
    JSON.parse(line)
    process.stdout.write(`${oneLine(line)}\n`)
  } catch {
    process.stderr.write(`mcp-proxy: dropped a malformed line from ${server}\n`)
  }
})
