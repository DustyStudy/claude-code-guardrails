// A stdio MCP proxy that runs every tools/call through the guardrails engine before the real server sees it.
//   node adapters/mcp-proxy/proxy.ts [--name <server>] -- <real server command> [args...]
// The call is checked as tool mcp__<server>__<tool>, the name Claude Code gives it, so the mods' MCP rules apply unchanged.
// <server> defaults to the command's file name without extension.
// Framing follows the stdio transport: one JSON-RPC message per line, no embedded newlines, no batches.
// https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
// A denied call gets a tool execution error (result.isError), which the model sees and can act on:
// https://modelcontextprotocol.io/specification/2026-07-28/server/tools#error-handling
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { basename, extname } from 'node:path'
import { createInterface } from 'node:readline'
import { programPath } from '../../engine/host.ts'
import { check } from '../core.ts'

const split = process.argv.indexOf('--')
const own = split === -1 ? [] : process.argv.slice(2, split)
const [command, ...commandArgs] = split === -1 ? [] : process.argv.slice(split + 1)
const nameAt = own.indexOf('--name')
const server = nameAt === -1 ? basename(command ?? '', extname(command ?? '')) : own[nameAt + 1]

if (!command || !server || !/^[\w.-]+$/.test(server)) {
  process.stderr.write('usage: node adapters/mcp-proxy/proxy.ts [--name <server>] -- <server command> [args...]\n')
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

// One engine session per proxy run, so state a mod keeps across calls (egress-guard's taint) carries from call to call.
const sessionId = `mcp-proxy-${randomUUID()}`
const toClient =(message: unknown) => process.stdout.write(`${JSON.stringify(message)}\n`)
const toServer = (line: string) => child.stdin.write(`${line}\n`)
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
  if (message.method !== 'tools/call') return void toServer(line)

  const params = message.params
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

// One at a time, so a checked call never lets a later message overtake it.
let queue = Promise.resolve()
createInterface({ input: process.stdin, crlfDelay: Infinity })
  .on('line', line => { queue = queue.then(() => fromClient(line)).catch(error => process.stderr.write(`mcp-proxy: ${error}\n`)) })
  .on('close', () => { queue.then(() => child.stdin.end()) })

// The server's own output passes through, but only well-formed lines: the client must never see a broken frame.
createInterface({ input: child.stdout, crlfDelay: Infinity }).on('line', line => {
  if (!line.trim()) return
  try {
    JSON.parse(line)
    process.stdout.write(`${line}\n`)
  } catch {
    process.stderr.write(`mcp-proxy: dropped a malformed line from ${server}\n`)
  }
})
