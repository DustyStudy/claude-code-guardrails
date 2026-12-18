import { expect, mock, test } from 'claude-code/testing'

import { MAX_ENTRIES } from './register'

// A tree past the entry cap: the walk stops, says so, and leaves the hook well inside the engine's 10 s budget.
test('a huge tree stops at the entry cap and says so, quickly', async ($, on) => {
  const files = 300
  const dirs = Math.ceil(MAX_ENTRIES / files) + 5

  // A file pinned last time that the cut walk never reaches is still read, so its change is named.
  mock.store(on, { 'pins:/repo': { version: 1, items: { 'zz/CLAUDE.md': '0' } } })
  mock.clock(on)
  on('ui.status', () => ({ value: undefined }))
  on('ui.log', () => ({ value: undefined }))
  on('session.root', () => ({ value: '/repo' }))
  on('classic.SessionStart', () => ({}))
  on('fs.list', (_, e) => {
    const path = e.path.replace(/\\/g, '/').replace(/^[a-z]:/i, '')
    const entry = (name: string, kind: string) => ({ name, kind, size: 0, mtimeMs: 0, isLink: false })

    // .claude sorts first, so a stack walked in name order would reach it last, after the cap.
    if (path === '/repo') return { value: [...Array.from({ length: dirs }, (_, i) => entry(`d${i}`, 'dir')), entry('.claude', 'dir'), entry('CLAUDE.md', 'file')] }

    return { value: path === '/repo/.claude' ? [entry('settings.json', 'file')] : Array.from({ length: files }, (_, i) => entry(`f${i}.txt`, 'file')) }
  })
  on('fs.stat', () => ({ value: { kind: 'file', size: 1, mtimeMs: 0, isLink: false } }))
  on('fs.read', (_, e) => ({ value: e.as === 'bytes' ? { base64: btoa('x') } : 'x' }))

  const started = Date.now()
  const out = JSON.stringify(await $.classic.SessionStart({ source: 'startup' } as never))

  expect(out).toContain(`stopped after ${MAX_ENTRIES} entries`)
  expect(out).toContain('.claude/settings.json')
  expect(out).toContain('changed: \\"zz/CLAUDE.md\\"')
  expect(Date.now() - started).toBeLessThan(8_000)
})

// Instruction files of 200 000 characters each are scanned for injection and secrets without stalling the session's start.
test('many long instruction files are scanned quickly', async ($, on) => {
  const names = Array.from({ length: 20 }, (_, i) => `r${i}.md`)

  mock.store(on)
  mock.clock(on)
  on('ui.status', () => ({ value: undefined }))
  on('ui.log', () => ({ value: undefined }))
  on('session.root', () => ({ value: '/repo' }))
  on('classic.SessionStart', () => ({}))
  on('fs.list', (_, e) => ({
    value: e.path.replace(/\\/g, '/').replace(/^[a-z]:/i, '') === '/repo' ? [{ name: '.claude', kind: 'dir', size: 0, mtimeMs: 0, isLink: false }] : names.map(name => ({ name, kind: 'file', size: 1, mtimeMs: 0, isLink: false })),
  }))
  on('fs.stat', () => ({ value: { kind: 'file', size: 1, mtimeMs: 0, isLink: false } }))
  on('fs.read', () => ({ value: { base64: btoa('<!--'.repeat(49_999)) } }))

  const started = Date.now()
  const out = JSON.stringify(await $.classic.SessionStart({ source: 'startup' } as never))

  expect(out).toContain('.claude/r19.md')
  expect(Date.now() - started).toBeLessThan(8_000)
})
