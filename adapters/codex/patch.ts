// Reads an apply_patch envelope the way Codex applies it (codex-rs/apply-patch: parser.rs, lib.rs, seek_sequence.rs), so a guard sees
// the file a patch makes and not the patch: a config line with a + in front, or a new value with no key, matches no rule.
import { existsSync } from 'node:fs'
import { homedir } from 'node:os'
import { resolve } from 'node:path'
import { args, deleted, edited, textOf, type ToolEvent } from '../core.ts'

// Codex trims a header line before it reads it, so one behind any white space counts, and only a newline ends it.
const HEADER = /^[\s\u0085]*\*\*\* (Add File|Update File|Delete File|Move to): ([\s\S]+)$/

// Without the white space at its ends, as Rust's trim() takes it: JavaScript's leaves U+0085, so a guard would judge another file.
const strip = (text: string): string => {
  let [from, to] = [0, text.length]
  while (from < to && /[\s\u0085]/.test(text[from])) from++
  while (to > from && /[\s\u0085]/.test(text[to - 1])) to--
  return text.slice(from, to)
}

/** The files an envelope touches ("*** Add File: x", "*** Update File: x", "*** Delete File: x", "*** Move to: x"). */
export const patchFiles = (patch: string): string[] => patch.split('\n').flatMap(line => strip(HEADER.exec(line)?.[2] ?? '') || [])

// after: the "@@ text" line a hunk is looked for below. atEnd: "*** End of File" closed it.
type Hunk = { after?: string; old: string[]; put: string[]; atEnd: boolean }
type Section = { kind: string; file: string; to?: string; lines: string[]; hunks: Hunk[] }

const sectionsOf = (patch: string): Section[] => {
  const found: Section[] = []

  for (const raw of patch.split('\n')) {
    const line = raw.replace(/\r$/, '')
    const now = found.at(-1)
    // Inside an update a line behind a blank is context, whatever it says.
    const [, kind, name = ''] = (now?.kind === 'Update File' && !line.startsWith('***') ? null : HEADER.exec(line)) ?? []

    if (kind === 'Move to' && now?.kind === 'Update File') {
      now.to = strip(name)
    } else if (kind !== undefined && kind !== 'Move to') {
      found.push({ kind, file: strip(name), lines: [], hunks: [] })
    } else if (now === undefined) {
      continue
    } else if (strip(line) === '*** End Patch') {
      break
    } else if (now.kind === 'Add File' && line.startsWith('+')) {
      now.lines.push(line.slice(1))
    } else if (now.kind !== 'Update File') {
      if (line.trim() !== '') throw new Error(`the patch has a line that cannot be read in ${now.file}`)
    } else if (/^@@( |$)/.test(line)) {
      now.hunks.push({ ...(line.length > 3 ? { after: line.slice(3) } : {}), old: [], put: [], atEnd: false })
    } else {
      // The first hunk may leave its @@ out.
      if (now.hunks.length === 0) now.hunks.push({ old: [], put: [], atEnd: false })
      const hunk = now.hunks.at(-1)!

      if (strip(line) === '*** End of File') hunk.atEnd = true
      else if (line === '' || line.startsWith(' ')) (hunk.old.push(line.slice(1)), hunk.put.push(line.slice(1)))
      else if (line.startsWith('-')) hunk.old.push(line.slice(1))
      else if (line.startsWith('+')) hunk.put.push(line.slice(1))
      else throw new Error(`the patch has a line that cannot be read in ${now.file}`)
    }
  }

  return found
}

// How loosely Codex matches a line, tried in this order: as written, without white space after it, without any around it, and with
// typographic dashes, quotes and blanks read as plain ones.
const LOOSER = [
  (line: string) => line,
  (line: string) => line.trimEnd(),
  (line: string) => line.trim(),
  (line: string) => line.trim().replace(/[\u2010-\u2015\u2212]/g, '-').replace(/[\u2018-\u201b]/g, "'").replace(/[\u201c-\u201f]/g, '"').replace(/[\u00a0\u2002-\u200a\u202f\u205f\u3000]/g, ' '),
]

/** The text a file holds once its hunks are applied. Throws when one does not match, as Codex then changes nothing. */
const applied = (before: string, { file, hunks }: Section): string => {
  const lines = before.split('\n')
  if (lines.at(-1) === '') lines.pop()
  const views: string[][] = []
  const find = (wanted: string[], from: number): number => {
    for (const [n, looser] of LOOSER.entries()) {
      const view = (views[n] ??= lines.map(looser))
      const want = wanted.map(looser)
      for (let at = from; at + want.length <= view.length; at++) if (want.every((line, i) => view[at + i] === line)) return at
    }
    return -1
  }
  const out: string[] = []
  let copied = 0
  let from = 0
  const added: string[] = []

  for (const { after, old, put, atEnd } of hunks) {
    if (after !== undefined) {
      const at = find([after], from)
      if (at < 0) throw new Error(`the patch does not match ${file}`)
      from = at + 1
    }
    // With nothing to look for, the text goes to the end of the file.
    if (old.length === 0) {
      added.push(...put)
      continue
    }
    const start = (wanted: string[]) => find(wanted, atEnd ? Math.max(from, lines.length - wanted.length) : from)
    let [gone, come] = [old, put]
    let at = start(gone)
    // A blank line at the end of a hunk may only stand for the file's last line break.
    if (at < 0 && gone.at(-1) === '') {
      ;[gone, come] = [gone.slice(0, -1), come.at(-1) === '' ? come.slice(0, -1) : come]
      at = start(gone)
    }
    if (at < 0) throw new Error(`the patch does not match ${file}`)
    // One at a time: spreading a large file's lines into push() overflows the stack.
    for (; copied < at; copied++) out.push(lines[copied] ?? '')
    for (const line of come) out.push(line)
    copied = from = at + gone.length
  }
  for (; copied < lines.length; copied++) out.push(lines[copied] ?? '')

  return [...out, ...added, ''].join('\n')
}

// apply_patch as a program of the command, or of one quoted in it (bash -lc "apply_patch ..."), and the folder changes before it.
const PATCH_CALL = /(?:^|[\n;&|("'])[^\S\n]*(?:[^\s;&|("']*[\\/])?apply_?patch\b/
const FOLDER = /(?:^|[\n;&|("'])[^\S\n]*(?:cd|chdir|pushd|sl|set-location)\s+(?:"([^"\n]*)"|'([^'\n]*)'|([^\s;&|"']+))/gi

/** The events of a patch typed into the shell, which Codex applies itself, as the apply_patch tool does, in place of running it. */
export const shellPatchEvents = (command: string, base: Pick<ToolEvent, 'cwd' | 'sessionId'>): ToolEvent[] => {
  const call = PATCH_CALL.exec(command)
  if (!call || patchFiles(command).length === 0) return []
  const begin = Math.max(0, command.indexOf('*** Begin Patch'))
  const cwd = [...command.slice(0, begin === 0 ? call.index : Math.min(call.index, begin)).matchAll(FOLDER)].reduce((dir, [, a, b, c]) => resolve(dir, (a ?? b ?? c ?? '').replace(/^~(?=[\\/]|$)/, homedir())), base.cwd)
  return patchEvents(command.slice(begin), { ...base, cwd })
}

/** The events of a tool whose arguments are the patch itself, or an object that holds it under a name that is not documented. */
export const patchCallEvents = (raw: unknown, base: Pick<ToolEvent, 'cwd' | 'sessionId'>): ToolEvent[] => {
  const texts = typeof raw === 'string' && !raw.trimStart().startsWith('{') ? [raw] : Object.values(args(raw)).filter(value => typeof value === 'string')
  const patches = texts.filter(text => patchFiles(text).length > 0)

  return (patches.length > 0 ? patches : ['']).flatMap(text => patchEvents(text, base))
}

/**
 * The events an apply_patch stands for: for each file it names, a Write of the patch itself (what it removes is read there too), and
 * for each file it leaves behind the change itself, as an Edit of the file on disk or a Write of a new one. One that is only added
 * has nothing to remove: the second is enough.
 */
export const patchEvents = (patch: string, base: Pick<ToolEvent, 'cwd' | 'sessionId'>): ToolEvent[] => {
  const files = patchFiles(patch)
  if (files.length === 0) throw new Error('apply_patch with no file headers')
  const sections = sectionsOf(patch)
  const added = new Set(sections.filter(({ kind }) => kind === 'Add File').map(({ file }) => file))
  const isOnlyAdded = (file: string, i: number) => added.has(file) && files.indexOf(file) === i && files.indexOf(file, i + 1) < 0
  const events: ToolEvent[] = files.filter((file, i) => !isOnlyAdded(file, i)).map(file_path => ({ ...base, tool: 'Write', input: { file_path, content: patch } }))
  // What an earlier section of this patch made of a file: a later one changes that.
  const made = new Map<string, string | undefined>()

  for (const section of sections) {
    const { kind, file, to, lines } = section
    const path = resolve(base.cwd, file)

    // A file this patch made itself is not on disk to lose; one it only changed is.
    if ((kind === 'Delete File' || to !== undefined) && (!made.has(path) || existsSync(path))) events.push(...deleted(file, base.cwd).map(event => ({ ...base, ...event })))
    if (kind === 'Delete File') {
      made.set(path, undefined)
      continue
    }

    const disk = textOf(path)
    const before = made.has(path) ? made.get(path) : disk
    if (kind === 'Update File' && before === undefined) throw new Error(`the patch changes ${file}, which is not there`)
    const text = kind === 'Update File' ? applied(before!, section) : [...lines, ''].join('\n')
    made.set(path, to === undefined ? text : undefined)
    if (to !== undefined) made.set(resolve(base.cwd, to), text)
    const isEdit = kind === 'Update File' && to === undefined && disk !== undefined
    events.push({ ...base, ...(isEdit ? edited(file, disk, text) : { tool: 'Write', input: { file_path: to ?? file, content: text } }) })
  }

  return events
}
