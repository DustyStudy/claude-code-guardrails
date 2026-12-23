// What the engine and the adapters ask of the machine while a repository they do not trust is the working folder: which program
// a bare name is, and what a file holds.
import { accessSync, closeSync, constants, existsSync, fstatSync, openSync, readFileSync, readlinkSync, realpathSync, statSync } from 'node:fs'
import { homedir, userInfo } from 'node:os'
import { delimiter, dirname, extname, isAbsolute, join, relative, resolve } from 'node:path'

const isWindows = process.platform === 'win32'

const real = (path: string) => {
  try {
    return realpathSync.native(path)
  } catch {
    return resolve(path)
  }
}

const isInside = (path: string, folder: string) => {
  const to = relative(folder, path)

  return to === '' || (!/^\.\.([\\/]|$)/.test(to) && !isAbsolute(to))
}

// The user's own, whatever HOME says.
const home = () => {
  try {
    return userInfo().homedir
  } catch {
    return homedir()
  }
}

/** The repository `folder` is in, or `folder` itself. */
export const projectOf = (folder: string): string => {
  for (let dir = resolve(folder); ; dir = dirname(dir)) {
    if (existsSync(join(dir, '.git'))) return dir
    if (dirname(dir) === dir) return resolve(folder)
  }
}

const isFile = (file: string) => {
  try {
    return statSync(file).isFile()
  } catch {
    return false
  }
}

const isProgram = (file: string) => {
  try {
    accessSync(file, constants.X_OK)
    // A Store app's alias on Windows (winget, python) starts but cannot be stat'ed; it reads as a link to the program.
    return isFile(file) || (isWindows && isFile(readlinkSync(file)))
  } catch {
    return false
  }
}

/**
 * The absolute path of the program a bare name stands for, from PATH's absolute folders; given a session's folder, only those
 * outside its project. Windows looks in the working folder before PATH, so a name left bare would run the git.exe a repository
 * ships. Throws when there is none.
 */
export const programPath = (name: string, env: Record<string, string | undefined>, cwd?: string): string => {
  if (isAbsolute(name)) return name
  if (/[\\/]/.test(name)) throw new Error(`${name}: a program is named by an absolute path or a bare name`)

  // An env with no PATH leaves the lookup to this process's own, as Node does.
  const pathOf = (from: Record<string, string | undefined>) => Object.entries(from).find(([key]) => (isWindows ? key.toUpperCase() : key) === 'PATH')?.[1]
  // .com and .exe are all Node starts without a shell.
  const names = isWindows ? [...(extname(name) ? [name] : []), `${name}.com`, `${name}.exe`] : [name]
  const project = cwd === undefined ? '' : real(projectOf(cwd))
  // A project that holds the home folder (dotfiles kept in git) or a whole drive holds the user's own programs too: there only the
  // working folder itself is left out.
  const isWide = cwd !== undefined && (isInside(real(home()), project) || dirname(project) === project)

  for (const entry of (pathOf(env) ?? pathOf(process.env) ?? '').split(delimiter)) {
    const dir = entry.replace(/^"(.*)"$/, '$1')
    if (!isAbsolute(dir)) continue
    const file = names.map(one => join(dir, one)).find(isProgram)
    if (file === undefined) continue
    if (cwd === undefined) return file
    if (real(dir) === real(cwd) || (!isWide && (isInside(real(dir), project) || isInside(real(file), project)))) continue
    return file
  }

  throw new Error(`${name}: not found in a PATH folder${cwd === undefined ? '' : ' outside the project'}`)
}

/** Thrown for a path that is there but is not a file to read: a pipe or device can keep a read waiting for ever. */
export class NotAFile extends Error {}

/** The bytes of a regular file of at most `most` bytes. */
export const readRegular = (file: string, most: number): Buffer => {
  // Opening a pipe waits for its other end unless it is opened non-blocking (which Windows has no flag for, and no need).
  const fd = openSync(file, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0))
  try {
    const own = fstatSync(fd)
    if (!own.isFile()) throw new NotAFile(`${file} is not a regular file`)
    if (own.size > most) throw new NotAFile(`${file} is over ${most} bytes`)
    return readFileSync(fd)
  } finally {
    closeSync(fd)
  }
}
