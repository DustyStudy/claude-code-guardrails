import { expect, test } from 'claude-code/testing'

// Where a written path leads is looked up on this machine alone: opening \\host\share signs the user in to that host before anybody
// approved the call, and a share that is not there outlasts the hook. [session folder, path, is looked up, runs]
const NOTHING = 'nothing'
const CASES: readonly (readonly [cwd: string, path: string, link: string, isLookedUp: boolean, isAllowed: boolean])[] = [
  ['C:\\repos\\app', '\\\\evil.example\\s\\a.txt', NOTHING, false, true],
  ['C:\\repos\\app', '//evil.example/s/a.txt', NOTHING, false, true],
  ['C:\\repos\\app', '\\\\?\\UNC\\evil.example\\s\\a.txt', NOTHING, false, true],
  ['C:\\repos\\app', '\\??\\UNC\\evil.example\\s\\a.txt', NOTHING, false, true],
  ['C:\\repos\\app', '\\\\wsl.localhost\\Ubuntu\\home\\me\\main.tf', NOTHING, false, true],
  // Judged by its name all the same.
  ['C:\\repos\\app', '\\\\evil.example\\s\\.git\\HEAD', NOTHING, false, false],
  ['C:\\repos\\app', '\\\\wsl.localhost\\Ubuntu\\home\\me\\app\\.git\\refs\\heads\\main', NOTHING, false, false],
  // A link on this machine, or on the share the session works on, is followed.
  ['C:\\repos\\app', '\\\\?\\C:\\repos\\app\\link\\HEAD', 'link', true, false],
  ['C:\\repos\\app', 'C:\\repos\\app\\link\\HEAD', 'link', true, false],
  ['\\\\wsl.localhost\\Ubuntu\\home\\me\\app', '\\\\wsl.localhost\\Ubuntu\\home\\me\\app\\link\\HEAD', 'link', true, false],
  ['/home/me/app', '//home/me/app/link/HEAD', 'link', true, false],
  ['C:\\repos\\app', 'C:\\repos\\app\\src\\a.ts', NOTHING, true, true],
]

const plain = (path: string) => path.replace(/[\\/]+/g, '/').toLowerCase()

for (const [cwd, path, link, isLookedUp, isAllowed] of CASES) {
  for (const tool of ['Write', 'Edit', 'NotebookEdit']) {
    test(`${tool} of ${path} from ${cwd} is ${isLookedUp ? '' : 'not '}looked up and ${isAllowed ? 'runs' : 'is denied'}`, async ($, on) => {
      let hasRun = false
      let lookups = 0

      on('session.cwd', () => ({ value: cwd }))
      on('env.get', () => ({ value: undefined }))
      on('fs.stat', (_, e) => {
        // The policy file is looked up too: only the written path and the folders above it count.
        // On Linux the engine puts its own folder before a Windows path.
        if (plain(path).startsWith(plain(e.path).replace(/^(?!\/\?\/).+?(?=\/\?\/|c:\/|\/wsl\.localhost\/)/, ''))) lookups += 1

        if (!new RegExp(`[\\\\/]${link}[\\\\/]?$`).test(e.path)) throw new Error('ENOENT')

        return { value: { kind: 'dir', size: 0, mtimeMs: 0, isLink: true, realPath: 'C:\\repos\\app\\.git' } }
      })
      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: '' } as never
      })

      const answer = JSON.stringify(await $.tool.call({ tool, ...(tool === 'NotebookEdit' ? { notebook_path: path, new_source: 'x' } : { file_path: path, content: 'x', old_string: 'a', new_string: 'b' }) } as never))

      expect(hasRun).toBe(isAllowed)
      expect(lookups > 0).toBe(isLookedUp)
      expect(answer).not.toContain('guard failed')
    })
  }
}
