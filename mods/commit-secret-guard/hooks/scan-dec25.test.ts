import { expect, test } from 'claude-code/testing'

// Dec 25 review: more MCP tools that commit or publish what they are handed, and GitHub's 2026 installation token. Fake values
// built at run time, so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const INSTALLATION = `${'ghs'}_1234567_${'eyJ'}${mix(30)}.${'eyJ'}${mix(300)}.${mix(43)}`

const CALLS: readonly (readonly [Record<string, unknown>, boolean])[] = [
  [{ tool: 'mcp__github__create_gist', filename: 'a.txt', content: AWS }, true],
  [{ tool: 'mcp__github__update_gist', gist_id: '1', content: AWS }, true],
  [{ tool: 'mcp__github__create_or_update_file_contents', path: 'a.ts', content: AWS, message: 'add' }, true],
  [{ tool: 'mcp__github__create_blob', content: btoa(`key = ${AWS}\n`), encoding: 'base64' }, true],
  [{ tool: 'mcp__github__create_tree', tree: [{ path: 'a.ts', content: AWS }] }, true],
  [{ tool: 'mcp__azure__repo_create_commit', changes: [{ path: 'a.ts', content: AWS }] }, true],
  [{ tool: 'mcp__gitea__edit_file', path: 'a.ts', content: AWS }, true],
  [{ tool: 'mcp__github__push_files', files: [{ path: 'a.ts', content: INSTALLATION }], message: 'add' }, true],
  // Close variants of those names.
  ...[
    'mcp__github__create_commit_on_branch',
    'mcp__github__createCommitOnBranch',
    'mcp__github__gist_create',
    'mcp__gitlab__create_snippet',
    'mcp__gitlab__create_repository_file',
    'mcp__x__create_repository_file',
    'mcp__gitlab__create_new_file',
    'mcp__github__create_files',
    'mcp__github__update_files',
    'mcp__github__upload_file',
    'mcp__github__push_files_to_branch',
    'mcp__x__push_multiple_files',
    'mcp__github__commit_multiple_files',
    'mcp__github__create_commits',
    'mcp__github__create_git_commit',
    'mcp__claude_ai_GitHub__write_file',
  ].map(tool => [{ tool, files: [{ path: 'a.ts', content: AWS }] }, true] as const),
  // An edit that takes a key out commits none, and a local server's edit commits nothing; one that puts a key in does.
  [{ tool: 'mcp__gitea__edit_file', path: 'a.ts', old_str: AWS, new_str: 'process.env.KEY' }, false],
  [{ tool: 'mcp__gitea__edit_file', path: 'a.ts', old_str: 'process.env.KEY', new_str: AWS }, true],
  [{ tool: 'mcp__gitea__edit_file', path: 'a.ts', edits: [{ oldText: 'a', newText: 'b' }, { oldText: 'c', newText: AWS }] }, true],
  [{ tool: 'mcp__filesystem__edit_file', path: 'a.ts', edits: [{ oldText: AWS, newText: 'process.env.KEY' }] }, false],
  [{ tool: 'mcp__filesystem__edit_file', path: 'a.test.ts', edits: [{ oldText: 'x', newText: AWS }] }, false],
  [{ tool: 'mcp__filesystem__edit_file', repo: 'o/r', branch: 'main', path: 'a.ts', edits: [{ oldText: 'x', newText: AWS }] }, true],
  [{ tool: 'mcp__github__update_file', path: 'a.ts', old_str: AWS, content: 'x' }, true],
  [{ tool: 'mcp__drive__upload_file', path: 'a.ts', content: AWS }, false],
  [{ tool: 'mcp__github__get_file_contents', path: AWS }, false],
  [{ tool: 'mcp__github__create_gist', filename: 'a.txt', content: 'hello' }, false],
  [{ tool: 'mcp__github__create_blob', content: btoa('an ordinary line of text\n'), encoding: 'base64' }, false],
  [{ tool: 'mcp__azure__repo_create_commit', changes: [{ path: 'a.ts', content: 'k = 1' }] }, false],
  [{ tool: 'mcp__github__get_gist', gist_id: AWS }, false],
  [{ tool: 'mcp__github__list_commits', sha: 'main' }, false],
]

for (const [call, isDenied] of CALLS) {
  test(`${String(call.tool)} ${isDenied ? 'is denied' : 'runs'}: ${JSON.stringify(call).replaceAll(AWS, 'KEY').slice(0, 200)}`, async ($, on) => {
    let hasRun = false

    on('tool.call', { tool: [String(call.tool)] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const { deny = '' } = (await $.tool.call(call as never)) as { deny?: string }

    expect(hasRun).toBe(!isDenied)
    expect(deny).not.toContain('guard failed')
    expect(deny.includes(AWS) || deny.includes(INSTALLATION)).toBe(false)
    isDenied && expect(deny).toContain('commit-secret-guard: ')
  })
}
