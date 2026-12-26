import { expect, mock, test } from 'claude-code/testing'

// Dec 26 review: programs that commit through git under other names, git fast-import, tag and note messages, and the text an MCP server
// publishes in a tag, release or pull request. Fake values built at run time, so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const diff = (file: string, line: string) => `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -0,0 +1 @@\n+${line}\n`

// One repo, /repo: what is staged, changed and new in it, and /other, a clean one.
type Repo = { staged?: string; changed?: string; files?: Record<string, string>; aliases?: Record<string, string> }
const git = (repo: Repo, argv: readonly string[]) => {
  const dir = argv.reduce((at, word, i) => (argv[i - 1] !== '-C' ? at : word.startsWith('/') ? word : `${at}/${word}`), '/repo')
  const isHere = dir === '/repo'
  const result = (stdout = '', exitCode = 0) => ({ exitCode, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false })
  const has = (word: string) => argv.includes(word)

  if (has('config')) {
    const alias = repo.aliases?.[(argv.at(-1) ?? '').replace(/^alias\./, '')]

    return alias === undefined ? result('', 1) : result(`${alias}\n`)
  }

  if (has('rev-parse')) {
    return result(has('--absolute-git-dir') ? `${dir}/.git\n` : has('--show-toplevel') ? `${dir}\n` : '1111111\n')
  }

  if (has('ls-files')) {
    return result(isHere ? Object.keys(repo.files ?? {}).map(file => `${file}\0`).join('') : '')
  }

  return result(!isHere ? '' : has('--cached') ? (repo.staged ?? '') : has('diff') ? (repo.changed ?? '') : '')
}

const STAGED: Repo = { staged: diff('a.ts', `k = '${AWS}'`) }
const CHANGED: Repo = { changed: diff('a.ts', `k = '${AWS}'`) }
const NEW: Repo = { files: { 'new.ts': `k = '${AWS}'` } }
const CLEAN: Repo = { staged: diff('a.ts', 'k = 1'), files: { 'b.ts': 'x', 'notes.md': 'First release', 'x.fi': 'blob\ndata 2\nhi\n' } }
const KEYED: Repo = { files: { 'notes.md': `uses ${AWS}`, 'x.fi': `blob\ndata 20\n${AWS}\n` } }

const DENIED: readonly (readonly [string, Repo, RegExp?])[] = [
  ['cz commit', STAGED],
  ['cz c -a', CHANGED],
  ['cz bump --yes', CHANGED],
  ['git cz', STAGED],
  ['git cz -a', CHANGED],
  ['git-cz -a', CHANGED],
  ['npx cz', STAGED],
  ['npx git-cz -a', CHANGED],
  ['yarn cz', STAGED],
  ['npm run cz', STAGED],
  ['pnpm exec cz', STAGED],
  ['git add new.ts && cz commit', NEW],
  ['gt create -m x', STAGED],
  ['gt c -am x', NEW],
  ['gt create my-branch --all --message x', NEW],
  ['gt modify -u', CHANGED],
  ['gt m -a', CHANGED],
  ['gt commit create -a -m x', NEW],
  ['gt --cwd /repo modify --all', NEW],
  ['jj commit -m x', NEW],
  ['jj describe -m x', CHANGED],
  ['jj desc -m x', NEW],
  ['jj new', NEW],
  ['jj -R /repo git push', NEW],
  ['jj git push --all', NEW],
  [`jj describe -m "use ${AWS}"`, CLEAN],
  [`git tag -a v1 -m "key ${AWS}"`, CLEAN],
  ['git tag -a v1 -F notes.md', KEYED, /notes\.md: an AWS access key id/],
  ['git tag -sF notes.md v1', KEYED],
  ['git tag v1 --message="$(cat notes.md)"', KEYED],
  [`git notes add -m "key ${AWS}"`, CLEAN],
  ['git notes append -F notes.md', KEYED],
  ['git fast-import < x.fi', KEYED, /x\.fi: an AWS access key id/],
  ['git -C /repo fast-import --quiet < x.fi', KEYED],
  [`git fast-import <<EOF\nblob\ndata 20\n${AWS}\nEOF`, CLEAN],
  ['cat x.fi | git fast-import', CLEAN, /pipe or stdin/],
  ['python3 make.py | git fast-import --force', CLEAN, /pipe or stdin/],
  ['GIT=git; $GIT fast-import < x.fi', KEYED],
]
const ALLOWED: readonly (readonly [string, Repo])[] = [
  ['cz commit', CLEAN],
  ['cz check --rev-range HEAD~1..HEAD', STAGED],
  ['cz version', STAGED],
  ['git cz', { ...STAGED, aliases: { cz: 'status' } }],
  ['cz commit', CHANGED],
  ['npx cz-customizable --help', STAGED],
  ['gt create -am x', CLEAN],
  ['gt create -m x', NEW],
  ['gt log', STAGED],
  ['gt submit', STAGED],
  ['gt checkout main', STAGED],
  ['jj describe -m x', CLEAN],
  ['jj log', NEW],
  ['jj git fetch', NEW],
  ['jj status', NEW],
  ['git tag -a v1 -m "First release"', { ...STAGED, files: {} }],
  ['git tag -a v1 -F notes.md', CLEAN],
  ['git tag -l --merged main', KEYED],
  ['git tag -d v1', STAGED],
  ['git notes show', STAGED],
  ['git notes add -m reviewed', STAGED],
  ['git fast-import < x.fi', CLEAN],
  ['git fast-export --all | git -C /other fast-import', STAGED],
  ['git fast-export --all > x.fi', STAGED],
]

for (const [isDenied, cases] of [
  [true, DENIED],
  [false, ALLOWED],
] as const) {
  for (const [command, repo, said] of cases as typeof DENIED) {
    for (const tool of ['Bash', 'PowerShell']) {
      // PowerShell has no < redirection and no here-document.
      if (tool === 'PowerShell' && command.includes('<')) {
        continue
      }

      test(`${isDenied ? 'denies' : 'allows'} ${tool}: ${command.replaceAll(AWS, 'KEY')} ${JSON.stringify(repo).replaceAll(AWS, 'KEY').slice(0, 80)}`, async ($, on) => {
        let hasRun = false
        // The engine hands a path on in the host's own form (C:\repo\x on Windows).
        const file = (path: string) => repo.files?.[path.replaceAll('\\', '/').split('/repo/')[1] ?? '']

        mock.env(on, { USERPROFILE: '/home/me' })
        on('session.cwd', () => ({ value: '/repo' }))
        on('process.run', (_, e) => ({ value: git(repo, e.argv) }))
        on('fs.stat', (_, e) => {
          const text = file(e.path)

          if (text === undefined) {
            throw new Error('ENOENT')
          }

          return { value: { kind: 'file' as const, size: text.length, mtimeMs: 0, isLink: false } }
        })
        on('fs.read', (_, e) => ({ value: file(e.path) ?? '' }))
        on('tool.call', { tool: [tool] }, () => {
          hasRun = true

          return { result: {} as never }
        })

        const { deny = '' } = (await $.tool.call({ tool, command } as never)) as { deny?: string }

        expect(deny).not.toContain('guard failed')
        expect(deny.includes(AWS)).toBe(false)
        expect(hasRun).toBe(!isDenied)
        isDenied && expect(deny).toMatch(said ?? /an AWS access key id/)
      })
    }
  }
}

const body = `Deploy with ${AWS}`
const CALLS: readonly (readonly [Record<string, unknown>, boolean])[] = [
  ...[
    'mcp__github__create_pull_request',
    'mcp__github__update_pull_request',
    'mcp__claude_ai_GitHub__create_pull_request',
    'mcp__0e1f__create_pull_request',
    'mcp__gitlab__create_merge_request',
    'mcp__github__create_release',
    'mcp__github__update_release',
    'mcp__gitlab__createRelease',
    'mcp__github__create_tag',
    'mcp__github__create_annotated_tag',
    'mcp__github__add_issue_comment',
    'mcp__github__create_issue',
    'mcp__github__issue_write',
    'mcp__github__pull_request_review_write',
    'mcp__github__add_comment_to_pending_review',
    'mcp__github__add_reply_to_pull_request_comment',
    'mcp__gitlab__create_merge_request_note',
    'mcp__azure-devops__repo_create_pull_request',
  ].map(tool => [{ tool, owner: 'o', repo: 'r', title: 'x', body }, true] as const),
  [{ tool: 'mcp__github__create_tag', tag: 'v1', message: AWS }, true],
  [{ tool: 'mcp__github__create_release', tag_name: 'v1', assets: [{ label: AWS }] }, true],
  [{ tool: 'mcp__github__create_pull_request', title: 'Read the key from the environment', body: 'Uses AKIA keys from the vault' }, false],
  [{ tool: 'mcp__github__create_release', tag_name: 'v1.2.0', body: 'Fixes\n- a sha 1f0c9e2b7a' }, false],
  [{ tool: 'mcp__github__create_tag', tag: 'v1', object: '1f0c9e2b7a4d5e6f1f0c9e2b7a4d5e6f1f0c9e2b' }, false],
  [{ tool: 'mcp__github__add_issue_comment', body: 'LGTM' }, false],
  [{ tool: 'mcp__github__get_release_by_tag', tag: AWS }, false],
  [{ tool: 'mcp__github__pull_request_read', method: AWS }, false],
  [{ tool: 'mcp__github__search_issues', query: AWS }, false],
  [{ tool: 'mcp__todo__create_tag', name: AWS }, false],
]

for (const [call, isDenied] of CALLS) {
  test(`${String(call.tool)} ${isDenied ? 'is denied' : 'runs'}: ${JSON.stringify(call).replaceAll(AWS, 'KEY')}`, async ($, on) => {
    let hasRun = false

    on('tool.call', { tool: [String(call.tool)] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const { deny = '' } = (await $.tool.call(call as never)) as { deny?: string }

    expect(hasRun).toBe(!isDenied)
    expect(deny).not.toContain('guard failed')
    expect(deny.includes(AWS)).toBe(false)
    isDenied && expect(deny).toContain('would publish a secret')
  })
}
