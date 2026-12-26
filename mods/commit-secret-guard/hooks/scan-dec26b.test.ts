import { expect, mock, test } from 'claude-code/testing'

// Dec 26, second round: the same programs behind options, Python and npm names; each git fast-import judged by its own statement; more
// tools that commit; more MCP names. Fake values built at run time, so no fixture reads as a real key to a scanner.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const diff = (file: string, line: string) => `diff --git a/${file} b/${file}\n--- a/${file}\n+++ b/${file}\n@@ -0,0 +1 @@\n+${line}\n`

// One repo, /repo: what is staged, changed and new in it, and /other, a clean one.
type Repo = { staged?: string; changed?: string; files?: Record<string, string> }
const git = (repo: Repo, argv: readonly string[]) => {
  const dir = argv.reduce((at, word, i) => (argv[i - 1] !== '-C' ? at : word.startsWith('/') ? word : `${at}/${word}`), '/repo')
  const isHere = dir === '/repo'
  const result = (stdout = '', exitCode = 0) => ({ exitCode, stdout, stderr: '', isStdoutTruncated: false, isStderrTruncated: false })
  const has = (word: string) => argv.includes(word)

  if (has('config')) {
    return result('', 1)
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
const CLEAN: Repo = { staged: diff('a.ts', 'k = 1'), files: { 'ok.txt': 'x', 'notes.md': 'First release', 'x.fi': 'blob\ndata 2\nhi\n' } }
const KEYED: Repo = { files: { 'notes.md': `uses ${AWS}`, 'x.fi': `blob\ndata 20\n${AWS}\n` } }

const DENIED: readonly (readonly [string, Repo, readonly string[]])[] = [
  [
    'commitizen',
    STAGED,
    [
      'cz -n cz_conventional_commits commit',
      'cz --name cz_customize commit',
      'cz --name=cz_customize c',
      'cz --config .cz.toml commit',
      'cz -nr 1 commit',
      'cz --debug commit',
      'cz',
      'cz commit -- -m --help',
      'cz commit -- --help',
      'git-cz -m --help',
      'python -m commitizen commit',
      'python3 -m commitizen -n cz_customize commit',
      'py -3 -m commitizen commit',
      'node node_modules/commitizen/bin/git-cz',
      'npx czg',
      'czg',
      'yarn cz',
      'yarn git-cz',
      'pnpm cz',
      'npm install -D commitizen && npx cz',
      'uv add commitizen && uv run cz',
      'uv add commitizen; cz',
      'python -Im commitizen commit',
    ],
  ],
  ['commitizen, changed files', CHANGED, ['cz -n x commit -a', 'cz --name x bump', 'python -m commitizen bump']],
  [
    'other tools',
    STAGED,
    [
      'gitmoji -c',
      'gitmoji --commit',
      'npx gitmoji -c',
      'gitmoji -c --dry-run',
      'npm version patch',
      'npm version 1.2.3 -m "release %s"',
      'npm version patch --dry-run',
      'npm --prefix . version patch',
      'npx gitmoji-cli -c',
      'node node_modules/standard-version/bin/cli.js',
      'npm version patch -m --help',
      'yarn version --patch',
      'npx standard-version',
      'npx release-it',
      'npx release-it --dry-run=false',
      'npx release-it --dry-run false',
      'npx standard-version --dry-run --no-dry-run',
      'yarn release-it',
      'npx lerna version',
      'oco',
      'npx opencommit',
      'aicommits',
      'git absorb',
      'git-absorb --and-rebase',
      'stg refresh',
      'git spr update',
      'sl commit',
      'hg commit -m x',
      'but commit -m x',
      'aider --commit',
    ],
  ],
  ['other tools, changed files', CHANGED, ['aicommits -a', 'stg refresh', 'npx standard-version', 'hg commit -m x', 'aider --commit']],
  ['jj, a new file', NEW, ['jj --config-toml "a=1" commit -m z', 'jj --config-toml "a=1" git push', 'jj gerrit upload', 'jj util exec -- git push', 'jj commit -m --help']],
  [
    'a stream it cannot read',
    CLEAN,
    [
      'cat <<EOF >/dev/null\nx\nEOF\npython3 make.py | git fast-import',
      ': <<< x; python3 make.py | git fast-import',
      'wc -l < ok.txt; python3 make.py | git fast-import',
      'wc -l < ok.txt && python3 make.py | git fast-import',
      'python3 make.py | git fast-import # git fast-export | git fast-import',
      'python3 make.py | git fast-import # < x.fi',
      'python3 make.py | git fast-import; cat < x.fi',
      'echo "git fast-export | git fast-import"; python3 make.py | git fast-import',
      'git fast-export HEAD | git -C /other fast-import; python3 make.py | git fast-import',
      'git fast-export HEAD | python3 make.py | git fast-import',
      'git fast-export HEAD | git fast-import; git fast-import < x.fi; python3 make.py | git fast-import',
      'git fast-import < /dev/stdin',
      'python3 make.py | git fast-import < /dev/stdin',
      'python3 make.py | git fast-import < -',
      'git fast-import <<< "$(python3 make.py)"',
      'git fast-import <<EOF\n$(python3 make.py)\nEOF',
      'git fast-import < <(python3 make.py)',
      'bash -c "python3 make.py | git fast-import"',
      'bash -c "git fast-export HEAD | git fast-import"; python3 make.py | git fast-import',
      '(python3 make.py) | git fast-import',
      '{ python3 make.py; } | git fast-import',
      'python3 make.py | (git fast-import)',
      'python3 make.py | git mktag',
      'python3 make.py | git-fast-import',
      "git fast-export HEAD | git fast-import; python3 make.py | git 'fast-import'",
      '(python3 make.py; git fast-export HEAD) | git fast-import',
      'python3 make.py | tee >(git fast-import) < ok.txt',
      'git fast-import <&3',
    ],
  ],
  [
    'a tag or note file',
    KEYED,
    [
      'git notes --ref x add -F notes.md',
      'git-tag -a v1 -F notes.md',
      '/usr/lib/git-core/git-notes add -F notes.md',
      'git mktag < notes.md',
      'git log -3 | git tag -a v1 -F notes.md',
      'git fast-import < x.fi; git fast-export HEAD | git fast-import',
      'git tag -a v1 -F - < notes.md',
    ],
  ],
  [
    'a tag or note message',
    CLEAN,
    [
      `git notes --ref x add -m "${AWS}"`,
      `git notes --ref commits append -m "${AWS}"`,
      `git notes --ref=commits append -m "${AWS}"`,
      `/usr/lib/git-core/git-tag -a v1 -m ${AWS}`,
      `git tag -a v1 --trailer="k: ${AWS}"`,
      `echo ${AWS} | git tag -a v1 -F -`,
    ],
  ],
  [
    'a tag message from a pipe',
    CLEAN,
    [
      'python3 make.py | git tag -a v1 -F -',
      'git log -3 | python3 make.py | git tag -a v1 -F -',
      'git log -3; python3 make.py | git tag -a v1 -F -',
      'git log -3 | git tag -a v1 -F -; python3 make.py | git tag -a v2 -F -',
      'git log -3 --format="$(cat .env)" | git tag -a v1 -F -',
      'git log -3 | git commit -F -',
    ],
  ],
]
const ALLOWED: readonly (readonly [string, Repo, readonly string[]])[] = [
  [
    'packages, help and dry runs',
    STAGED,
    [
      'npm install -D commitizen',
      'yarn add -D commitizen',
      'pnpm add -D commitizen',
      'npm install cz',
      'uv add commitizen',
      'poetry add --group dev commitizen',
      'poetry add commitizen',
      'uv tool install commitizen',
      'npm view cz',
      'npm install -D standard-version release-it lerna',
      'npm version',
      'npm --version',
      'npm view aicommits version',
      'npm version patch --no-git-tag-version',
      'cz --help',
      'cz -h',
      'cz --version',
      'cz version',
      'cz -n cz_customize check --rev-range HEAD~1..HEAD',
      'cz commit --help',
      'cz commit --dry-run',
      'cz bump --dry-run',
      'cz bump --get-next',
      'python -m commitizen --help',
      'python -m pytest commit',
      'node commit.js',
      'gt create --help',
      'gt split --help',
      'jj commit --help',
      'jj --config-toml "a=1" log',
      'jj git push --dry-run',
      'git fast-import --help',
      'npx release-it --dry-run',
      'npx standard-version --dry-run',
      'npx lerna run build',
      'gitmoji --list',
      'oco config set OCO_MODEL=x',
      'hg status',
      'sl log',
      'stg series',
      'but status',
      'aider --help',
      'git absorb --help',
      'git spr status',
    ],
  ],
  [
    'clean repo',
    CLEAN,
    [
      'cz -n cz_conventional_commits commit',
      'npm version patch',
      'python -m commitizen bump',
      'git fast-import < x.fi',
      'wc -l < ok.txt; git fast-import < x.fi',
      'git fast-import <<EOF\nblob\ndata 2\nhi\nEOF',
      'git fast-export HEAD | git -C /other fast-import',
      'git fast-export --all | sort > x.txt; git fast-export HEAD | git -C /other fast-import --quiet',
      'git notes --ref x add -m reviewed',
      'git notes --ref x list',
      'git tag -a v1 --trailer="k: v" -m x',
      'git-tag -a v1 -F notes.md',
      'git log -3 | git tag -a v1 -F -',
      'git log -3 --format=%s | git tag -a v1 -F -',
      'git tag -a v1 -F <(git log -3)',
      'git log -3 | grep fix',
    ],
  ],
]

for (const [isDenied, groups] of [
  [true, DENIED],
  [false, ALLOWED],
] as const) {
  for (const [name, repo, commands] of groups) {
    for (const tool of ['Bash', 'PowerShell']) {
      test(`${isDenied ? 'denies' : 'allows'} ${tool}: ${name}`, async ($, on) => {
        const wrong: string[] = []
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

        for (const command of commands) {
          // PowerShell has no < redirection and no here-document, and no # inside this list's pipes.
          if (tool === 'PowerShell' && /[<{]|\$\(|^\(/.test(command)) {
            continue
          }

          hasRun = false
          const { deny = '' } = (await $.tool.call({ tool, command } as never)) as { deny?: string }

          if (hasRun === isDenied || deny.includes('guard failed') || deny.includes(AWS)) {
            wrong.push(`${command.replaceAll(AWS, 'KEY')} ${deny.replaceAll(AWS, 'KEY')}`)
          }
        }

        expect(wrong).toEqual([])
      })
    }
  }
}

const PUBLISH = [
  ...['merge_pull_request', 'comment_on_issue', 'discussion_write', 'gist_write', 'wiki_write', 'assign_copilot_to_issue', 'create_repository', 'open_pull_request', 'draft_release'].map(name => `mcp__github__${name}`),
  ...['merge_merge_request', 'accept_merge_request', 'create_epic'].map(name => `mcp__gitlab__${name}`),
  'mcp__azure-devops__wiki_create_or_update_page',
  'mcp__git__git_create_tag',
  'mcp__git__create_tag',
  ...['create_pr', 'create_mr', 'pull_request_create', 'pull_request_write', 'open_pull_request', 'publish_release', 'create_pull_request_with_copilot'].map(name => `mcp__0e1f__${name}`),
]
const READ = [
  'mcp__github__get_release_by_tag',
  'mcp__github__pull_request_read',
  'mcp__github__search_issues',
  'mcp__github__list_pull_requests',
  'mcp__gitlab__get_merge_request',
  'mcp__git__git_log',
  'mcp__todo__create_tag',
  'mcp__crm__create_product',
  'mcp__notes__list_releases',
]

for (const [tools, isDenied] of [
  [PUBLISH, true],
  [READ, false],
] as const) {
  for (const called of tools) {
    test(`${called} ${isDenied ? 'is denied' : 'runs'} with a key in its text`, async ($, on) => {
      let hasRun = false

      on('tool.call', { tool: [called] }, () => {
        hasRun = true

        return { result: {} as never }
      })

      const { deny = '' } = (await $.tool.call({ tool: called, title: 'x', body: `Deploy with ${AWS}` } as never)) as { deny?: string }

      expect(hasRun).toBe(!isDenied)
      expect(deny).not.toContain('guard failed')
      expect(deny.includes(AWS)).toBe(false)
    })
  }
}
