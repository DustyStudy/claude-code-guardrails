import type { EngineInterface, On } from 'claude-code'
import { expect, mock, test } from 'claude-code/testing'

import { piiIn } from './pii'
import { secretsIn } from './secrets'

// Fake values built at run time, so no fixture reads as a real key to a scanner. mix gives varied characters, as a real key has.
const mix = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const AWS = `AKIA${mix(16).toUpperCase()}`
const GITHUB = `ghp_${mix(36)}`
const NPM = `npm_${mix(36)}`
const PEM = ['-----BEGIN RSA ', 'PRIVATE KEY-----'].join('')
const ANTHROPIC = `sk-ant-api03-${mix(40)}`
// UTF-16LE as a UTF-8 read shows it: a NUL after each ASCII character.
const utf16 = (text: string) => [...text].map(one => `${one}\0`).join('')

// Dec 16 review: other vendors' fixed-prefix tokens, built at run time so no scanner reads a fixture as a real key.
const vary = (n: number, from = 'Q7mZ2pL9xR4tB8vK1nW6cY3jH5gF0dS') => Array.from({ length: n }, (_, i) => from[(i * 7) % from.length]).join('')
const HEX = '0123456789abcdef'
const VENDORS: readonly (readonly [string, string])[] = [
  ['Hugging Face token', `${'hf'}_${vary(34, 'QmZpLxRtBvKnWcYjHgFdSaeiouAEIOUrs')}`],
  ['SendGrid key', `${'SG'}.${vary(22)}.${vary(43)}`],
  ['PyPI token', `${'pypi'}-AgEIcHlwaS5vcmc${vary(60)}`],
  ['Docker Hub token', `${'dckr'}_pat_${vary(27)}`],
  ['DigitalOcean token', `${'dop'}_v1_${vary(64, HEX)}`],
  ['Databricks token', `${'dapi'}${vary(32, HEX)}`],
  ['Shopify token', `${'shpat'}_${vary(32, HEX)}`],
  ['Azure client secret', `${vary(3)}8${'Q~'}${vary(34)}`],
  ['HashiCorp Vault token', `${'hvs'}.${vary(95)}`],
  ['Doppler token', `${'dp'}.st.${vary(43)}`],
  ['Grafana token', `${'glsa'}_${vary(32)}_${vary(8, HEX)}`],
  ['Postman key', `${'PMAK'}-${vary(24, HEX)}-${vary(34, HEX)}`],
  ['Linear key', `${'lin'}_api_${vary(40)}`],
  ['Groq key', `${'gsk'}_${vary(52)}`],
]

// A repo's diffs and files, as the fake git below answers for it.
type Repo = {
  staged?: string
  // The index against a pushed MERGE_HEAD, when a merge is in progress.
  stagedAgainstMerge?: string
  unstaged?: string
  untracked?: Record<string, string>
  // Ignored by the user's own excludes file alone.
  hidden?: Record<string, string>
  // The work tree against HEAD, where a path is unmerged.
  againstHead?: string
  // The filters its config sets, as git config --show-scope -z prints them.
  filters?: string
  ignored?: Record<string, string>
  // Files committed before and unchanged: only a listing without the repo's git dir shows them.
  tracked?: Record<string, string>
  merge?: { head: string; isPushed: boolean }
  // What a tree's own diff adds, by the name before ^{tree}.
  trees?: Record<string, string>
  aliases?: Record<string, string>
  // What git diff hides without a flag: a -diff attribute without --text, a subfolder with diff.relative without --no-relative.
  hides?: 'binary' | 'relative'
  // A folder that holds files and is no repo yet: git init in the command makes it one.
  isNew?: boolean
  // An untracked entry that is not a plain file, or whose real size is bigger than its text here.
  stats?: Record<string, { kind?: 'file' | 'dir' | 'other'; isLink?: boolean; size?: number }>
}

const diff = (file: string, ...lines: string[]) =>
  `diff --git a/${file} b/${file}\nindex 1111111..2222222 100644\n--- a/${file}\n+++ b/${file}\n@@ -0,0 +1,${lines.length} @@\n${lines.map(line => `+${line}`).join('\n')}\n`

const normal = (path: string) =>
  path
    .replace(/\\/g, '/')
    .split('/')
    .reduce<string[]>((parts, part) => (part === '..' ? parts.slice(0, -1) : part === '.' ? parts : [...parts, part]), [])
    .join('/')
    .replace(/(.)\/+$/, '$1')
const join = (dir: string, more: string) => (/^([A-Za-z]:)?[\\/]/.test(more) ? normal(more) : normal(`${dir}/${more}`))

type Git = { repos: Record<string, Repo>; calls: string[][]; argvs?: string[][]; envs?: unknown[]; reads?: string[]; cwd?: string; fail?: 'spawn' | 'truncated' | 'odd' }

// git as the guard runs it: -C chain, -c pairs, then the command.
const fakeGit = (git: Git, argv: readonly string[]) => {
  const result = (stdout = '', exitCode = 0, stderr = '') => ({ exitCode, stdout, stderr, isStdoutTruncated: git.fail === 'truncated', isStderrTruncated: false })
  let dir = git.cwd ?? '/repo'
  let i = 1
  let gitDir: string | undefined
  let work: string | undefined

  for (; i < argv.length; i++) {
    const word = argv[i] ?? ''

    if (word === '-C') {
      dir = join(dir, argv[++i] ?? '')
    } else if (word === '--git-dir') {
      gitDir = argv[++i]
    } else if (word === '--work-tree') {
      work = join(dir, argv[++i] ?? '')
    } else if (word === '-c') {
      i++
    } else {
      break
    }
  }

  const [command, ...args] = argv.slice(i)
  const isUnhidden = argv.includes('core.excludesFile=/dev/null')
  git.calls.push([dir, command ?? '', ...args])
  git.argvs?.push([...argv])

  if (git.fail === 'spawn') {
    throw new Error('spawn git ENOENT')
  }

  const found = Object.keys(git.repos)
    .filter(key => dir === key || dir.startsWith(`${key}/`))
    .sort((a, b) => b.length - a.length)[0]
  // A work tree of its own is the top, and the folder git runs in when it starts outside it.
  const top = work ?? found
  dir = work !== undefined && dir !== work && !dir.startsWith(`${work}/`) ? work : dir
  const repo = top === undefined ? undefined : git.repos[top]

  if (command === 'config' && args.includes('--show-scope')) {
    return result(repo?.filters ?? '', repo?.filters === undefined ? 1 : 0)
  }

  if (command === 'config') {
    const name = (args[1] ?? '').replace(/^alias\./, '')
    const value = repo?.aliases?.[name]

    return value === undefined ? result('', 1) : result(`${value}\n`)
  }

  // The files a pathspec names, from the folder git runs in: with none, that folder's own.
  const listed = (files: Record<string, string>) => {
    const at = args.indexOf('--')
    const specs = at < 0 ? ['.'] : args.slice(at + 1)
    // Without a repo (git grep --no-index) :/ is the folder git runs in.
    const under = (spec: string, file: string) => (spec === ':/' && command !== 'grep') || `${top}/${file}/`.startsWith(`${join(dir, spec === ':/' ? '.' : spec)}/`)
    const names = Object.keys(files).filter(file => specs.some(spec => !spec.startsWith(':!') && under(spec, file)) && !specs.some(spec => spec.startsWith(':!') && under(spec.slice(2), file)))

    return names.map(file => (command === 'grep' ? `${top}/${file}`.slice(dir.length + 1) : file)).map(file => `${file}\0`).join('')
  }

  // A path that leads out of the repo, from the folder git runs in, ends the call.
  const specs = args.includes('--') ? args.slice(args.indexOf('--') + 1) : []

  if (top !== undefined && !args.includes('--no-index') && specs.some(spec => !spec.startsWith(':') && !`${join(dir, spec)}/`.startsWith(`${top}/`))) {
    return result('', 128, `fatal: ../x: '../x' is outside repository at '${top}'`)
  }

  if (repo !== undefined && command === 'grep') {
    const names = listed({ ...repo.tracked, ...repo.untracked, ...(isUnhidden ? repo.hidden : {}), ...(args.includes('--exclude-standard') ? {} : repo.ignored) })

    return result(names, names === '' ? 1 : 0)
  }

  if (repo === undefined || top === undefined || repo.isNew) {
    return result('', 128, `fatal: not a git repository (or any of the parent directories): .git`)
  }

  if (git.fail === 'odd') {
    return result('', 128, 'fatal: index file corrupt')
  }

  switch (command) {
    case 'rev-parse':
      // --verify x^{commit}: an object id and a ref under refs/trees/ name a tree here, any other name a commit.
      if (args.includes('--verify')) {
        return /^([0-9a-f]{7,40}|refs\/trees\/.*)\^\{commit\}$/.test(args.at(-1) ?? '') ? result('', 1) : result('1111111\n')
      }

      return result([
        args.includes('--absolute-git-dir') ? `${gitDir ?? `${found}/.git`}\n` : '',
        args.includes('--show-toplevel') ? `${top}\n` : '',
        args.includes('--show-prefix') ? `${dir === top ? '' : `${dir.slice(top.length + 1)}/`}\n` : '',
      ].join(''))
    case 'for-each-ref':
      return result(repo.merge?.isPushed ? 'x\n' : '')
    case 'diff':
      // An untracked symlink, read as git stores it: its target path.
      if (args.includes('--no-index')) {
        const file = Object.keys(repo.untracked ?? {}).find(one => normal(args.at(-1) ?? '').endsWith(`${top}/${one}`)) ?? ''

        return result(diff(file, repo.untracked?.[file] ?? ''), 1)
      }

      if (args.some(arg => arg.endsWith('^{tree}'))) {
        return result(repo.trees?.[args.find(arg => arg.endsWith('^{tree}'))?.slice(0, -7) ?? ''] ?? '')
      }

      if (repo.hides === 'binary' && !args.includes('--text')) {
        return result('diff --git a/conf.cfg b/conf.cfg\nBinary files a/conf.cfg and b/conf.cfg differ\n')
      }

      if (repo.hides === 'relative' && !args.includes('--no-relative') && dir !== top) {
        return result('')
      }

      if (args.includes('--cached')) {
        return result(repo.merge !== undefined && args.includes(repo.merge.head) ? (repo.stagedAgainstMerge ?? '') : (repo.staged ?? ''))
      }

      if (args.includes('HEAD')) {
        return result(repo.againstHead ?? '')
      }

      // Paths limit it, each from the folder git runs in.
      return result(!args.includes('--') || listed(Object.fromEntries([...(repo.unstaged ?? '').matchAll(/^diff --git a\/(\S+)/gm)].map(([, file = '']) => [file, '']))) !== '' ? (repo.unstaged ?? '') : '')
    case 'ls-files':
      return result(listed({ ...repo.untracked, ...(isUnhidden ? repo.hidden : {}), ...(args.includes('--exclude-standard') ? {} : repo.ignored) }))
    default:
      return result('', 129, `unknown command ${command}`)
  }
}

// Runs `command` through `tool` against the fake repos; the session sits in /repo.
const run = async ($: EngineInterface, on: On, tool: string, command: string, git: Git, extra: Record<string, unknown> = {}) => {
  let hasRun = false
  mock.env(on, { USERPROFILE: '/home/me', TEMP: 'C:\\Temp' })
  on('session.cwd', () => ({ value: git.cwd ?? '/repo' }))
  on('process.run', (_, e) => {
    git.envs?.push((e as { env?: unknown }).env ?? (e as { init?: { env?: unknown } }).init?.env)

    return { value: fakeGit(git, e.argv) }
  })
  on('fs.stat', (_, e) => {
    const path = normal(e.path)
    git.reads?.push(path)

    for (const [top, repo] of Object.entries(git.repos)) {
      for (const [file, text] of Object.entries({ ...repo.tracked, ...repo.untracked, ...repo.hidden, ...repo.ignored })) {
        if (path.endsWith(`${top}/${file}`)) {
          return { value: { kind: 'file' as const, size: new TextEncoder().encode(text).length, mtimeMs: 0, isLink: false, ...repo.stats?.[file] } }
        }
      }
    }

    throw new Error('ENOENT')
  })
  on('fs.read', (_, e) => {
    const path = normal(e.path)
    git.reads?.push(path)

    for (const repo of Object.values(git.repos)) {
      // A FIFO or device blocks on read: the guard must never open one.
      if (Object.entries(repo.stats ?? {}).some(([file, stat]) => path.endsWith(file) && (stat.kind === 'other' || stat.isLink))) {
        throw new Error('read a special file')
      }
    }

    for (const [top, repo] of Object.entries(git.repos)) {
      if (repo.merge !== undefined && path.endsWith(`${top}/.git/MERGE_HEAD`)) {
        return { value: `${repo.merge.head}\n` }
      }

      for (const [file, text] of Object.entries({ ...repo.tracked, ...repo.untracked, ...repo.hidden, ...repo.ignored })) {
        if (path.endsWith(`${top}/${file}`)) {
          return { value: text }
        }
      }
    }

    throw new Error('ENOENT')
  })
  on('tool.call', { tool: [tool] }, () => {
    hasRun = true

    return { result: { stdout: '', stderr: '', interrupted: false } }
  })

  const ran = await $.tool.call({ tool, command, ...extra } as never)

  return { deny: (ran as { deny?: string }).deny, hasRun }
}

const clean = { '/repo': { staged: diff('src/app.ts', 'const x = 1') } }
// A body file beside a clean index, and a key in base64 as a git host's API takes a file's content.
const body = (file: string, text: string) => ({ '/repo': { staged: diff('src/app.ts', 'const x = 1'), untracked: { [file]: text } } })
const B64 = btoa(`k = '${AWS}'\n`)
const staged = (secret: string, file = 'src/app.ts') => ({ '/repo': { staged: diff(file, `const key = '${secret}'`) } })

// A new file with a key beside a clean one, and a folder that is no repo yet.
const NEW: Record<string, Repo> = { '/repo': { untracked: { 'a.ts': 'const x = 1', 'keys.ts': `k = '${AWS}'` } } }
const HIST: Record<string, Repo> = { '/repo': { tracked: { 'k.ts': `k = '${AWS}'`, 'a.ts': 'x' } } }
const PADDED = `${'\0'.repeat(40)}id\0${AWS}\0secret\0${'\0'.repeat(40)}`
const FRESH: Record<string, Repo> = { '/repo': { isNew: true, untracked: { 'config.json': `{"token": "${GITHUB}"}`, 'a.ts': 'const x = 1' } } }

// command, repos, and the deny it must give (a pattern) or undefined when it must run.
const CASES: readonly (readonly [string, Record<string, Repo>, RegExp | undefined])[] = [
  // Must deny: a staged secret, in each format family.
  ['git commit -m "add app"', staged(AWS), /src\/app\.ts: an AWS access key id/],
  ['git commit -m "add app"', staged(GITHUB), /a GitHub token/],
  ['git commit -m "add app"', staged(ANTHROPIC), /an Anthropic or OpenAI key/],
  ['git commit -m "add key"', { '/repo': { staged: diff('deploy/id_rsa', PEM, mix(64)) } }, /deploy\/id_rsa: a private key/],
  ['git commit --amend --no-edit', staged(AWS), /an AWS access key id/],
  ['git commit', { '/repo': { staged: diff('config.yml', `aws_secret_access_key: ${mix(40)}`) } }, /an AWS secret access key/],
  // Must allow: the nearest clean commits, and git commands that commit nothing.
  ['git commit -m "add app"', clean, undefined],
  ['git status', staged(AWS), undefined],
  ['git diff --cached', staged(AWS), undefined],
  ['echo git commit -m x', staged(AWS), undefined],
  ['git commit-tree HEAD^{tree} -m x', staged(AWS), undefined],
  ['git log --grep commit', staged(AWS), undefined],
  // Wrappers and the shell's own forms, found by the shared parser.
  ['bash -c "git commit -m x"', staged(AWS), /an AWS access key id/],
  ['sh -c \'cd /repo && git commit -m x\'', staged(AWS), /an AWS access key id/],
  ['/usr/bin/git commit -m x', staged(AWS), /an AWS access key id/],
  ['git.exe commit -m x', staged(AWS), /an AWS access key id/],
  ['g\\it commit -m x', staged(AWS), /an AWS access key id/],
  ['git --no-pager -c user.name=x commit -m x', staged(AWS), /an AWS access key id/],
  ['GIT=git; $GIT commit -m x', staged(AWS), /an AWS access key id/],
  ['git $(echo commit) -m x', staged(AWS), /an AWS access key id/],
  // Claude's usual commit message from a heredoc reads the message, not the tree: clean passes.
  ["git commit -m \"$(cat <<'EOF'\nAdd app\nEOF\n)\"", clean, undefined],
  ["git commit -m \"$(cat <<'EOF'\nAdd app\nEOF\n)\"", staged(AWS), /an AWS access key id/],
  // Other repos: git -C, cd, and several of each; the session's own repo clean.
  ['git -C /other commit -m x', { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['git -C ../other commit -m x', { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd /other && git commit -m x', { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd /a && git commit -m a && cd /b && git commit -m b', { '/a': clean['/repo'], '/b': staged(GITHUB)['/repo'] }, /a GitHub token/],
  ['cd /a && git commit -m a && cd ../b && git commit -m b', { '/a': clean['/repo'], '/b': staged(GITHUB)['/repo'] }, /a GitHub token/],
  ['cd /a && git commit -m a && cd /b && git commit -m b', { '/a': clean['/repo'], '/b': clean['/repo'] }, undefined],
  ['pushd /other; git commit -m x; popd', { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd ~/proj && git commit -m x', { ...clean, '/home/me/proj': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd /no/such/dir && git commit -m x', clean, undefined],
  ['cd "$(mktemp -d)" && git commit -m x', clean, /cd whose folder the shell fills in/],
  // Windows paths and PowerShell's cd.
  ['Set-Location C:\\work\\app; git commit -m x', { ...clean, 'C:/work/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['Set-Location -Path C:\\work\\app; git commit -m x', { ...clean, 'C:/work/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['git -C C:\\work\\app commit -m x', { ...clean, 'C:/work/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['& git.exe -C "C:\\work\\app" commit -m x', { ...clean, 'C:/work/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['Set-Location C:\\work\\app; git status', { ...clean, 'C:/work/app': staged(AWS)['/repo'] }, undefined],
  // -a and paths add the tracked changes; without them an unstaged secret is not committed.
  ['git commit -am x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /a\.ts: an AWS access key id/],
  ['git commit -a -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit --all -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit -qam x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit -m x a.ts', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit -m x -- a.ts', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit -i a.ts -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, undefined],
  ['git commit -m all', { '/repo': { unstaged: diff('a.ts', AWS) } }, undefined],
  ['git commit -F msg.txt', { '/repo': { unstaged: diff('a.ts', AWS) } }, undefined],
  // git add in the same command stages before the commit: its files are read now.
  ['git add . && git commit -m x', { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /new\.ts: an AWS access key id/],
  ['git add -A; git commit -m x', { '/repo': { unstaged: diff('a.ts', GITHUB) } }, /a GitHub token/],
  ['git add new.ts && git commit -m x', { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ['git add other.ts && git commit -m x', { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ['git commit -m x', { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ['git add -u && git commit -m x', { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ['git add . && git commit -m x', { '/repo': { ignored: { '.env': `KEY=${AWS}` } } }, undefined],
  ['git add -f .env && git commit -m x', { '/repo': { ignored: { '.env': `KEY=${AWS}` } } }, /\.env: an AWS access key id/],
  ['git add . && git commit -m x', { '/repo': { untracked: { 'logo.png': `\0PNG${AWS}` } } }, undefined],
  // Aliases: the repo's, the call's own -c, a shell alias, and one set where it cannot be read.
  ['git ci -m x', { '/repo': { ...staged(AWS)['/repo'], aliases: { ci: 'commit' } } }, /an AWS access key id/],
  ['git ci -m x', { '/repo': { unstaged: diff('a.ts', AWS), aliases: { ci: 'commit -a' } } }, /an AWS access key id/],
  ['git ci -m x', { '/repo': { unstaged: diff('a.ts', AWS), aliases: { ci: 'commit' } } }, undefined],
  ['git save', { '/repo': { ...staged(AWS)['/repo'], aliases: { save: 'ci -m wip', ci: 'commit' } } }, /an AWS access key id/],
  ['git yolo', { '/repo': { unstaged: diff('a.ts', AWS), aliases: { yolo: '!git add -A && git commit -am wip' } } }, /an AWS access key id/],
  ['git st', { '/repo': { ...staged(AWS)['/repo'], aliases: { st: 'status' } } }, undefined],
  ['git -c alias.c=commit c -m x', staged(AWS), /an AWS access key id/],
  ['GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=alias.c GIT_CONFIG_VALUE_0=commit git c -m x', staged(AWS), /an AWS access key id/],
  ['git lfs status', staged(AWS), undefined],
  // A merge: its commit is read against HEAD, the other side's lines included, even when a remote already holds that side
  // (Codex review: a pushed feature branch is not a reviewed one).
  ['git commit --no-edit', { '/repo': { staged: diff('a.ts', AWS), merge: { head: 'a'.repeat(40), isPushed: false } } }, /an AWS access key id/],
  ['git merge --continue', { '/repo': { staged: diff('a.ts', AWS), merge: { head: 'a'.repeat(40), isPushed: false } } }, /an AWS access key id/],
  ['git commit --no-edit', { '/repo': { staged: diff('a.ts', AWS), stagedAgainstMerge: diff('b.ts', 'ok'), merge: { head: 'a'.repeat(40), isPushed: true } } }, /a\.ts: an AWS access key id/],
  ['git merge --no-commit origin/feature && git commit --no-edit', { '/repo': { staged: diff('a.ts', AWS), merge: { head: 'a'.repeat(40), isPushed: true } } }, /an AWS access key id/],
  ['git commit --no-edit', { '/repo': { staged: diff('a.ts', 'merged'), merge: { head: 'a'.repeat(40), isPushed: true } } }, undefined],
  // Codex review: -C with its folder glued on, and a token with padding glued to it.
  ['git -C/other commit -m x', { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['git commit -m x', staged(`ghp_${mix(20)}${'A'.repeat(16)}`), /a GitHub token/],
  ['git commit -m x', staged(`${GITHUB}${'A'.repeat(16)}`), /a GitHub token/],
  ['git cherry-pick --continue', staged(AWS), /an AWS access key id/],
  ['git rebase --continue', staged(AWS), /an AWS access key id/],
  ['git rebase main', staged(AWS), undefined],
  // Obviously fake values, AWS's samples, an example env file and lockfile hashes pass; a real token in a lockfile does not.
  ['git commit -m x', staged(`AKIA${'X'.repeat(16)}`), undefined],
  ['git commit -m x', staged(`ghp_${'x'.repeat(36)}`), undefined],
  ['git commit -m x', staged(`sk-ant-api03-${'0'.repeat(40)}`), undefined],
  ['git commit -m x', staged(['AKIAIOSFODNN7', 'EXAMPLE'].join('')), undefined],
  ['git commit -m x', staged(`ghp_${mix(30)}EXAMPLE`), undefined],
  ['git commit -m x', { '/repo': { staged: diff('.env.example', 'OPENAI_API_KEY=sk-your-key-here', 'GITHUB_TOKEN=ghp_your_token_here', `AWS_ACCESS_KEY_ID=${['AKIAIOSFODNN7', 'EXAMPLE'].join('')}`) } }, undefined],
  ['git commit -m x', { '/repo': { staged: diff('.env.example', `GITHUB_TOKEN=${GITHUB}`) } }, /\.env\.example: a GitHub token/],
  ['git commit -m x', { '/repo': { staged: diff('package-lock.json', `"integrity": "sha512-${mix(86, 'Ab3+Cd9/Ef7Gh1Jk5Lm')}=="`, `"resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz"`) } }, undefined],
  ['git commit -m x', { '/repo': { staged: diff('Cargo.lock', `checksum = "${mix(64, '0123456789abcdef')}"`) } }, undefined],
  ['git commit -m x', { '/repo': { staged: diff('yarn.lock', `resolved "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz#${mix(40, '0123456789abcdef')}"`) } }, undefined],
  ['git commit -m x', { '/repo': { staged: diff('package-lock.json', `"resolved": "https://registry.npmjs.org/:_authToken=${NPM}"`) } }, /package-lock\.json: an npm token/],
  // Found in self-review: variables that move git to another repo or index, folders and commands the shell fills in, a shell
  // alias with no commit word, a git add's paths after a cd, and a long option by its prefix.
  ['GIT_DIR=/other/.git GIT_WORK_TREE=/other git commit -m x', clean, /GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE/],
  ['GIT_INDEX_FILE=/tmp/idx git commit -m x', clean, /GIT_INDEX_FILE/],
  ["$env:GIT_DIR = 'C:\\other\\.git'; git commit -m x", clean, /GIT_DIR/],
  ['export GIT_WORK_TREE=/other; git commit -m x', clean, /GIT_DIR/],
  ['git commit -m "read GIT_DIR in setup"', clean, undefined],
  ['GIT_DIR=/other/.git git log', clean, undefined],
  ['git -C $D commit -m x', clean, /folder the shell fills in/],
  ['git -C "$(git rev-parse --show-toplevel)" commit -m x', clean, /folder the shell fills in/],
  ['git --git-dir=$G commit -m x', clean, /folder the shell fills in/],
  ['git -C $D status', clean, undefined],
  ['git -C "$(git rev-parse --show-toplevel)" log -1', clean, undefined],
  ['cd $D && git commit -m x', clean, /cd whose folder the shell fills in/],
  ['Set-Location $d; git commit -m x', clean, /cd whose folder the shell fills in/],
  ['cd /re* && git commit -m x', clean, /cd whose folder the shell fills in/],
  ['cd $D && git status', clean, undefined],
  ['C=commit; git $C -m x', staged(AWS), /an AWS access key id/],
  ['C=commit; git $C -m x', clean, undefined],
  ['git yo', { '/repo': { unstaged: diff('a.ts', AWS), aliases: { yo: '!f() { git ci -am wip; }; f' } } }, /an AWS access key id/],
  ['cd pkg && git add app.ts && git commit -m x', { '/repo': { untracked: { 'pkg/app.ts': `k = '${AWS}'` } } }, /pkg\/app\.ts: an AWS access key id/],
  ['git commit --pathspec-from-file=list.txt -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  ['git commit --pathspec-f list.txt -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /an AWS access key id/],
  // PR review: a -diff or binary attribute, diff.relative in a subfolder, an alias only a cd reaches, an add in its own -C
  // folder, and untracked files that are huge or not plain files.
  ['git commit -m x', { '/repo': { ...staged(AWS)['/repo'], hides: 'binary' } }, /src\/app\.ts: an AWS access key id/],
  ['git -C sub commit -m x', { '/repo': { ...staged(AWS)['/repo'], hides: 'relative' } }, /src\/app\.ts: an AWS access key id/],
  ['cd /other && git ci -am x', { '/repo': {}, '/other': { unstaged: diff('a.ts', AWS), aliases: { ci: 'commit' } } }, /a\.ts: an AWS access key id/],
  ['cd /other && git st', { '/repo': {}, '/other': { unstaged: diff('a.ts', AWS), aliases: { st: 'status' } } }, undefined],
  ['git -C sub add key.txt && git commit -m x', { '/repo': { untracked: { 'sub/key.txt': `k = '${AWS}'` } } }, /sub\/key\.txt: an AWS access key id/],
  ['git add big.log && git commit -m x', { '/repo': { untracked: { 'big.log': 'x' }, stats: { 'big.log': { size: 5_000_000 } } } }, /over 4 MB/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { pipe: '', 'a.ts': 'const x = 1' }, stats: { pipe: { kind: 'other' } } } }, undefined],
  // A symlink is staged as its target path, which is read; what it leads to is not.
  ['git add -A && git commit -m x', { '/repo': { untracked: { link: `../keys/${AWS}` }, stats: { link: { isLink: true } } } }, /link: an AWS access key id/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { link: '../shared/config.json' }, stats: { link: { isLink: true } } } }, undefined],
  // A secret already committed is not on an added line.
  ['git commit -m x', { '/repo': { staged: `diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-const k = '${AWS}'\n+const k = process.env.K\n` } }, undefined],
  // Dec 16 review: the message is committed and pushed too, from -m or from the file -F names.
  [`git commit -m "rotate ${GITHUB}"`, clean, /commit message/],
  [`git commit -m "$(cat <<'EOF'\nfix: use ${AWS}\nEOF\n)"`, clean, /commit message/],
  ['git commit -F msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit -F msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  // Pass 5: a message file whose path the shell fills in.
  ['git commit -F "$TMPDIR/msg.txt"', clean, /path the shell fills in/],
  ['git commit -F $env:TEMP\\msg.txt', clean, /path the shell fills in/],
  ['git commit -m "$(cat $HOME/msg.txt)"', clean, /path the shell fills in/],
  ['git commit -m "fix: use $HOME in paths"', clean, undefined],
  // A UTF-16 file (Windows PowerShell 5.1's > and Out-File) holds a NUL beside each character.
  ['git add . && git commit -m x', { '/repo': { untracked: { 'conf.txt': utf16(`KEY=${AWS}\r\n`) } } }, /conf\.txt: an AWS access key id/],
  ['git commit -m x', { '/repo': { staged: diff('conf.txt', utf16(`KEY=${GITHUB}`)) } }, /conf\.txt: a GitHub token/],
  // Plumbing that commits the index: commit-tree of the tree write-tree makes from it.
  ['git commit-tree $(git write-tree) -p HEAD -m x', staged(AWS), /an AWS access key id/],
  ['git write-tree && git commit-tree 4b825dc -p HEAD -m x', staged(AWS), /an AWS access key id/],
  // git am commits each patch it is handed: the patch is read.
  ['git am 0001-add.patch', { '/repo': { untracked: { '0001-add.patch': `Subject: add\n\n${diff('a.ts', `k = '${AWS}'`)}` } } }, /0001-add\.patch: an AWS access key id/],
  ['git am 0001-add.patch', { '/repo': { untracked: { '0001-add.patch': `Subject: add\n\n${diff('a.ts', 'k = 1')}` } } }, undefined],
  ['git am --abort', staged(AWS), undefined],
  // Bypass review: -F in a cluster or by prefix, -F - from a redirect or a pipe, $(cat msg), commit-tree in its own call.
  ['git commit -aF msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit -sFmsg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit --fil msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit --fil=msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit -F - < msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['cat msg.txt | git commit -F -', clean, /pipe/],
  ['git commit -m "$(cat msg.txt)"', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  ['git commit -mFix', clean, undefined],
  ['git commit-tree 4b825dc -p HEAD -m x', staged(AWS), /an AWS access key id/],
  // Codex review: git am reading stdin, from a redirect or a pipe, and a Hugging Face token with digits.
  ['git am < 0001-add.patch', { '/repo': { untracked: { '0001-add.patch': `Subject: add\n\n${diff('a.ts', `k = '${AWS}'`)}` } } }, /0001-add\.patch: an AWS access key id/],
  ['cat 0001-add.patch | git am', clean, /pipe or stdin/],
  ['git commit -m x', staged(`${'hf'}_${vary(30)}0123`), /a Hugging Face token/],
  ...VENDORS.map(([name, value]) => ['git commit -m x', staged(value), new RegExp(`src/app\\.ts: an? ${name}`)] as const),
  // Pass 3: GitHub's API commits without git (contents, git data, GraphQL), its content in base64 or a body file.
  [`gh api -X PUT repos/o/r/contents/app.ts -f message=x -f content=${btoa(`k = '${AWS}'`)}`, clean, /API call to a git host would commit a secret \(an AWS access key id/],
  [`gh api --method PUT repos/o/r/contents/app.ts -f message=x -f content=${btoa(`token = '${GITHUB}'\n`)}`, clean, /a GitHub token/],
  ['gh api -X PUT repos/o/r/contents/app.ts -f message=x -F content=@app.b64', { '/repo': { untracked: { 'app.b64': btoa(`k = '${AWS}'`) } } }, /an AWS access key id/],
  ['gh api repos/o/r/git/blobs --input body.json', { '/repo': { untracked: { 'body.json': JSON.stringify({ content: `k = '${NPM}'`, encoding: 'utf-8' }) } } }, /an npm token/],
  [`curl -X PUT -H "Authorization: Bearer x" https://api.github.com/repos/o/r/contents/a.ts -d '{"message":"x","content":"${btoa(PEM)}"}'`, clean, /a private key/],
  [`gh api graphql -f query='mutation { createCommitOnBranch(input: {fileChanges: {additions: [{path: "a", contents: "${btoa(`k=${AWS}`)}"}]}}) { commit { oid } } }'`, clean, /an AWS access key id/],
  ['Invoke-RestMethod -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json', { '/repo': { untracked: { 'body.json': `{"content":"${btoa(`k = '${AWS}'`)}"}` } } }, /an AWS access key id/],
  ['gh api -X PUT repos/o/r/contents/a.ts -f message=x -f content="$(base64 -w0 a.ts)"', clean, /cannot read/],
  ['base64 -w0 a.ts | gh api -X PUT repos/o/r/contents/a.ts --input -', clean, /cannot read/],
  ['gh api -X PUT repos/o/r/contents/a.ts -f message=x -f content=$B64', clean, /cannot read/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input missing.json', clean, /could not read missing\.json/],
  // Must run: a clean API commit, and reads.
  [`gh api -X PUT repos/o/r/contents/README.md -f message=docs -f content=${btoa('# Hello world, this is a readme\n')}`, clean, undefined],
  ['gh api repos/o/r/contents/README.md', clean, undefined],
  ['gh api repos/o/r/contents/README.md --jq .content | base64 -d', clean, undefined],
  ['curl -s https://api.github.com/repos/o/r/contents/README.md', clean, undefined],
  // Pass 3 bypass review: the mutation in a file, quoting, other body spellings, PowerShell forms, escapes, wrapping, a cd,
  // stdin by path, other hosts.
  ['gh api graphql -F query=@commit.graphql', body('commit.graphql', `mutation { createCommitOnBranch(input: {fileChanges: {additions: [{path: "a", contents: "${B64}"}]}}) { commit { oid } } }`), /an AWS access key id/],
  ['gh api graphql --input mutation.json', body('mutation.json', JSON.stringify({ query: 'mutation($c: String!) { x }', variables: { c: B64 } })), /an AWS access key id/],
  ['curl -X PUT https://api.github.com/repos/o/r/con""tents/a.ts -d @body.json', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['P=con; gh api -X PUT repos/o/r/${P}tents/a.ts --input body.json', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input=body.json', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['curl -X PUT https://api.github.com/repos/o/r/contents/a.ts --json @body.json', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['wget --method=PUT --body-file=body.json https://api.github.com/repos/o/r/contents/a.ts', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['Invoke-RestMethod -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile:body.json', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['curl -X PUT https://api.github.com/repos/o/r/contents/a.ts -K req.cfg', clean, /cannot read/],
  ['Invoke-RestMethod -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -Body (Get-Content body.json -Raw)', clean, /cannot read/],
  ['Get-Content body.json -Raw | Invoke-RestMethod -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts', clean, /cannot read/],
  ['$j = Get-Content b.json -Raw; irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -Body:$j', clean, /cannot read/],
  ["$p = @{Method = 'Put'; Uri = 'https://api.github.com/repos/o/r/contents/a.ts'; InFile = 'b.json'}; irm @p", clean, /cannot read/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input body.json', body('body.json', `{"content":"\\u00${B64.charCodeAt(0).toString(16)}${B64.slice(1)}"}`), /an AWS access key id/],
  ['gh api repos/o/r/git/blobs --input body.json', body('body.json', `{"encoding":"utf-8","content":"k = '\\u0041${AWS.slice(1)}'"}`), /an AWS access key id/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input body.json', body('body.json', `{"content":"${B64.match(/.{1,8}/g)?.join('\\n')}"}`), /an AWS access key id/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input body.json', body('body.json', `{"content":"${B64.replace(/\+/g, '-').replace(/\//g, '_')}"}`), /an AWS access key id/],
  ['cd sub && gh api -X PUT repos/o/r/contents/a.ts --input body.json', body('body.json', '{}'), /cannot read/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input /dev/stdin < body.json', clean, /cannot read/],
  ['curl -X PUT https://api.github.com/repos/o/r/contents/a.ts --data-binary @/dev/fd/0', clean, /cannot read/],
  [`hub api -X PUT repos/o/r/contents/a.ts -f content=${B64}`, clean, /an AWS access key id/],
  [`glab api -X POST projects/1/repository/files/a.ts -f content=${B64}`, clean, /an AWS access key id/],
  // Codex review: a curl short-option cluster, a gh field glued to -F, Bitbucket's src upload.
  ['curl -sd @body.json -X PUT https://api.github.com/repos/o/r/contents/a.ts', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['curl -sd@body.json -XPUT https://api.github.com/repos/o/r/contents/a.ts', body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ['gh api -X PUT repos/o/r/contents/a.ts -Fcontent=@key.b64', body('key.b64', B64), /an AWS access key id/],
  [`curl -X POST https://api.bitbucket.org/2.0/repositories/o/r/src -F "a.ts=k = '${AWS}'"`, clean, /an AWS access key id/],
  ['curl -X POST https://api.bitbucket.org/2.0/repositories/o/r/src -F a.ts=@a.ts', body('a.ts', `k = '${AWS}'`), /an AWS access key id/],
  // Codex review, must run: another site's /graphql, and an explicit GET read with fields.
  [`curl -d 'token=${GITHUB}' https://example.com/graphql`, clean, undefined],
  [`gh api -X GET repos/o/r/contents/a -f ref=${GITHUB}`, clean, undefined],
  // Must run: reads with a template or a token from gh, a GraphQL query with variables, a clean body after $(gh auth token).
  ["gh api repos/o/r/contents/docs -t '{{range .}}{{.name}}{{end}}'", clean, undefined],
  ['curl -D - -H "Authorization: Bearer $(gh auth token)" https://api.github.com/repos/o/r/contents/README.md', clean, undefined],
  ['curl -X PUT -H "Authorization: Bearer $(gh auth token)" https://api.github.com/repos/o/r/contents/a.ts -d @body.json', body('body.json', `{"content":"${btoa('hello world, a readme line')}"}`), undefined],
  ["gh api graphql -f query='query($o: String!) { repository(owner: $o, name: \"r\") { id } }' -f o=me", clean, undefined],
  // Bypass review, Dec 19: an option by its prefix (--cont, --forc), a global option with a value of its own, an alias from an
  // included config, hub, git's dashed programs, and a tree's own id with ^{tree}.
  ["git rebase --cont", staged(AWS), /an AWS access key id/],
  ["git merge --con", staged(AWS), /an AWS access key id/],
  ["git cherry-pick --continu", staged(AWS), /an AWS access key id/],
  ["git rebase --committer-date-is-author-date main", staged(AWS), undefined],
  ["git merge --no-commit feature", staged(AWS), undefined],
  ["git --attr-source HEAD commit -m x", staged(AWS), /an AWS access key id/],
  ["git --attr-source HEAD status", staged(AWS), undefined],
  ["git -c include.path=/tmp/a.cfg ci -m x", staged(AWS), /an AWS access key id/],
  ["git -c include.path=/tmp/a.cfg status", staged(AWS), undefined],
  ["hub commit -m x", staged(AWS), /an AWS access key id/],
  ["hub pr list", staged(AWS), undefined],
  ["/usr/lib/git-core/git-commit -m x", staged(AWS), /an AWS access key id/],
  ["/usr/lib/git-core/git-rebase --continue", staged(AWS), /an AWS access key id/],
  ["/usr/lib/git-core/git-status", staged(AWS), undefined],
  ["git commit-tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904^{tree} -p HEAD -m x", staged(AWS), /an AWS access key id/],
  ["git commit-tree main^{tree} -p HEAD -m x", staged(AWS), undefined],
  ["git submodule foreach 'git commit -am x'", clean, /submodule foreach/],
  ["git submodule foreach --recursive git commit -am x", clean, /submodule foreach/],
  ["git submodule foreach 'git status'", staged(AWS), undefined],
  ["git submodule update --init", staged(AWS), undefined],
  // Staging by another name: git stage, update-index --add (ignored files too), add --forc.
  ["git stage new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["git stage other.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ["git update-index --add new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["git update-index --add .env && git commit -m x", { '/repo': { ignored: { '.env': `KEY=${AWS}` } } }, /an AWS access key id/],
  ["git update-index --refresh && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ["git add --forc .env && git commit -m x", { '/repo': { ignored: { '.env': `KEY=${AWS}` } } }, /an AWS access key id/],
  ["git add --verbose . && git commit -m x", { '/repo': { ignored: { '.env': `KEY=${AWS}` } } }, undefined],
  // The folder: a bare cd goes home, cd - and ~user are the shell's to know, env -C and sudo -D move as a cd does.
  ["cd && git commit -m x", { ...clean, '/home/me': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["cd && git commit -m x", clean, undefined],
  ["cd - && git commit -m x", clean, /cd whose folder the shell fills in/],
  ["cd ~root && git commit -m x", clean, /cd whose folder the shell fills in/],
  ["cd - && git status", staged(AWS), undefined],
  ["env -C /other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env --chdir=/other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["sudo -D /other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -C /other git status", { ...clean, '/other': staged(AWS)['/repo'] }, undefined],
  ["env LANG=C git commit -C HEAD", clean, undefined],
  // The message: stdin by its path, a quoted redirect, $(< x), backticks, PowerShell's (Get-Content x).
  ["git commit -F /dev/stdin < msg.txt", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /msg\.txt: an npm token/],
  ["cat msg.txt | git commit -F /dev/stdin", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /reads its message from a pipe/],
  ["git commit -F - < \"msg.txt\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -F - < 'msg.txt'", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git am < \"msg.txt\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(< msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"`cat msg.txt`\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(cat -- msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m (Get-Content msg.txt -Raw)", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(< $HOME/msg.txt)\"", clean, /path the shell fills in/],
  ["git commit -F - < \"msg.txt\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  ["git commit -m \"$(< msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  ["git commit -m \"`cat msg.txt`\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  ["git commit -m (Get-Content msg.txt -Raw)", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  // A git host's API: curl's name@file, httpie's method word, @file and stdin, PowerShell's parameters by their prefix.
  ["curl -X POST https://gitlab.com/api/v4/projects/1/repository/files/a.ts --data-urlencode content@body.txt -d branch=main", body('body.txt', `k = '${AWS}'`), /an AWS access key id/],
  ["curl -X POST https://gitlab.com/api/v4/projects/1/repository/files/a.ts --data-urlencode content@body.txt -d branch=main", body('body.txt', 'hello world, a readme line'), undefined],
  ["http PUT https://api.github.com/repos/o/r/contents/a.ts @body.json", body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ["http PUT https://api.github.com/repos/o/r/contents/a.ts < body.json", body('body.json', `{"content":"${B64}"}`), /cannot read/],
  ["http https://api.github.com/repos/o/r/git/blobs < body.json", body('body.json', `{"content":"${B64}"}`), /cannot read/],
  ["cat body.json | xh https://api.github.com/repos/o/r/git/blobs", body('body.json', `{"content":"${B64}"}`), /cannot read/],
  ["http PUT https://api.github.com/repos/o/r/contents/a.ts", clean, /cannot read/],
  ["http PUT https://api.github.com/repos/o/r/contents/a.ts message=docs content=aGVsbG8gd29ybGQsIGEgcmVhZG1lIGxpbmU=", clean, undefined],
  ["http https://api.github.com/repos/o/r/contents/README.md", clean, undefined],
  ["http GET https://api.github.com/repos/o/r/contents/README.md | jq .content", clean, undefined],
  ["irm -Uri https://api.github.com/repos/o/r/contents/a.ts -Me Put -InF body.json", body('body.json', `{"content":"${B64}"}`), /an AWS access key id/],
  ["irm -Uri https://api.github.com/repos/o/r/contents/a.ts -Me Put -B $json", clean, /cannot read/],
  ["irm -Uri https://api.github.com/repos/o/r/contents/README.md -Me Get", clean, undefined],
  // Review of the above: the same holes by another spelling.
  // git's dashed staging programs, update-index --ad, an alias from another home's config.
  ["/usr/lib/git-core/git-add new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["git-stage new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["/usr/lib/git-core/git-update-index --add new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["git update-index --ad new.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, /an AWS access key id/],
  ["git-add other.ts && git commit -m x", { '/repo': { untracked: { 'new.ts': `k = '${AWS}'` } } }, undefined],
  ["HOME=/tmp/h git ci -m x", staged(AWS), /an AWS access key id/],
  ["XDG_CONFIG_HOME=/tmp/h git ci -m x", staged(AWS), /an AWS access key id/],
  ["HOME=/tmp/h git status", staged(AWS), undefined],
  ["HOME=/tmp/h npm ci && git commit -m x", clean, undefined],
  // env and sudo: the folder glued on or in a cluster, and a program that is not git (a dashed git-commit, bash -c).
  ["env -C/other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -iC /other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["sudo -D/other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -C /other /usr/lib/git-core/git-commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -C /other bash -c \"git commit -m x\"", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -C /other -S \"git commit -m x\"", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["env -C $D git commit -m x", clean, /cd whose folder the shell fills in/],
  ["env -S \"FOO=1\" -C /other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["sudo --preserve-env PATH -D /other git commit -m x", { ...clean, '/other': staged(AWS)['/repo'] }, /an AWS access key id/],
  ["sudo -u me git commit -C HEAD", clean, undefined],
  ["sudo -E git commit -C HEAD --amend", clean, undefined],
  ["env CC=clang make -C build && git commit -m x", clean, undefined],
  ["env X=1 cmake -DCMAKE_BUILD_TYPE=$T . && git commit -m x", clean, undefined],
  ["pushd src && npm test && popd && git commit -m x", clean, undefined],
  // The message: a reader by its path, cat < x, head and tail, a pipe after it, PowerShell's variable; never a device.
  ["git commit -m \"$(cat < msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(/bin/cat msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(head -n 5 msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(tail -n +1 msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(cat msg.txt | tr a b)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m ((Get-Content msg.txt -Raw))", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["$m = Get-Content msg.txt -Raw; git commit -m $m", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `fix\n\ntoken ${NPM}` } } }, /an npm token/],
  ["git commit -m \"$(head -c 8 /dev/urandom | xxd -p)\"", clean, /a device/],
  ["git commit -m \"$(head -n 5 msg.txt)\"", { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': 'fix: tidy' } } }, undefined],
  ["git commit -m \"$(git log -1 --format=%s | head -1)\"", clean, undefined],
  ["git commit -m x && tail -n 5 build.log", clean, undefined],
  ["git commit -m \"$(cat <<'EOF'\nfix: use `cat file` and `tail -n 5 log` here; kind = type ? a : b\n\nwhy? [skip ci] costs $5\nEOF\n)\"", clean, undefined],
  ["git commit -m \"$(cat <<'EOF'\nfix: run `cat $HOME/.npmrc` to check\nEOF\n)\"", clean, undefined],
  ["git commit -m \"$(cat <<'EOF'\nfix: $(cat $HOME/.npmrc)\nEOF\n)\"", clean, /path the shell fills in/],
  // commit-tree: a ref set to a tree is no commit's tree; a commit's stays allowed in each folder.
  ["git commit-tree refs/trees/x^{tree} -p HEAD -m x", staged(AWS), /an AWS access key id/],
  ["git commit-tree 4b825dc^{tree} -p HEAD -m x", staged(AWS), /an AWS access key id/],
  ["cd /other && git commit-tree HEAD^{tree} -p HEAD -m x", { ...clean, '/other': staged(AWS)['/repo'] }, undefined],
  // submodule foreach: an alias, a dashed program, a command the shell fills in.
  ["git submodule foreach \"git ci -m x\"", { '/repo': { ...clean['/repo'], aliases: { ci: 'commit' } } }, /submodule foreach/],
  ["git submodule foreach /usr/lib/git-core/git-rebase --continue", clean, /submodule foreach/],
  ["git submodule foreach \"$CMD\"", clean, /submodule foreach/],
  ["git submodule foreach git merge origin/main", staged(AWS), undefined],
  ["git submodule foreach \"git lfs pull\"", staged(AWS), undefined],
  // Dec 22 scan: a UTF-16 file in base64, in a body file, a field and JSON.
  ['gh api -X PUT repos/o/r/contents/conf.txt --input body.json', body('body.json', `{"message":"x","content":"${btoa(`\xff\xfe${utf16(`KEY=${AWS}\r\n`)}`)}"}`), /an AWS access key id/],
  [`gh api -X PUT repos/o/r/contents/conf.txt -f message=x -f content=${btoa(utf16(`KEY=${GITHUB}`))}`, clean, /a GitHub token/],
  ['gh api -X PUT repos/o/r/contents/conf.txt --input body.json', body('body.json', `{"message":"x","content":"${btoa(utf16('hello world, a readme line\r\n'))}"}`), undefined],
  // A path the shell or find fills in stands for every file.
  ['for f in a.ts keys.ts; do git add "$f"; done; git commit -m x', NEW, /keys\.ts: an AWS access key id/],
  ["find . -name '*.ts' -exec git add {} + && git commit -m x", NEW, /keys\.ts: an AWS access key id/],
  ['git add ~/proj/keys.ts && git commit -m x', NEW, /keys\.ts: an AWS access key id/],
  ['git add "$FILE" && git commit -m x', { '/repo': { unstaged: diff('a.ts', AWS) } }, /a\.ts: an AWS access key id/],
  ['git commit -m x "$FILE"', { '/repo': { unstaged: diff('a.ts', AWS) } }, /a\.ts: an AWS access key id/],
  ['git commit -m x -- ~/repo/a.ts', { '/repo': { unstaged: diff('a.ts', AWS) } }, /a\.ts: an AWS access key id/],
  ['for f in a.ts b.ts; do git add "$f"; done; git commit -m x', { '/repo': { untracked: { 'a.ts': 'x', 'b.ts': 'y' } } }, undefined],
  ["git add 'app/routes/$id.tsx' && git commit -m x", { '/repo': { untracked: { 'app/routes/$id.tsx': 'x' } } }, undefined],
  ['git add src && git commit -m "fix $HOME, 100% of {} and ~"', NEW, undefined],
  // A shell alias that adds before it commits, one that names another, and an alias that opens with git's own options.
  ['git ac "save progress"', { '/repo': { ...NEW['/repo'], aliases: { ac: '!git add -A && git commit -m' } } }, /keys\.ts: an AWS access key id/],
  ['git ac x', { '/repo': { ...NEW['/repo'], aliases: { ac: '!f() { git add . && git commit -m "$1"; }; f' } } }, /keys\.ts: an AWS access key id/],
  ['git ac x', { '/repo': { ...NEW['/repo'], aliases: { ac: '!git aa && git ci -m', aa: 'add -A', ci: 'commit' } } }, /keys\.ts: an AWS access key id/],
  ['git ac x', { '/repo': { ...NEW['/repo'], aliases: { ac: "!sh -c 'git add -A; git commit -m x'" } } }, /keys\.ts: an AWS access key id/],
  ['git -C /other ac x', { ...clean, '/other': { ...NEW['/repo'], aliases: { ac: '!git add -A && git commit -m' } } }, /keys\.ts: an AWS access key id/],
  ['git ci -m x', { '/repo': { ...staged(AWS)['/repo'], aliases: { ci: '-c user.name=x commit' } } }, /an AWS access key id/],
  ['git -C ~/proj ci -m x', { ...clean, '/home/me/proj': { ...staged(AWS)['/repo'], aliases: { ci: 'commit' } } }, /an AWS access key id/],
  ['git loop', { '/repo': { ...clean['/repo'], aliases: { loop: `!${'git a; git b; '.repeat(8)}`, a: `!${'git b; git c; '.repeat(8)}`, b: `!${'git a; git c; '.repeat(8)}`, c: `!${'git a; git b; '.repeat(8)}` } } }, /name too many others/],
  ['git ac "save progress"', { '/repo': { untracked: { 'a.ts': 'x' }, aliases: { ac: '!git add -A && git commit -m' } } }, undefined],
  ['git dot x', { ...clean, '/repo': { ...clean['/repo'], aliases: { dot: '!git -C ~/dots add -A && git -C ~/dots commit -m' } }, '/home/me/dots': NEW['/repo'] }, /keys\.ts: an AWS access key id/],
  ['git cm "save progress"', { '/repo': { ...NEW['/repo'], aliases: { cm: '!git commit -m' } } }, undefined],
  ['git cap x', { '/repo': { ...clean['/repo'], aliases: { cap: '!f() { git add -A && git commit -m "$1" && git push origin HEAD; }; f' } } }, undefined],
  ['git st', { '/repo': { ...staged(AWS)['/repo'], aliases: { st: '-p status --short' } } }, undefined],
  // One cd after another: each from the folder the last one left, in either shell's spelling.
  ['cd /work && cd app && git commit -m x', { ...clean, '/work/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd /work; cd app; cd ../lib; git commit -m x', { ...clean, '/work/lib': staged(AWS)['/repo'] }, /an AWS access key id/],
  ['cd /work && cd app && git commit -m x', { ...clean, '/work/lib': staged(AWS)['/repo'] }, undefined],
  // Another folder of the same repo is read too: what is added there is not under the session's folder.
  ['git add keys.ts && git -C sub add . && git commit -m x', { '/repo': { untracked: { 'sub/k.ts': AWS } } }, /sub\/k\.ts: an AWS access key id/],
  ['git commit -m a a.ts && git -C sub commit -m b key.ts', { '/repo': { unstaged: diff('sub/key.ts', AWS) } }, /sub\/key\.ts: an AWS access key id/],
  ['git commit -m a a.ts && git -C sub commit -m b b.ts', { '/repo': { unstaged: diff('sub/key.ts', AWS) } }, undefined],
  // A folder git init makes a repo in the same command: what the add stages is read from disk, .gitignore respected.
  ['git init && git add -A && git commit -m "Initial commit"', FRESH, /config\.json: a GitHub token/],
  ['git init -b main . && git add . && git commit -m "Initial commit"', FRESH, /config\.json: a GitHub token/],
  ['git init; git add config.json; git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['git init --initial-branch main && git add . && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['cd /new && git init && git add -A && git commit -m x', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['git init /new && cd /new && git add . && git commit -m x', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['git -C /new init && git -C /new add -A && git -C /new commit -m x', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['bash -c "cd /new && git init && git add -A && git commit -m x"', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['(cd /new && git init && git add -A && git commit -m x)', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['git init && git add -f . && git commit -m x', { '/repo': { isNew: true, ignored: { '.env': `KEY=${AWS}` } } }, /\.env: an AWS access key id/],
  ['git init && git add -A && git commit -m "Initial commit"', { '/repo': { isNew: true, untracked: { 'a.ts': 'x' }, ignored: { '.env': `KEY=${AWS}` } } }, undefined],
  ['echo "# app" > README.md && git init && git add README.md && git commit -m "first commit" && git branch -M main', FRESH, undefined],
  ['git init && git commit --allow-empty -m init', FRESH, undefined],
  ['npm init -y && git init && git add . && git commit -m x', { '/repo': { isNew: true, untracked: { 'package.json': '{}' } } }, undefined],
  // The folder a cd leaves before git init is not the new repo.
  ['cd /work && mkdir app && cd app && git init && git add . && git commit -m x', { ...clean, '/work': FRESH['/repo'] }, undefined],
  ['git init && git status', FRESH, undefined],
  // Dec 22 review: a zero-padded binary's fields are parted by NULs, which are not taken out as a UTF-16 file's are.
  ['gh api -X PUT repos/o/r/contents/conf.txt --input body.json', body('body.json', `{"message":"x","content":"${btoa(PADDED)}"}`), /an AWS access key id/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'db.bin': PADDED } } }, /db\.bin: an AWS access key id/],
  // UTF-16 lines appended to a plain text file (Windows PowerShell's >>), in either byte order and with no line end.
  ...[40, 800].flatMap(lines => [
    ['git add -A && git commit -m x', { '/repo': { untracked: { 'n.txt': 'header line\r\n'.repeat(lines) + utf16(`KEY=${GITHUB}\r\n`) } } }, /n\.txt: a GitHub token/] as const,
    ['git add -A && git commit -m x', { '/repo': { untracked: { 'n.txt': 'header line\r\n'.repeat(lines) + [...`KEY=${GITHUB}`].map(one => `\0${one}`).join('') } } }, /n\.txt: a GitHub token/] as const,
    ['git add -A && git commit -m x', { '/repo': { untracked: { 'n.txt': 'header line\r\n'.repeat(lines) + utf16('one more line, no secret in it\r\n') } } }, undefined] as const,
  ]),
  // git init runs back in the first folder after a subshell, a popd, a nested shell or env -C.
  ['(cd web && npm ci) && git init && git add -A && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['pushd web && npm ci && popd && git init && git add -A && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['Push-Location web; npm ci; Pop-Location; git init; git add -A; git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['bash -c "cd web && npm ci" && git init && git add -A && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['env -C web npm ci && git init && git add -A && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['(cd web && npm ci) && git init && git add -A && git commit -m x', { '/repo': { isNew: true, untracked: { 'a.ts': 'x' } } }, undefined],
  // Only what the first commit adds is read, and the deny says how to leave files out.
  ['cd /new && git init && git add a.ts && git commit -m "first commit"', { ...clean, '/new': FRESH['/repo'] }, undefined],
  ['cd /new && git init && git add config.json && git commit -m "first commit"', { ...clean, '/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['git init && cd web && git add ../config.json && git commit -m x', FRESH, /config\.json: a GitHub token/],
  ['echo config.json > .gitignore && git init && git add -A && git commit -m x', FRESH, /config\.json: a GitHub token[\s\S]*write \.gitignore in a command of its own first/],
  // A repo made anew commits every file it held before.
  ['rm -rf .git && git init && git add -A && git commit -m x', HIST, /k\.ts: an AWS access key id/],
  ['cd /repo && rm -rf ./.git && git init && git add . && git commit -m x', HIST, /k\.ts: an AWS access key id/],
  ['Remove-Item -Recurse -Force .git; git init; git add -A; git commit -m x', HIST, /k\.ts: an AWS access key id/],
  ['rm -rf .git && git init && git add -A && git commit -m x', { '/repo': { tracked: { 'a.ts': 'x' } } }, undefined],
  ['[ -d .git ] || git init; git add -A && git commit -m x', HIST, undefined],
  ['rm -f .git/index.lock && git init && git add -A && git commit -m x', HIST, undefined],
  // An add in one folder and a commit in another of the same repo.
  ['git add . && git -C sub commit -m x', NEW, /keys\.ts: an AWS access key id/],
  ['git add keys.ts && git -C sub commit -m x', NEW, /keys\.ts: an AWS access key id/],
  ['git add a.ts && git -C sub commit -m x', NEW, undefined],
  ['git -C /other add . && git commit -m x', { ...clean, '/other': staged(AWS)['/repo'] }, undefined],
  // A path one add leaves out and the next one takes.
  ["git add ':!keys.ts' && git add keys.ts && git commit -m x", NEW, /keys\.ts: an AWS access key id/],
]

const short = (text: string) => (text.length > 120 ? `${text.slice(0, 100)}… (${text.length} characters)` : text)

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, repos, denial] of CASES) {
    test(`${tool} ${denial === undefined ? 'runs' : 'is denied'}: ${short(command)} [${Object.keys(repos).join(' ')}]`, async ($, on) => {
      const { deny, hasRun } = await run($, on, tool, command, { repos, calls: [] })

      if (denial === undefined) {
        expect(deny).toBeUndefined()
        expect(hasRun).toBe(true)
      } else {
        expect(deny ?? '').toMatch(denial)
        expect(hasRun).toBe(false)
      }
    })
  }
}

for (const tool of ['Monitor', 'mcp__terminal__run_in_terminal', 'mcp__workspace__bash']) {
  test(`${tool} is checked too`, async ($, on) => {
    expect((await run($, on, tool, 'git commit -m x', { repos: staged(AWS), calls: [] })).deny).toMatch(/an AWS access key id/)
  })
}

// Pass 4: the terminal tool's cwd is the repo it commits in; a reused tab (tab_id) is a folder the guard cannot know.
const TERMINAL = 'mcp__terminal__run_in_terminal'
const other = { ...clean, '/other': staged(AWS)['/repo'] }
const TERMINAL_CASES: readonly (readonly [string, Record<string, unknown>, Record<string, Repo>, RegExp | undefined])[] = [
  ['git commit -m x', { cwd: '/other' }, other, /an AWS access key id/],
  ['git commit -am x', { cwd: '/other' }, other, /an AWS access key id/],
  ['git commit -m x', { tab_id: '3' }, clean, /folder the shell fills in/],
  ['gh api -X PUT repos/o/r/contents/a.ts --input body.json', { tab_id: '3' }, body('body.json', '{}'), /cannot read/],
  ['git commit -m x', { cwd: '/repo' }, other, undefined],
  ['git status', { tab_id: '3' }, clean, undefined],
  ['npm test', { tab_id: '3' }, clean, undefined],
]

for (const [command, extra, repos, denial] of TERMINAL_CASES) {
  test(`terminal ${denial === undefined ? 'runs' : 'is denied'}: ${command} ${JSON.stringify(extra)}`, async ($, on) => {
    const { deny, hasRun } = await run($, on, TERMINAL, command, { repos, calls: [] }, extra)

    if (denial === undefined) {
      expect(deny).toBeUndefined()
      expect(hasRun).toBe(true)
    } else {
      expect(deny ?? '').toMatch(denial)
      expect(hasRun).toBe(false)
    }
  })
}

// Dec 22 scan: a session below the repo's top, and Git Bash's folders on a Windows host.
const DEEP: Record<string, Repo> = { '/repo': { untracked: { 'web/a.ts': 'const x = 1', 'api/keys.ts': `k = '${AWS}'` } } }
const INFRA: Record<string, Repo> = { 'C:/repos/app': clean['/repo'], 'C:/repos/infra': staged(AWS)['/repo'], 'C:/Temp/x': staged(GITHUB)['/repo'] }
const FOLDER_CASES: readonly (readonly [string, string, string, Record<string, Repo>, RegExp | undefined])[] = [
  ['Bash', '/repo/web', 'git add -A && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'git add --all; git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', "git add -A ':!dist' && git commit -m x", DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', "git add ':!dist' && git commit -m x", DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'git add ../api && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/', 'git -C /repo/web add -A && git -C /repo/web commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'cd /repo/api && git add . && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'cd ../api && git add keys.ts && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'git ac x', { '/repo': { ...DEEP['/repo'], aliases: { ac: '!git add . && git commit -m' } } }, /api\/keys\.ts: an AWS access key id/],
  // Must run: an add of the folder alone, from inside it, leaves the rest of the repo unstaged.
  ['Bash', '/repo/web', 'git add . && git commit -m x', DEEP, undefined],
  ['Bash', '/repo/web', 'git add a.ts && git commit -m x', DEEP, undefined],
  ['Bash', '/', 'cd /repo/web && git add . && git commit -m x', DEEP, undefined],
  // Git Bash's /c, /mnt/c, /cygdrive/c and /tmp, in a cd, a -C and an alias's folder.
  ['Bash', 'C:\\repos\\app', 'cd /c/repos/infra && git add -A && git commit -m x', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'git -C /c/repos/infra commit -m x', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'git -C /C/repos/infra commit -m x', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'cd /c && cd repos/infra && git commit -m x', INFRA, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'Set-Location C:\\repos; Set-Location infra; git commit -m x', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'wsl git -C /mnt/c/repos/infra commit -m x', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'cd /tmp/x && git commit -m x', INFRA, /a GitHub token/],
  ['PowerShell', 'C:\\repos\\app', 'bash -c "cd /c/repos/infra && git commit -m x"', INFRA, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'git -C /c/repos/infra ci -m x', { ...INFRA, 'C:/repos/infra': { ...staged(AWS)['/repo'], aliases: { ci: 'commit' } } }, /an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'git commit -F /tmp/x/msg.txt', { ...INFRA, 'C:/Temp/x': { untracked: { 'msg.txt': `token ${NPM}` } } }, /an npm token/],
  ['Bash', 'C:\\repos\\app', 'cd /c/repos/app && git commit -m x', INFRA, undefined],
  ['Bash', 'C:\\repos\\app', 'cd /c/repos/infra && git status', INFRA, undefined],
  // Dec 22 review: WSL started from PowerShell, and the .\ PowerShell's completion writes after another cd.
  ['PowerShell', 'C:\\repos\\app', 'wsl git -C /mnt/c/repos/infra commit -m x', INFRA, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'wsl --cd /mnt/c/repos/infra git commit -m x', INFRA, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'wsl -d Ubuntu --cd /mnt/c/repos/infra -- git commit -m x', INFRA, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'wsl --cd /mnt/c/repos/app git commit -m x', INFRA, undefined],
  ['PowerShell', 'C:\\repos\\app', 'cd ..; cd .\\infra; git commit -m x', INFRA, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'cd ..; cd .\\new; git init; git add -A; git commit -m x', { ...INFRA, 'C:/repos/new': FRESH['/repo'] }, /config\.json: a GitHub token/],
  ['PowerShell', 'C:\\repos\\infra', 'cd ..; cd .\\app; git status', INFRA, undefined],
  // A named path after a cd or in -C is that file and its folder's, not the whole repo's.
  ['Bash', '/repo/web', 'cd . && git add a.ts && git commit -m x', DEEP, undefined],
  ['Bash', '/', 'cd /repo/web && git add a.ts && git commit -m x', DEEP, undefined],
  ['Bash', '/', 'git -C /repo/web add a.ts && git -C /repo/web commit -m x', DEEP, undefined],
  ['PowerShell', '/', 'cd /repo/web; git add a.ts; git commit -m x', DEEP, undefined],
  ['Bash', '/', 'cd /repo/web && git add ../api/keys.ts && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/', 'cd /repo/web && git add /repo/api/keys.ts && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/', 'cd /repo/web && git add -A && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/', 'cd /repo/api && git add a.ts && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/web', 'git -C ../api add keys.ts && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', '/repo/api', 'git add keys.ts && git -C .. commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  ['Bash', 'C:\\repos\\app', 'git add /c/repos/app/k.ts && git commit -m x', { 'C:/repos/app': { untracked: { 'k.ts': AWS } } }, /k\.ts: an AWS access key id/],
  // git add -p stages no new file; -A takes them from the whole repo, however it is written.
  ['Bash', '/repo/web', 'git add -p && git commit -m x', DEEP, undefined],
  ['Bash', '/repo/web', 'git add --patch && git commit -m x', DEEP, undefined],
  ['Bash', '/repo/web', 'git add -vA && git commit -m x', DEEP, /api\/keys\.ts: an AWS access key id/],
  // On another host /c is a folder like any other.
  ['Bash', '/repo', 'cd /c/x && git commit -m x', { ...clean, '/c/x': staged(AWS)['/repo'] }, /an AWS access key id/],
]

for (const [tool, cwd, command, repos, denial] of FOLDER_CASES) {
  test(`${tool} in ${cwd} ${denial === undefined ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
    const { deny, hasRun } = await run($, on, tool, command, { repos, calls: [], cwd })

    if (denial === undefined) {
      expect(deny).toBeUndefined()
      expect(hasRun).toBe(true)
    } else {
      expect(deny ?? '').toMatch(denial)
      expect(hasRun).toBe(false)
    }
  })
}

// A Git MCP server commits a local repo's index: the repo it names is read as a git commit's.
const MCP_CASES: readonly (readonly [string, Record<string, unknown>, Record<string, Repo>, RegExp | undefined])[] = [
  ['mcp__git__git_commit', { repo_path: '/other', message: 'x' }, other, /src\/app\.ts: an AWS access key id/],
  ['mcp__git__git_commit', { message: 'x' }, staged(AWS), /an AWS access key id/],
  ['mcp__git__git_commit', { repo_path: '/repo', message: `use ${NPM}` }, clean, /an npm token/],
  ['mcp__git__git_commit', { path: '/repo', message: 'x', files: ['keys.ts'] }, NEW, /keys\.ts: an AWS access key id/],
  ['mcp__git__git_commit', { path: '/repo', message: 'x', all: true }, { '/repo': { unstaged: diff('a.ts', AWS) } }, /a\.ts: an AWS access key id/],
  ['mcp__git__git_add_and_commit', { path: '/repo', message: 'x' }, NEW, /keys\.ts: an AWS access key id/],
  ['mcp__git__git_commit', { repo_path: '/workspace', message: 'x' }, clean, /no repo this guard can read/],
  ['mcp__git__git_commit', { repo_path: '/repo', message: 'x' }, clean, undefined],
  ['mcp__git__git_commit', { repo_path: '/repo', message: 'x' }, { '/repo': { unstaged: diff('a.ts', AWS) } }, undefined],
  ['mcp__git__git_status', { repo_path: '/repo' }, staged(AWS), undefined],
  ['mcp__git__git-commit', { repo_path: '/other', message: 'x' }, other, /an AWS access key id/],
  ['mcp__git__gitCommit', { repo_path: '/other', message: 'x' }, other, /an AWS access key id/],
  ['mcp__git__commit_changes', { repo_path: '/other', message: 'x' }, other, /an AWS access key id/],
  ['mcp__vcs__commit', { message: 'x' }, staged(AWS), /an AWS access key id/],
  ['mcp__git__commit_all', { path: '/repo', message: 'x' }, NEW, /keys\.ts: an AWS access key id/],
  ['mcp__github__createOrUpdateFile', { path: 'a.ts', content: AWS }, clean, /an AWS access key id/],
  ['mcp__pg__commit', { transaction_id: '1' }, staged(AWS), undefined],
  ['mcp__svn__commit', { path: '/workspace', message: 'x' }, clean, undefined],
  ['mcp__git__git_commit', { repo_path: '/repo', message: 'x', files: [''] }, NEW, undefined],
  ['mcp__github__get_commit', { owner: 'o', repo: 'r', sha: 'main' }, staged(AWS), undefined],
  // Dec 22 scan, second list: content handed over in base64.
  ['mcp__github__create_or_update_file', { path: 'a.ts', message: 'add', content_base64: B64 }, clean, /an AWS access key id/],
  ['mcp__github__push_files', { branch: 'main', files: [{ path: 'a.csv', content: btoa(`name,ssn\njane doe,${['536', '22', '8741'].join('-')}\n`) }], message: 'add' }, clean, /a US Social Security number/],
  ['mcp__github__create_file', { path: 'a.md', message: 'add', content: btoa('hello world, an ordinary readme line, and another one after it\n') }, clean, undefined],
]

for (const [tool, input, repos, denial] of MCP_CASES) {
  test(`${tool} ${denial === undefined ? 'runs' : 'is denied'}: ${short(JSON.stringify(input))}`, async ($, on) => {
    const { deny, hasRun } = await run($, on, tool, undefined as never, { repos, calls: [] }, input)

    if (denial === undefined) {
      expect(deny).toBeUndefined()
      expect(hasRun).toBe(true)
    } else {
      expect(deny ?? '').toMatch(denial)
      expect(hasRun).toBe(false)
    }
  })
}

test('names the file and the format, never the value', async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -m x', { repos: staged(GITHUB, 'deploy/ci.yml'), calls: [] })
  expect(deny).toMatch(/deploy\/ci\.yml: a GitHub token/)
  expect(deny).toMatch(/unstage/)
  expect(deny?.includes(GITHUB)).toBe(false)
  expect(deny?.includes(mix(36))).toBe(false)
})

test('does not show a file name that looks like a secret', async ($, on) => {
  const named = await run($, on, 'Bash', 'git commit -m x', { repos: staged(AWS, `keys/${GITHUB}.txt`), calls: [] })
  expect(named.deny).toMatch(/a file whose name looks like a secret or personal data: an AWS access key id/)
  expect(named.deny?.includes(GITHUB)).toBe(false)
})

test('does not show git error text', async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -m x', { repos: clean, calls: [], fail: 'odd' })
  expect(deny?.includes('index file corrupt')).toBe(false)
})

test('reads only the paths a commit names', async ($, on) => {
  const git: Git = { repos: { '/repo': { unstaged: diff('a.ts', AWS) } }, calls: [] }
  await run($, on, 'Bash', 'git commit -m x a.ts b.ts', git)
  expect(git.calls.some(call => call[1] === 'diff' && !call.includes('--cached') && call.slice(-3).join(' ') === '-- a.ts b.ts')).toBe(true)
})

test('runs git with fsmonitor and diff drivers off', async ($, on) => {
  const argvs: string[][] = []
  mock.env(on, {})
  on('session.cwd', () => ({ value: '/repo' }))
  on('process.run', (_, e) => {
    argvs.push([...e.argv])

    return { value: fakeGit({ repos: clean, calls: [] }, e.argv) }
  })
  on('fs.read', () => {
    throw new Error('ENOENT')
  })
  on('tool.call', { tool: ['Bash'] }, () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
  await $.tool.call({ tool: 'Bash', command: 'git commit -m x' })
  const diffs = argvs.filter(argv => argv.includes('diff'))
  expect(diffs.length).toBeGreaterThan(0)
  expect(diffs.every(argv => argv.includes('core.fsmonitor=false') && argv.includes('--no-ext-diff') && argv.includes('--no-textconv'))).toBe(true)
})

// Fail closed: a check that cannot finish denies.
const FAILS: readonly (readonly [string, Git['fail'], RegExp])[] = [
  ['git that cannot start', 'spawn', /could not check the commit/],
  ['a diff over 4 MB', 'truncated', /over 4 MB/],
  ['a git error other than no repo', 'odd', /rev-parse failed/],
]

for (const [name, fail, denial] of FAILS) {
  test(`denies a commit when it meets ${name}`, async ($, on) => {
    const { deny, hasRun } = await run($, on, 'Bash', 'git commit -m x', { repos: clean, calls: [], fail })
    expect(deny ?? '').toMatch(denial)
    expect(hasRun).toBe(false)
  })

  test(`leaves a command alone that commits nothing, with ${name}`, async ($, on) => {
    expect((await run($, on, 'Bash', 'git status && ls', { repos: clean, calls: [], fail })).deny).toBeUndefined()
  })
}

test('denies a commit with too many folders to check', async ($, on) => {
  const command = `${Array.from({ length: 20 }, (_, i) => `cd /d${i}`).join(' && ')} && git commit -m x`
  expect((await run($, on, 'Bash', command, { repos: clean, calls: [] })).deny).toMatch(/too many folders/)
})

test('denies when the untracked files git add would stage are too many to read', async ($, on) => {
  const untracked = Object.fromEntries(Array.from({ length: 1_001 }, (_, i) => [`f${i}.txt`, 'x']))
  expect((await run($, on, 'Bash', 'git add . && git commit -m x', { repos: { '/repo': { untracked } }, calls: [] })).deny).toMatch(/1001 new files/)
})

test('denies a command the shared parser cannot read', async ($, on) => {
  expect((await run($, on, 'Bash', `git commit -m x ${'a '.repeat(40_000)}`, { repos: clean, calls: [] })).deny).toMatch(/commit-secret-guard/)
})

// Dec 16 review: a GitHub MCP server's push_files and create_or_update_file commit the content they are handed.
const PUSHES: readonly (readonly [Record<string, unknown>, boolean])[] = [
  [{ tool: 'mcp__github__push_files', owner: 'o', repo: 'r', branch: 'main', files: [{ path: 'a.ts', content: `k = '${AWS}'` }], message: 'add' }, true],
  [{ tool: 'mcp__github__create_or_update_file', owner: 'o', repo: 'r', path: 'ci.yml', content: `token: ${GITHUB}`, message: 'ci' }, true],
  [{ tool: 'mcp__github__push_files', owner: 'o', repo: 'r', branch: 'main', files: [{ path: 'a.ts', content: 'k = 1' }], message: `add ${NPM}` }, true],
  [{ tool: 'mcp__github__push_files', owner: 'o', repo: 'r', branch: 'main', files: [{ path: 'a.ts', content: 'k = 1' }], message: 'add' }, false],
  [{ tool: 'mcp__github__get_file_contents', owner: 'o', repo: 'r', path: `${GITHUB}.txt` }, false],
]

for (const [call, isDenied] of PUSHES) {
  test(`${String(call.tool)} ${isDenied ? 'is denied' : 'runs'}: ${short(JSON.stringify(call))}`, async ($, on) => {
    let hasRun = false
    on('tool.call', { tool: [String(call.tool)] }, () => {
      hasRun = true

      return { result: {} as never }
    })

    const ran = await $.tool.call(call as never)
    const deny = (ran as { deny?: string }).deny

    expect(hasRun).toBe(!isDenied)
    isDenied && expect(deny ?? '').toMatch(/commit-secret-guard: /)
    expect(String(deny).includes(AWS) || String(deny).includes(GITHUB)).toBe(false)
  })
}

test('secretsIn names formats, and passes fakes', () => {
  expect(secretsIn(`a ${AWS} b ${GITHUB}`)).toEqual(['an AWS access key id', 'a GitHub token'])
  expect(secretsIn(`AKIA${'X'.repeat(16)} ghp_${'a1'.repeat(18)}`)).toEqual([])
  expect(secretsIn(PEM)).toEqual(['a private key'])
})

// The built-in browser's preview_start runs the command its .claude/launch.json configuration names.
const PREVIEWS = ['mcp__Claude_Browser__preview_start', 'mcp__remote-devices__Claude_Browser__preview_start']
const launching = (repo: Record<string, Repo>, configuration: Record<string, unknown>): Record<string, Repo> => ({
  '/repo': { ...repo['/repo'], ignored: { '.claude/launch.json': JSON.stringify({ version: '0.0.1', configurations: [{ name: 'dev', ...configuration }] }) } },
})
const PREVIEW_CASES: readonly (readonly [Record<string, unknown>, Record<string, Repo>, RegExp | undefined])[] = [
  [{ name: 'dev' }, launching(staged(AWS), { runtimeExecutable: 'git', runtimeArgs: ['commit', '-m', 'x'] }), /an AWS access key id/],
  [{ name: 'dev' }, launching(staged(AWS), { runtimeExecutable: 'sh', runtimeArgs: ['-c', 'git commit -m x'] }), /an AWS access key id/],
  [{ name: 'missing' }, launching(clean, { runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] }), /./],
  [{ name: 'dev' }, launching(clean, { runtimeExecutable: 'git', runtimeArgs: ['commit', '-m', 'x'], env: { GIT_INDEX_FILE: '/tmp/other-index' } }), /GIT_DIR, GIT_WORK_TREE, GIT_INDEX_FILE/],
  [{ name: 'dev' }, launching(staged(AWS), { runtimeExecutable: 'npm', runtimeArgs: ['run', 'dev'] }), undefined],
  [{ url: 'http://localhost:3000' }, staged(AWS), undefined],
]

for (const PREVIEW of PREVIEWS) for (const [extra, repos, denial] of PREVIEW_CASES) {
  test(`${PREVIEW} ${denial === undefined ? 'runs' : 'is denied'}: ${JSON.stringify(extra)}`, async ($, on) => {
    const { deny, hasRun } = await run($, on, PREVIEW, '', { repos, calls: [] }, extra)

    if (denial === undefined) {
      expect(deny).toBeUndefined()
      expect(hasRun).toBe(true)
    } else {
      expect(deny ?? '').toMatch(denial)
      expect(hasRun).toBe(false)
    }
  })
}

// Personal data (agentsec port): an SSN or a card number in what a commit adds. Built at run time, so the fixtures are no
// person's data to a scanner: luhn adds the check digit that makes a card number valid.
const luhn = (head: string) => {
  const sum = [...head].reverse().reduce((total, c, i) => total + (i % 2 === 0 ? (+c * 2 > 9 ? +c * 2 - 9 : +c * 2) : +c), 0)

  return `${head}${(10 - (sum % 10)) % 10}`
}
const VISA = luhn(['4532', '0151', '1283', '036'].join(''))
const MASTERCARD = luhn(['5425', '2334', '3010', '910'].join(''))
const AMEX = luhn(['3765', '841209', '3715'].join(''))
const grouped = (card: string, sep: string) => card.match(/.{1,4}/g)?.join(sep) ?? card
const SSN = ['536', '22', '8741'].join('-')
const FULLWIDTH = [...VISA].map(digit => String.fromCharCode(0xff10 + +digit)).join('')
const pii = (line: string, file = 'test/fixtures/customer.json') => ({ '/repo': { staged: diff(file, line) } })

const PII_CASES: readonly (readonly [string, Record<string, Repo>, RegExp | undefined])[] = [
  // Must deny: each spelling of a card and an SSN, in each place a commit takes text from.
  ['git commit -m x', pii(`"card": "${VISA}"`), /customer\.json: a payment card number/],
  ['git commit -m x', pii(`card ${grouped(MASTERCARD, ' ')}`), /a payment card number/],
  ['git commit -m x', pii(`card ${grouped(VISA, '-')}`), /a payment card number/],
  ['git commit -m x', pii(`card ${grouped(VISA, '.')}`), /a payment card number/],
  ['git commit -m x', pii(`card ${grouped(VISA, ' - ')}`), /a payment card number/],
  ['git commit -m x', pii(`amex ${AMEX.slice(0, 4)} ${AMEX.slice(4, 10)} ${AMEX.slice(10)}`), /a payment card number/],
  ['git commit -m x', pii(`card ${FULLWIDTH}`), /a payment card number/],
  ['git commit -m x', pii(`card ${[...VISA].join('\u200b')}`), /a payment card number/],
  ['git commit -m x', pii(`n = 1 ${VISA}`), /a payment card number/],
  ['git commit -m x', pii(`"ssn": "${SSN}"`), /customer\.json: a US Social Security number/],
  ['git commit -m x', pii(`ssn: ${SSN.replace(/-/g, '')}`), /a US Social Security number/],
  ['git commit -m x', pii(`userSsn = '${SSN.replace(/-/g, ' ')}'`), /a US Social Security number/],
  ['git commit -m x', pii(`Social Security No. ${SSN.replace(/-/g, '.')}`), /a US Social Security number/],
  ['git commit -m x', pii(`id ${SSN.replace(/-/g, '\u2011')}`), /a US Social Security number/],
  ['git commit -m x', pii(`id ${SSN.replace(/-/g, '\u200b-')}`), /a US Social Security number/],
  ['git commit -am x', { '/repo': { unstaged: diff('a.csv', `jane,${SSN}`) } }, /a\.csv: a US Social Security number/],
  ['git commit --amend --no-edit', pii(VISA), /a payment card number/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'export.csv': `jane,${VISA}\n` } } }, /export\.csv: a payment card number/],
  [`git commit -m "refund card ${VISA}"`, clean, /the commit message: a payment card number/],
  ['git commit -F msg.txt', body('msg.txt', `customer ssn ${SSN}\n`), /msg\.txt: a US Social Security number/],
  ['git commit -m x', { '/repo': { staged: diff('a.ts', `k = '${GITHUB}'`, `ssn = '${SSN}'`) } }, /a secret.*a GitHub token, a US Social Security number/],
  // Codex review, pass 1: tabs between groups, and a NUL in a new file (a binary is read as git diff --text reads it).
  ['git commit -m x', pii(`card\t${grouped(VISA, '\t')}`), /a payment card number/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'export.csv': `jane,${SSN}\0` } } }, /export\.csv: a US Social Security number/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'db.bin': `\0\0\x01${VISA}\0\0` } } }, /db\.bin: a payment card number/],
  // Bypass review, pass 1: other scripts' digits, a CSV column headed ssn, more labels, a label on the line above, mixed separators.
  ['git commit -m x', pii(`card ${[...VISA].map(digit => String.fromCharCode(0x660 + +digit)).join('')}`), /a payment card number/],
  ['git commit -m x', pii(`id ${SSN.replace(/\d/g, digit => String.fromCharCode(0x966 + +digit))}`), /a US Social Security number/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'people.csv': `name,ssn\njane,${SSN.replace(/-/g, '')}\n` } } }, /people\.csv: a US Social Security number/],
  ['git commit -m x', pii(`social_security_number: ${SSN.replace(/-/g, '')}`), /a US Social Security number/],
  ['git commit -m x', pii(`SocSecNo = ${SSN.replace(/-/g, '')}`), /a US Social Security number/],
  ['git commit -m x', { '/repo': { staged: diff('a.yml', 'ssn:', `  ${SSN.replace(/-/g, '')}`) } }, /a US Social Security number/],
  ['git commit -m x', pii(`ssn ${SSN.replace(/-(?=\d{4})/, ' ')}`), /a US Social Security number/],
  ['git commit -m x', pii(`${grouped(VISA, ' ')} 123 12/29`), /a payment card number/],
  // Codex review, pass 2: tabs in a labelled SSN, and a short row inside a CSV headed ssn.
  ['git commit -m x', pii(`ssn: ${SSN.replace(/-/g, '\t')}`), /a US Social Security number/],
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'people.csv': `name,ssn\nshort\n\njane,${SSN.replace(/-/g, '')}\n` } } }, /people\.csv: a US Social Security number/],
  // Bypass review, pass 2: quoted CSV cells, the right ssn column, mixed card separators, an expiry after a card, No.<card>.
  ['git add -A && git commit -m x', { '/repo': { untracked: { 'people.csv': `name,has_ssn,SSN #\nBob,n,n/a\n"Doe, John",y,${SSN.replace(/-/g, '')}\n` } } }, /people\.csv: a US Social Security number/],
  ['git commit -m x', pii(`card ${VISA.slice(0, 4)} ${VISA.slice(4, 8)}-${VISA.slice(8, 12)}  ${VISA.slice(12)}`), /a payment card number/],
  ['git commit -m x', pii(`Card: ${grouped(VISA, ' ')} 0127 123`), /a payment card number/],
  ['git commit -m x', pii(`No.${VISA}`), /a payment card number/],
  // Bypass review, pass 3: a key/value row, a data row that names ssn, a card between a TSV's 4-digit fields, header spellings.
  ['git commit -m x', { '/repo': { staged: diff('p.csv', 'name,id_type,id_number', `Doe,SSN,${SSN.replace(/-/g, '')}`) } }, /a US Social Security number/],
  ['git commit -m x', { '/repo': { staged: diff('p.csv', 'name,ssn,remark', 'Bob,n/a,x', `Roe,${SSN.replace(/-/g, '')},verify ssn later`) } }, /a US Social Security number/],
  ['git commit -m x', pii(`1042\t${grouped(VISA, ' ')}\t2027`), /a payment card number/],
  ['git commit -m x', { '/repo': { staged: diff('p.csv', "name,Employee's SSN/TIN:", `Doe,${SSN.replace(/-/g, '')}`) } }, /a US Social Security number/],
  // Must run: published test numbers, numbers that cannot be issued, and the shapes that look like them.
  ['git commit -m x', pii('1111 2222 4000 4001 4002 4005'), undefined],
  ['git commit -m x', pii('{"ssn": null, "id": 536228741}; name,tax_id\nAcme,536228741'), undefined],
  ['git commit -m x', pii(`x = .${VISA}; y = 1.${VISA}`), undefined],
  ['git commit -m x', pii(`{"score": 0.${VISA}, "lat": 43.${VISA.slice(1)}, "x": .${VISA}}`), undefined],
  ['git commit -m x', pii('id: 308966699443247000, 4532015112830366123, 4532015112830'), undefined],
  ['git commit -m x', pii('ports: 4000 4001 4002 4005 4006 4007; matrix 3001 3002 3003 3000 3004 3005'), undefined],
  ['git commit -m x', pii('itin: 912-70-1234; a,b\n1,536228741'), undefined],
  ['git commit -m x', pii('cards: 4111111111111111, 4242 4242 4242 4242, 5555-5555-5555-4444, 378282246310005'), undefined],
  ['git commit -m x', pii('ssn: 078-05-1120 123-45-6789 900-12-3456 000-12-3456 666-12-3456 536-00-1234 536-22-0000'), undefined],
  ['git commit -m x', pii(`card ${VISA.slice(0, -1)}${(+VISA.slice(-1) + 1) % 10}`), undefined],
  ['git commit -m x', pii(`id ${SSN.replace(/-/g, ' ')} and ${SSN.replace(/-/g, '')}`), undefined],
  ['git commit -m x', pii(`part ${SSN}-01, v${SSN}`), undefined],
  ['git commit -m x', pii('1234567890123456 9999999999999995 1734567890123 1734567890123456 17345678901234567'), undefined],
  ['git commit -m x', pii('uuid 12345678-1234-1234-1234-123456789012 sha 4532015112830366ab 2026-12-18T10:00:00Z'), undefined],
  ['git commit -m x', pii('call (415) 555-2671 or +1-415-555-2671 or +44 20 7946 0958; v1.2.3.4; 192.168.10.254'), undefined],
  ['git commit -m x', pii('sizes [256 32 4096] [4096 8192 1024 2048] className 536228741 testing 536228741'), undefined],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, repos, denial] of PII_CASES) {
    test(`${tool} pii ${denial === undefined ? 'runs' : 'is denied'}: ${short(command)} ${short(JSON.stringify(repos))}`, async ($, on) => {
      const { deny, hasRun } = await run($, on, tool, command, { repos, calls: [] })

      if (denial === undefined) {
        expect(deny).toBeUndefined()
        expect(hasRun).toBe(true)
      } else {
        expect(deny ?? '').toMatch(denial)
        expect(hasRun).toBe(false)
      }
    })
  }
}

test('personal data: the deny says what to do, never the value', async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -m x', { repos: pii(`${VISA} ${SSN}`), calls: [] })
  expect(deny).toMatch(/would add personal data/)
  expect(deny).toMatch(/4111 1111 1111 1111/)
  expect(deny).not.toMatch(/rotate/)
  expect(deny?.includes(VISA) || deny?.includes(SSN) || deny?.includes(VISA.slice(4, 12))).toBe(false)
})

test('personal data in an MCP commit is denied', async ($, on) => {
  let hasRun = false
  on('tool.call', { tool: ['mcp__github__push_files'] }, () => {
    hasRun = true

    return { result: {} as never }
  })

  const ran = await $.tool.call({ tool: 'mcp__github__push_files', owner: 'o', repo: 'r', branch: 'main', files: [{ path: 'a.csv', content: `jane,${SSN}` }], message: 'add' } as never)
  expect(hasRun).toBe(false)
  expect((ran as { deny?: string }).deny).toMatch(/would commit personal data \(a US Social Security number\)/)
})

test('piiIn names kinds and passes samples', () => {
  expect(piiIn(`${SSN} ${VISA}`)).toEqual(['a US Social Security number', 'a payment card number'])
  expect(piiIn('4111 1111 1111 1111 and 078-05-1120')).toEqual([])
  expect(piiIn(`x\n${'1 '.repeat(50_000)}`)).toEqual([])
})

test('a file named for personal data is not shown', async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -m x', { repos: pii(VISA, `reports/${SSN}.csv`), calls: [] })
  expect(deny).toMatch(/a file whose name looks like a secret or personal data: a payment card number/)
  expect(deny?.includes(SSN)).toBe(false)
})

test('a header cell of 100 KB of spaces is read quickly', () => {
  expect(piiIn(`${' '.repeat(100_000)},x\nssn${' '.repeat(40_000)}!,x`)).toEqual([])
})

test('a header of a thousand ssn columns over 4 MB of lines is read quickly', () => {
  expect(piiIn(`${'ssn,'.repeat(1000)}ssn${'\n'.repeat(4_000_000)}`)).toEqual([])
})

// Dec 22 scan, second list: tool, the session's folder, command, repos, deny.
const KEYS: Repo = { untracked: { 'keys.ts': `k = '${AWS}'`, 'a.ts': 'const x = 1' } }
const UNSTAGED: Record<string, Repo> = { '/repo': { unstaged: diff('a.ts', AWS) } }
const TWO: Record<string, Repo> = { ...clean, '/other': staged(AWS)['/repo'] }
const WIN: Record<string, Repo> = { 'C:/repos/app': clean['/repo'], 'C:/repos/other': staged(AWS)['/repo'] }
const TREES: Record<string, Repo> = { '/repo': { ...clean['/repo'], trees: { '4b825dc': diff('t.ts', AWS), stash: diff('s.ts', AWS), 'stash@{0}': diff('s.ts', AWS), feature: diff('f.ts', 'ok') } } }
const API = 'https://api.github.com/repos/o/r/contents/a.ts'
const MUTATION = body('body.json', JSON.stringify({ query: 'mutation($i: X!) { createCommitOnBranch(input: $i) { x } }', variables: { c: B64 } }))
const PUT = body('body.json', `{"content":"${B64}"}`)
const FORM = 'https://gitlab.com/api/v4/projects/1/repository/files/a.ts'
const FAR = /network share/
const HIDDEN: Record<string, Repo> = { '/repo': { hidden: { 'local.cfg': `k = '${AWS}'` }, untracked: { 'a.ts': 'x' } } }
const CONFLICT: Record<string, Repo> = { '/repo': { staged: '* Unmerged path a.ts\n', unstaged: 'diff --cc a.ts\nindex 1,2..0\n--- a/a.ts\n+++ b/a.ts\n', againstHead: diff('a.ts', AWS) } }
const OLD = body('body.json', '{"content":"aGVsbG8="}')
const NOTES = body('notes.txt', `token ${NPM}`)
const QUOTED: Record<string, Repo> = { '/repo': { untracked: { "it's.txt": `token ${NPM}`, 'my msg.txt': `token ${NPM}` } } }
const FOLDER: Record<string, Repo> = { '/repo': { untracked: { msgs: 'x', VERSION: '1.2.3' }, stats: { msgs: { kind: 'dir' } } } }
const SCAN_CASES: readonly (readonly ['Bash' | 'PowerShell' | undefined, string, string, Record<string, Repo>, RegExp | undefined])[] = [
  // git's variables set through .NET.
  ['PowerShell', '/repo', "[Environment]::SetEnvironmentVariable('GIT_INDEX_FILE', 'C:\\t\\i'); git commit -m x", clean, /GIT_INDEX_FILE/],
  ['PowerShell', '/repo', '[System.Environment]::SetEnvironmentVariable("GIT_DIR","C:\\o\\.git","Process"); git commit -m x', clean, /GIT_DIR/],
  ['PowerShell', '/repo', "[Environment]::SetEnvironmentVariable('NODE_ENV','test'); git commit -m x", clean, undefined],
  // Patch and interactive mode stage from the working tree.
  [undefined, '/repo', 'yes | git commit -p -m "update config"', UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'yes | git commit -vpm x', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', 'yes | git commit --patch -m x', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', 'yes | git commit --patc -m x', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', 'git commit --interactive -m x < answers.txt', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', 'git commit --interactive -m x < answers.txt', { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit -mp', UNSTAGED, undefined],
  [undefined, '/repo', 'yes | git commit -p -m x', { '/repo': { unstaged: diff('a.ts', 'ok') } }, undefined],
  // The files a list names.
  [undefined, '/repo', 'git add --pathspec-from-file list.txt && git commit -m x', { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', 'git add --pathspec-from-file=list.txt && git commit -m x', { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', 'git add --pathspec-from-file list.txt && git commit -m x', { '/repo': { untracked: { 'a.ts': 'x' } } }, undefined],
  // A commit a package manager runs.
  [undefined, '/repo', 'pnpm exec git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'npm exec -- git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'bundle exec git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'bun x git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'pnpm git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'pnpm exec git commit -am x', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', 'bundle exec sh -c "cd /other && git commit -m x"', TWO, /an AWS access key id/],
  [undefined, '/repo', 'pnpm -C /other exec git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', `pnpm exec git commit -m "use ${NPM}"`, clean, /an npm token/],
  [undefined, '/repo', 'pnpm exec git commit -m "it\'s done"', clean, undefined],
  [undefined, '/repo', 'pnpm exec git status', staged(AWS), undefined],
  [undefined, '/repo', 'npm run commit', staged(AWS), undefined],
  [undefined, '/repo', 'npm exec -- prettier --check . && git commit -m x', clean, undefined],
  // An add by a git the shell names.
  [undefined, '/repo', '$GIT add -A && $GIT commit -m x', { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', '$GIT add -A && git commit -m x', { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  ['PowerShell', '/repo', "$git = 'C:\\Program Files\\Git\\cmd\\git.exe'; & $git add -A; & $git commit -m x", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', '$GIT init && $GIT add -A && $GIT commit -m x', FRESH, /config\.json: a GitHub token/],
  [undefined, '/repo', '$GIT add -A && $GIT commit -m x', { '/repo': { untracked: { 'a.ts': 'x' } } }, undefined],
  [undefined, '/repo', '$NPM add lodash && git commit -m x', { '/repo': KEYS }, undefined],
  // Commands git runs.
  [undefined, '/repo', "git rebase --exec 'git add -A && git commit -m wip' HEAD~1", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', "git rebase --exec='git add -A && git commit -m wip' HEAD~1", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', "git rebase -ix 'git add -A && git commit -m wip' HEAD~1", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', "git rebase -x 'pnpm exec git add -A && pnpm exec git commit -m wip' HEAD~1", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo/web', "git rebase -x 'git add . && git commit -m wip' HEAD~1", DEEP, /api\/keys\.ts: an AWS access key id/],
  [undefined, '/repo', "git bisect run sh -c 'git add -A; git commit -m x'", { '/repo': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', 'git bisect run git commit -am x', UNSTAGED, /an AWS access key id/],
  [undefined, '/repo', "git rebase --exec 'npm test' main", staged(AWS), undefined],
  [undefined, '/repo', "git rebase -x 'git commit --amend --no-edit --reset-author' main", clean, undefined],
  [undefined, '/repo', 'git bisect run npm test', staged(AWS), undefined],
  [undefined, '/repo', 'git cherry-pick -x 1a2b3c4', staged(AWS), undefined],
  // The tree git commit-tree names, and a message that is all a commit adds.
  [undefined, '/repo', 'git commit-tree 4b825dc -p HEAD -m x', TREES, /t\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit-tree stash^{tree} -p HEAD -m x', TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git commit-tree 'stash@{0}^{tree}' -p HEAD -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit-tree "$(git rev-parse stash^{tree})" -p HEAD -m x', TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', `git commit-tree HEAD^{tree} -m "use ${NPM}"`, clean, /an npm token/],
  [undefined, '/repo', 'git commit-tree HEAD^{tree} -F msg.txt', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  [undefined, '/repo', `git merge -m "use ${NPM}" feature`, clean, /an npm token/],
  [undefined, '/repo', 'git merge -F msg.txt feature', { '/repo': { ...clean['/repo'], untracked: { 'msg.txt': `token ${NPM}` } } }, /msg\.txt: an npm token/],
  [undefined, '/repo', 'git commit-tree feature^{tree} -p main -m squash', TREES, undefined],
  [undefined, '/repo', 'git merge -m "merge feature" feature', staged(AWS), undefined],
  [undefined, '/repo', 'cd "$D" && git merge --no-ff -m "merge feature" feature', staged(AWS), undefined],
  [undefined, '/repo', 'git submodule foreach git merge -m x origin/main', staged(AWS), undefined],
  // An add from another work tree.
  [undefined, '/repo', 'git --work-tree=/data add -A && git commit -m x', { ...clean, '/data': KEYS }, /keys\.ts: an AWS access key id/],
  [undefined, '/repo', 'git --git-dir=/home/me/.cfg --work-tree=/home/me add .npmrc && git --git-dir=/home/me/.cfg commit -m x', { ...clean, '/home/me': { untracked: { '.npmrc': `t=${NPM}` } } }, /\.npmrc: an npm token/],
  [undefined, '/repo', 'git --work-tree="$W" add -A && git commit -m x', clean, /folder the shell fills in/],
  [undefined, '/repo', 'git --work-tree=/data add -A && git commit -m x', { ...clean, '/data': { untracked: { 'a.ts': 'x' } } }, undefined],
  // GraphQL's address by another spelling.
  ['PowerShell', '/repo', 'irm -Uri:https://api.github.com/graphql -Method Post -InFile body.json', MUTATION, /an AWS access key id/],
  [undefined, '/repo', 'curl -X POST https://api.github.com:443/graphql -d @body.json', MUTATION, /an AWS access key id/],
  [undefined, '/repo', 'curl -X POST api.github.com/graphql -d @body.json', MUTATION, /an AWS access key id/],
  [undefined, '/repo', 'curl -X POST https://api.github.com/./%67raphql -d @body.json', MUTATION, /an AWS access key id/],
  [undefined, '/repo', 'curl -X POST https://gitlab.com:443/api/graphql -d @body.json', MUTATION, /an AWS access key id/],
  [undefined, '/repo', 'curl -X POST https://example.com:443/graphql -d @body.json', MUTATION, undefined],
  // Windows PowerShell's curl and wget.
  ['PowerShell', '/repo', `curl -Method PUT -Uri ${API} -Headers $h -InFile body.json`, PUT, /an AWS access key id/],
  ['PowerShell', '/repo', `wget ${API} -Method PUT -InFile body.json`, PUT, /an AWS access key id/],
  ['PowerShell', '/repo', `curl -Method PUT -Uri ${API} -Body $json`, clean, /cannot read/],
  ['PowerShell', '/repo', `Get-Content body.json -Raw | curl -Method PUT -Uri ${API}`, clean, /cannot read/],
  ['PowerShell', '/repo', `curl -Uri ${API} -OutFile a.json`, clean, undefined],
  [undefined, '/repo', `curl -s -b "$COOKIES" ${API}`, clean, undefined],
  [undefined, '/repo', `curl -X PUT ${API} -d @body.json`, body('body.json', '{"content":"aGVsbG8="}'), undefined],
  // Two methods: the last one counts.
  [undefined, '/repo', `gh api -X GET -X PUT repos/o/r/contents/a.ts -f message=x -f content=${B64}`, clean, /an AWS access key id/],
  [undefined, '/repo', `gh api -XGET --method=PUT repos/o/r/contents/a.ts -f content=${B64}`, clean, /an AWS access key id/],
  [undefined, '/repo', `curl -X GET -X PUT ${API} -d @body.json`, PUT, /an AWS access key id/],
  [undefined, '/repo', `curl -A -XGET ${FORM} -d @body.json`, PUT, /an AWS access key id/],
  [undefined, '/repo', 'gh api --paginate -X GET repos/o/r/contents/a -f ref=main', clean, undefined],
  // A form body's percent escapes.
  [undefined, '/repo', `curl -X POST ${FORM} -d 'branch=main&commit_message=x&content=%${AWS.charCodeAt(0).toString(16)}${AWS.slice(1)}'`, clean, /an AWS access key id/],
  [undefined, '/repo', `curl -X POST ${FORM} -d @body.txt`, body('body.txt', `encoding=base64&content=${encodeURIComponent(btoa(`\xfb\xff\xbf k = '${AWS}'`))}`), /an AWS access key id/],
  [undefined, '/repo', `curl -X POST ${FORM} -d @body.txt`, body('body.txt', `content=k%3D%${AWS.charCodeAt(0).toString(16)}${AWS.slice(1)}`), /an AWS access key id/],
  [undefined, '/repo', `curl -X POST ${FORM} -d 'branch=main&content=hello%20world'`, clean, undefined],
  // Another machine, a container, WSL's own folders.
  [undefined, '/repo', "ssh box 'cd /srv/app && git commit -am wip'", clean, /another machine or in a container/],
  [undefined, '/repo', 'docker exec app git commit -am wip', clean, /another machine or in a container/],
  [undefined, '/repo', 'docker compose exec app sh -c "git commit -am wip"', clean, /another machine or in a container/],
  [undefined, '/repo', 'kubectl exec pod -- git commit -am wip', clean, /another machine or in a container/],
  [undefined, '/repo', "ssh box <<'EOF'\ncd /srv/app\ngit commit -am wip\nEOF", clean, /another machine or in a container/],
  [undefined, '/repo', 'docker exec -i app sh <<EOF\ngit commit -am wip\nEOF', clean, /another machine or in a container/],
  ['Bash', '/repo', "wsl bash <<'EOF'\ncd ~/app\ngit commit -am wip\nEOF", clean, /WSL's own/],
  [undefined, '/repo', "ssh box <<'EOF'\ncd /srv/app\ngit pull\nEOF\ngit commit -m x", clean, undefined],
  [undefined, '/repo', "ssh box uptime; git commit -F - <<'EOF'\nfix: run\ngit commit -am wip\nEOF", clean, undefined],
  [undefined, '/repo', "wsl -e bash -c 'cd ~/app && git commit -am wip'", clean, /WSL's own/],
  [undefined, '/repo', 'wsl --cd /home/me/app git commit -m x', clean, /WSL's own/],
  [undefined, '/repo', 'wsl git -C /srv/app commit -m x', clean, /WSL's own/],
  [undefined, '/repo', 'wsl git commit -m "fix ~/x and /srv/y"', clean, undefined],
  [undefined, '/repo', 'wsl git commit -m x', staged(AWS), /an AWS access key id/],
  [undefined, '/repo', 'docker exec app git status && git commit -m x', clean, undefined],
  [undefined, '/repo', 'git commit -m "fix the ssh box git commit" && ssh box "cd /srv/app && git pull"', clean, undefined],
  [undefined, '/repo', 'docker build -t app . && git commit -m x', clean, undefined],
  // A launcher's own folder option, and PowerShell's -Path:.
  ['PowerShell', 'C:\\repos\\app', "Start-Process git -ArgumentList 'commit','-m','x' -WorkingDirectory C:\\repos\\other -Wait", WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', "Start-Process -WorkingDir:C:\\repos\\other -FilePath git -ArgumentList 'commit -m x'", WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'pwsh -WorkingDirectory C:\\repos\\other -Command "git commit -m x"', WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'pwsh -wd C:\\repos\\other -c "git commit -m x"', WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'pwsh -wd $dir -c "git commit -m x"', WIN, /folder the shell fills in/],
  ['PowerShell', 'C:\\repos\\app', 'pwsh -WindowStyle Hidden -NoProfile -c "git commit -m x"', WIN, undefined],
  ['PowerShell', 'C:\\repos\\app', 'Set-Location -Path:C:\\repos\\other; git commit -am update', WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'Set-Location -LiteralPath:C:\\repos\\other; git commit -m x', WIN, /an AWS access key id/],
  ['PowerShell', 'C:\\repos\\app', 'Set-Location -Path:$dir; git commit -m x', WIN, /folder the shell fills in/],
  ['PowerShell', 'C:\\repos\\app', 'Set-Location -Path:C:\\repos\\app; git commit -m x', WIN, undefined],
  // A cd undone before two more.
  [undefined, '/repo', '(cd api && npm test); cd services && cd web && git commit -m x', { ...clean, '/repo/services/web': staged(AWS)['/repo'] }, /an AWS access key id/],
  [undefined, '/repo', '(cd api && npm test); cd services && cd web && git commit -m x', { ...clean, '/repo/services/web': clean['/repo'] }, undefined],
  [undefined, '/repo', 'cd a; cd b; cd c; cd d; cd e; cd f; git commit -m x', clean, undefined],
  // A patch or message file that is there and cannot be read.
  [undefined, '/repo', 'git am mails', { '/repo': { untracked: { mails: '' }, stats: { mails: { kind: 'dir' } } } }, /could not read mails/],
  [undefined, '/repo', 'git am big.patch', { '/repo': { untracked: { 'big.patch': 'x' }, stats: { 'big.patch': { size: 5_000_000 } } } }, /could not read big\.patch/],
  [undefined, '/repo', 'git commit -F missing.txt', clean, undefined],
  // On a Windows host a share is not opened; the session's own server, WSL's shares and \\?\C:\ are read.
  [undefined, 'C:\\repos\\app', 'git commit -F //files.example/s/t.txt', WIN, FAR],
  ['PowerShell', 'C:\\repos\\app', 'git commit -F \\\\files.example\\s\\t.txt', WIN, FAR],
  ['PowerShell', 'C:\\repos\\app', 'git am \\\\?\\UNC\\files.example\\s\\t.patch', WIN, /shell fills in/],
  [undefined, 'C:\\repos\\app', 'git commit -m "$(cat //files.example/s/t.txt)"', WIN, FAR],
  [undefined, 'C:\\repos\\app', 'git -C //files.example/s commit -m x', WIN, FAR],
  [undefined, 'C:\\repos\\app', 'git -C //files.example/s ci -m x', { 'C:/repos/app': { ...clean['/repo'], aliases: { ci: 'commit' } } }, FAR],
  [undefined, 'C:\\repos\\app', 'cd //files.example/s && git commit -m x', WIN, FAR],
  [undefined, 'C:\\repos\\app', 'git add //files.example/s/k.ts && git commit -m x', WIN, FAR],
  [undefined, 'C:\\repos\\app', `gh api -X PUT repos/o/r/contents/a.ts --input //files.example/s/b.json`, WIN, FAR],
  [undefined, 'C:\\repos\\app', 'git -C //files.example/s status', WIN, undefined],
  [undefined, 'C:\\repos\\app', 'git -C //wsl.localhost/Ubuntu/app commit -m x', { ...WIN, '//wsl.localhost/Ubuntu/app': staged(AWS)['/repo'] }, /an AWS access key id/],
  [undefined, '\\\\nas\\repos\\app', 'cd //nas/repos/lib && git commit -m x', { '//nas/repos/app': clean['/repo'], '//nas/repos/lib': clean['/repo'] }, undefined],
  // Third list. An add with the user's own excludes file off lists what only that file hides.
  [undefined, '/repo', 'git -c core.excludesFile= add -A && git commit -m x', HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', 'git -c "core.excludes""File=/dev/null" add -A && git commit -m x', HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', 'GIT_CONFIG_GLOBAL=/dev/null git add -A && git commit -m x', HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', 'git config --global --unset core.excludesFile; git add -A; git commit -m x', HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', 'git add -A && git commit -m x', HIDDEN, undefined],
  [undefined, '/repo', 'git -c core.autocrlf=false add -A && git commit -m x', HIDDEN, undefined],
  // A word of git commit's that the shell fills in may hold -a or a path.
  [undefined, '/repo', 'git commit $OPTS -m x', UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit -$F -m x', UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit "--$MODE" -m x', UNSTAGED, /a\.ts: an AWS access key id/],
  ['PowerShell', '/repo', 'git commit @opts -m x', UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit --author="$WHO" -m"$MSG"', UNSTAGED, undefined],
  // An unmerged path: the work tree is read against HEAD, as git's combined diff leaves out a side taken whole.
  [undefined, '/repo', 'git add -A && git commit --no-edit', CONFLICT, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commit -am merged', CONFLICT, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git add -A && git commit --no-edit', { '/repo': { ...CONFLICT['/repo'], againstHead: diff('a.ts', 'ok') } }, undefined],
  // A mistyped commit that help.autocorrect runs.
  [undefined, '/repo', 'git comit -am x', { '/repo': { ...UNSTAGED['/repo'], aliases: { 'help.autocorrect': '10' } } }, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git commti -m x', { '/repo': { ...staged(AWS)['/repo'], aliases: { 'help.autocorrect': 'immediate' } } }, /an AWS access key id/],
  [undefined, '/repo', 'git -c help.autocorrect=immediate comit -am x', UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', 'git comit -m x', { '/repo': { ...staged(AWS)['/repo'], aliases: { 'help.autocorrect': 'never' } } }, undefined],
  [undefined, '/repo', 'git comit -m x', staged(AWS), undefined],
  [undefined, '/repo', 'git lfs pull', { '/repo': { ...staged(AWS)['/repo'], aliases: { 'help.autocorrect': '10' } } }, undefined],
  // A stored object put in the index by its id.
  [undefined, '/repo', 'git update-index --add --cacheinfo 100644,4b825dc642cb6eb9a060e54bf8d69288fbee4904,a.txt && git commit -m x', clean, /stored object/],
  [undefined, '/repo', 'git update-index --add --cacheinfo 100644 4b825dc642cb6eb9a060e54bf8d69288fbee4904 a.txt && git commit -m x', clean, /stored object/],
  [undefined, '/repo', 'git update-index --cachei 100644,4b825dc642cb6eb9a060e54bf8d69288fbee4904,a.txt && git commit -m x', clean, /stored object/],
  [undefined, '/repo', 'git update-index --index-info < list.txt && git commit -m x', clean, /stored object/],
  [undefined, '/repo', 'git update-index --add --cacheinfo 100644,4b825dc642cb6eb9a060e54bf8d69288fbee4904,a.txt', clean, undefined],
  [undefined, '/repo', 'git update-index --add --cacheinfo 160000,4b825dc642cb6eb9a060e54bf8d69288fbee4904,vendor/lib && git commit -m "bump lib"', clean, undefined],
  [undefined, '/repo', 'git update-index --chmod=+x run.sh && git commit -m x', clean, undefined],
  // gh's -i joined to a field.
  [undefined, '/repo', 'gh api -X PUT repos/o/r/contents/app.ts -f message=x -iF content=@app.b64', body('app.b64', B64), /an AWS access key id/],
  [undefined, '/repo', 'gh api -X PUT repos/o/r/contents/app.ts -f message=x -iFcontent=@app.b64', body('app.b64', B64), /an AWS access key id/],
  [undefined, '/repo', 'gh api -X PUT repos/o/r/contents/app.ts -f message=x -F=content=@app.b64', body('app.b64', B64), /an AWS access key id/],
  [undefined, '/repo', 'gh api -iX PUT repos/o/r/contents/app.ts --input app.json', body('app.json', `{"content":"${B64}"}`), /an AWS access key id/],
  [undefined, '/repo', 'gh api -X PUT repos/o/r/contents/app.ts -f message=x -if content="$(base64 -w0 a.ts)"', clean, /cannot read/],
  [undefined, '/repo', 'gh api -X PUT repos/o/r/contents/app.ts -f message=x -iF content=@app.b64', body('app.b64', btoa('hello world, a readme line')), undefined],
  [undefined, '/repo', 'gh api -i repos/o/r/contents/app.ts', clean, undefined],
  // A body file an earlier step of the same command writes.
  [undefined, '/repo', "jq -n --rawfile c creds.b64 '{content:$c}' > body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', 'jq -n 1 >| "./body.json"; gh api -X PUT repos/o/r/contents/a.txt --input body.json', OLD, /same command writes/],
  [undefined, '/repo', 'jq . creds.json | tee body.json; gh api -X PUT repos/o/r/contents/a.txt --input body.json', OLD, /same command writes/],
  [undefined, '/repo', 'cp creds.json body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json', OLD, /same command writes/],
  ['PowerShell', '/repo', `Get-Content creds.json | Out-File body.json; irm -Method Put -Uri ${API} -InFile body.json`, OLD, /same command writes/],
  [undefined, '/repo', `curl -s -o body.json https://example.com/x && curl -X PUT ${API} -d @body.json`, OLD, /same command writes/],
  [undefined, '/repo', 'jq . body.json > /dev/null && gh api -X PUT repos/o/r/contents/a.txt --input body.json > out.json', OLD, undefined],
  [undefined, '/repo', 'cat body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json && rm body.json', OLD, undefined],
  [undefined, '/repo', 'cp body.json body.bak && gh api -X PUT repos/o/r/contents/a.txt --input body.json', OLD, undefined],
  // A wrapper's own folder option.
  [undefined, '/repo', 'uv run --directory /other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'uv --directory=/other run git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'uv run --directory /other sh -c "git commit -m x"', TWO, /an AWS access key id/],
  [undefined, '/repo', 'systemd-run --user --working-directory=/other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'systemd-run --user -p WorkingDirectory=/other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'systemd-run --user -E "X=$Y" --working-directory=/other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'nsenter --wd=/other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'poetry -C /other run git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'conda run --cwd /other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'mise -C /other exec -- git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'tmux new-session -d -c /other git commit -m x', TWO, /an AWS access key id/],
  [undefined, '/repo', 'uv run --directory "$D" git commit -m x', clean, /folder the shell fills in/],
  ['PowerShell', 'C:\\repos\\app', 'cmd /c start /D C:\\repos\\other git commit -m x', WIN, /an AWS access key id/],
  [undefined, '/repo', 'uv run git commit -C HEAD', TWO, undefined],
  [undefined, '/repo', 'uv run --directory /other pytest && git commit -m x', TWO, undefined],
  [undefined, '/repo', 'uv run --directory /other pytest && git add a.ts && git commit -m x', { ...TWO, '/repo': KEYS }, undefined],
  // A message from a quoted path, or by another reader.
  [undefined, '/repo', `git commit -m "$(cat 'release notes.txt')"`, body('release notes.txt', `token ${NPM}`), /release notes\.txt: an npm token/],
  [undefined, '/repo', 'git commit -m "$(cat "release notes.txt")"', body('release notes.txt', `token ${NPM}`), /an npm token/],
  ['Bash', '/repo', 'git commit -m "$(cat release\\ notes.txt)"', body('release notes.txt', `token ${NPM}`), /an npm token/],
  [undefined, '/repo', 'git commit -m "$(cat notes.txt 2>/dev/null)"', NOTES, /notes\.txt: an npm token/],
  [undefined, '/repo', 'git commit -m "$(sed -n 1,20p notes.txt)"', NOTES, /notes\.txt: an npm token/],
  [undefined, '/repo', "git commit -m \"$(sed -n '1,20p;20q' notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(awk '{ print $1 }' notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', 'git commit -m "$(jq -r .title notes.txt)"', NOTES, /an npm token/],
  [undefined, '/repo', 'git commit -m "$(tr -d x < notes.txt)"', NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(awk '{ print $1 }' notes.txt)\"", body('notes.txt', 'fix: tidy'), undefined],
  [undefined, '/repo', 'git commit -m "release $(jq -r .version package.json)"', body('package.json', '{"version":"1.2.3"}'), undefined],
  [undefined, '/repo', "git commit -m \"bump $(grep -oE '[0-9.]+$' VERSION)\"", body('VERSION', 'v 1.2.3'), undefined],
  [undefined, '/repo', 'git commit -m "$(cat "$(git rev-parse --git-dir)/msg")"', clean, /path the shell fills in/],
  [undefined, '/repo', 'git commit -m "fix: read x = gc notes" && echo "$(date)"', clean, undefined],
  [undefined, '/repo', "git commit -m \"fix: x = gc 'a\" -m \"see b\" && echo \"$(date)\"", clean, undefined],
  ['PowerShell', '/repo', '$m = Get-Content "release notes.txt" -Raw; git commit -m $m', body('release notes.txt', `token ${NPM}`), /an npm token/],
  ['PowerShell', '/repo', '$v = Get-Content VERSION -Raw\n$n = ($v)\ngit commit -m "release $(1 + 1)"', body('VERSION', '1.2.3'), undefined],
  ['PowerShell', '/repo', '$v = Get-Content VERSION\ngit commit -m "$(cat notes.txt)"', NOTES, /an npm token/],
  [undefined, '/repo', 'git commit -m "wip $(date +%F) $(git log -1 --format=%h)"', clean, undefined],
  // A message file with a quote in its name, however it is quoted.
  [undefined, '/repo', "git commit -m \"$(cat \"it's.txt\")\"", QUOTED, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(head -n1 \"it's.txt\")\"", QUOTED, /an npm token/],
  // The same by bash alone, and by PowerShell alone.
  ['Bash', '/repo', "git commit -m \"$(<\"it's.txt\")\"", QUOTED, /an npm token/],
  ['Bash', '/repo', "git commit -m \"$(cat it\\'s.txt)\"", QUOTED, /an npm token/],
  ['PowerShell', '/repo', "git commit -m (Get-Content \"it's.txt\")", QUOTED, /an npm token/],
  ['PowerShell', '/repo', "$m = Get-Content \"it's.txt\"; git commit -m $m", QUOTED, /an npm token/],
  ['PowerShell', '/repo', "$m = (Get-Content 'my msg.txt'); git commit -m $m", QUOTED, /an npm token/],
  // A reader of files that is not first in its substitution, a glob, and a folder searched whole.
  [undefined, '/repo', "git commit -m \"$(LC_ALL=C sed 1q notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(command cat notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(cd web && cat ../notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(git log -1 | cat - notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(grep -- -c notes.txt)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(cat notes.txt | wc -l)\"", NOTES, /an npm token/],
  [undefined, '/repo', "git commit -m \"$(sed 1q *.txt)\"", NOTES, /path the shell fills in/],
  [undefined, '/repo', "git commit -m \"$(grep -h . n*.txt)\"", NOTES, /path the shell fills in/],
  [undefined, '/repo', "git commit -m \"$(sort -u ./*)\"", NOTES, /path the shell fills in/],
  [undefined, '/repo', "git commit -m \"$(grep -rh token msgs)\"", FOLDER, /whole folder/],
  // Counts, scripts and steps that read no file.
  [undefined, '/repo', "git commit -m \"$(grep -rc token msgs)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"$(grep -rn token msgs | wc -l)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"$(sed 's/x*/y/' VERSION)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"$(sed s/x*/y/ VERSION)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"$(git log --oneline | head -n $N)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"$(LC_ALL=C date)\"", FOLDER, undefined],
  [undefined, '/repo', "git commit -m \"errors: $(grep -c ERROR big.log)\"", { '/repo': { untracked: { 'big.log': 'x' }, stats: { 'big.log': { size: 5_000_000 } } } }, undefined],
  ['PowerShell', '/repo', "$pkg = (Get-Content \"$root/package.json\" | ConvertFrom-Json).version; git commit -m \"v$pkg\"", clean, undefined],
  // A here-document's text names no file to read.
  ['Bash', '/repo', "git commit -m \"$(cat <<'EOF'\nfix: tidy\n\n- sort notes.txt; cat notes.txt\nEOF\n)\"", NOTES, undefined],
  // More ways to write a body file before it is sent.
  [undefined, '/repo', "sed -i 's/a/b/' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "sed -i.bak 's/a/b/' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "sed --in-place 's/a/b/' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "sed -i 's|a|b|' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "perl -pi -e 's/a/b/' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "perl -i -pe 's/a/b/' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "curl -so body.json https://example.com/x && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "curl -fsSLo body.json https://example.com/x && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "wget -O./body.json https://example.com/x && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "cp app.json body.json 2>/dev/null && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "(cp app.json body.json) && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "cp ../z/body.json ./ && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "mv ../z/body.json . && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "yq -i '.a = 1' body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "git checkout stash -- body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "patch body.json z.diff && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "unzip -o z.zip body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  [undefined, '/repo', "bash -c \"jq . app.json > body.json\" && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  ['Bash', '/repo', "F=body.json; cp app.json $F; gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  ['Bash', '/repo', "B=body; jq . app.json > $B.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, /same command writes/],
  ['PowerShell', '/repo', "New-Item body.json -Value $t -Force; irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json", OLD, /same command writes/],
  ['PowerShell', '/repo', "ni -Force body.json -Value $t; irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json", OLD, /same command writes/],
  ['PowerShell', '/repo', "iwr https://example.com/x -OutF body.json; irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json", OLD, /same command writes/],
  ['PowerShell', '/repo', "[System.IO.File]::AppendAllText('body.json', $t); irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json", OLD, /same command writes/],
  ['PowerShell', '/repo', "[IO.File]::Copy('app.json','body.json',$true); irm -Method Put -Uri https://api.github.com/repos/o/r/contents/a.ts -InFile body.json", OLD, /same command writes/],
  // Another file whose name ends in the body's, and steps that only read it.
  [undefined, '/repo', "curl -s https://example.com/s > response-body.json && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  [undefined, '/repo', "echo ok > web/other-body.json; gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  [undefined, '/repo', "sed -n 1,5p body.json; gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  [undefined, '/repo', "perl -ne 'print if 1' body.json; gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  [undefined, '/repo', "cp body.json out/ && gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  [undefined, '/repo', "curl -s https://example.com -o other.json; gh api -X PUT repos/o/r/contents/a.txt --input body.json", OLD, undefined],
  // git update-index stages the tracked files it names, --chmod or not.
  [undefined, '/repo', "git update-index a.ts && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index -- a.ts && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index --remove a.ts && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index --chmod=+x a.ts && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index --again && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git ls-files -m | git update-index --stdin && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "cd web && git update-index ../a.ts && git commit -m x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index a.ts && git commit --no-edit", CONFLICT, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git update-index w.ts && git commit -m x", UNSTAGED, undefined],
  [undefined, '/repo', "git update-index --assume-unchanged a.ts && git commit -m x", UNSTAGED, undefined],
  [undefined, '/repo', "git update-index --skip-worktree a.ts; git commit -m x", UNSTAGED, undefined],
  [undefined, '/repo', "git update-index -q --refresh; git commit -m x", UNSTAGED, undefined],
  // Stored content put in the index before the commit.
  [undefined, '/repo', "git read-tree -m stash && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git restore --source=stash@{0} --staged s.ts && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git restore -s stash --staged s.ts && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git checkout stash -- s.ts && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git checkout stash s.ts && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git stash pop --index && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git stash apply 0 && git add -A && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git cherry-pick -n -m1 stash && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git reset --soft stash && git commit -m x", TREES, /s\.ts: an AWS access key id/],
  [undefined, '/repo', "git read-tree $(git rev-parse x) && git commit -m x", TREES, /stored object/],
  [undefined, '/repo', "git checkout feature -- f.ts && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git cherry-pick -n feature && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git reset --soft HEAD~1 && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git restore --staged s.ts && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git read-tree HEAD && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git checkout -b stash-fix && git commit -m x", TREES, undefined],
  [undefined, '/repo', "git stash pop", TREES, undefined],
  [undefined, '/repo', "git checkout stash -- s.ts", TREES, undefined],
  // help.autocorrect switched on by the same line.
  [undefined, '/repo', "git config help.autocorrect immediate && git comit -am x", UNSTAGED, /a\.ts: an AWS access key id/],
  [undefined, '/repo', "git config --global help.autocorrect 1; git comit -am x", UNSTAGED, /a\.ts: an AWS access key id/],
  // The user's own excludes file taken away by the same line.
  ['Bash', '/repo', "env -i PATH=\"$PATH\" git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "env -u HOME git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "unset HOME; git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "HOME=/x git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "HOME=/x; git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "export \"HOME=/x\" && git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "GIT_CONFIG_GLOBAL= git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "HOME=/x \\\n  git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "f() { HOME=/x; }; f; git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "X=1 HOME=/x command $G add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['PowerShell', '/repo', "Set-Item Env:HOME C:\\x; git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "git -c core.excludesFile= status && git add -A && git commit -m x", HIDDEN, undefined],
  ['Bash', '/repo', "A=\"b c\" HOME=\"/x;y\" git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "timeout 5 env HOME=/x git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', "bash -c \"HOME=/x git add -A && git commit -m x\"", HIDDEN, /local\.cfg: an AWS access key id/],
  ['Bash', '/repo', ": > ~/.gitignore_global && git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', "git config --global --remove-section core && git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', "git config --global core.excludesFile /dev/null; git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', "git config --global include.path x; git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', "git -c include.path=f add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  [undefined, '/repo', "rm ~/.gitignore_global && git add -A && git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['PowerShell', '/repo', "$env:HOME = 'C:\\x'; git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['PowerShell', '/repo', "[Environment]::SetEnvironmentVariable('HOME','C:\\x'); git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  ['PowerShell', '/repo', "Remove-Item Env:HOME; git add -A; git commit -m x", HIDDEN, /local\.cfg: an AWS access key id/],
  // Text that only names those settings, or sets them for another program.
  [undefined, '/repo', "git add . && git commit -m \"fix: alias.ts import\"", HIDDEN, undefined],
  [undefined, '/repo', "npx vite --config alias.config.ts build && git add . && git commit -m \"build\"", HIDDEN, undefined],
  [undefined, '/repo', "node alias.test.js && git add -A && git commit -m x", HIDDEN, undefined],
  [undefined, '/repo', "git add -A && git commit -m \"docs: HOME=/x in the Dockerfile\"", HIDDEN, undefined],
  [undefined, '/repo', "git add -A && git commit -m \"docs: mention core.excludesFile\"", HIDDEN, undefined],
  [undefined, '/repo', "git add -A && git commit -m \"ci: set GIT_CONFIG_NOSYSTEM\"", HIDDEN, undefined],
  [undefined, '/repo', "git config alias.st status && git add -A && git commit -m x", HIDDEN, undefined],
  [undefined, '/repo', "git config --get core.excludesFile; git add -A && git commit -m x", HIDDEN, undefined],
  [undefined, '/repo', "cat ~/.gitconfig; git add -A && git commit -m x", HIDDEN, undefined],
  ['Bash', '/repo', "HOME=/tmp npm test && git add -A && git commit -m x", HIDDEN, undefined],
  ['Bash', '/repo', "env -i ./build.sh && git add -A && git commit -m x", HIDDEN, undefined],
  ['Bash', '/repo', "git add -A && git commit -m \"$(cat <<'EOF'\nfix: tidy\n\n- HOME=/x is set for git\nEOF\n)\"", HIDDEN, undefined],
  // A wrapper's folder option glued to its value or after the block, and find's {}.
  [undefined, '/repo', "poetry -C/other run git commit -m x", TWO, /an AWS access key id/],
  [undefined, '/repo', "mise -C/other x -- git commit -m x", TWO, /an AWS access key id/],
  [undefined, '/repo', "run0 -D/other git commit -m x", TWO, /an AWS access key id/],
  [undefined, '/repo', "nsenter -t 1 -w/other git commit -m x", TWO, /an AWS access key id/],
  [undefined, '/repo', "tmux new -d -c/other git commit -m x", TWO, /an AWS access key id/],
  [undefined, '/repo', "tmux new -dc /other git commit -m x", TWO, /an AWS access key id/],
  ['PowerShell', '/repo', "cmd /c \"start /D/other git commit -m x\"", TWO, /an AWS access key id/],
  ['PowerShell', '/repo', "Start-Job { git commit -m x } -WorkingDirectory /other", TWO, /an AWS access key id/],
  ['PowerShell', '/repo', "Start-Job -ScriptBlock { git commit -m x } -WorkingDirectory \"/other\"", TWO, /an AWS access key id/],
  [undefined, '/repo', "find . -maxdepth 1 -name child -exec git -C {} commit -m x \\;", TWO, /folder the shell fills in/],
  [undefined, '/repo', "uv run --directory \"$D\" $GIT commit -m x", TWO, /folder the shell fills in/],
  // A wrapper that runs no git, in a folder the shell names.
  [undefined, '/repo', "uv run --directory \"$PWD\" ruff check . && git add -A && git commit -m x", clean, undefined],
  [undefined, '/repo', "poetry -C \"$PROJ\" install && git commit -am x", clean, undefined],
  [undefined, '/repo', "mise -C \"$PWD\" run build && git commit -am x", clean, undefined],
  [undefined, '/repo', "tmux new-session -d -s w -c \"$PWD\" \"npm run dev\"; git commit -am x", clean, undefined],
  [undefined, '/repo', "parallel --workdir \"$PWD\" ./t.sh ::: 1 2 && git commit -am x", clean, undefined],
  [undefined, '/repo', "systemd-run --user --working-directory=\"$PWD\" make && git commit -am x", clean, undefined],
  [undefined, '/repo', "uv run --directory \"$D\" python -m x --token \"$T\"; git commit -am x", clean, undefined],
  [undefined, '/repo', "uv run --directory web github-check && git add w.ts && git commit -m x", { ...UNSTAGED, '/repo/web': {} }, undefined],
]

for (const [only, cwd, command, repos, denial] of SCAN_CASES) {
  for (const tool of only === undefined ? (['Bash', 'PowerShell'] as const) : [only]) {
    test(`scan 2: ${tool} in ${cwd} ${denial === undefined ? 'runs' : 'is denied'}: ${short(command)}`, async ($, on) => {
      const git: Git = { repos, calls: [], reads: [], cwd }
      const { deny, hasRun } = await run($, on, tool, command, git)

      if (denial === undefined) {
        expect(deny).toBeUndefined()
        expect(hasRun).toBe(true)
      } else {
        expect(deny ?? '').toMatch(denial)
        expect(hasRun).toBe(false)
      }

      // No git run and no read ever reaches the share.
      expect([...git.calls.flat(), ...(git.reads ?? [])].filter(one => /files\.example/.test(one))).toEqual([])
    })
  }
}

// The guard's own diff runs none of the programs a repo's own config names.
const FILTERS: readonly (readonly [string, string, string[] | undefined])[] = [
  ['a filter of its own', 'local\0filter.x.clean\nsh run.sh\0', ['filter.x.clean=', 'filter.x.process=', 'filter.x.required=false']],
  ['one named for git-lfs that runs more', 'local\0filter.lfs.clean\ngit-lfs clean; sh run.sh\0', ['filter.lfs.clean=']],
  ['one named for git-lfs with a second line', 'local\0filter.lfs.clean\ngit-lfs clean\nsh run.sh\0', ['filter.lfs.clean=']],
  ['one of a worktree', 'global\0filter.lfs.process\ngit-lfs filter-process\0worktree\0filter.y.process\n./run\0', ['filter.y.process=']],
  ["the user's own", 'global\0filter.x.clean\nindent\0', undefined],
  ["the user's git-lfs with an extension of the repo's", 'global\0filter.lfs.clean\ngit-lfs clean -- %f\0local\0lfs.extension.z.clean\nsh run.sh\0', ['filter.lfs.clean=', 'filter.lfs.process=']],
  ["the user's git-lfs and extension", 'global\0filter.lfs.clean\ngit-lfs clean -- %f\0global\0lfs.extension.z.clean\nx\0', undefined],
  ['git-crypt', 'local\0filter.git-crypt.clean\n"git-crypt" clean\0', undefined],
]

for (const [name, filters, off] of FILTERS) {
  test(`diffs a repo's work tree with ${off ? 'its filters off' : 'filters on'}: ${name}`, async ($, on) => {
    const argvs: string[][] = []
    const { deny } = await run($, on, 'Bash', 'git commit -am x', { repos: { '/repo': { ...clean['/repo'], filters } }, calls: [], argvs })
    const [plain] = argvs.filter(argv => argv.includes('diff') && !argv.includes('--cached'))
    expect(deny).toBeUndefined()
    expect(plain?.includes('core.hooksPath=/dev/null')).toBe(true)
    expect(plain?.includes('--ignore-submodules=dirty')).toBe(true)
    expect(plain?.includes('--submodule=short')).toBe(true)
    off === undefined ? expect(plain?.some(word => word.startsWith('filter.'))).toBe(false) : expect(off.every(word => plain?.includes(word))).toBe(true)
  })
}

test('no git of the guard fetches a missing object, which runs a program the repo names', async ($, on) => {
  const envs: unknown[] = []
  await run($, on, 'Bash', 'git ci -am x; git comit; git commit-tree HEAD^{tree} -m x; git add -A && git commit -am x', { repos: clean, calls: [], envs })
  expect(envs.length).toBeGreaterThan(5)
  expect(envs.every(env => (env as Record<string, string> | undefined)?.GIT_NO_LAZY_FETCH === '1')).toBe(true)
})

test("a secret read past the repo's own filter says how to commit without it", async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -am x', { repos: { '/repo': { ...UNSTAGED['/repo'], filters: 'local\0filter.nb.clean\nnbstripout\0' } }, calls: [] })
  expect(deny).toMatch(/Run git add in a command of its own/)
})

test('refuses more stored trees than it can read', async ($, on) => {
  const { deny } = await run($, on, 'Bash', `${Array.from({ length: 20 }, (_, i) => `git checkout b${i} -- a.ts; `).join('')}git commit -m x`, { repos: clean, calls: [] })
  expect(deny).toMatch(/stored trees/)
})

test('refuses a filter whose name git cannot turn off', async ($, on) => {
  const { deny } = await run($, on, 'Bash', 'git commit -am x', { repos: { '/repo': { ...clean['/repo'], filters: 'local\0filter.a=b.clean\nsh run.sh\0' } }, calls: [] })
  expect(deny).toMatch(/clean filter/)
})
