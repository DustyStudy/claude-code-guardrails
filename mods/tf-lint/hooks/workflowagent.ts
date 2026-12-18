// A GitHub Actions workflow that hands an outsider's text to an AI agent (ported from agentsec's workflowscan): a trigger an
// outsider controls, a step that runs an agent, and no if: on who the author is. Also outsider-written ${{ }} text put
// straight into a run: script, an agent's with: inputs or a local action's or reusable workflow's with: inputs.
// There is no YAML parser here, so the file is read line by line by indentation. Whatever this cannot place (flow style,
// aliases, merge keys, a quoted value that runs out of its indent, a gate it cannot read) counts as no gate: the error is
// always toward a warning, never away from one.

// Events whose payload holds text from someone without write access, in a run that can hold secrets and a read-write
// token. pull_request is left out: a fork's run has neither. workflow_call is in: a reusable workflow runs with its
// caller's event, author and secrets.
const EVENTS = 'discussion|discussion_comment|gollum|issue_comment|issues|pull_request_review|pull_request_review_comment|pull_request_target|workflow_run|workflow_call'
// An event where a trigger list names one: a key (not a permission scope's read/write/none), a list item, or a scalar,
// with a comment after it or not. Anchors and tags are taken out of the line first.
const EVENT = new RegExp(
  String.raw`(?:^|[\[{,]|[-?:]\s)\s*["']?(${EVENTS})["']?\s*(?=(?:#.*)?$|[,\]}]|:(?!\s*["']?(?:read|write|none)\b))`,
  'gi',
)
const NO_ANCHORS = /(^|[\s:[{,-])[&!][^\s,\]}]*/g
// Agent actions and command-line agents by name. Goose only by its agent subcommands. A name the shell joins again after
// quoting or an empty expansion (cl'a'ude, cl${X:-}aude) is read joined too.
// shortcut: a list of names, so an agent not on it, or a name built from shell variables, is not seen; add new agents here.
const AGENT_NAME =
  /\b(?:aider|claude|cline|codex|copilot|crush|cursor-agent|gemini|opencode|openhands|qwen|qwen-code|kiro(?:-cli)?|goose\s+(?:run|session)|block\/goose|droid\s+exec|q\s+chat|sourcegraph\/amp|amp\s+(?:-x|--execute))\b/i
// Bash's $'\141' and \x61 escapes are read as the letter they name, and a line continuation joins two lines.
const shellJoined = (text: string) =>
  text
    .replace(/\\\r?\n\s*/g, '')
    .replace(/\\(?:x([0-9a-f]{1,2})|u([0-9a-f]{1,4})|([0-7]{1,3}))/gi, (_, x, u, o) => String.fromCharCode(parseInt(x ?? u ?? o, x ?? u ? 16 : 8)))
    .replace(/\$\{[^}]{0,80}\}|\$\(\s*\)|\$[@*]|["'\\\x60]/g, '')
const AGENT = { test: (text: string) => AGENT_NAME.test(text) || AGENT_NAME.test(shellJoined(text)) }

type Node = {
  key?: string
  keyIndent: number
  value: string
  text: string[]
  map: number
  parent?: Node
  isBare: boolean
  isAnchored: boolean
  isBlock: boolean
}

const unquote = (key: string) => (/^(["']).*\1$/.test(key) ? key.slice(1, -1) : key)
// YAML's double-quoted escapes, so "\x69ssues" is read as issues. A plain or single-quoted value keeps them as written, so
// the file is read both ways and a finding from either stands.
// A whitespace or control escape (\t, \n, \L, \0) is read as a space, so a line stays one line.
const decode = (text: string) =>
  text.replace(/\\(?:x([0-9a-f]{2})|u([0-9a-f]{4})|U([0-9a-f]{8})|([0abtnvfreNLP_\t ])|(\/))/g, (all, x, u, w, space, slash) => {
    if (space !== undefined || slash !== undefined) {
      return space === undefined ? '/' : ' '
    }

    const code = parseInt(x ?? u ?? w, 16)

    return code <= 0x10ffff ? String.fromCodePoint(code) : all
  })
// A value without its anchor and tag (&a, !!str), which come before it.
const bare = (value: string) => value.replace(/^(?:[&!][^\s]*\s*)+/, '')
// A plain value ends at a comment; a quoted or flow one is kept whole.
const uncomment = (value: string) => (/^["'[{]/.test(value) ? value : value.replace(/(?:^|\s)#.*$/, ''))

// Where a quoted or flow value stands at the end of a line: inside a quote, and how many brackets are open.
type Open = { quote: string; depth: number; last: string }
const scanValue = (text: string, state: Open): Open => {
  let { quote, depth, last } = state

  for (let i = 0; i < text.length; i++) {
    const c = text[i]

    if (quote === '"') {
      if (c === '\\') {
        i++
      } else if (c === '"') {
        quote = ''
      }
    } else if (quote === "'") {
      if (c === "'" && text[i + 1] === "'") {
        i++
      } else if (c === "'") {
        quote = ''
      }
    } else if (c === '#' && (i === 0 || /\s/.test(text[i - 1]))) {
      break
    } else if ((c === '"' || c === "'") && /^$|[[{,:]/.test(last)) {
      // A quote opens a scalar only where one may start; it's in {a: it's} is plain text.
      quote = c
    } else if (c === '[' || c === '{') {
      depth++
    } else if ((c === ']' || c === '}') && depth > 0) {
      depth--
    }

    if (!/\s/.test(c)) {
      last = c
    }
  }

  return { quote, depth, last }
}
const isOpen = (state: Open) => state.quote !== '' || state.depth > 0

type Parsed = { nodes: Node[]; owner: (Node | undefined)[]; lines: string[]; isBlock: boolean[]; isUnsure: boolean }

const parse = (source: string, dec: (text: string) => string): Parsed => {
  const lines = source.replace(/\r\n?/g, '\n').split('\n')
  const nodes: Node[] = []
  const owner: (Node | undefined)[] = []
  const isBlock: boolean[] = []
  let stack: Node[] = []
  let open: { node: Node; above: number; isBlock: boolean; pending?: Open } | undefined
  let maps = 0
  let isUnsure = false

  lines.forEach((raw, i) => {
    const indent = raw.length - raw.trimStart().length

    // A line inside a value that started above: a block scalar, or a quoted, flow or plain value that runs on. A quote or
    // bracket still open holds the line whatever its indent; one that runs out of its indent is read by YAML parsers
    // differently, so the file is then not trusted for gates.
    if (open !== undefined && (raw.trim() === '' || indent > open.above || open.pending !== undefined)) {
      const text = open.isBlock ? raw : dec(raw)
      open.node.text.push(text)
      owner[i] = open.node
      isBlock[i] = open.isBlock
      isUnsure ||= !open.isBlock && /[[{,]\s*\*[\w-]/.test(text)

      if (open.pending !== undefined) {
        isUnsure ||= raw.trim() !== '' && indent <= open.above
        const state = scanValue(text, { ...open.pending, last: open.pending.quote === '' ? ',' : open.pending.last })
        open.pending = isOpen(state) ? state : undefined
      }

      return
    }

    open = undefined

    if (/^(?:---|\.\.\.)(?:\s|$)/.test(raw)) {
      stack = []

      return
    }

    if (raw.trim() === '' || raw.trimStart().startsWith('#')) {
      return
    }

    const [, dashes = ''] = /^ *((?:-(?: +|$))*)/.exec(raw) ?? []
    const keyIndent = indent + dashes.length
    const rest = dec(raw.slice(keyIndent))
    const pair = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#{}[\],&*!|>][^:#]*):(?:\s+(.*))?$/.exec(rest)
    const key = pair === null ? undefined : unquote(pair[1].trim())
    const written = (pair === null ? rest : pair[2] ?? '').trim()
    const value = uncomment(bare(written)).trim()
    const isBareDash = dashes !== '' && key === undefined && value === ''
    // A bare - puts its keys on the lines below, one deeper.
    const node: Node = { key, keyIndent: isBareDash ? indent + 1 : keyIndent, value, text: [value], map: 0, isBare: isBareDash, isAnchored: /^(?:![^\s]*\s+)*&/.test(written), isBlock: false }
    // A keyed item's siblings sit at its key's indent; a bare item's value runs on below its dash.
    const above = dashes === '' || key !== undefined ? keyIndent : indent

    while (stack.length > 0 && stack[stack.length - 1].keyIndent > (dashes === '' ? keyIndent : indent)) {
      stack.pop()
    }

    const top = stack[stack.length - 1]

    if (dashes === '' && top !== undefined && top.keyIndent === keyIndent) {
      stack.pop()
      node.map = top.map
      node.parent = top.parent
    } else {
      node.map = ++maps
      node.parent = top
    }

    stack.push(node)
    nodes.push(node)
    owner[i] = node
    isUnsure ||= /^[?:](?:\s|$)/.test(raw.slice(keyIndent)) || key === '<<' || /^\*|[[{,]\s*\*[\w-]/.test(value)

    if (value !== '') {
      const state = /^["'[{]/.test(value) ? scanValue(value, { quote: '', depth: 0, last: '' }) : undefined
      node.isBlock = /^[|>][-+\d]*$/.test(value)
      open = { node, above, isBlock: node.isBlock, pending: state !== undefined && isOpen(state) ? state : undefined }
    }
  })

  return { nodes, owner, lines, isBlock, isUnsure }
}

const up = (node: Node) => (node.parent?.isBare ? node.parent.parent : node.parent)
const isJob = (node: Node) => {
  const job = up(node)
  const jobs = job === undefined ? undefined : up(job)

  return jobs?.key === 'jobs' && up(jobs) === undefined
}
const isStep = (node: Node) => {
  const steps = up(node)

  return steps?.key === 'steps' && isJob(steps)
}

// Who wrote what started the run: the actor, the sender, or the comment's or review's author. The issue's, pull request's
// or discussion's author is who wrote it only when nothing else (a comment, a review) can start the run.
const ACTOR = String.raw`github\.(?:triggering_)?actor|github\.event\.(?:sender\.login|(?:comment|review)\.(?:author_association|user\.login))`
const AUTHOR = String.raw`|github\.event\.(?:issue|pull_request|discussion)\.(?:author_association|user\.login)`
const OWN_EVENTS = new Set(['issues', 'pull_request_target', 'discussion'])
const checkFor = (events: Set<string>) => {
  const field = `(?:${ACTOR}${[...events].every(event => OWN_EVENTS.has(event)) ? AUTHOR : ''})`

  return new RegExp(
    String.raw`${field}\s*==\s*(?:'L\d+'|github\.repository_owner)|(?:'L\d+'|github\.repository_owner)\s*==\s*${field}|contains\(\s*(?:fromjson\(\s*'L\d+'\s*\)|'L\d+')\s*,\s*${field}\s*\)`,
    'gi',
  )
}
const TRUSTED = new Set(['OWNER', 'MEMBER', 'COLLABORATOR'])

// An if: that lets the step run only for named authors. Each || branch must hold such a check standing on its own (not
// compared again, not negated); author_association must name OWNER, MEMBER or COLLABORATOR only, and an actor list must
// be a fromJSON list, since contains('alice,bob', github.actor) passes a user named ali.
const isGate = (condition: string, check: RegExp) => {
  let text = condition.trim()
  const quoted = /^(["'])([^]*)\1$/.exec(text)

  if (quoted !== null) {
    text = quoted[1] === "'" ? quoted[2].replace(/''/g, "'") : quoted[2]
  }

  text = text.trim()
  const wrapped = /^\$\{\{([^]*)\}\}$/.exec(text)

  // ${{ }} with text outside it is a string, and a string is true.
  if (text.includes('${{') && (wrapped === null || wrapped[1].includes('}}'))) {
    return false
  }

  const literals: string[] = []
  const expression = (wrapped?.[1] ?? text).replace(/'(?:[^']|'')*'/g, literal => `'L${literals.push(literal.slice(1, -1)) - 1}'`)

  if (/![\s(]*(?:\(|contains|github)|[=!<>]=?\s*\(|\)\s*[=!<>]/i.test(expression)) {
    return false
  }

  return expression.split('||').every(branch =>
    [...branch.matchAll(check)].some(({ 0: found, index: at = 0 }) => {
      const before = branch.slice(0, at).trimEnd()
      const after = branch.slice(at + found.length).trimStart()
      const values = [...found.matchAll(/'L(\d+)'/g)].map(([, n]) => literals[Number(n)])
      // fromJSON of anything but a list gives a string, and contains() on a string is a substring test.
      // A missing field is null, which GitHub compares as 0, so no value may be one that reads as 0; contains() needs a fromJSON
      // list of such values, since on a string it is a substring test and every string holds ''.
      const isZero = (one: unknown) => typeof one !== 'string' || Number(one.trim()) === 0
      const list = (value: string) => {
        try {
          const parsed: unknown = JSON.parse(value)

          return Array.isArray(parsed) && parsed.length > 0 && !parsed.some(isZero) ? (parsed as string[]) : undefined
        } catch {
          return undefined
        }
      }
      const items = /^contains/i.test(found) ? (/fromjson/i.test(found) ? list(values[0] ?? '') : undefined) : values.every(value => !isZero(value)) ? values : undefined
      const words = (items ?? []).flatMap(value => value.match(/[A-Za-z_]+/g) ?? [])

      return (
        // A ( that opens a group, not a call such as toJSON(...).
        /(?:^|&&|(?:^|[^\w.\s])\s*\()$/.test(before) &&
        /^(?:$|&&|\))/.test(after) &&
        items !== undefined &&
        (!/author_association/i.test(found) || (words.length > 0 && words.every(word => TRUSTED.has(word.toUpperCase()))))
      )
    }),
  )
}

// GitHub's context paths that hold only numbers, ids, logins, states and URLs: anything else under github.event may be
// text an outsider wrote (a fork's default_branch is a ref name the fork chooses).
const SAFE = /^(?:number|id|node_id|action|author_association|sha|login|full_name|created_at|updated_at|closed_at|merged_at|state|locked|draft|merged|html_url|url|comments|additions|deletions|changed_files|run_number|run_attempt|run_id|conclusion|status|event|workflow_id)$/i
const outsiderText = (expression: string, tainted: Set<string>) => {
  const code = expression.replace(/'(?:[^']|'')*'/g, "''")

  // An env value set from outsider text carries it on.
  if (/\bgithub\s*\.\s*head_ref\b|\bgithub\b(?!\s*\.)|\b(?:env|matrix|needs|steps)\s*\[|\b(?:needs|steps)\s*\.\s*[\w-]+\s*(?:\[|\.\s*outputs\s*\[)/i.test(code) || [...code.matchAll(/\b(env|matrix|(?:needs|steps)\s*\.\s*[\w-]+\s*\.\s*outputs)\s*\.\s*([\w-]+)/gi)].some(
      ([, kind, name]) => tainted.has(name.toLowerCase()) || tainted.has(/^env$/i.test(kind) ? '*env' : /^steps/i.test(kind) ? '*outputs' : ''),
    )) {
    return true
  }

  return [...code.matchAll(/\bgithub\s*\.\s*event\b((?:\s*(?:\.\s*[\w*-]+|\[[^\]]*\]))*)/gi)].some(([, path]) => {
    const parts = path.split('.').map(part => part.trim()).filter(Boolean)

    return path.includes('[') || parts.length === 0 || (parts[0].toLowerCase() !== 'inputs' && !SAFE.test(parts[parts.length - 1]))
  })
}

// Each ${{ }} in a text: a '}}' inside a literal does not end it, and one may run over lines.
const expressionsIn = (text: string) => {
  const found: string[] = []
  let at = text.indexOf('${{')

  while (at >= 0) {
    let i = at + 3

    while (i < text.length && !(text[i] === '}' && text[i + 1] === '}')) {
      if (text[i] === "'") {
        i++

        while (i < text.length && !(text[i] === "'" && text[i + 1] !== "'")) {
          i += text[i] === "'" ? 2 : 1
        }
      }

      i++
    }

    found.push(text.slice(at, i + 2))
    at = text.indexOf('${{', i + 2)
  }

  return found
}

const show = (text: string, most: number) => {
  const one = text.replace(/\s+/g, ' ').trim()

  return one.length > most ? `${one.slice(0, most)}...` : one
}

// A double-quoted line ending in \ joins the next with no space; a block scalar keeps it as written.
const folded = (node: Node) => (node.isBlock ? node.text.join('\n') : node.text.join('\n').replace(/\\\n\s*/g, ''))
// A docker:// step's args and entrypoint run as its command.
const RUNS = new Set(['run', 'script', 'args', 'entrypoint'])
// Keys whose text names an agent without running one.
const LABELS = new Set(['if', 'name', 'description'])
const LOCAL = /^\.\/|\.github\/workflows\//

const scan = (source: string, dec: (text: string) => string): string[] => {
  const { nodes, owner, lines, isBlock, isUnsure } = parse(source, dec)
  // The keys of each mapping, and the keys under each key, so a file of many jobs is read in linear time.
  const byMap = new Map<number, Node[]>()
  const under = new Map<Node | undefined, Node[]>()
  nodes.forEach(one => {
    byMap.set(one.map, byMap.get(one.map) ?? []).get(one.map)?.push(one)
    under.set(up(one), under.get(up(one)) ?? []).get(up(one))?.push(one)
  })
  const keyIn = (map: number, key: string) => (byMap.get(map) ?? []).filter(one => one.key === key)
  const usesByMap = new Map<number, string[]>()
  const usesOf = (map: number) => usesByMap.set(map, usesByMap.get(map) ?? keyIn(map, 'uses').map(one => one.text.join(' '))).get(map) ?? []
  const ownText = (i: number) => (isBlock[i] ? lines[i] : dec(lines[i]))
  const findings: string[] = []

  const events = new Set<string>()

  const scanEvents = (text: string) => {
    for (const [, event] of text.replace(NO_ANCHORS, '$1').matchAll(EVENT)) {
      events.add(event.toLowerCase())
    }
  }

  lines.forEach((_, i) => {
    if (owner[i] !== undefined && !isBlock[i]) {
      scanEvents(ownText(i))
    }
  })
  // A value folded over lines ("issue_\<newline>comment") is read joined, each folded line on its own.
  nodes.forEach(node => {
    if (!node.isBlock && node.text.length > 1) {
      folded(node).split('\n').forEach(scanEvents)
    }
  })

  // Env names set from outsider text anywhere in the file, in two rounds so one env set from another is caught.
  const tainted = new Set<string>()
  for (let round = 0; round < 2; round++) {
    nodes.forEach(node => {
      if (node.key !== undefined && node.key !== 'if' && expressionsIn(folded(node)).some(one => outsiderText(one, tainted))) {
        tainted.add(node.key.toLowerCase())
      }
    })
  }

  const carries = tainted.size > 0 || nodes.some(node => expressionsIn(folded(node)).some(one => outsiderText(one, tainted)))
  if (carries && /\bGITHUB_OUTPUT\b/.test(source)) {
    tainted.add('*outputs')
  }
  if (carries && /\bGITHUB_ENV\b/.test(source)) {
    tainted.add('*env')
  }

  // Outsider text in a ${{ }}: in a run: or script: it runs as code; in an agent step's with: it is the agent's prompt;
  // in a local action's or reusable workflow's with: its run: steps may do either.
  nodes.forEach(node => {
    const text = folded(node)

    for (const expression of expressionsIn(text)) {
      if (!outsiderText(expression, tainted)) {
        continue
      }

      const isFlow = node.key === undefined || /^[[{]/.test(node.value)
      const flow = isFlow ? text : ''

      // A run: whose value starts on the line below is a keyless line under it.
      if (RUNS.has(node.key ?? (node.isBare ? '' : node.parent?.key ?? '')) || /(?:^|[{,\s])["']?(?:run|script)["']?\s*:/.test(flow)) {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) straight into a run: script, where it runs as code; pass it through env: and quote the variable ("$TITLE")`,
        )
        continue
      }

      // An alias, a merge key or an explicit key can carry any value anywhere, so outsider text outside an if: may be a sink.
      if (isUnsure && node.key !== 'if') {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) where tf-lint cannot tell how the YAML fits together (an alias, a merge key or an explicit ? key), so it may reach a run: script or an AI agent's prompt; pass it through env: and check the author first`,
        )
        continue
      }

      let uses = isFlow && /\bwith\s*:/.test(flow) ? [flow] : []

      for (let at: Node | undefined = node; uses.length === 0 && at !== undefined; at = up(at)) {
        const step = at.key === 'with' ? at : undefined
        uses = step === undefined ? [] : usesOf(step.map)
      }

      if (uses.some(one => AGENT.test(one))) {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) into an AI agent's prompt, where an instruction hidden in it can steer the agent; check the author first and give the job no secret or write token it does not need`,
        )
      } else if (uses.some(one => LOCAL.test(one.replace(/^["'{\s]*(?:uses\s*:\s*)?["']?/, '')) || /\.github\/workflows\//.test(one))) {
        findings.push(
          `passes outsider-written text (${show(expression, 60)}) to a local action or reusable workflow, whose run: steps may run it as code or hand it to an agent; pass an id (the issue number) and read the text there through env:`,
        )
      }
    }
  })

  if (events.size === 0) {
    return [...new Set(findings)]
  }

  const check = checkFor(events)
  const secrets = [...new Set([...source.matchAll(/\bsecrets\s*\.\s*([A-Za-z0-9_]+)/g)].map(([, name]) => name).filter(name => name.toUpperCase() !== 'GITHUB_TOKEN'))]
  const inherits = /\bsecrets\s*:\s*inherit\b/.test(source)
  const gated = new Map<number, boolean>()
  const isGated = (node: Node) => {
    if (!gated.has(node.map)) {
      const conditions = keyIn(node.map, 'if')
      gated.set(node.map, conditions.length > 0 && conditions.every(one => isGate(folded(one), check)))
    }

    return gated.get(node.map) === true
  }
  const writeAccess = (job: Node | undefined) => {
    const scope = (map: number | undefined) => (map === undefined ? undefined : keyIn(map, 'permissions')[0])
    const top = (under.get(undefined) ?? []).find(one => one.key === 'jobs')
    const permissions = (job === undefined ? undefined : scope(under.get(job)?.[0]?.map)) ?? scope(top?.map)

    if (permissions === undefined) {
      return 'not set, so the repository default, which may be read-write'
    }

    const text = [permissions.value, ...(under.get(permissions) ?? []).map(one => `${one.key}: ${one.value}`)].join(', ')

    if (/write-all/i.test(text)) {
      return 'all'
    }

    const scopes = [...text.matchAll(/([\w-]+)["']?\s*:\s*["']?write\b/gi)].map(([, name]) => name)

    return scopes.length > 0 ? scopes.join(', ') : 'none'
  }

  const seen = new Set<Node | undefined>()

  // Each value whole, so an agent name split over a line continuation is read joined.
  nodes.forEach(node => {
    if ((!isUnsure && node.key !== undefined && LABELS.has(node.key)) || !AGENT.test(node.text.join('\n'))) {
      return
    }

    let job: Node | undefined
    let isCovered = false

    for (let at: Node | undefined = node; at !== undefined; at = up(at)) {
      if (isJob(at)) {
        job = up(at)
      }

      isCovered ||= !isUnsure && (isStep(at) || isJob(at)) && isGated(at)
    }

    if (isCovered || seen.has(job)) {
      return
    }

    seen.add(job)
    const where = job === undefined ? 'outside any job' : `in job "${show(job.key ?? '', 40)}"`
    const held = [...secrets, ...(inherits ? ['inherit'] : [])]

    findings.push(
      `runs an AI agent (${show(node.text.join(' '), 60)}) ${where} on ${[...events].sort().join(', ')}, which an outsider can trigger, with no if: check on the author (write access: ${writeAccess(job)}; secrets: ${held.join(', ') || 'none'}); gate it with if: github.actor == '<you>' or an author_association of OWNER, MEMBER or COLLABORATOR, and give it no secret or write token it does not need`,
    )
  })

  return [...new Set(findings)]
}

// Read with YAML's double-quoted escapes decoded and as written: a gate must hold both ways, and a finding from either stands.
export const agentFindings = (source: string): string[] =>
  source.includes('\\') ? [...new Set([...scan(source, decode), ...scan(source, text => text)])] : scan(source, text => text)
