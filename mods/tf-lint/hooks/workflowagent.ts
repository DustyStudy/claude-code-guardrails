// A GitHub Actions workflow that hands an outsider's text to an AI agent (ported from agentsec's workflowscan): a trigger an
// outsider controls, a step that runs an agent, and no if: on who the author is. Also outsider-written ${{ }} text put
// straight into a run: script or an agent's with: inputs.
// There is no YAML parser here, so the file is read line by line by indentation. Whatever this cannot place (flow style,
// aliases, merge keys, a gate it cannot read) counts as no gate: the error is always toward a warning, never away from one.

// Events whose payload holds text from someone without write access, in a run that can hold secrets and a read-write
// token. pull_request is left out: a fork's run has neither. workflow_call is in: a reusable workflow runs with its
// caller's event, author and secrets.
const EVENTS = 'discussion|discussion_comment|gollum|issue_comment|issues|pull_request_review|pull_request_review_comment|pull_request_target|workflow_run|workflow_call'
// An event where a trigger list names one: a key (not a permission scope's read/write/none), a list item, or a scalar.
const EVENT = new RegExp(
  String.raw`(?:^|[\[{,]|-\s|:\s|&\S+\s)\s*["']?(${EVENTS})["']?\s*(?=$|[,\]}]|:(?!\s*["']?(?:read|write|none)\b))`,
  'gi',
)
// Agent actions and command-line agents by the name in uses:, run: or anywhere else. Goose only by its agent subcommands.
const AGENT_NAME = /\b(?:aider|claude|cline|codex|copilot|crush|cursor-agent|gemini|opencode|openhands|goose\s+(?:run|session)|block\/goose)\b/i

const AGENT = { test: (text: string) => AGENT_NAME.test(text) || AGENT_NAME.test(text.replace(/\$\{[^}]{0,80}\}|["'\\\x60]/g, '')) }

type Node = {
  key?: string
  keyIndent: number
  value: string
  text: string[]
  map: number
  parent?: Node
  isBare: boolean
  isAnchored: boolean
}

const unquote = (key: string) => (/^(["']).*\1$/.test(key) ? key.slice(1, -1) : key)
// YAML's double-quoted escapes, so "\x69ssues" is read as issues. Applied to everything outside block scalars.
const decode = (text: string) =>
  text.replace(/\\x([0-9a-f]{2})|\\u([0-9a-f]{4})|\\U([0-9a-f]{8})/gi, (all, x, u, w) => {
    const code = parseInt(x ?? u ?? w, 16)

    return code <= 0x10ffff ? String.fromCodePoint(code) : all
  })
// A value without its anchor and tag (&a, !!str), which come before it.
const bare = (value: string) => value.replace(/^(?:[&!][^\s]*\s*)+/, '')
// A plain value ends at a comment; a quoted or flow one is kept whole.
const uncomment = (value: string) => (/^["'[{]/.test(value) ? value : value.replace(/(?:^|\s)#.*$/, ''))

type Parsed = { nodes: Node[]; owner: (Node | undefined)[]; lines: string[]; isBlock: boolean[]; hasAlias: boolean }

const parse = (source: string): Parsed => {
  const lines = source.replace(/\r\n?/g, '\n').split('\n')
  const nodes: Node[] = []
  const owner: (Node | undefined)[] = []
  const isBlock: boolean[] = []
  let stack: Node[] = []
  let open: { node: Node; above: number; isBlock: boolean } | undefined
  let maps = 0
  let hasAlias = false

  lines.forEach((raw, i) => {
    const indent = raw.length - raw.trimStart().length

    // A line inside a value that started above (a block scalar, or a quoted, flow or plain value that runs on).
    if (open !== undefined && (raw.trim() === '' || indent > open.above)) {
      const text = open.isBlock ? raw : decode(raw)
      open.node.text.push(text)
      owner[i] = open.node
      isBlock[i] = open.isBlock
      hasAlias ||= !open.isBlock && /[[{,]\s*\*[\w-]/.test(text)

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
    const rest = decode(raw.slice(keyIndent))
    const pair = /^("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^\s"'#{}[\],&*!|>][^:#]*?)\s*:(?:\s+(.*))?$/.exec(rest)
    const key = pair === null ? undefined : unquote(pair[1].trim())
    const value = uncomment(bare((pair === null ? rest : pair[2] ?? '').trim())).trim()
    const isBareDash = dashes !== '' && key === undefined && value === ''
    // A bare - puts its keys on the lines below, one deeper.
    const node: Node = { key, keyIndent: isBareDash ? indent + 1 : keyIndent, value, text: [value], map: 0, isBare: isBareDash, isAnchored: /^&/.test((pair === null ? rest : pair[2] ?? '').trim()) }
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
    hasAlias ||= key === '<<' || /^\*|[[{,]\s*\*[\w-]/.test(value)

    if (value !== '') {
      open = { node, above, isBlock: /^[|>][-+\d]*$/.test(value) }
    }
  })

  return { nodes, owner, lines, isBlock, hasAlias }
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

// Who wrote the event, and what it is compared with: a literal, the repository owner, or a fromJSON list.
const FIELD = String.raw`github\.(?:triggering_)?actor|github\.event\.(?:[\w-]+\.)*?(?:author_association|sender\.login|user\.login)`
const CHECK = new RegExp(
  String.raw`(?:${FIELD})\s*==\s*(?:'L\d+'|github\.repository_owner)|(?:'L\d+'|github\.repository_owner)\s*==\s*(?:${FIELD})|contains\(\s*(?:fromjson\(\s*'L\d+'\s*\)|'L\d+')\s*,\s*(?:${FIELD})\s*\)`,
  'gi',
)
const TRUSTED = new Set(['OWNER', 'MEMBER', 'COLLABORATOR'])

// An if: that lets the step run only for named authors. Each || branch must hold such a check standing on its own (not
// compared again, not negated); author_association must name OWNER, MEMBER or COLLABORATOR only, and an actor list must
// be a fromJSON list, since contains('alice,bob', github.actor) passes a user named ali.
const isGate = (condition: string) => {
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

  if (/![\s(]*(?:\(|contains|github)|[=!]=\s*\(|\)\s*[=!]=/i.test(expression)) {
    return false
  }

  return expression.split('||').every(branch =>
    [...branch.matchAll(CHECK)].some(({ 0: check, index: at = 0 }) => {
      const before = branch.slice(0, at).trimEnd()
      const after = branch.slice(at + check.length).trimStart()
      const words = [...check.matchAll(/'L(\d+)'/g)].flatMap(([, n]) => literals[Number(n)].match(/[A-Za-z_]+/g) ?? [])

      return (
        /(?:^|&&|\()$/.test(before) &&
        /^(?:$|&&|\))/.test(after) &&
        (/author_association/i.test(check) ? words.every(word => TRUSTED.has(word.toUpperCase())) : /fromjson|==/i.test(check))
      )
    }),
  )
}

// GitHub's context paths that hold only numbers, ids, logins, states and URLs: anything else under github.event may be
// text an outsider wrote.
const SAFE = /^(?:number|id|node_id|action|author_association|sha|login|full_name|default_branch|created_at|updated_at|closed_at|merged_at|state|locked|draft|merged|html_url|url|comments|additions|deletions|changed_files|run_number|run_attempt|run_id|conclusion|status|event|workflow_id)$/i
const outsiderText = (expression: string) => {
  const code = expression.replace(/'(?:[^']|'')*'/g, "''")

  if (/\bgithub\s*\.\s*head_ref\b|\bgithub\b(?!\s*\.)/i.test(code)) {
    return true
  }

  return [...code.matchAll(/\bgithub\s*(?:\.\s*event\b|\[\s*''\s*\])((?:\s*(?:\.\s*[\w*-]+|\[[^\]]*\]))*)/gi)].some(([, path]) => {
    const parts = path.split('.').map(part => part.trim()).filter(Boolean)

    return path.includes('[') || parts.length === 0 || (parts[0].toLowerCase() !== 'inputs' && !SAFE.test(parts[parts.length - 1]))
  })
}

const show = (text: string, most: number) => {
  const one = text.replace(/\s+/g, ' ').trim()

  return one.length > most ? `${one.slice(0, most)}...` : one
}

const RUNS = new Set(['run', 'script'])
// Keys whose text names an agent without running one.
const LABELS = new Set(['if', 'name', 'description'])

export const agentFindings = (source: string): string[] => {
  const { nodes, owner, lines, isBlock, hasAlias } = parse(source)
  // The keys of each mapping, and the keys under each key, so a file of many jobs is read in linear time.
  const byMap = new Map<number, Node[]>()
  const under = new Map<Node | undefined, Node[]>()
  nodes.forEach(one => {
    byMap.set(one.map, byMap.get(one.map) ?? []).get(one.map)?.push(one)
    under.set(up(one), under.get(up(one)) ?? []).get(up(one))?.push(one)
  })
  const keyIn = (map: number, key: string) => (byMap.get(map) ?? []).filter(one => one.key === key)
  const ownText = (i: number) => (isBlock[i] ? lines[i] : decode(lines[i]))
  const findings: string[] = []

  // Outsider text in a ${{ }}: in a run: or script: it runs as code; in an agent step's with: it is the agent's prompt.
  lines.forEach((_, i) => {
    const node = owner[i]

    for (const [expression] of ownText(i).matchAll(/\$\{\{[^]{0,500}?\}\}/g)) {
      if (node === undefined || !outsiderText(expression)) {
        continue
      }

      const isFlow = node.key === undefined || /^[[{]/.test(node.value)
      const flow = isFlow ? node.text.join('\n') : ''

      // A run: whose value starts on the line below is a keyless line under it.
      if (RUNS.has(node.key ?? (node.isBare ? '' : node.parent?.key ?? '')) || /(?:^|[{,\s])["']?(?:run|script)["']?\s*:/.test(flow)) {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) straight into a run: script, where it runs as code; pass it through env: and quote the variable ("$TITLE")`,
        )
        continue
      }

      if (hasAlias && node.isAnchored) {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) into a YAML anchor, which an alias can carry into a run: script or an AI agent's prompt; pass it through env: and check the author first`,
        )
        continue
      }

      let at: Node | undefined = node
      let isPrompt = isFlow && AGENT.test(flow) && /\bwith\s*:/.test(flow)

      while (!isPrompt && at !== undefined) {
        const step = at.key === 'with' ? at : undefined
        isPrompt = step !== undefined && keyIn(step.map, 'uses').some(one => AGENT.test(one.text.join(' ')))
        at = up(at)
      }

      if (isPrompt) {
        findings.push(
          `puts outsider-written text (${show(expression, 60)}) into an AI agent's prompt, where an instruction hidden in it can steer the agent; check the author first and give the job no secret or write token it does not need`,
        )
      }
    }
  })

  const events = new Set<string>()

  lines.forEach((_, i) => {
    if (owner[i] !== undefined && !isBlock[i]) {
      for (const [, event] of ownText(i).matchAll(EVENT)) {
        events.add(event.toLowerCase())
      }
    }
  })

  if (events.size === 0) {
    return findings
  }

  const secrets = [...new Set([...source.matchAll(/\bsecrets\s*\.\s*([A-Za-z0-9_]+)/g)].map(([, name]) => name).filter(name => name.toUpperCase() !== 'GITHUB_TOKEN'))]
  const inherits = /\bsecrets\s*:\s*inherit\b/.test(source)
  const gated = new Map<number, boolean>()
  const isGated = (node: Node) => {
    if (!gated.has(node.map)) {
      const conditions = keyIn(node.map, 'if')
      gated.set(node.map, conditions.length > 0 && conditions.every(one => isGate(one.text.join('\n'))))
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

  lines.forEach((_, i) => {
    const node = owner[i]

    if (node === undefined || (!hasAlias && node.key !== undefined && LABELS.has(node.key)) || !AGENT.test(ownText(i))) {
      return
    }

    let job: Node | undefined
    let isCovered = false

    for (let at: Node | undefined = node; at !== undefined; at = up(at)) {
      if (isJob(at)) {
        job = up(at)
      }

      isCovered ||= !hasAlias && (isStep(at) || isJob(at)) && isGated(at)
    }

    if (isCovered || seen.has(job)) {
      return
    }

    seen.add(job)
    const where = job === undefined ? 'outside any job' : `in job "${show(job.key ?? '', 40)}"`
    const held = [...secrets, ...(inherits ? ['inherit'] : [])]

    findings.push(
      `runs an AI agent (${show(node.text.join(' ') || lines[i], 60)}) ${where} on ${[...events].sort().join(', ')}, which an outsider can trigger, with no if: check on the author (write access: ${writeAccess(job)}; secrets: ${held.join(', ') || 'none'}); gate it with if: github.actor == '<you>' or an author_association of OWNER, MEMBER or COLLABORATOR, and give it no secret or write token it does not need`,
    )
  })

  return findings
}
