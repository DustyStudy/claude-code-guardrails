// approve: the user's one-time approval of one denied command. When the managed guardrails policy sets approval.enabled, a
// guard's deny of a shell command names an approval id (shared/policy.ts). The user types /guardrails-approve <id>; this mod
// records it in its own session state, which only it can write. The guard that denied lets that exact command, in that folder
// and session, run once within approval.ttlSeconds, and logs it as approved.
import type { Register } from 'claude-code'

import { logDecision } from './decisionlog'
import { loadPolicy } from './policy'

const APPROVALS = { plugin: 'approve', key: 'approvals' } as const
const ID = /^[0-9a-f]{16}$/

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    await $.command.register({ name: 'guardrails-approve', description: 'approve: let one denied command run once (/guardrails-approve <id from the deny>)' })

    return next(e)
  })

  // Only the person's own Enter (or their Remote Control message) approves: never the model, a plugin, a peer session or a task.
  // The engine stamps origin; text in a prompt, a file, a command or a tool result cannot set it.
  on('command.run', { command: 'guardrails-approve' }, async ($, e) => {
    const name = $.plugin.name

    if (e.origin.kind !== 'composer' && e.origin.kind !== 'bridge') {
      return { text: `${name}: /guardrails-approve runs only when the user types it. Nothing was approved.` }
    }

    const policy = await loadPolicy($)

    if (policy?.approval.enabled !== true) {
      return { text: `${name}: approvals are off (the managed guardrails policy does not set approval.enabled). Nothing was approved.` }
    }

    const id = e.args.trim().toLowerCase()

    if (!ID.test(id)) {
      return { text: `${name}: give the 16-character approval id from the deny: /guardrails-approve <id>. Nothing was approved.` }
    }

    const ttl = policy.approval.ttlSeconds

    // Written only over the version read, so two approvals typed at once both land; expired ones are dropped.
    for (let tries = 0; tries < 5; tries += 1) {
      const now = await $.clock.now()
      const { value = [], version } = await $.state.get(APPROVALS)
      const kept = value.filter(one => one.id !== id && now - one.at <= ttl * 1000)

      if ((await $.state.set(APPROVALS, [...kept, { id, at: now }], { ifVersion: version })).isSet) {
        await logDecision($, { tool: 'command.run', rule: 'approval-recorded', decision: 'warn', reason: `The user approved id ${id} once, for ${ttl} seconds.` })

        return { text: `${name}: approved ${id} once, for the next ${ttl} seconds. It lets only the exact command whose deny showed this id run, once.` }
      }
    }

    return { text: `${name}: the approvals kept changing; nothing was approved. Type /guardrails-approve ${id} again.` }
  })
}
