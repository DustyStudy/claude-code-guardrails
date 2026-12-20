import type { Register } from 'claude-code'

import { newScanState, rescanAfterCall, settingsSecrets } from './settings-secrets'

// Deprecated: config-guard runs the same scan from the same shared file. Kept one minor so pinned installs do not break.
export const register: Register = on => {
  const state = newScanState(
    'this mod is deprecated: config-guard now runs its settings-secret scan. Enable config-guard and remove secret-allow-guard; it will be removed in a later release.',
  )
  settingsSecrets(on, state)

  // A warning never blocks: the rescan runs after the call and drops its own failures.
  on('tool.call', async ($, e, next) => {
    const result = await next(e)
    await rescanAfterCall($, e, state)

    return result
  })
}
