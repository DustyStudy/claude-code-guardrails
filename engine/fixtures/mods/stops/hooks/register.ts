// A hook that answers without next(): the call does not run, so the engine denies.
export const register = (on: Function) => {
  on('tool.call', { tool: 'Bash' }, async () => ({ result: { stdout: '', stderr: '', interrupted: false } }))
}
