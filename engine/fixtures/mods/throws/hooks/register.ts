// A hook that throws with no .catch: the engine must deny.
export const register = (on: Function) => {
  on('tool.call', async () => {
    throw new Error('boom')
  })
}
