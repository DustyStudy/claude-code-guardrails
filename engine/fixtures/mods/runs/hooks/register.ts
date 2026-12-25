// Runs a program by its bare name, as the mods run git, and denies with what it printed.
export const register = (on: Function) => {
  on('tool.call', async ($: any) => ({ deny: (await $.process.run(['git', '--version'])).stdout }))
}
