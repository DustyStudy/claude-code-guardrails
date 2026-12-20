// Lets everything through, adds a note, and reports the runtime it was given.
export const register = (on: Function) => {
  on('session.start', async () => {
    throw new Error('session.start must not run')
  })
  on('tool.call', async ($: any, e: any, next: any) => {
    const ran = await next(e)
    const value = await $.env.get('X')
    return { ...ran, context: [`${$.plugin.name} saw ${e.tool} in ${await $.session.cwd()} with ${value}`] }
  })
}
