// The .catch pattern every mod uses: a throw before next() denies; a throw after it lets the call run.
export const register = (on: Function) => {
  on('tool.call', async ($: any, e: any, next: any) => {
    if (e.command === 'late') await next(e)
    throw new Error('boom')
  }).catch(async ($: any, e: any, next: any) => (next.called ? next(e) : { deny: `${$.plugin.name}: its guard failed.` }))
}
