// Reads the file the call names and denies with its text.
export const register = (on: Function) => {
  on('tool.call', async ($: any, e: any) => ({ deny: await $.fs.read(e.file_path) }))
}
