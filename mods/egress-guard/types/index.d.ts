// The session's taint record: why the session holds untrusted content (null while clean), and the destinations it may still send
// to, as host/path, read at session start from the git remotes.
export type Held = { tainted: string | null; allow: string[] }

declare module 'claude-code' {
  interface PluginState {
    'egress-guard': { session: Held }
  }
}
