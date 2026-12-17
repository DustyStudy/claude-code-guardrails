// The session's taint record: why the session holds untrusted content (null while clean), and the destinations it may still send
// to, as host/path, read at session start from the git remotes. `injected` says why a result held text shaped like an injected
// instruction: then even `allow` is closed until /egress-release.
export type Held = { tainted: string | null; allow: string[]; injected?: string | null }

declare module 'claude-code' {
  interface PluginState {
    'egress-guard': { session: Held }
  }
}
