// The session's taint record: why the session holds untrusted content (null while clean), and the destinations it may still send
// to, as host/path, read at session start from the git remotes.
export type Held = { tainted: string | null; allow: string[] }

declare module 'claude-code' {
  interface PluginState {
    // agents: the names and ids of the subagents this process started, which SendMessage may still reach.
    'egress-guard': { session: Held; agents: string[] }
    // Written by injection-guard alone: the injection it found in a tool result (null once the user types /injection-release).
    'injection-guard': { session: { marked: string | null; downloads?: string[] } }
  }
}
