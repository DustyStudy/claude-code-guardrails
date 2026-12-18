// The session's record: why a result it read held text shaped like an injected instruction (null while there is none), and
// the paths network commands wrote fetched content to (curl -o, a git clone's folder), whose reads are scanned.
// egress-guard reads `marked`; only injection-guard writes the record, and only the user's /injection-release clears the mark.
export type Marked = { marked: string | null; downloads?: string[] }

declare module 'claude-code' {
  interface PluginState {
    'injection-guard': { session: Marked }
  }
}
