// The session's record: the fingerprints of the last scan shown to the user and the model (null before the first), so a rescan
// that finds the same tree says nothing again, and /config-pin pins only a tree the user was shown.
// `full` says whether that showing listed every entry; only a full one lets /config-pin pin.
export type Seen = { seen: Record<string, string> | null; full?: boolean }

declare module 'claude-code' {
  interface PluginState {
    'config-pin': { session: Seen }
  }
}
