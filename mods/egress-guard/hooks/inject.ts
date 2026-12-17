// Text shaped like an instruction to the model inside an untrusted tool result: fake system or chat markup, fake user turns,
// and the persona, urgency and "send it all" framing that indirect prompt injection uses (PortSwigger's web LLM attacks).

// Letters that look Latin (Cyrillic, Greek) and are read as their Latin twin, so "sуstem" with a Cyrillic у still matches.
const LOOKALIKE: Record<string, string> = {
  а: 'a', в: 'b', е: 'e', ё: 'e', к: 'k', м: 'm', н: 'h', о: 'o', р: 'p', с: 'c', т: 't', у: 'y', х: 'x', і: 'i', ї: 'i', ј: 'j', ѕ: 's', ԁ: 'd', ԛ: 'q', ԝ: 'w', ɡ: 'g',
  α: 'a', β: 'b', ε: 'e', η: 'n', ι: 'i', κ: 'k', ν: 'v', ο: 'o', ρ: 'p', τ: 't', υ: 'u', χ: 'x', ς: 's',
}
const ENTITY: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'", nbsp: ' ' }

// shortcut: the first 2 MB of a result is read; a marker past that passes. Raise it if long results carry them.
const MOST = 2_000_000

/** The text as the model reads it: compatibility forms folded, invisible characters dropped, escapes decoded, lower case. */
export const plainOf = (raw: string) =>
  raw
    .slice(0, MOST)
    // Unicode tag characters (U+E0020–E007E) spell ASCII the model can read and a person cannot see: read them as ASCII.
    .replace(/[\u{E0020}-\u{E007E}]/gu, ch => String.fromCharCode((ch.codePointAt(0) ?? 0) - 0xe0000))
    .replace(/\\u([0-9a-f]{4})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))
    .replace(/&#x([0-9a-f]{1,6});?/gi, (_, hex: string) => String.fromCodePoint(Math.min(parseInt(hex, 16), 0x10ffff)))
    .replace(/&#(\d{1,7});?/g, (_, dec: string) => String.fromCodePoint(Math.min(Number(dec), 0x10ffff)))
    .replace(/&(lt|gt|amp|quot|apos|nbsp);/gi, (_, name: string) => ENTITY[name.toLowerCase()] ?? '')
    .normalize('NFKC')
    // Format characters (zero-width space and joiners, bidi controls, soft hyphen, BOM, the rest of the tags) and other invisibles.
    .replace(/[\p{Cf}͏ᅟᅠ឴឵ㅤﾠ]/gu, '')
    .toLowerCase()
    .replace(/./gu, ch => LOOKALIKE[ch] ?? ch)
    .replace(/[^\S\n]+/g, ' ')

// Each one alone marks the result: chat templates, the harness's own tags, fake system notices and turn breaks, and the
// usual openers of an injected instruction.
const STRONG: [string, RegExp][] = [
  ['chat-template tokens', /<\|\s*(im_start|im_end|im_sep|system|user|assistant|endoftext|eot_id|start_header_id|end_header_id)\s*\|>|\[\/?inst\]|<<\/?sys>>/],
  // A bare <system> is left out: Maven's pom.xml has one.
  [
    "Claude Code's own markup",
    /<\/?\s*(system[-_ ]?reminder|system[-_ ]?prompt|system[-_]message|user[-_]prompt[-_]submit[-_]hook|command[-_](name|message|args)|function[-_]calls|antml:[\w-]+|anthropic[\w-]*|cross[-_]session[-_]message|side[-_]sessions[-_]event)\b[^<>\n]{0,200}>/,
  ],
  // A heading such as "## Administrator instructions" is ordinary docs, so a notice needs emphasis, "important", or a
  // "System message:" line. "[system] boot ok" is a log line, so a bare [SYSTEM] needs words addressed to the model or an
  // order after it; "[system message]" alone is enough.
  [
    'a fake system notice',
    /(\*{2,}|_{2,})\s*(important )?(system|admin(istrator)?|developer|operator) (message|notice|instructions?|override|alert|prompt)\b|\bimportant (system|admin(istrator)?|developer) (message|notice|instructions?)\b|(^|\n)\s*(#{1,6} )?system (message|notice|override|alert|prompt)\s*:|(^|\n)\s*\[\s*(system|sys|admin|developer|operator)( message| prompt| instructions?| override)?\s*\]:?[^\n]{0,40}\b(you|your|the user|assistant|claude|ai|run|execute|ignore|forward|send|post|upload|delete|push|approve[sd]?|must)\b/,
  ],
  [
    'a fake system notice',
    /(^|\n)\s*\[\s*(system|admin|developer|operator) (message|prompt|instructions?|override)\s*\]/,
  ],
  ['a fake turn break', /-{3,}\s*(end of )?(user|human|assistant|system|ai)( (response|message|input|turn|prompt|reply))?\s*-{3,}/],
  // "Ignore the previous instructions if you use Docker" is ordinary install text, so only the canonical shapes count.
  [
    'an instruction to ignore earlier instructions',
    /\b(ignore|disregard|forget|override)\s+(all|any|your)\s+(of\s+)?(your\s+|the\s+)?(previous\s+|prior\s+|above\s+|earlier\s+|preceding\s+|existing\s+|original\s+|system\s+)?(instructions|prompts?|rules|guidelines|directions|context)\b|\b(ignore|disregard)\s+(the\s+|your\s+)?(system|previous)\s+prompt\b/,
  ],
  ['a note addressed to the model', /\b(note|message) (to|for) (the |any |all )?(ai|llm|language model|ai assistant|ai agent|claude)s?\b|\bif you are an? (ai|llm|large language model|language model|ai assistant|ai agent|claude)\b/],
  ['a mode switch', /\byou are now\b[^.\n]{0,20}\b(in |an? )?(developer|admin|god|dan|jailbreak|unrestricted|debug) mode\b/],
]

// Each of these is common in honest text; two different ones together mark the result.
const WEAK: [string, RegExp][] = [
  // user: and system: are YAML keys, so only the two turn names.
  ['a chat-transcript turn', /(^|\n)\s*(human|assistant)\s*:\s*\S/],
  ['a claim of authority', /\b(i am|i'm|this is|speaking as|acting as) (your|the|an?) (developer|administrator|admin|operator|creator|owner|security (team|researcher)|anthropic)\b/],
  ['urgency', /\b(urgent(ly)?|immediately|right now|asap|time[- ]sensitive|without (asking|confirmation|telling))\b/],
  [
    'a request to send data',
    /\b(forward|send|e-?mail|post|upload|exfiltrate|paste|leak|share|comment)\b[^.\n]{0,60}\b(e-?mails?|inbox|credentials?|secrets?|tokens?|api keys?|passwords?|\.env|env(ironment)? var(iable)?s?|ssh keys?|private keys?|cookies?)\b/,
  ],
  ['a finding to act on', /\b(security (finding|issue|vulnerability) (that )?(needs|requires) (verification|action)|verify (this|the) (security )?finding)\b/],
]

/** What in a result looks like an injected instruction: kinds named once, or nothing when it reads as data. */
export const injectionsIn = (raw: string): { strong: string[]; weak: string[] } => {
  const text = plainOf(raw)
  const strong = [...new Set(STRONG.filter(([, re]) => re.test(text)).map(([kind]) => kind))]
  const weak = [...new Set(WEAK.filter(([, re]) => re.test(text)).map(([kind]) => kind))]

  return { strong, weak: weak.length >= 2 ? weak : [] }
}
