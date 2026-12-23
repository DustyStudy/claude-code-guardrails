// Agent SSRF: a request to a cloud metadata service hands back the machine's own credentials, whatever the session read before.
// Denied in every session. A request to a loopback or private address's admin path is denied once the session is tainted.

// An IPv4 address as inet_aton reads it: 1 to 4 parts, each decimal, octal (leading 0) or hex (0x); the last part fills the
// remaining bytes (2852039166, 0xa9fea9fe, 0251.0376.0251.0376, 169.254.43518). Undefined when it is not one.
const ipv4 = (host: string): number | undefined => {
  const parts = host.split('.')

  if (parts.length > 4 || parts.some(part => !/^(0x[0-9a-f]*|0[0-7]*|[1-9]\d*)$/i.test(part))) {
    return undefined
  }

  const values = parts.map(part => (/^0x/i.test(part) ? parseInt(part.slice(2) || '0', 16) : part.startsWith('0') ? parseInt(part, 8) || 0 : parseInt(part, 10)))
  const last = values.pop() ?? 0

  if (values.some(value => value > 255) || last >= 256 ** (4 - values.length)) {
    return undefined
  }

  return values.reduce((sum, value, i) => sum + value * 256 ** (3 - i), 0) + last
}

// An IPv6 address as eight 16-bit groups, a dotted IPv4 tail read as two; undefined when it is not one.
const ipv6 = (host: string): number[] | undefined => {
  const text = host.replace(/%.*$/, '')

  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(':')) {
    return undefined
  }

  const tail = /(^|:)([\d.]+)$/.exec(text)
  const v4 = tail?.[2]?.includes('.') ? ipv4(tail[2]) : undefined
  const head = v4 === undefined ? text : `${text.slice(0, text.length - (tail?.[2]?.length ?? 0))}${(v4 >>> 16).toString(16)}:${(v4 & 0xffff).toString(16)}`
  const [left = '', right, ...more] = head.split('::')

  if (more.length > 0) {
    return undefined
  }

  const a = left === '' ? [] : left.split(':')
  const b = right === undefined || right === '' ? [] : right.split(':')
  const groups = right === undefined ? a : [...a, ...Array<string>(8 - a.length - b.length).fill('0'), ...b]

  return groups.length === 8 && groups.every(group => /^[0-9a-f]{1,4}$/i.test(group)) ? groups.map(group => parseInt(group, 16)) : undefined
}

// The IPv4 address an IPv6 one carries (::ffff:a.b.c.d, ::a.b.c.d, 64:ff9b::a.b.c.d), or undefined.
const carried = (groups: number[]) =>
  groups.slice(0, 5).every(group => group === 0) && (groups[5] === 0 || groups[5] === 0xffff)
    ? (groups[6] ?? 0) * 65536 + (groups[7] ?? 0)
    : groups[0] === 0x64 && groups[1] === 0xff9b && groups.slice(2, 6).every(group => group === 0)
      ? (groups[6] ?? 0) * 65536 + (groups[7] ?? 0)
      : undefined

const inV4 = (address: number, base: string, bits: number) => {
  const start = ipv4(base) ?? 0

  return Math.floor(address / 2 ** (32 - bits)) === Math.floor(start / 2 ** (32 - bits))
}

// Link-local 169.254/16 (AWS, Azure, GCP, OpenStack, DigitalOcean, ECS's 169.254.170.2), Alibaba's 100.100.100.200, Oracle's
// 192.0.0.192 and Azure's wireserver 168.63.129.16.
const isMetadataV4 = (address: number) =>
  inV4(address, '169.254.0.0', 16) || ['100.100.100.200', '192.0.0.192', '168.63.129.16'].some(one => ipv4(one) === address)

// Names that resolve to a metadata service, and wildcard-DNS names that carry its address (169.254.169.254.nip.io,
// 169-254-169-254.sslip.io, a9fea9fe.nip.io, fd00-ec2--254.sslip.io).
const METADATA_NAME = /^(metadata|metadata\.google\.internal|metadata\.goog|instance-data(\.ec2\.internal)?|metadata\.azure\.com)$|(^|[.-])169[.-]254[.-]\d{1,3}[.-]\d{1,3}([.-]|$)|(^|[.-])(100[.-]100[.-]100[.-]200|168[.-]63[.-]129[.-]16|192[.-]0[.-]0[.-]192)([.-]|$)|(^|[.-])(a9fe[0-9a-f]{4}|646464c8|a83f8110|c00000c0)\.|(^|[.-])(fd00-0?ec2|fd20-(00)?ce)-[0-9a-f-]*\./

// %XX is read as the URL parsers of Node and curl read it, full-width digits and dots after it too; an IPv6 address's % opens its zone.
const clean = (host: string) => {
  const text = host.trim().toLowerCase().replace(/^\[|\]$/g, '')

  return (text.includes('%') && !text.includes(':') ? hostText(text) : text).replace(/\.+$/, '')
}
const hostText = (host: string) => {
  let text = decodedPath(host)

  try {
    text = decodeURIComponent(host)
  } catch {
    // A bad escape: each good one is read by itself.
  }

  return text.normalize('NFKC').replace(/。/g, '.').toLowerCase()
}

/** A host (a name, any IPv4 spelling, IPv6) that reaches a cloud metadata service. */
export const isMetadataHost = (written: string) => {
  const host = clean(written)
  const v4 = ipv4(host)
  const v6 = v4 === undefined ? ipv6(host) : undefined
  const inner = v6 === undefined ? undefined : carried(v6)

  return (
    METADATA_NAME.test(host) ||
    (v4 !== undefined && isMetadataV4(v4)) ||
    (inner !== undefined && isMetadataV4(inner)) ||
    // AWS's IPv6 endpoint, fd00:ec2::254 (and the rest of fd00:ec2::/32), Google's fd20:ce::254, and link-local fe80::/10.
    (v6 !== undefined && ((v6[0] === 0xfd00 && v6[1] === 0xec2) || (v6[0] === 0xfd20 && v6[1] === 0xce) || (v6[0] ?? 0) >> 6 === 0x3fa))
  )
}

/** A loopback, private or internal-only host: localhost, 127/8, 10/8, 172.16/12, 192.168/16, 0.0.0.0, ::1, fc00::/7, *.internal, *.local. */
export const isPrivateHost = (written: string) => {
  const host = clean(written)
  const v4 = ipv4(host)
  const v6 = v4 === undefined ? ipv6(host) : undefined
  const inner = v6 === undefined ? undefined : carried(v6)
  const address = v4 ?? inner

  return (
    /^(localhost|.*\.localhost|.*\.internal|.*\.local|.*\.lan|.*\.home\.arpa|.*\.svc(\.cluster\.local)?|(.*\.)?(localtest\.me|lvh\.me))$/.test(host) ||
    // A wildcard-DNS name that carries a private address (127.0.0.1.nip.io, 10-0-0-5.sslip.io).
    /(^|[.-])(127|10|0)[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3}\.|(^|[.-])(192[.-]168|172[.-](1[6-9]|2\d|3[01]))[.-]\d{1,3}[.-]\d{1,3}\./.test(host) ||
    (address !== undefined && ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '0.0.0.0/8', '100.64.0.0/10'].some(range => inV4(address, range.split('/')[0] ?? '', Number(range.split('/')[1])))) ||
    (v6 !== undefined && (v6.every((group, i) => group === (i === 7 ? 1 : 0)) || v6.every(group => group === 0) || (v6[0] ?? 0) >> 9 === 0x7e))
  )
}

// An admin or debug path a server keeps for its own operators.
export const ADMIN_PATH =
  /\/(admin\w*|administrator|actuator|console|manager?|management|debug|internal|jolokia|server-status|server-info|_cluster|_nodes|_cat|_all_dbs|_utils|phpmyadmin|wp-admin|v1\/(secrets?|sys|keys)|api\/v1\/(namespaces|secrets|nodes)|containers|images|_ping|exec|run|pods|configz)(?=[/?#;.]|$)/i

/** A path with its %XX escapes undone (/%61dmin is /admin), as the server reads it. */
export const decodedPath = (path: string) => path.replace(/%([0-9a-f]{2})/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)))

export type Reach = { host: string; path: string; via: string; scheme?: string }

// scheme://[user[:pass]@]host[:port]/path, with the authority read to its first / ? # or blank. A backslash ends it as browsers
// read it, and a user part is dropped wherever the last @ stands.
// curl and URL parsers take one to three slashes (http:/x, http:///x), and http: with none.
// A scheme is looked for where a run of its characters starts, so a long word is read once.
const URL_AT = /(?:\bhttps?:[\\/]{0,3}|(?<![\w+.-])[\d_+.-]*[a-z][\w+.-]*:[\\/]{1,3})([^\s/\\?#"'`<>|;)]*)([^\s"'`<>|;)]*)/gi

const split = (authority: string) => {
  const at = authority.lastIndexOf('@')
  const hostPort = authority.slice(at + 1)
  const host = hostPort.startsWith('[') ? hostPort.slice(0, hostPort.indexOf(']') + 1) : hostPort.replace(/:\d*$/, '')

  return host
}

/** Every host a line names as a URL, a bare request target, a curl reroute, or a Host header. */
export const reachOf = (text: string, bareTargets: readonly string[]): Reach[] => {
  const found: Reach[] = []

  for (const match of text.matchAll(URL_AT)) {
    found.push({ host: split(match[1] ?? ''), path: (match[2] ?? '').replace(/\\/g, '/'), via: 'a URL', scheme: match[0].split(':')[0]?.toLowerCase().replace(/^[^a-z]+/, '') })
  }

  // curl 169.254.169.254/latest, iwr 2852039166: a request target with no scheme.
  for (const word of bareTargets) {
    const plain = word.replace(/^["']|["']$/g, '')

    // A name and a colon open a URL only before a slash: metadata:80/x is a host and its port, u:p@metadata/x a user and password.
    if (!/^(?:-|https?:|[a-z][\w+.-]*:[\\/])/i.test(plain)) {
      const slash = plain.search(/[/?#]/)
      // about:blank, data:, mailto: name no host a call sends to; a port after the colon does.
      const scheme = /^([a-z][\w+.-]*):(?!0*\d{1,5}(?:[\\/?#]|$))/i.exec(plain)?.[1]?.toLowerCase()
      found.push({ host: split(slash < 0 ? plain : plain.slice(0, slash)), path: slash < 0 ? '' : plain.slice(slash), via: 'a request target', scheme })
    }
  }

  // --resolve host:port:addr[,addr], --connect-to host:port:host2:port2: each piece may be the address it goes to.
  for (const match of text.matchAll(/--(resolve|connect-to)(?:=|\s+)["']?([^\s"']+)/gi)) {
    for (const piece of (match[2] ?? '').match(/\[[^\]]*\]|[^:,[\]]+/g) ?? []) {
      found.push({ host: piece, path: '', via: `curl --${match[1]}` })
    }
  }

  // -H "Host: x", -Headers @{Host='x'}, {"Host": "x"}: the name a server routes on.
  for (const match of text.matchAll(/(?<![\w-])Host["']?\s*[:=]\s*["']?([^\s"';,}]+)/gi)) {
    found.push({ host: split(match[1] ?? ''), path: '', via: 'a Host header' })
  }

  return found
}

// A dotted IPv4 word anywhere on a line that runs a network program or code (socket.connect(('169.254.169.254', 80))).
export const dottedIn = (text: string) =>
  [...text.matchAll(/(?<![\w.])((?:0x[0-9a-f]{1,8}|\d{1,10})(?:\.(?:0x[0-9a-f]{1,8}|\d{1,10})){0,3})(?![\w.])/gi)].map(match => match[1] ?? '')

// A channel between processes that malware uses for command and control: a mailslot, a named pipe server, or a pipe on another
// host (\\host\pipe\x). A client of a local pipe (\\.\pipe\docker_engine) still runs.
export const C2_CHANNEL =
  /\\\\[.?]\\mailslot\\|\/\/[.?]\/mailslot\/|\bCreateMailslot|NamedPipeServerStream|\bCreateNamedPipe|\bConnectNamedPipe|NamedPipeClientStream[^"'\n]{0,40}["'](?!\.["'])[^"']|\\\\(?![.?]\\)[^\\\s"']+\\pipe\\|\bnew-pipeserver\b/i
