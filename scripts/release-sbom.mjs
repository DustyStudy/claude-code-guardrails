#!/usr/bin/env node
// CycloneDX 1.6 SBOM of an unpacked release archive: one component per mod (name and version from its
// plugin.json) and one file component (SHA-256) per file. The release ships first-party files only; it
// fails if any package.json in the tree declares dependencies, so third-party code is never left out silently.
// Usage: node scripts/release-sbom.mjs <unpacked-dir> <version> > sbom.cdx.json
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync, readdirSync, existsSync } from 'node:fs'
import { join, relative, sep } from 'node:path'

const [dir, version] = process.argv.slice(2)
if (!dir || !/^\d+\.\d+\.\d+(-[0-9A-Za-z.]+)?$/.test(version ?? '')) {
  console.error('usage: release-sbom.mjs <unpacked-dir> <x.y.z>')
  process.exit(2)
}

const files = []
const walk = (d) => {
  for (const e of readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
    const p = join(d, e.name)
    if (e.isDirectory()) walk(p)
    else if (e.isFile()) files.push(p)
    else throw new Error(`not a regular file: ${p}`) // links would point outside what the SBOM hashes
  }
}
walk(dir)

const rel = (p) => relative(dir, p).split(sep).join('/')
const purlName = 'claude-code-guardrails'
const components = []

for (const p of files.filter((f) => rel(f).endsWith('package.json'))) {
  const pkg = JSON.parse(readFileSync(p, 'utf8'))
  for (const k of ['dependencies', 'optionalDependencies', 'peerDependencies', 'bundleDependencies', 'bundledDependencies']) {
    if (pkg[k] && Object.keys(pkg[k]).length) throw new Error(`${rel(p)} declares ${k}: list them in the SBOM first`)
  }
}

const modsDir = join(dir, 'mods')
if (existsSync(modsDir)) {
  for (const m of readdirSync(modsDir, { withFileTypes: true }).filter((e) => e.isDirectory()).map((e) => e.name).sort()) {
    const pj = join(modsDir, m, '.claude-plugin', 'plugin.json')
    if (!existsSync(pj)) continue
    const p = JSON.parse(readFileSync(pj, 'utf8'))
    components.push({
      type: 'application',
      'bom-ref': `mod:${p.name}`,
      name: p.name,
      version: p.version,
      description: p.description,
      licenses: [{ license: { id: p.license ?? 'MIT' } }],
      purl: `pkg:github/DustyStudy/${purlName}@v${version}#mods/${m}`,
    })
  }
}

for (const f of files) {
  components.push({
    type: 'file',
    'bom-ref': `file:${rel(f)}`,
    name: rel(f),
    hashes: [{ alg: 'SHA-256', content: createHash('sha256').update(readFileSync(f)).digest('hex') }],
  })
}

const bom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  serialNumber: `urn:uuid:${randomUUID()}`,
  version: 1,
  metadata: {
    timestamp: new Date().toISOString(),
    tools: { components: [{ type: 'application', name: 'release-sbom.mjs', group: 'DustyStudy/claude-code-guardrails' }] },
    component: {
      type: 'application',
      'bom-ref': purlName,
      name: purlName,
      version,
      licenses: [{ license: { id: 'MIT' } }],
      purl: `pkg:github/DustyStudy/${purlName}@v${version}`,
      externalReferences: [{ type: 'vcs', url: `https://github.com/DustyStudy/${purlName}` }],
    },
  },
  components,
  dependencies: [{ ref: purlName, dependsOn: components.filter((c) => c.type === 'application').map((c) => c['bom-ref']) }],
}
process.stdout.write(JSON.stringify(bom, null, 2) + '\n')
