// Copies each file in shared/ over every mod's hooks/ copy of it. shared/ is the one place to edit a shared file; mods keep
// their own copies because each loads folder by folder. To add a shared file to a mod, copy it there once by hand.
//   node scripts/sync-shared.mjs
import { copyFileSync, existsSync, readdirSync } from 'node:fs'
import { join } from 'node:path'

for (const file of readdirSync('shared')) {
  for (const mod of readdirSync('mods')) {
    const copy = join('mods', mod, 'hooks', file)
    if (existsSync(copy)) copyFileSync(join('shared', file), copy)
  }
}
