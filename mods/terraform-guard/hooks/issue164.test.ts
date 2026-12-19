import { expect, test } from 'claude-code/testing'

// Issue #164: a value set where the line's names are not followed (read, printf -v, mapfile) and run by a child shell's eval was
// never read: the top level did not evaluate. When any reading of the line runs a variable, the line's strings are read too.
const CASES: readonly (readonly [string, boolean])[] = [
  ["read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["read -r c <<< '/usr/bin/terr* destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["printf -v c '%s' '/usr/bin/terr* destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["printf -v c '%s' 'terraform apply -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["mapfile -t c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["readarray -t c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'", false],
  ["read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< '$c'", false],
  ["read -r c <<< 'terraform destroy -auto-approve'; export c; sh -c 'eval \"$c\"'", false],
  ["read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<'E'\neval \"$c\"\nE", false],
  // Found in review: the same one level down, inside a substitution, a group or a shell's -c string.
  ["x=$(read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"')", false],
  ["bash -c \"read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \\\"\\$c\\\"'\"", false],
  ["x=$(printf -v c '%s' '/usr/bin/terr* destroy -auto-approve'; export c; bash <<< 'eval \"$c\"')", false],
  ["echo $(read -r c <<< 'terraform destroy -auto-approve'; export c; sh -c 'eval \"$c\"')", false],
  ["(read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"')", false],
  ["{ read -r c <<< 'terraform destroy -auto-approve'; export c; bash <<< 'eval \"$c\"'; }", false],
  ["sh -c 'x=$(read -r c <<< \"terraform destroy -auto-approve\"; export c; bash <<< \"eval \\$c\")'", false],
  // Known over-deny (README "Known limits"): with a child shell running a variable, prose that starts like a denied command is read as one.
  ["echo 'terraform apply -auto-approve is blocked' > notes.md; sh -c 'eval \"$c\"'", false],
  // Prose that does not start like one, or has an unclosed bracket, still runs there.
  ["echo 'never run terraform apply -auto-approve' > notes.md; sh -c 'eval \"$c\"'", true],
  ["echo 'fix the parser (see notes' > notes.md; sh -c 'eval \"$c\"'", true],
  // Ordinary lines still run.
  ["read -r x <<< 'a b'", true],
  ["read -r x <<< 'a b'; echo \"$x\"", true],
  ["printf -v x '%s' 'a b'; echo \"$x\"", true],
  ["read -r x <<< 'terraform plan'; export x; bash <<< 'eval \"$x\"'", true],
  ["mapfile -t lines < files.txt; echo \"${lines[0]}\"", true],
  ["echo 'terraform destroy -auto-approve fails' > notes.txt", true],
]

for (const tool of ['Bash', 'PowerShell'] as const) {
  for (const [command, isAllowed] of CASES) {
    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const ran = await $.tool.call({ tool, command })

      expect(hasRun).toBe(isAllowed)
      expect(/guard failed/.test(JSON.stringify(ran))).toBe(false)
    })
  }
}
