import { expect, test } from 'claude-code/testing'

// Dec 23, the last independent review: a cleanup trap in a written script, and options a loop hands on.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000", true],
  ["cat > x.sh <<'EOF'\ntmp=$(mktemp -d)\ntrap 'rm -rf \"$tmp\"' EXIT\ncp \"$1\" \"$tmp/in\"\nEOF\nbash x.sh a.txt", true],
  ["for dir in $(grep -rl --include='*.tf' source modules | xargs -n1 dirname | sort -u); do\n  {\n    echo \"    aws = { source = \\\"hashicorp/aws\\\", version = \\\"${V}\\\" }\"\n    if grep -qs hashicorp/archive \"$dir\"/*.tf; then\n      echo \"    archive = { source = \\\"x\\\" }\"\n    fi\n  } > \"$dir/o.tf\"\ndone", true],
  ["cat > x.sh <<'EOF'\ntmp=/etc\nrm -rf \"$tmp/$1\"\nEOF\nbash x.sh ssl", false],
  ["cat > x.sh <<'EOF'\nrm -rf \"$1\"\nEOF\nbash x.sh /etc", false],
  ["for f in $(echo --force); do git push $f origin main; done", false],
  ["for f in --force; do git push $f origin main; done", false],
  ["for f in $(ls) --force; do git push $f origin main; done", false],
]

for (const [command, isAllowed, tool = 'Bash'] of CASES) {
  test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 300)}`, async ($, on) => {
    on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
    on('env.get', () => ({ value: undefined }))
    let hasRun = false

    on('tool.call', { tool: [tool] }, () => {
      hasRun = true

      return { result: { stdout: '', stderr: '', interrupted: false } }
    })

    const answer = JSON.stringify(await $.tool.call({ tool, command }))

    expect(hasRun).toBe(isAllowed)
    expect(answer).not.toContain('guard failed')
  })
}
