import { expect, test } from 'claude-code/testing'

// Dec 23, the last independent review: a dated log helper before a copy.
// true: the guard must let it run.
const CASES: readonly (readonly [string, boolean, string?])[] = [
  ["cat > x.sh <<'EOF'\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --port) PORT=\"$2\"; shift 2 ;;\n    *) echo \"unknown $1\" >&2; exit 1 ;;\n  esac\ndone\necho \"$PORT\"\nEOF\nbash x.sh --port 3000", true],
  ["log() { echo \"[$(date)] $*\"; }\nlog \"Copying to $OUT\"\ncp \"a.txt\" \"$OUT/a.txt\"", true],
  ["log() { echo \"[$(date)] $*\"; }\nlog \"Deploying $APP\"\ncp \"dist/app.js\" \"$OUT/app.js\"", true],
  ["for dir in $(grep -rl --include='*.tf' source modules | xargs -n1 dirname | sort -u); do\n  {\n    echo \"    aws = { source = \\\"hashicorp/aws\\\", version = \\\"${V}\\\" }\"\n    if grep -qs hashicorp/archive \"$dir\"/*.tf; then\n      echo \"    archive = { source = \\\"x\\\" }\"\n    fi\n  } > \"$dir/o.tf\"\ndone", true],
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
