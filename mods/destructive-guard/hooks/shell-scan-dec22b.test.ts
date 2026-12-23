import { expect, test } from 'claude-code/testing'

// Dec 22 scan, second round, shared parser: command lines a shell reads one way and the parser read another. An object is what the
// terminal tool is given. true: the guard must let it run.
const CASES: readonly (readonly [string | { command: string; cwd?: string; tab_id?: string }, boolean])[] = [
  // .NET's Process.Start and ProcessStartInfo with arguments that are no plain string.
  ["$a='push --force'; [Diagnostics.Process]::Start('git',$a)", false],
  ["[Diagnostics.Process]::Start('git', $a)", false],
  ["[Diagnostics.Process]::Start('git',[string[]]('push','--force'))", false],
  ["[Diagnostics.Process]::Start('git',@('push','--force'))", false],
  ["$a='push --force'; $i=New-Object Diagnostics.ProcessStartInfo('git',$a); [Diagnostics.Process]::Start($i)", false],
  ["$a='push --force'; $i=[Diagnostics.ProcessStartInfo]::new('git',$a); [Diagnostics.Process]::Start($i)", false],
  ["$p='git'; [Diagnostics.Process]::Start($p,'push --force')", false],
  ["[Diagnostics.Process]::Start('notepad', $file)", true],
  ["[Diagnostics.Process]::Start('https://example.com/a')", true],
  ["$url='https://example.com'; [Diagnostics.Process]::Start($url)", true],
  ["[Diagnostics.Process]::Start('git','status')", true],
  ["[Diagnostics.Process]::Start('npm', 'run build')", true],
  // A ProcessStartInfo's ArgumentList.
  ["$i=New-Object Diagnostics.ProcessStartInfo; $i.FileName='git'; $i.ArgumentList.Add('push'); $i.ArgumentList.Add('--force'); [Diagnostics.Process]::Start($i)", false],
  ["$i=[Diagnostics.ProcessStartInfo]::new('git'); $i.ArgumentList.Add('push'); $i.ArgumentList.Add('--force'); [Diagnostics.Process]::Start($i)", false],
  ["$i=[Diagnostics.ProcessStartInfo]::new('git'); $i.ArgumentList.Add($a); [Diagnostics.Process]::Start($i)", false],
  ["$i=[Diagnostics.ProcessStartInfo]::new('git'); 'push','--force' | % { $i.ArgumentList.Add($_) }; [Diagnostics.Process]::Start($i)", false],
  ["$i=[Diagnostics.ProcessStartInfo]::new('git'); $i.ArgumentList.Add('status'); [Diagnostics.Process]::Start($i)", true],
  // A PowerShell object's AddArgument, AddParameter and AddParameters.
  ["[powershell]::Create().AddCommand('git').AddArgument('push').AddArgument('--force').Invoke()", false],
  ["$o='--force'; [powershell]::Create().AddCommand('git').AddArgument('push').AddArgument($o).Invoke()", false],
  ["[powershell]::Create().AddCommand('git').AddParameters(@('push','--force')).Invoke()", false],
  ["[powershell]::Create().AddCommand('Get-Process').AddParameter('Name', 'node').Invoke()", true],
  ["[powershell]::Create().AddCommand('git').AddArgument('status').Invoke()", true],
  // Shell.Application's ShellExecute.
  ["$a='push --force'; (New-Object -ComObject Shell.Application).ShellExecute('git',$a)", false],
  ["(New-Object -ComObject Shell.Application).ShellExecute('git',$a)", false],
  ["$p='git'; (New-Object -ComObject Shell.Application).ShellExecute($p,'push --force')", false],
  ["(New-Object -ComObject Shell.Application).ShellExecute('git','push --force','','open',0)", false],
  ["(New-Object -ComObject Shell.Application).ShellExecute('notepad.exe', $f)", true],
  ["(New-Object -ComObject Shell.Application).ShellExecute('C:\\docs\\a.pdf')", true],
  // cmd's if, its condition and an @ before the program.
  ['cmd /c "if exist .git git push --force"', false],
  // A # in a pattern or a [[ ]] is no comment.
  ['[[ a == !(#b) ]] && rm -rf ~', false],
  ['[[ $l =~ (#|x) ]] && rm -rf ~', false],
  ['[[ $l =~ x( #|x) ]] || rm -rf ~', false],
  ['[[ a == !(x|#b) ]] && rm -rf ~', false],
  ['shopt -s extglob\nls @(#|x); rm -rf ~', false],
  ['shopt -s extglob\nls !(a|(#b)); rm -rf ~', false],
  ["x=(a) # don't; rm -rf ~", true],
  ['[[ $line =~ ^(#|$) ]] && continue', true],
  ['[[ -f x ]] # then rm -rf ~', true],
  ['( # rm -rf ~\nls )', true],
  ["( # don't\nls ); [[ a == b ]] && echo 'x; rm -rf ~'", true],
  // A << in an array's subscript is a shift.
  ['a[1<<E]=1\nrm -rf ~\nE]=1', false],
  ['a[1<<E]=1 echo x\nrm -rf ~\nE', false],
  ['a[1 << E]=1\nrm -rf ~\nE', false],
  ["a[0]=$(cat <<'EOF'\nnever rm -rf ~\nEOF\n)", true],
  ["cat > a[1].md <<'EOF'\nrm -rf ~\nEOF", true],
  // bash's \x{72}.
  ["$'\\x{72}m' -rf ~", false],
  ["$'\\x{72m' -rf ~", false],
  ["$'\\x{0072}m' -rf ~", false],
  ["echo $'\\x{263a}'", true],
  // A function or an alias whose name has a character no plain name has.
  ['del+() { rm -rf "$@"; }; del+ ~', false],
  ['a:b() { rm -rf "$@"; }; a:b ~', false],
  ['function a/b { rm -rf "$@"; }; a/b ~', false],
  ['a%b() { rm -rf "$@"; }; a%b ~', false],
  ['\u00e9() { rm -rf "$@"; }; \u00e9 ~', false],
  ["shopt -s expand_aliases\nalias del+='rm -rf'\ndel+ ~", false],
  ['log::info() { echo "$*"; }; log::info "never rm -rf ~"; ls', true],
  ['fs::clean() { rm -rf "$@"; }; fs::clean ./build', true],
  ["alias g+='git status'; g+", true],
  // A # typed into a terminal, where zsh and cmd take it for a plain character.
  [{ cwd: 'C:\\repos\\app', command: 'true # ; rm -rf ~' }, false],
  [{ tab_id: '2', command: 'true # ; rm -rf ~' }, false],
  // A function or an alias whose name has a character no plain name has.
  ["cat > a.ts <<'EOF'\nclass A { #run() { this.#run() }\n static async *all() { } }\nEOF", true],
  // A # typed into a terminal, where zsh and cmd take it for a plain character.
  [{ cwd: 'C:\\repos\\app', command: "git status # don't push\ngit log" }, true],
  // .NET's Process.Start and ProcessStartInfo with arguments that are no plain string.
  ["$p = Start-Process git -ArgumentList 'status' -PassThru; $p.WaitForExit()", true],
  // A # in a pattern or a [[ ]] is no comment.
  ["if [[ $line == \\#* ]]; then echo 'comment'; fi", true],
  // A comment PowerShell starts right after a value.
  ["$list = @('a','b'); $x = $list[0] # first; it's fine\nWrite-Host \"done: $($list.Count)\"", true],
]

for (const tool of ['Bash', 'PowerShell', 'mcp__terminal__run_in_terminal']) {
  for (const [given, isAllowed] of CASES) {
    if ((typeof given === 'string') === (tool === 'mcp__terminal__run_in_terminal')) {
      continue
    }

    const input = typeof given === 'string' ? { command: given } : given

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${JSON.stringify(input).slice(0, 160)}`, async ($, on) => {
      on('session.cwd', () => ({ value: 'C:\\repos\\app' }))
      on('env.get', () => ({ value: undefined }))
      let hasRun = false

      on('tool.call', { tool: [tool] }, () => {
        hasRun = true

        return { result: { stdout: '', stderr: '', interrupted: false } }
      })

      const answer = JSON.stringify(await $.tool.call({ tool, ...input }))

      expect(hasRun).toBe(isAllowed)
      expect(answer).not.toContain('guard failed')
    })
  }
}
