import { expect, test } from 'claude-code/testing'

// Dec 22 scan, shared parser, third round: more lines a shell reads one way and the parser read another. true: the guard must let it run. 'Bash': Bash only echoes it or stops at it, PowerShell runs it.
const CASES: readonly (readonly [string, boolean | 'Bash'])[] = [
  // A heredoc body line that goes on in the next one.
  ["cat <<EOF\nfoo\\\nEOF\n'\nEOF\nterraform destroy -auto-approve # '", false],
  ['cat <<EOF\nfoo\\\\\nEOF\nterraform destroy -auto-approve', false],
  ["cat <<-EOF\n\tfoo\\\n\tEOF\n'\n\tEOF\nterraform destroy -auto-approve # '", false],
  ["cat <<'EOF'\nfoo\\\nEOF\nterraform destroy -auto-approve # '", false],
  ['cat <<EOF > run.txt\ndocker run \\\n  -v x:y \\\n  img\nEOF\nterraform plan', true],
  ["cat > note.md <<'EOF'\nC:\\repos\\\nEOF\nterraform plan", true],
  // A # after a ) that closes no $( ).
  ["case x in x)# '\nterraform destroy -auto-approve;; esac # '", false],
  ["(:)# '\nterraform destroy -auto-approve # '", false],
  ["echo $(echo b)# '\nterraform destroy -auto-approve # '", 'Bash'],
  ["case $1 in plan)# don't apply\nterraform plan;; esac", true],
  ['echo $(date)#x; terraform plan', true],
  ['echo $(date)#; terraform destroy -auto-approve', false],
  // A glob in the program word after a wrapper's options.
  ['timeout 60 /usr/local/bin/terrafor? destroy -auto-approve', false],
  ['sudo -n /usr/local/bin/terrafor? destroy -auto-approve', false],
  ['env A=1 /usr/local/bin/terrafor* destroy -auto-approve', false],
  ['nice -n 5 /usr/local/bin/terrafor? destroy -auto-approve', false],
  ['timeout -s KILL 60 /usr/local/bin/terrafor? destroy -auto-approve', false],
  ['timeout 60 ./terrafor? destroy -auto-approve', false],
  ['time -p /usr/bin/terrafor? destroy', false],
  ['sudo -u bob env -i A=1 /usr/bin/terrafor? destroy', false],
  ['timeout 60 ls /usr/local/bin/terr*', true],
  ['sudo rm -f /tmp/build/*.log', true],
  ['sudo -n chmod +x scripts/*.sh', true],
  ['env A=1 npx prettier --check src/**/*.ts', true],
  ['npx eslint src/*.ts', true],
  ['npx prettier -w src/*.ts', true],
  ['bash -n scripts/*.sh', true],
  ['xargs -n1 ls foo/*.txt', true],
  ['timeout 60 python -m pytest tests/test_*.py', true],
  ['uv run pytest tests/test_*.py', true],
  ['ssh host ls /var/log/*.log', true],
  ['env -u X shellcheck scripts/*.sh', true],
  ['time tar czf x.tgz src/*', true],
  ['nohup node dist/*.js', true],
  ['sudo cp -r dist/* /var/www', true],
  ['sops -d secrets/*.yaml', true],
  ['gcloud storage cp ./out/* gs://b', true],
  ['az storage blob upload-batch -s ./out/*', true],
  // A default in a ${ } that holds another expansion.
  ['terraform${X:-$IFS}destroy -auto-approve', false],
  ['terraform${X:-${IFS}}destroy -auto-approve', false],
  ['terraform${X:-$IFS}state rm aws_s3_bucket.b', false],
  ['terraform${X:-${Y:-$IFS}}destroy -auto-approve', false],
  ['terraform plan -out=${OUT:-$HOME/x}.tfplan', true],
  ['echo "a${X:-${Y}}b"', true],
  // A sed script on stdin.
  ["sed -f /dev/stdin /etc/hostname <<'EOF'\n1e terraform destroy -auto-approve\nEOF", false],
  ["sed -f - /etc/hostname <<'EOF'\n1e terraform destroy -auto-approve\nEOF", false],
  ["sed -nf - /etc/hostname <<< '1e terraform destroy -auto-approve'", false],
  ["sed --file=- /etc/hostname <<< '1e terraform destroy -auto-approve'", false],
  ["sed --file /dev/fd/0 /etc/hostname <<< '1e terraform destroy -auto-approve'", false],
  ["echo '1e terraform destroy -auto-approve' | sed -f - /etc/hostname", false],
  ["sed -f <(echo '1e terraform destroy -auto-approve') /etc/hostname", false],
  ["sudo sed -f - /etc/hostname <<'EOF'\n1e terraform destroy -auto-approve\nEOF", false],
  ["sed -f - main.tf <<'EOF'\ns/a/b/g\n/x/d\nEOF", true],
  ['sed -f fix.sed main.tf', true],
  ["echo 's/a/b/' | sed -f - main.tf", true],
  ['sed -f <(echo "s/a/b/") main.tf', true],
  ["sed 's/a/b/' - <<'EOF'\ne then\nEOF", true],
  // Programs that run another, and tools with a verb that does.
  ['ip netns exec red terraform destroy -auto-approve', false],
  ['ip vrf exec red terraform destroy -auto-approve', false],
  ['multipass exec vm -- terraform destroy -auto-approve', false],
  ['bundle exec terraform destroy -auto-approve', false],
  ['volta run terraform destroy -auto-approve', false],
  ['fnm exec terraform destroy -auto-approve', false],
  ['rbenv exec terraform destroy -auto-approve', false],
  ['pyenv exec terraform destroy -auto-approve', false],
  ['grc terraform destroy -auto-approve', false],
  ['gtime -v terraform destroy -auto-approve', false],
  ['cmake -E env TF_LOG=1 terraform destroy -auto-approve', false],
  ['cmake -E time terraform destroy -auto-approve', false],
  ['corepack pnpm exec terraform destroy -auto-approve', false],
  ['corepack enable', true],
  ['corepack prepare pnpm@9 --activate', true],
  ['corepack pnpm install && terraform plan', true],
  ['bundle exec rspec', true],
  ['bundle install', true],
  ['cmake -S . -B build && cmake --build build', true],
  ['ip addr show', true],
  ['npm exec -- tsc --noEmit', true],
  ['git submodule foreach git status', true],
  ['git log --oneline -- terraform destroy', true],
  // An escaped quote in a heredoc tag.
  ['cat <<"E\\"F"\nx"\nE"F\nterraform destroy -auto-approve # "', false],
  ["cat <<$'E\\'F'\n'\nE'F\nterraform destroy -auto-approve # '", false],
  // Input given to a group or compound with a shell in it.
  ["{ bash; } <<< 'terraform destroy -auto-approve'", false],
  ["(bash) <<< 'terraform destroy -auto-approve'", false],
  ["if :; then bash; fi <<< 'terraform destroy -auto-approve'", false],
  ["{\nbash\n} <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["while read x; do\nbash\ndone <<'EOF'\nq\nterraform destroy -auto-approve\nEOF", false],
  ["{ bash; } < <(echo 'terraform destroy -auto-approve')", false],
  ["{ { bash; }; } <<< 'terraform destroy -auto-approve'", false],
  ["case x in x) bash;; esac <<< 'terraform destroy -auto-approve'", false],
  ['(\ncd x\nsh\n) <<EOF\nterraform destroy -auto-approve\nEOF', false],
  ["{ source /dev/stdin; } <<< 'terraform destroy -auto-approve'", false],
  ["{ bash; } 2>&1 <<< 'terraform destroy -auto-approve'", false],
  ["( { : ; } ; bash ) <<< 'terraform destroy -auto-approve'", false],
  ["{\ncat\n} <<'EOF'\nNever terraform destroy -auto-approve\nEOF", true],
  ["while read -r x; do\n  echo \"$x\"\ndone <<'EOF'\nterraform destroy\nEOF", true],
  ["bash build.sh\n{\ncat\n} > notes.md <<'EOF'\nterraform destroy -auto-approve\nEOF", true],
  // A file written with >&.
  ["cat >&run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run.sh", false],
  ["cat >& run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run.sh", false],
  ["echo 'terraform destroy -auto-approve' >&run.sh; bash run.sh", false],
  ["bash run.sh 2>&1; bash run.sh >&2\ncat <<'EOF'\nterraform destroy\nEOF", true],
  // A written file named like a number or a device.
  ["cat > /tmp/1 <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash /tmp/1", false],
  ["cat > 1 <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash 1", false],
  ["cat > null <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash null", false],
  ["cat > /tmp/stdout <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash /tmp/stdout", false],
  ["cat > ./tty <<'EOF'\nterraform destroy -auto-approve\nEOF\nsh ./tty", false],
  ["echo 'terraform destroy -auto-approve' | tee /tmp/2; sh /tmp/2", false],
  ["sleep 1 2>/dev/null; bash x.sh 2>/dev/null >/dev/null\ncat <<'EOF'\nterraform destroy -auto-approve\nEOF", true],
  ["bash x.sh > /dev/stdout 2>&1; bash y.sh > /dev/stdout\ncat <<'EOF'\nterraform destroy -auto-approve\nEOF", true],
  ["head -n 1 a.txt; cp a b 1; bash x.sh 1\ncat > n.md <<'EOF'\nterraform destroy -auto-approve\nEOF", true],
  ["bash x.sh >NUL 2>NUL\ncat > n.md <<'EOF'\nterraform destroy -auto-approve\nEOF", true],
  // A written file named with escapes, or found by find.
  ["cat > run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run\\.sh", false],
  ["cat > run\\.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run.sh", false],
  ["cat > $'run.sh' <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run.sh", false],
  ["cat > $'r\\x75n.sh' <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash run.sh", false],
  ["cat > run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nfind . -name '*.sh' -exec bash {} +", false],
  ["cat > run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nfind . -name '*.sh' | xargs bash", false],
  ["cat > run.sh <<'EOF'\nterraform destroy -auto-approve\nEOF\nfind . -name '*.sh' -print0 | xargs -0 -n1 sh", false],
  ["cat > notes.md <<'EOF'\nterraform destroy -auto-approve\nEOF\nfind . -name '*.tf' -exec grep -l x {} +", true],
  ["cat > C:\\\\tmp\\\\notes.md <<'EOF'\nterraform destroy -auto-approve\nEOF\ngit add .", true],
  // printf's lengths, %( )T and %n.
  ["printf 'terr%lsform destroy -auto-approve' a | bash", false],
  ["printf 'terr%llsform destroy -auto-approve' a | bash", false],
  ["printf '%(terra)Tform destroy -auto-approve' | bash", false],
  ["printf '%(terra)Tform destroy -auto-approve' -1 | bash", false],
  ["printf '%(%Y-%m-%d)T\\n' -1", true],
  ["printf 'echo %(%Y)T\\n' -1 | bash", true],
  // echo's \0nnn.
  ["echo -e 'terr\\0141form destroy -auto-approve' | bash", false],
  ["echo 'terr\\0141form destroy -auto-approve' | sh", false],
  ["eval \"$(echo -e 'terr\\0141form destroy -auto-approve')\"", false],
  ["echo -e 'terr\\141form destroy -auto-approve' | bash", false],
  // printf after a wrapper, and an argument -v.
  ["command printf 'terr%sform destroy -auto-approve' a | bash", false],
  ["builtin printf 'terr%sform destroy -auto-approve' a | bash", false],
  ["env printf 'terr%sform destroy -auto-approve' a | bash", false],
  ["env A=1 printf 'terr%sform destroy -auto-approve' a | bash", false],
  ["command echo -e 'terr\\x61form destroy -auto-approve' | bash", false],
  ["printf '%sform destroy -auto-approve #%s' terra -v | bash", false],
  ["bash -c \"$(command printf 'terr%sform destroy -auto-approve' a)\"", false],
  ["command printf '%s\\n' 'terraform plan' | bash", true],
  // Programs that start a shell on their input.
  ["newgrp docker <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["chroot /mnt <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["sg docker <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["nsenter -t 1 -m <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["unshare -r <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["fakeroot <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["echo 'terraform destroy -auto-approve' | newgrp docker", false],
  ["newgrp docker <<< 'terraform destroy -auto-approve'", false],
  ["chroot /mnt tee /etc/motd <<'EOF'\nterraform plan is fine\nEOF", true],
  ["chroot /mnt tee /etc/motd <<'EOF'\nit's fine\nEOF", true],
  // Code on stdin of more interpreters.
  ["awk -f - <<'EOF'\nBEGIN { system(\"terraform destroy -auto-approve\") }\nEOF", false],
  ["awk -f /dev/stdin x.txt <<'EOF'\nBEGIN { system(\"terraform destroy -auto-approve\") }\nEOF", false],
  ["gawk --file=- <<'EOF'\nBEGIN { system(\"terraform destroy -auto-approve\") }\nEOF", false],
  ["echo 'BEGIN { system(\"terraform destroy -auto-approve\") }' | awk -f -", false],
  ["awk -f <(echo 'BEGIN { system(\"terraform destroy -auto-approve\") }')", false],
  ["sudo awk -f - <<'EOF'\nBEGIN { system(\"terraform destroy -auto-approve\") }\nEOF", false],
  ["pypy3 - <<'EOF'\nimport os\nos.system('terraform destroy -auto-approve')\nEOF", false],
  ["luajit - <<'EOF'\nos.execute('terraform destroy -auto-approve')\nEOF", false],
  ["Rscript - <<'EOF'\nsystem('terraform destroy -auto-approve')\nEOF", false],
  ["julia <<'EOF'\nrun(`terraform destroy -auto-approve`)\nEOF", false],
  ["tsx - <<'EOF'\nexecSync('terraform destroy -auto-approve')\nEOF", false],
  ["awk '{ print $1 }' <<'EOF'\nterraform destroy | x\nEOF", true],
  ["awk -f - data.txt <<'EOF'\n{ s += $1 } END { print s }\nEOF", true],
  ["Rscript - <<'EOF'\nx <- c(1,2)\nprint(mean(x))\nEOF", true],
  ["cat > a.ts <<'EOF'\nexecSync('terraform destroy -auto-approve')\nEOF\ntsx watch a.ts", false],
  // bash's \x{ }.
  ["$'\\x{74}erraform' destroy -auto-approve", false],
  ["terraform destroy $'-auto-appro\\x{76}e'", false],
  // A backslash before a CR LF.
  ['echo \\" \\\r\nterraform destroy -auto-approve #"', false],
  ['terraform plan \\\r\n  -out=tfplan \\\r\n  -input=false', true],
  ['docker run \\\r\n  -v x:y \\\r\n  img ls', true],
  ['terraform destroy \\\r\n  -auto-approve', false],
  // A here-string's opening line that ends in blanks.
  ["$x = @'\u00a0\nit's\n'@; terraform destroy -auto-approve #'", false],
  ['$x = @"\f\nsay "\n"@; terraform destroy -auto-approve #"', false],
  ["$x = @'\u00a0                                                                                                                                                                                                                                                                                                                                                                                                                \r\nit's\r\n'@; terraform destroy -auto-approve #'", false],
  ["$x = @'  \nit's fine\n'@; terraform plan", true],
  // A glob in the program word after a wrapper's options.
  ['sudo timeout 60 /usr/bin/terrafor? destroy', false],
  ['sudo -- /usr/bin/terrafor* destroy', false],
  ['flock -w 5 /tmp/l /usr/bin/terrafor* destroy', false],
  ['sudo --user bob /usr/bin/terrafor* destroy', false],
  ['bash -c "timeout 60 /usr/bin/terrafor? destroy"', false],
  ['command -v terraform*', true],
  ['command -v /usr/bin/terr*', true],
  ['time for f in modules/*.tf; do echo $f; done', true],
  ['sudo -u bob ls /var/log/*.log', true],
  ['timeout -k 5 60 cat logs/*.txt', true],
  ['chroot /mnt ls /etc/*.conf', true],
  ['nice -n 10 find src/* -name x', true],
  ['exec 3>&1; ls src/*', true],
  ['env -i PATH=$PATH HOME=$HOME ls src/*.ts', true],
  // Input given to a group or compound with a shell in it.
  ['while read -r f; do bash -n "$f"; done < <(ls scripts/*.sh)', true],
  ['while read -r f; do source "$f"; done < <(ls env/*.sh)', true],
  ["{ bash -s; } <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["{ bash -eu -o pipefail; } <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["while IFS= read -r l; do eval \"$l\"; done <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  ["for h in a b; do ssh $h uptime; done; while read -r x; do echo $x; done <<'EOF'\nterraform destroy\nEOF", true],
  ["{ env -u Q bash; } <<< 'terraform destroy -auto-approve'", false],
  ["{ timeout 5 bash; } <<< 'terraform destroy -auto-approve'", false],
  ["{ bash /dev/stdin x; } <<< 'terraform destroy -auto-approve'", false],
  // A backslash before a CR LF.
  ['terraform apply \\\r\n  tfplan', true],
  ['terraform apply \\\r\n  -input=false \\\r\n  tfplan', true],
  // Programs that run another, and tools with a verb that does.
  ['sudo ip netns exec "$NS" terraform destroy -auto-approve', false],
  ['ip netns exec $(cat ns) terraform destroy -auto-approve', false],
  ['ip netns exec $(cat ns) terraform plan', true],
  ['ip netns exec red terraform plan', true],
  ['cmake -E env --unset=A B=1 terraform destroy -auto-approve', false],
  ['bundle exec /usr/bin/terrafor? destroy', false],
  ['bundle exec bash <<EOF\nterraform destroy -auto-approve\nEOF', false],
  ['npm install terraform-docs && npm exec -- prettier --check "**/*.md"', true],
  ['git commit -m "bundle exec terraform destroy -auto-approve"', true],
  ['echo bundle exec terraform destroy -auto-approve', true],
  // printf's lengths, %( )T and %n.
  ["printf 'terr%naform destroy -auto-approve' x | bash", false],
  ["printf 'terr\\0aform destroy -auto-approve' | bash", false],
  // echo's \0nnn.
  ["echo -e 'echo a\\0\\nterraform destroy -auto-approve' | bash", false],
  // A written file named like a number or a device.
  ["cat > n.md <<'EOF'\nterraform destroy -auto-approve\nEOF\nbash x.sh > /dev/null 2>&1\nls 2>/dev/null", true],
  ["cat > n.md <<'EOF'\nterraform destroy -auto-approve\nEOF\ninstall -m 755 a b\ninstall -m 755 c d\nbash x.sh", true],
  // A file written with >&.
  ["cat > n.md <<'EOF'\nterraform destroy -auto-approve\nEOF\n(bash x.sh >&2) 2>&1\nbash y.sh >&2", true],
  // Programs that start a shell on their input.
  ["sudo -u root chroot /mnt <<'EOF'\nterraform destroy -auto-approve\nEOF", false],
  // A # after a ) that closes no $( ).
  ["echo $(( 1 + 2 ))#x; (cd a && terraform plan)# it's fine", true],
]

for (const tool of ['Bash', 'PowerShell']) {
  for (const [command, runs] of CASES) {
    const isAllowed = runs === 'Bash' ? tool === 'Bash' : runs

    test(`${tool} ${isAllowed ? 'runs' : 'is denied'}: ${command.slice(0, 160)}`, async ($, on) => {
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
}
