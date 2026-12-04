#!/bin/sh
set -eu
root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/miaovps-install-test.XXXXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM
mkdir -p "$tmp_dir/package" "$tmp_dir/home/.miaovps"
cp "$root/scripts/install.sh" "$tmp_dir/package/install.command"
for binary in miaovps miaovps-wss miaovps-wss-linux-x86_64; do
    printf '#!/bin/sh\nprintf "installed\\n"\n' > "$tmp_dir/package/$binary"
done
printf 'keep existing config\n' > "$tmp_dir/home/.miaovps/profile.json"
for shell in zsh bash; do
    result=$(HOME="$tmp_dir/home" SHELL="/bin/$shell" sh "$tmp_dir/package/install.command" 2>"$tmp_dir/stderr")
    test ! -s "$tmp_dir/stderr"
    printf '%s\n' "$result" | grep -Fq '已有设备配置未改动'
    printf '%s\n' "$result" | grep -Fq '需要 root 的命令'
    result=$(HOME="$tmp_dir/home" SHELL="/bin/$shell" sh "$tmp_dir/package/install.command" 2>"$tmp_dir/stderr")
    test ! -s "$tmp_dir/stderr"
    printf '%s\n' "$result" | grep -Fq '已有设备配置未改动'
done
test "$(cat "$tmp_dir/home/.miaovps/profile.json")" = 'keep existing config'
test "$(grep -c '^# MiaoVPS CLI PATH$' "$tmp_dir/home/.zshrc")" = 1
test "$(grep -c '^# MiaoVPS CLI PATH$' "$tmp_dir/home/.bashrc")" = 1
test "$(grep -c '^# MiaoVPS CLI PATH$' "$tmp_dir/home/.bash_profile")" = 1
test "$(HOME="$tmp_dir/home" sh -c '. "$HOME/.zshrc"; miaovps')" = installed
test -x "$tmp_dir/home/.miaovps/bin/miaovps-wss-linux-x86_64"
