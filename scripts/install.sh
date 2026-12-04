#!/bin/sh
set -eu

# Run from the extracted release directory; no administrator privileges required.
if [ "$(id -u)" -eq 0 ]; then
    echo "请以普通用户运行安装脚本，不要使用 sudo。" >&2
    exit 1
fi
: "${HOME:?未找到用户主目录}"
source_dir=$(CDPATH= cd "$(dirname "$0")" && pwd)
for binary in miaovps miaovps-wss miaovps-wss-linux-x86_64; do
    if [ ! -f "$source_dir/$binary" ]; then
        echo "发布包缺少 ${binary}，请完整解压后重新运行。" >&2
        exit 1
    fi
done

umask 077
bin_dir="$HOME/.miaovps/bin"
mkdir -p "$bin_dir"
tmp_dir=$(mktemp -d "$bin_dir/.install.XXXXXXXX")
trap 'rm -rf "$tmp_dir"' EXIT HUP INT TERM
for binary in miaovps miaovps-wss miaovps-wss-linux-x86_64; do
    cp "$source_dir/$binary" "$tmp_dir/$binary"
    chmod 755 "$tmp_dir/$binary"
done
for binary in miaovps miaovps-wss miaovps-wss-linux-x86_64; do
    mv -f "$tmp_dir/$binary" "$bin_dir/$binary"
done

add_path() {
    rc="$1"
    if ! grep -Fq '# MiaoVPS CLI PATH' "$rc" 2>/dev/null; then
        cat >> "$rc" <<'EOF'

# MiaoVPS CLI PATH
case ":$PATH:" in *":$HOME/.miaovps/bin:"*) ;; *) export PATH="$HOME/.miaovps/bin:$PATH" ;; esac
EOF
    fi
}

user_shell=${SHELL:-}
case "${user_shell##*/}" in
    zsh) add_path "$HOME/.zshrc"; rc='$HOME/.zshrc' ;;
    bash) add_path "$HOME/.bashrc"; add_path "$HOME/.bash_profile"; rc='$HOME/.bashrc' ;;
    *) rc='' ;;
esac

echo "✓ 已安装到 ${bin_dir}，已有设备配置未改动。"
if [ -n "$rc" ]; then
    echo "重新打开终端，或运行 source ${rc}，然后使用 miaovps。"
else
    echo '请将 $HOME/.miaovps/bin 加入当前 shell 的 PATH。'
fi
echo '需要 root 的命令可运行 sudo "$HOME/.miaovps/bin/miaovps" connect --full。'
