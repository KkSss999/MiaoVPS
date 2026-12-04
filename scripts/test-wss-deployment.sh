#!/bin/bash
# 使用伪造的 systemd、wg 和文件树验证真实部署脚本，不触碰本机网络。
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
stages=()
trap 'rm -rf "$work" "${stages[@]}"' EXIT
export work
mkdir -p "$work/bin" "$work/etc/systemd/system" "$work/usr/local/lib" "$work/run/lock"
export PATH="$work/bin:$PATH"
awk '{gsub(/\/etc\//, ENVIRON["work"] "/etc/"); gsub(/\/run\//, ENVIRON["work"] "/run/"); gsub(/\/usr\/local\/lib\//, ENVIRON["work"] "/usr/local/lib/"); print}' "$root/crates/miaovps-provisioner/src/deploy-wss.sh" > "$work/deploy.sh"
cat > "$work/bin/sha256sum" <<'STUB'
#!/bin/bash
python3 -c 'import hashlib,sys; p=sys.argv[1] if len(sys.argv)>1 else "-"; d=open(p,"rb").read() if p!="-" else sys.stdin.buffer.read(); print(hashlib.sha256(d).hexdigest()+"  "+p)' "$@"
STUB
cat > "$work/bin/stat" <<'STUB'
#!/bin/bash
python3 -c 'import os,sys; s=os.stat(sys.argv[2]); print(s.st_uid if sys.argv[1]=="%u" else format(s.st_mode & 0o7777,"o"))' "$2" "$3"
STUB
cat > "$work/bin/uname" <<'STUB'
#!/bin/bash
printf 'x86_64\n'
STUB
cat > "$work/bin/wg" <<'STUB'
#!/bin/bash
case $3 in
 public-key) printf '%s\n' 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=' ;;
 peers) printf '%s\n' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' ;;
 listen-port) printf '51820\n' ;;
 *) exit 1 ;;
esac
STUB
cat > "$work/bin/ss" <<'STUB'
#!/bin/bash
[[ ! -e $work/occupied ]] || printf 'occupied\n'
STUB
cat > "$work/bin/flock" <<'STUB'
#!/bin/bash
exit 0
STUB
cat > "$work/bin/systemd-run" <<'STUB'
#!/bin/bash
[[ ! -e $work/timer-fails ]] || exit 1
printf '%s\n' "${!#}" > "$work/timer"
STUB
cat > "$work/bin/systemctl" <<'STUB'
#!/bin/bash
case $1 in
 daemon-reload) exit 0 ;;
 enable) [[ ! -e $work/start-fails ]] || exit 1; touch "$work/active" ;;
 restart) rm -f "$work/active"; [[ ! -e $work/restart-fails ]] || exit 1; touch "$work/active"; printf 'restart\n' >> "$work/restarts" ;;
 is-active) [[ -e $work/active ]] ;;
 disable) rm -f "$work/active" ;;
 *) exit 1 ;;
esac
STUB
cat > "$work/relay" <<'STUB'
#!/bin/bash
set -euo pipefail
[[ $1 == init-server ]]
if [[ -e $2 ]]; then [[ $(<"$2/ip") == "$3" ]]; else mkdir -m 700 "$2"; printf '%s' "$3" > "$2/ip"; printf 'stable-cert\n' > "$2/cert.pem"; printf 'secret\n' > "$2/key.pem"; fi
printf '%064d\n' 0
STUB
chmod +x "$work/bin/"* "$work/relay"
new_stage() {
    stage=$(mktemp -d /tmp/miaovps-wss.XXXXXXXX)
    stages+=("$stage")
    cp "$work/relay" "$stage/relay"
    printf '%s' "$1" > "$stage/device-id"
    printf '%s' "$2" > "$stage/device.pem"
    printf '%s' 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' > "$stage/peer"
    printf '%s' 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=' > "$stage/server-key"
    printf '%s' '203.0.113.10' > "$stage/server-ip"
    printf '%064d' 0 > "$stage/token"
    : > "$stage/pin"
    printf '%s' "$3" > "$stage/transaction"
    sha256sum "$stage/relay" | cut -d' ' -f1 | tr -d '\n' > "$stage/sha256"
}
prepare() { bash "$work/deploy.sh" prepare "$stage" > "$work/output"; }
reject() { if prepare > "$work/error" 2>&1; then echo 'unexpected successful deployment' >&2; exit 1; fi; }
first=11111111-1111-4111-8111-111111111111
second=22222222-2222-4222-8222-222222222222
tx1=11111111111111111111111111111111
tx2=22222222222222222222222222222222
new_stage "$first" 'certificate-a' "$tx1"
touch "$work/occupied"; reject; rm "$work/occupied"
[[ ! -e $work/etc/systemd/system/miaovps-wss.service ]]
touch "$work/timer-fails"; reject; rm "$work/timer-fails"
[[ ! -e $work/etc/systemd/system/miaovps-wss.service ]]
touch "$work/start-fails"; reject; rm "$work/start-fails"
[[ ! -e $work/active && ! -e $work/etc/systemd/system/miaovps-wss.service && ! -e $work/run/miaovps-wss.pending ]]
prepare
[[ -e $work/active && -e $work/run/miaovps-wss.pending ]]
cp "$work/etc/miaovps-wss/server/cert.pem" "$work/original-cert"
cp "$work/etc/systemd/system/miaovps-wss.service" "$work/original-unit"
printf '# external edit\n' >> "$work/etc/systemd/system/miaovps-wss.service"
if bash "$work/deploy.sh" abort "$tx1"; then echo 'rollback must preserve external changes' >&2; exit 1; fi
[[ -e $work/active && -e $work/run/miaovps-wss.pending && -f $work/usr/local/lib/miaovps-wss/relay ]]
cp "$work/original-unit" "$work/etc/systemd/system/miaovps-wss.service"
bash "$work/deploy.sh" abort "$tx1"
[[ ! -e $work/active && ! -e $work/etc/systemd/system/miaovps-wss.service ]]
cmp "$work/original-cert" "$work/etc/miaovps-wss/server/cert.pem"
prepare
bash "$(<"$work/timer")"
[[ ! -e $work/active && ! -e $work/etc/systemd/system/miaovps-wss.service ]]
cmp "$work/original-cert" "$work/etc/miaovps-wss/server/cert.pem"
prepare
bash "$work/deploy.sh" commit "$tx1"
[[ -e $work/active && ! -e $work/run/miaovps-wss.pending ]]
new_stage "$second" 'certificate-b' "$tx2"
printf '\n# newer relay build\n' >> "$stage/relay"
sha256sum "$stage/relay" | cut -d' ' -f1 | tr -d '\n' > "$stage/sha256"
prepare
[[ -f $work/etc/miaovps-wss/devices/$first.pem && -f $work/etc/miaovps-wss/devices/$second.pem ]]
cmp "$work/relay" "$work/usr/local/lib/miaovps-wss/relay"
bash "$(<"$work/timer")"
[[ -e $work/active && -f $work/etc/miaovps-wss/devices/$first.pem && ! -e $work/etc/miaovps-wss/devices/$second.pem ]]
new_stage "$second" 'certificate-a' "$tx2"
reject
[[ -e $work/active && ! -e $work/run/miaovps-wss.pending ]]
new_stage "$first" 'certificate-a' "$tx1"
printf '%064d' 1 > "$stage/pin"
reject
cmp "$work/original-cert" "$work/etc/miaovps-wss/server/cert.pem"
new_stage "$second" 'certificate-b' "$tx2"
prepare
bash "$work/deploy.sh" commit "$tx2"
touch "$work/timer-fails"
if bash "$work/deploy.sh" revoke "$second" "$tx2"; then echo 'revocation must require a recovery timer' >&2; exit 1; fi
rm "$work/timer-fails"
[[ -f $work/etc/miaovps-wss/devices/$second.pem && -e $work/active ]]
touch "$work/restart-fails"
if bash "$work/deploy.sh" revoke "$second" "$tx2"; then echo 'failed restart must not report success' >&2; exit 1; fi
[[ -f $work/run/miaovps-wss.revoking && ! -f $work/etc/miaovps-wss/devices/$second.pem ]]
new_stage "$first" 'certificate-a' "$tx1"
reject
rm "$work/restart-fails"
bash "$(<"$work/timer")"
[[ -e $work/active && ! -e $work/run/miaovps-wss.revoking && -f $work/etc/miaovps-wss/devices/$first.pem && ! -e $work/etc/miaovps-wss/devices/$second.pem ]]
[[ $(<"$work/etc/miaovps-wss/clients.pem") == 'certificate-a' ]]
[[ $(wc -l < "$work/restarts") -eq 1 ]]
bash "$work/deploy.sh" revoke "$first" "$tx1"
[[ -e $work/active && ! -s $work/etc/miaovps-wss/clients.pem && ! -e $work/etc/miaovps-wss/devices/$first.pem ]]
printf 'WSS deployment transaction checks passed\n'
