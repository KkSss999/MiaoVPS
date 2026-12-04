#!/bin/bash
# 在验证完成前，定时器可撤销新服务或新设备证书；WireGuard 配置不被修改。
set -euo pipefail
umask 077
mode=$1 arg=$2
root=/etc/miaovps-wss
unit=/etc/systemd/system/miaovps-wss.service
bindir=/usr/local/lib/miaovps-wss
pending=/run/miaovps-wss.pending
revoking=/run/miaovps-wss.revoking
lock=/run/lock/miaovps-wss.lock
marker='# Managed by MiaoVPS WSS'
fail() { echo "$*" >&2; exit 1; }
exec 9>"$lock"
flock -x 9

unit_body() {
    printf '%s\n' "$marker" '[Unit]' 'Description=MiaoVPS WSS relay' 'After=network-online.target' 'Wants=network-online.target' '[Service]' 'Type=simple' 'EnvironmentFile=/etc/miaovps-wss/server.env' 'ExecStart=/usr/local/lib/miaovps-wss/relay server' 'Restart=on-failure' 'RestartSec=3' 'UMask=0077' 'NoNewPrivileges=true' 'ProtectSystem=strict' 'ProtectHome=true' '[Install]' 'WantedBy=multi-user.target'
}

write_bundle() {
    local tmp file
    tmp=$(mktemp "$root/.clients.XXXXXXXX") || return 1
    shopt -s nullglob
    for file in "$root"/devices/*.pem; do cat "$file" >> "$tmp" || { rm -f "$tmp"; return 1; }; done
    chmod 600 "$tmp" || { rm -f "$tmp"; return 1; }
    mv -f "$tmp" "$root/clients.pem" || { rm -f "$tmp"; return 1; }
}

finish_revoke() {
    local txn=$1 saved device digest target quarantine line
    local -a fields=()
    [[ -f $revoking && ! -L $revoking ]] || return 0
    while IFS= read -r line; do fields[${#fields[@]}]=$line; done < "$revoking"
    [[ ${#fields[@]} == 3 ]] || return 1
    saved=${fields[0]} device=${fields[1]} digest=${fields[2]}
    [[ $saved == "$txn" ]] || return 0
    [[ $device =~ ^[0-9a-f-]{36}$ && $digest =~ ^[0-9a-f]{64}$ ]] || return 1
    target=$root/devices/$device.pem quarantine=$root/.revoked-$txn
    if [[ -e $target || -L $target ]]; then
        [[ ! -e $quarantine && ! -L $quarantine && -f $target && ! -L $target && $(sha256sum "$target" | cut -d' ' -f1) == "$digest" ]] || return 1
        mv "$target" "$quarantine" || return 1
    else
        [[ -f $quarantine && ! -L $quarantine && $(sha256sum "$quarantine" | cut -d' ' -f1) == "$digest" ]] || return 1
    fi
    write_bundle || return 1
    systemctl restart miaovps-wss.service >/dev/null || return 1
    systemctl is-active --quiet miaovps-wss.service || return 1
    rm -f "$revoking" || return 1
    rm -f "$quarantine"
}

rollback() {
    local txn=$1 saved_txn kind device added digest binary_digest unit_digest line
    local -a fields=()
    [[ -f $pending && ! -L $pending ]] || return 0
    while IFS= read -r line; do fields[${#fields[@]}]=$line; done < "$pending"
    [[ ${#fields[@]} == 7 ]] || return 1
    saved_txn=${fields[0]} kind=${fields[1]} device=${fields[2]} added=${fields[3]} digest=${fields[4]} binary_digest=${fields[5]} unit_digest=${fields[6]}
    [[ $saved_txn == "$txn" ]] || return 0
    [[ $device =~ ^[0-9a-f-]{36}$ && $digest =~ ^[0-9a-f]{64}$ && $binary_digest =~ ^[0-9a-f]{64}$ && $unit_digest =~ ^[0-9a-f]{64}$ ]] || return 1
    if [[ $added == 1 && -e $root/devices/$device.pem ]]; then
        [[ -f $root/devices/$device.pem && ! -L $root/devices/$device.pem && $(sha256sum "$root/devices/$device.pem" | cut -d' ' -f1) == "$digest" ]] || return 1
    fi
    if [[ $kind == new ]]; then
        if [[ -e $unit || -L $unit ]]; then
            [[ -f $unit && ! -L $unit && $(sha256sum "$unit" | cut -d' ' -f1) == "$unit_digest" ]] || return 1
        fi
        if [[ -e $bindir/relay || -L $bindir/relay ]]; then
            [[ -f $bindir/relay && ! -L $bindir/relay && $(sha256sum "$bindir/relay" | cut -d' ' -f1) == "$binary_digest" ]] || return 1
        fi
    fi
    if [[ $added == 1 && -f $root/devices/$device.pem ]]; then
        rm -f "$root/devices/$device.pem"
        write_bundle
    fi
    if [[ $kind == new ]]; then
        if [[ -f $unit ]]; then
            systemctl disable --now miaovps-wss.service >/dev/null 2>&1 || true
            rm -f "$unit"
            systemctl daemon-reload >/dev/null 2>&1 || true
        fi
        rm -f "$bindir/relay" "$bindir/.relay-$txn" "$unit.tmp-$txn"
        rmdir "$bindir" 2>/dev/null || true
    fi
    rm -f "$pending"
}

case $mode in
    prepare)
        stage=$arg
        [[ $stage =~ ^/tmp/miaovps-wss\.[a-zA-Z0-9]{6,20}$ && -d $stage && ! -L $stage ]] || fail 'Invalid staging directory'
        for name in relay device.pem device-id peer server-key server-ip token pin transaction sha256; do
            [[ -f $stage/$name && ! -L $stage/$name ]] || fail 'Incomplete staged files'
        done
        device=$(<"$stage/device-id") peer=$(<"$stage/peer") serverkey=$(<"$stage/server-key")
        ip=$(<"$stage/server-ip") token=$(<"$stage/token") expected=$(<"$stage/pin")
        txn=$(<"$stage/transaction") digest=$(<"$stage/sha256")
        [[ $txn =~ ^[0-9a-f]{32}$ && $device =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || fail 'Invalid transaction or device ID'
        [[ $peer =~ ^[a-zA-Z0-9+/]{43}=$ && $serverkey =~ ^[a-zA-Z0-9+/]{43}=$ ]] || fail 'Invalid WireGuard public key'
        [[ $token =~ ^[0-9a-f]{64}$ && $digest =~ ^[0-9a-f]{64}$ && ( -z $expected || $expected =~ ^[0-9a-f]{64}$ ) ]] || fail 'Invalid token or digest'
        [[ $(sha256sum "$stage/relay" | cut -d' ' -f1) == "$digest" ]] || fail 'Relay upload digest mismatch'
        [[ ! -e $pending && ! -L $pending && ! -e $revoking && ! -L $revoking ]] || fail 'Another WSS operation is pending'
        [[ $(uname -m) == x86_64 ]] || fail 'Relay binary requires an x86_64 VPS'
        [[ $(wg show wg0 public-key) == "$serverkey" ]] || fail 'WireGuard server key differs'
        wg show wg0 peers | grep -Fxq -- "$peer" || fail 'WireGuard peer is not registered'
        wgport=$(wg show wg0 listen-port)
        [[ $wgport =~ ^[1-9][0-9]{0,4}$ && $wgport -le 65535 ]] || fail 'Invalid WireGuard listener'
        if [[ -e $root || -L $root ]]; then
            [[ -d $root && ! -L $root && -f $root/managed && ! -L $root/managed ]] || fail 'Existing WSS directory is unmanaged'
        else
            mkdir -m 700 "$root"
            printf '%s\n' "$marker" > "$root/managed"
        fi
        grep -Fxq "$marker" "$root/managed" || fail 'Existing WSS directory is unmanaged'
        owner=$(stat -c %u "$root") permissions=$(stat -c %a "$root")
        [[ $owner == "$(id -u)" && $permissions =~ ^[0-7]{3,4}$ ]] || fail 'WSS directory owner or permissions are invalid'
        (( (8#$permissions & 077) == 0 )) || fail 'WSS directory is accessible to other users'
        [[ ! -L $root/devices ]] || fail 'Invalid device directory'
        mkdir -p -m 700 "$root/devices"
        if [[ -e $root/token || -L $root/token ]]; then
            [[ -f $root/token && ! -L $root/token ]] && cmp -s "$root/token" "$stage/token" || fail 'Local and server WSS tokens differ'
        else
            install -m 600 "$stage/token" "$root/token"
        fi
        chmod 700 "$stage/relay"
        pin=$("$stage/relay" init-server "$root/server" "$ip") || fail 'Server TLS identity invalid'
        [[ $pin =~ ^[0-9a-f]{64}$ && ( -z $expected || $pin == "$expected" ) ]] || fail 'Server certificate pin differs; refusing rotation'
        if [[ -e $unit || -L $unit ]]; then
            [[ -f $unit && ! -L $unit ]] && grep -Fxq "$marker" "$unit" || fail 'Existing service is unmanaged'
            [[ -f $bindir/relay && ! -L $bindir/relay ]] || fail 'Managed relay binary is missing'
            [[ -f $root/server.env && ! -L $root/server.env ]] || fail 'Managed service environment missing'
            grep -Fxq "MIAOVPS_WSS_WG_PORT=$wgport" "$root/server.env" || fail 'WireGuard listener changed'
            systemctl is-active --quiet miaovps-wss.service || fail 'Existing relay service is not running'
            kind=existing
        else
            [[ ! -e $bindir && ! -L $bindir ]] || fail 'Relay binary path is occupied'
            sockets=$(ss -H -ltn 'sport = :443') || fail 'Cannot check TCP 443'
            [[ -z $sockets ]] || fail 'TCP 443 is occupied'
            kind=new
        fi
        added=1
        if [[ -e $root/devices/$device.pem || -L $root/devices/$device.pem ]]; then
            [[ -f $root/devices/$device.pem && ! -L $root/devices/$device.pem ]] && cmp -s "$stage/device.pem" "$root/devices/$device.pem" || fail 'Device certificate differs; refusing replacement'
            added=0
        fi
        shopt -s nullglob
        for other in "$root"/devices/*.pem; do
            [[ $other == "$root/devices/$device.pem" ]] && continue
            cmp -s "$stage/device.pem" "$other" && fail 'Certificate belongs to another device'
        done
        cert_digest=$(sha256sum "$stage/device.pem" | cut -d' ' -f1)
        unit_digest=$(unit_body | sha256sum | cut -d' ' -f1)
        rollback_file=/run/miaovps-wss-rollback-$txn.sh
        {
            printf 'set -euo pipefail\nroot=%q unit=%q bindir=%q pending=%q lock=%q marker=%q\n' "$root" "$unit" "$bindir" "$pending" "$lock" "$marker"
            printf 'trap %q EXIT\nexec 9>%q\nflock -x 9\n' "rm -f $rollback_file" "$lock"
            declare -f write_bundle rollback
            printf 'rollback %q\n' "$txn"
        } > "$rollback_file"
        chmod 700 "$rollback_file"
        if ! systemd-run --quiet --unit="miaovps-wss-$txn" --on-active=120s --timer-property=AccuracySec=1s /bin/bash "$rollback_file"; then
            rm -f "$rollback_file"
            fail 'Cannot schedule rollback; service unchanged'
        fi
        printf '%s\n%s\n%s\n%s\n%s\n%s\n%s\n' "$txn" "$kind" "$device" "$added" "$cert_digest" "$digest" "$unit_digest" > "$pending"
        trap 'rollback "$txn"' ERR
        if [[ $added == 1 ]]; then install -m 600 "$stage/device.pem" "$root/devices/$device.pem"; fi
        write_bundle
        if [[ $kind == new ]]; then
            mkdir -m 755 "$bindir"
            install -m 755 "$stage/relay" "$bindir/.relay-$txn"
            mv "$bindir/.relay-$txn" "$bindir/relay"
            {
                printf 'MIAOVPS_WSS_TOKEN=%s\n' "$token"
                printf 'MIAOVPS_WSS_CERT=%s\nMIAOVPS_WSS_KEY=%s\n' "$root/server/cert.pem" "$root/server/key.pem"
                printf 'MIAOVPS_WSS_CLIENT_CERTS=%s\nMIAOVPS_WSS_WG_PORT=%s\nMIAOVPS_WSS_LISTEN=0.0.0.0:443\n' "$root/clients.pem" "$wgport"
            } > "$root/server.env"
            chmod 600 "$root/server.env"
            unit_body > "$unit.tmp-$txn"
            mv "$unit.tmp-$txn" "$unit"
            systemctl daemon-reload
            systemctl enable --now miaovps-wss.service >/dev/null
            systemctl is-active --quiet miaovps-wss.service || fail 'Relay service did not start'
        fi
        trap - ERR
        printf '%s\n' "$pin"
        cat "$root/server/cert.pem"
        ;;
    commit)
        txn=$arg
        [[ $txn =~ ^[0-9a-f]{32}$ ]] || fail 'Invalid transaction'
        [[ -f $pending && $(head -n 1 "$pending") == "$txn" ]] || fail 'Deployment transaction expired'
        systemctl is-active --quiet miaovps-wss.service || fail 'Relay service is not running'
        rm -f "$pending"
        ;;
    abort)
        txn=$arg
        [[ $txn =~ ^[0-9a-f]{32}$ ]] || fail 'Invalid transaction'
        rollback "$txn"
        ;;
    revoke)
        device=$arg txn=${3:-}
        [[ $txn =~ ^[0-9a-f]{32}$ && $device =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] || fail 'Invalid transaction or device ID'
        [[ ! -e $pending && ! -L $pending && ! -e $revoking && ! -L $revoking ]] || fail 'Another WSS operation is pending'
        [[ -d $root && ! -L $root && -f $root/managed && ! -L $root/managed ]] && grep -Fxq "$marker" "$root/managed" || fail 'WSS directory is unmanaged'
        owner=$(stat -c %u "$root") permissions=$(stat -c %a "$root")
        [[ $owner == "$(id -u)" && $permissions =~ ^[0-7]{3,4}$ ]] && (( (8#$permissions & 077) == 0 )) || fail 'WSS directory owner or permissions are invalid'
        [[ -d $root/devices && ! -L $root/devices ]] || fail 'Invalid device directory'
        [[ -f $unit && ! -L $unit ]] && grep -Fxq "$marker" "$unit" || fail 'WSS service is unmanaged'
        [[ -f $root/devices/$device.pem && ! -L $root/devices/$device.pem ]] || fail 'Device certificate is not enrolled'
        systemctl is-active --quiet miaovps-wss.service || fail 'WSS service is not running'
        digest=$(sha256sum "$root/devices/$device.pem" | cut -d' ' -f1)
        recovery_file=/run/miaovps-wss-revoke-$txn.sh
        {
            printf 'set -euo pipefail\nroot=%q revoking=%q lock=%q\n' "$root" "$revoking" "$lock"
            printf 'trap %q EXIT\nexec 9>%q\nflock -x 9\n' "rm -f $recovery_file" "$lock"
            declare -f write_bundle finish_revoke
            printf 'finish_revoke %q\n' "$txn"
        } > "$recovery_file"
        chmod 700 "$recovery_file"
        if ! systemd-run --quiet --unit="miaovps-wss-revoke-$txn" --on-active=120s --timer-property=AccuracySec=1s /bin/bash "$recovery_file"; then
            rm -f "$recovery_file"
            fail 'Cannot schedule revocation recovery; service unchanged'
        fi
        printf '%s\n%s\n%s\n' "$txn" "$device" "$digest" > "$revoking"
        finish_revoke "$txn" || fail 'Revocation incomplete; scheduled recovery will retry'
        ;;
    *) fail 'Unknown action' ;;
esac
