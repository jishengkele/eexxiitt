#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]]
umask 077
for p in systemctl incus nft ip curl tar sha256sum python3 flock; do command -v "$p" >/dev/null || { echo "缺少 $p"; exit 1; }; done
exec 8>/run/shlii-install.lock
flock -n 8 || { echo '其他安装任务正在执行'; exit 1; }
sha256sum -c --strict SHA256SUMS
tag=$(cat VERSION)
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
if [[ -f /usr/local/lib/shlii-exit/SHA256SUMS ]] && cmp -s SHA256SUMS /usr/local/lib/shlii-exit/SHA256SUMS &&
   cmp -s shliiexit /usr/local/bin/shliiexit && cmp -s shlii-exit-linux-amd64 /usr/local/bin/shlii-exit &&
   cmp -s out-linux-amd64 "/usr/local/lib/shlii-exit/out" && cmp -s install.sh /usr/local/lib/shlii-exit/install.sh && systemctl is-active --quiet shlii-exit; then
 echo "已安装 $tag，执行 shliiexit 进入管理菜单"
 exit 0
fi
[[ $(uname -m) == x86_64 ]]
dir=/usr/local/lib/shlii-exit
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
install -d -m755 "$dir"
if [[ -f /var/lib/shlii-exit/state.db ]]; then
 bash shliiexit backup
fi
version=1.14.9
name=sing-box-$version-linux-amd64
digest=24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33
if [[ ! -x $dir/sing-box ]] || ! "$dir/sing-box" version | grep '^sing-box version 1.14.9$'; then
 curl --retry 2 -fsSL "https://github.com/SagerNet/sing-box/releases/download/v$version/$name.tar.gz" -o "$tmp/sb"
 echo "$digest  $tmp/sb" | sha256sum -c -
 tar -xzf "$tmp/sb" -C "$tmp" "$name/sing-box"
 install -Dm755 "$tmp/$name/sing-box" "$dir/sing-box.new"
 mv "$dir/sing-box.new" "$dir/sing-box"
fi
id shlii-panel &>/dev/null || useradd -r -U -M -s /usr/sbin/nologin shlii-panel
install -d -m700 /var/lib/shlii-exit
files=(/usr/local/bin/{shlii-exit,shliiexit,shlii} "$dir"/{install.sh,VERSION,SHA256SUMS,out,catalog.py,apps.json,V2FLY-LICENSE.txt} /etc/systemd/system/{shlii-exit,shlii-panel,shlii-proxy@,shlii-catalog,shlii-boot}.service /etc/systemd/system/shlii-catalog.timer)
for path in "${files[@]}"; do
 if [[ -e $path || -L $path ]]; then cp -a --parents "$path" "$tmp"; fi
done
rollback() {
 trap - ERR
 set +e
 echo '部署失败，恢复原程序和服务文件' >&2
 for path in "${files[@]}"; do
   if [[ -e $tmp$path || -L $tmp$path ]]; then cp -aT --remove-destination "$tmp$path" "$path"; else rm -f "$path"; fi
 done
 systemctl daemon-reload
 if [[ -f /etc/systemd/system/shlii-exit.service ]]; then systemctl restart shlii-exit; else systemctl disable --now shlii-exit; fi
 exit 1
}
trap rollback ERR
install -m755 out-linux-amd64 "$dir/out"
install -m644 apps.json catalog.py V2FLY-LICENSE.txt "$dir/"
for file in shliiexit shlii-exit; do
 source=$file
 if [[ $file == shlii-exit ]];then source=shlii-exit-linux-amd64;fi
 install -m755 "$source" "/usr/local/bin/$file.new"
 mv -fT "/usr/local/bin/$file.new" "/usr/local/bin/$file"
done
ln -sfnT shliiexit /usr/local/bin/shlii
install -m755 install.sh "$dir/install.sh"
umask 022
cat >/etc/systemd/system/shlii-boot.service <<'EOF'
[Unit]
Description=Protect managed guests until egress policy is loaded
After=local-fs.target nftables.service
Before=incus.service incus-startup.service shlii-exit.service
[Service]
Type=oneshot
ExecStart=/usr/local/bin/shlii-exit boot-guard
RemainAfterExit=yes
[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/shlii-exit.service <<'EOF'
[Unit]
Description=Shlii Incus controller
After=network-online.target incus.service
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/shlii-exit daemon
Restart=on-failure
RestartSec=5
RuntimeDirectory=shlii-exit
RuntimeDirectoryMode=0750
Group=shlii-panel
UMask=0077
LimitCORE=0

[Install]
WantedBy=multi-user.target
EOF
cat >/etc/systemd/system/shlii-panel.service <<'EOF'
[Unit]
Description=Temporary Shlii HTTPS console
BindsTo=shlii-exit.service
After=shlii-exit.service

[Service]
User=shlii-panel
Group=shlii-panel
EnvironmentFile=/run/shlii-exit/panel.env
ExecStart=/usr/local/bin/shlii-exit panel ${IP} ${PORT} ${MINUTES}
RuntimeDirectory=shlii-panel
RuntimeDirectoryMode=0700
UMask=0077
LimitCORE=0
NoNewPrivileges=true
PrivateTmp=true
PrivateDevices=true
ProtectSystem=strict
ProtectHome=true
MemoryMax=96M
TasksMax=24
LimitNOFILE=256
RuntimeMaxSec=3600
EOF
cat >/etc/systemd/system/shlii-proxy@.service <<'EOF'
[Unit]
Description=Shlii tunnel %i
After=network-online.target

[Service]
ExecStart=/usr/local/lib/shlii-exit/sing-box run -c /var/lib/shlii-exit/%i.json
Restart=on-failure
RestartSec=5
LimitCORE=0
EOF
cat >/etc/systemd/system/shlii-catalog.service <<'EOF'
[Unit]
Description=Stage application catalog for administrator review
After=network-online.target
[Service]
Type=oneshot
ExecStart=/usr/bin/python3 -I /usr/local/lib/shlii-exit/catalog.py
TimeoutStartSec=120
MemoryMax=128M
UMask=0077
PrivateTmp=true
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/shlii-exit
EOF
cat >/etc/systemd/system/shlii-catalog.timer <<'EOF'
[Unit]
Description=Daily application catalog check
[Timer]
OnCalendar=daily
RandomizedDelaySec=2h
Persistent=true
[Install]
WantedBy=timers.target
EOF
systemctl daemon-reload
systemctl enable shlii-exit shlii-boot
systemctl restart shlii-exit
for i in {1..60}; do
 if [[ -S /run/shlii-exit/control ]] && systemctl is-active --quiet shlii-exit; then
   install -m644 VERSION SHA256SUMS "$dir/"
   systemctl enable --now shlii-catalog.timer
   trap - ERR
   echo "已安装 Shlii Exit $tag，执行 shliiexit 进入管理菜单"
   exit 0
 fi
 sleep 1
done
rollback
