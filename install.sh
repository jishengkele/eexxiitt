#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
[[ $EUID == 0 ]]
umask 077
for p in systemctl incus nft ip curl tar sha256sum python3 flock; do command -v "$p" >/dev/null || { echo "缺少 $p"; exit 1; }; done
sha256sum -c SHA256SUMS
[[ $(uname -m) == x86_64 ]]
dir=/usr/local/lib/shlii-exit
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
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
for file in shlii shlii-exit; do
 install -m755 "$file" "/usr/local/bin/$file.new"
 mv "/usr/local/bin/$file.new" "/usr/local/bin/$file"
done
umask 022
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
systemctl daemon-reload
systemctl enable shlii-exit
systemctl restart shlii-exit
systemctl is-active shlii-exit
echo '打开面板请执行 shlii web'
