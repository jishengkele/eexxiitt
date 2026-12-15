#!/bin/bash
set -euo pipefail
umask 077
[[ $EUID == 0 ]] || { echo '请使用 root'; exit 1; }
[[ $(uname -sm) == 'Linux x86_64' ]] || { echo '当前仅支持 Linux amd64'; exit 1; }
root=https://github.com/jishengkele/eexxiitt/releases
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
get() { curl --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 15 --max-time 300 -fsSL "$root/$1" -o "$2"; }
tag=${1:-latest}
if [[ $tag == latest ]]; then
 get latest/download/VERSION VERSION
 tag=$(cat VERSION)
fi
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo '版本应为 vX.Y.Z'; exit 1; }
echo "拉取 Shlii Exit $tag"
get "download/$tag/SHA256SUMS" SHA256SUMS
files=(VERSION deploy.sh install.sh shliiexit shlii-exit-linux-amd64)
if grep -q '  out-linux-amd64 deploy.sh install.sh shliiexit shlii-exit-linux-amd64; do
 get "download/$tag/$name" "$name"
done
[[ $(cat VERSION) == "$tag" ]]
sha256sum -c --strict SHA256SUMS
bash deploy.sh
 SHA256SUMS; then files+=(out-linux-amd64); fi
for name in "${files[@]}"; do
 get "download/$tag/$name" "$name"
done
[[ $(cat VERSION) == "$tag" ]]
sha256sum -c --strict SHA256SUMS
bash deploy.sh
