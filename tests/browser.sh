#!/bin/bash
set -euo pipefail
mkdir -p /run/shlii-{panel,exit} /var/lib/shlii-exit
fake=$(mktemp -d)
cat > "$fake/incus" <<'EOF'
#!/bin/bash
if [[ $1 == operation ]]; then
  echo '[{"status":"Running","description":"Stopping instance","created_at":"2020-01-01T00:00:00Z","resources":{"instances":["/1.0/instances/fixture-02"]}}]'
  exit 0
fi
echo '[{"name":"fixture-01","project":"default","type":"container","config":{"volatile.uuid":"a"},"status":"Running","expanded_devices":{"eth0":{"type":"nic","network":"br0","hwaddr":"02:00:00:00:00:01","ipv4.address":"10.0.0.2"}},"state":{"network":{"eth0":{"hwaddr":"02:00:00:00:00:01","addresses":[{"scope":"global","family":"inet","address":"10.0.0.2"}]}}}},{"name":"fixture-02","project":"default","type":"virtual-machine","config":{"volatile.uuid":"b"},"expanded_devices":{}}]'
EOF
# CI has no NET_ADMIN. Exercise HTTP confirmation and persistence without changing host rules.
printf '#!/bin/sh\ncat >/dev/null\n' > "$fake/nft"
chmod +x "$fake/incus" "$fake/nft"
PATH="$fake:$PATH" target/release/shlii-exit daemon &
core=$!
target/release/shlii-exit panel 127.0.0.1 39863 10 &
panel=$!
trap 'kill "$core" "$panel" || true' EXIT
for i in {1..30};do if [[ -s /run/shlii-panel/ready ]];then break;fi;sleep .1;done
node tests/browser.mjs
node tests/layout.mjs
