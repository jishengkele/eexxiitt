#!/bin/bash
set -euo pipefail
mkdir -p /run/shlii-{panel,exit} /var/lib/shlii-exit
fake=$(mktemp -d)
cat > "$fake/incus" <<'EOF'
#!/bin/bash
echo '[{"name":"fixture-01","project":"default","type":"container","config":{"volatile.uuid":"a"},"expanded_devices":{}},{"name":"fixture-02","project":"default","type":"virtual-machine","config":{"volatile.uuid":"b"},"expanded_devices":{}}]'
EOF
chmod +x "$fake/incus"
PATH="$fake:$PATH" target/release/shlii-exit daemon &
core=$!
target/release/shlii-exit panel 127.0.0.1 39863 10 &
panel=$!
trap 'kill "$core" "$panel" || true' EXIT
for i in {1..30};do if [[ -s /run/shlii-panel/ready ]];then break;fi;sleep .1;done
node tests/browser.mjs
