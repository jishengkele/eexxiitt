#!/bin/bash
# Only on an idle disposable host. Scope resolver fixtures to the test daemon.
set -euo pipefail
cd "$(dirname "$0")"
test "$(shliiexit status | python3 -c 'import json,sys;x=json.load(sys.stdin);print(len(x["bindings"])+len(x["exits"]))')" = 0
! systemctl is-active --quiet shlii-panel || exit 1
override=/run/systemd/system/shlii-exit.service.d/lab.conf
test ! -e "$override"
d=$(mktemp -d /root/shlii-lab-dns.XXXXXXXX)
mkdir -p "$(dirname "$override")"
cleanup(){
 rm -f "$override" "$d/answer" "$d/getent"
 rmdir "$d"
 systemctl daemon-reload
 systemctl restart shlii-exit
}
trap cleanup EXIT
cat >"$d/getent" <<'EOF'
#!/bin/bash
if [[ "$*" == 'ahostsv4 lab.invalid' || "$*" == 'ahostsv6 lab.invalid' ]];then cat "${0%/*}/answer";else exec /usr/bin/getent "$@";fi
EOF
chmod 700 "$d/getent"
cat > "$override" <<EOF
[Service]
Environment=SHLII_PROBE6_URL=http://[2001:db8:4::2]:8070/
Environment=SHLII_PROBE_URL=http://192.0.2.2:8070/
Environment=PATH=$d:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
EOF
systemctl daemon-reload
systemctl restart shlii-exit
sleep 1
LAB_DNS_DIR="$d" LAB_HEALTH=1 python3 -u lab.py "$@"
