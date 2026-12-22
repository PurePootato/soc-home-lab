#!/bin/bash
# SOC lab - installs the Tines -> Wazuh isolation bridge on the Wazuh manager.
#   sudo bash install-isolation-wazuh.sh            push variant (default): receiver + Cloudflare quick tunnel,
#                                                   no Tines API key needed
#   sudo bash install-isolation-wazuh.sh --poll     pull variant: poller reads Tines action events with an API key
#   add --new-key / --new-token to replace a stored API key / shared token
# Expects next to it: soc-isolation-poller.py, soc-isolation-receiver.py, *.service, soc-tunnel-url,
# soc-isolation-ar.conf.xml and lab.env (TINES_TENANT, ISOLATE_ACTION_ID, RELEASE_ACTION_ID, RESULT_WEBHOOK).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OSSEC_CONF=/var/ossec/etc/ossec.conf
MODE=push; NEWKEY=no; NEWTOKEN=no
for a in "$@"; do case "$a" in --poll) MODE=poll;; --new-key) NEWKEY=yes;; --new-token) NEWTOKEN=yes;; esac; done
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
[ -x /var/ossec/bin/agent_control ] || { echo "agent_control not found - is this the Wazuh manager?"; exit 1; }
PY=/var/ossec/framework/python/bin/python3
[ -x "$PY" ] || PY=$(command -v python3)
for f in soc-isolation-poller.py soc-isolation-receiver.py soc-isolation-poller.service soc-isolation-receiver.service \
         soc-tunnel.service soc-tunnel-url soc-isolation-ar.conf.xml lab.env; do
  [ -f "$HERE/$f" ] || { echo "missing $HERE/$f"; exit 1; }
done

echo "== 1/5 Wazuh active response definitions"
if grep -q '<name>soc-isolate</name>' "$OSSEC_CONF"; then
  echo "already present in $OSSEC_CONF"
else
  cp -p "$OSSEC_CONF" "$OSSEC_CONF.bak-$(date +%Y%m%d%H%M%S)"
  cat "$HERE/soc-isolation-ar.conf.xml" >> "$OSSEC_CONF"
  echo "appended to $OSSEC_CONF (backup saved next to it)"
fi

echo "== 2/5 bridge files"
install -d -m 750 /opt/soc-lab /etc/soc-lab /var/lib/soc-lab
install -m 750 "$HERE/soc-isolation-poller.py" /opt/soc-lab/soc-isolation-poller.py
install -m 750 "$HERE/soc-isolation-receiver.py" /opt/soc-lab/soc-isolation-receiver.py
install -m 755 "$HERE/soc-tunnel-url" /usr/local/bin/soc-tunnel-url
for u in soc-isolation-poller soc-isolation-receiver soc-tunnel; do
  install -m 644 "$HERE/$u.service" "/etc/systemd/system/$u.service"
done
sed -i "s#^ExecStart=/var/ossec/framework/python/bin/python3#ExecStart=$PY#" \
  /etc/systemd/system/soc-isolation-poller.service /etc/systemd/system/soc-isolation-receiver.service

echo "== 3/5 settings"
umask 077
KEY=""
[ -f /etc/soc-lab/poller.env ] && KEY=$(grep '^TINES_API_KEY=' /etc/soc-lab/poller.env | cut -d= -f2- || true)
if [ "$MODE" = poll ] && { [ -z "$KEY" ] || [ "$NEWKEY" = yes ]; }; then
  read -rsp "Paste the Tines API key (input is hidden) and press Enter: " KEY; echo
  [ -n "$KEY" ] || { echo "no API key given"; exit 1; }
fi
{ grep -v '^TINES_API_KEY=' "$HERE/lab.env" | tr -d '\r'; [ -n "$KEY" ] && echo "TINES_API_KEY=$KEY"; true; } > /etc/soc-lab/poller.env
unset KEY
if [ ! -s /etc/soc-lab/receiver.env ] || [ "$NEWTOKEN" = yes ]; then
  echo "SOC_TOKEN=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" > /etc/soc-lab/receiver.env
fi
chmod 600 /etc/soc-lab/poller.env /etc/soc-lab/receiver.env

if [ "$MODE" = push ] && [ ! -x /usr/local/bin/cloudflared ]; then
  echo "== 4/5 downloading cloudflared (official GitHub release of cloudflare/cloudflared)"
  TMPD=$(mktemp -d)
  curl -fsSL -o "$TMPD/cloudflared" https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64
  SUM=$(sha256sum "$TMPD/cloudflared" | cut -d' ' -f1)
  NOTES=$(curl -fsSL https://api.github.com/repos/cloudflare/cloudflared/releases/latest || true)
  if printf '%s' "$NOTES" | grep -q "cloudflared-linux-amd64: $SUM"; then
    echo "sha256 $SUM matches the checksum published in the release notes"
  else
    echo "sha256 $SUM NOT found in the release notes - stopping"; rm -rf "$TMPD"; exit 1
  fi
  install -m 755 "$TMPD/cloudflared" /usr/local/bin/cloudflared; rm -rf "$TMPD"
  /usr/local/bin/cloudflared --version
else
  echo "== 4/5 cloudflared: $( [ "$MODE" = push ] && /usr/local/bin/cloudflared --version || echo 'not needed (poll mode)')"
fi

echo "== 5/5 restart Wazuh manager and start the bridge ($MODE mode)"
systemctl restart wazuh-manager
systemctl daemon-reload
grep -q 'soc-isolate' /var/ossec/etc/shared/ar.conf && echo "active responses registered: $(grep -o 'soc-[a-z]*[0-9]*' /var/ossec/etc/shared/ar.conf | sort -u | tr '\n' ' ')"
if [ "$MODE" = poll ]; then
  systemctl disable --now soc-tunnel soc-isolation-receiver >/dev/null 2>&1 || true
  set -a; . /etc/soc-lab/poller.env; set +a
  "$PY" /opt/soc-lab/soc-isolation-poller.py --check || { echo "CHECK FAILED - poller not started"; exit 1; }
  systemctl enable --now soc-isolation-poller >/dev/null 2>&1; systemctl restart soc-isolation-poller
  echo "INSTALL-OK (poll mode)"
else
  systemctl disable --now soc-isolation-poller >/dev/null 2>&1 || true
  systemctl enable soc-isolation-receiver soc-tunnel >/dev/null 2>&1
  systemctl restart soc-isolation-receiver
  systemctl start soc-tunnel   # keep a running tunnel: a restart would change its public URL
  sleep 3
  curl -fsS http://127.0.0.1:8787/health >/dev/null && echo "receiver: OK on 127.0.0.1:8787" || { echo "receiver not answering - journalctl -u soc-isolation-receiver"; exit 1; }
  for i in $(seq 1 12); do /usr/local/bin/soc-tunnel-url >/dev/null 2>&1 && break; sleep 5; done
  /usr/local/bin/soc-tunnel-url || true
  echo
  echo "Shared token for the Tines credential soc_lab_token (copy the whole line after SOC_TOKEN=):"
  cat /etc/soc-lab/receiver.env
  echo "INSTALL-OK (push mode)"
fi
