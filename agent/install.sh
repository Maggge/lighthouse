#!/bin/sh
# Installs the Lighthouse agent as a systemd oneshot service with a daily timer.
#   sudo ./install.sh https://lighthouse.example.org ENROLLMENT_KEY
set -eu

SERVER_URL="${1:-}"
ENROLL_KEY="${2:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
    echo "must run as root" >&2
    exit 1
fi
command -v python3 >/dev/null 2>&1 || {
    # RHEL/Rocky 8 ship python3 only as platform-python
    if [ -x /usr/libexec/platform-python ]; then
        ln -sf /usr/libexec/platform-python /usr/local/bin/python3
    else
        echo "python3 is required" >&2
        exit 1
    fi
}

install -d -m 0755 /usr/local/lib/lighthouse
install -m 0755 "$HERE/lighthouse_agent.py" /usr/local/lib/lighthouse/lighthouse_agent.py
install -d -m 0750 /etc/lighthouse
if [ ! -f /etc/lighthouse/agent.conf ]; then
    install -m 0600 "$HERE/agent.conf.example" /etc/lighthouse/agent.conf
    [ -n "$SERVER_URL" ] && sed -i "s|^server_url = .*|server_url = $SERVER_URL|" /etc/lighthouse/agent.conf
    [ -n "$ENROLL_KEY" ] && sed -i "s|^enrollment_key = .*|enrollment_key = $ENROLL_KEY|" /etc/lighthouse/agent.conf
fi
install -m 0644 "$HERE/lighthouse-agent.service" /etc/systemd/system/lighthouse-agent.service
install -m 0644 "$HERE/lighthouse-agent.timer" /etc/systemd/system/lighthouse-agent.timer
systemctl daemon-reload
systemctl enable --now lighthouse-agent.timer

echo "Installed. Run a scan now with:  systemctl start lighthouse-agent && journalctl -u lighthouse-agent -n 20"
