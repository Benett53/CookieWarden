#!/usr/bin/env bash
# Usage: ./install.sh [--uninstall]
# Build first as a regular user: CGO_ENABLED=0 go build -o cookiewarden .
# An existing configuration is kept. DESTDIR stages the files without touching systemd.
set -euo pipefail
cd "$(dirname "$0")"
dest=${DESTDIR:-}
bin=$dest/usr/local/bin/cookiewarden
unit=$dest/etc/systemd/system/cookiewarden.service
conf=$dest/etc/cookiewarden/config.json
logs=$dest/var/log/cookiewarden

if [ -z "$dest" ] && [ "$(id -u)" -ne 0 ]; then
	echo "root is required" >&2
	exit 1
fi

if [ "${1:-}" = --uninstall ]; then
	[ -n "$dest" ] || systemctl disable --now cookiewarden.service || true
	rm -f "$bin" "$unit" "$conf" "$logs/events.log" "$logs/events.log.1"
	rmdir "$(dirname "$conf")" "$logs" 2>/dev/null || true
	[ -n "$dest" ] || systemctl daemon-reload
	echo "removed"
	exit 0
fi

[ -x cookiewarden ] || { echo "build first: CGO_ENABLED=0 go build -o cookiewarden ." >&2; exit 1; }
install -Dm755 cookiewarden "$bin"
install -Dm644 packaging/cookiewarden.service "$unit"
[ -e "$conf" ] || install -Dm644 packaging/config.json "$conf"
if [ -z "$dest" ]; then
	systemctl daemon-reload
	systemctl enable cookiewarden.service
	systemctl restart cookiewarden.service
fi
echo "installed, $(grep -o '"mode": *"[a-z]*"' "$conf" || echo 'default mode "enforce"')"
