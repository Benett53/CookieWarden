#!/usr/bin/env bash
# CookieWarden Linux x86_64 installer. The build appends a gzip archive.
set -euo pipefail
if (( $# > 1 )) || [[ $# == 1 && $1 != --uninstall ]]; then
    echo "Usage: sudo bash $0 [--uninstall]" >&2
    exit 2
fi
if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "Requires Linux x86_64" >&2
    exit 1
fi
if [[ -z ${DESTDIR:-} && $EUID != 0 ]]; then
    echo "Run with sudo bash $0" >&2
    exit 1
fi
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
line=$(awk '/^__ARCHIVE__$/ {print NR+1; exit}' "$0")
tail -n +"$line" "$0" > "$work/payload"
echo "@SHA256@  $work/payload" | sha256sum --check --status || {
    echo "Installer checksum mismatch" >&2
    exit 1
}
tar -xzf "$work/payload" -C "$work"
bash "$work/install.sh" "$@"
exit 0
__ARCHIVE__
