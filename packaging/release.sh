#!/usr/bin/env bash
# Build the standalone installer from the repository root.
set -euo pipefail
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0
go build -trimpath -buildvcs=false -ldflags="-s -w" -o "$work/cookiewarden" .
version=$("$work/cookiewarden" version)
name="cookiewarden-$version-linux-x86_64.run"
mkdir -p dist
tar --owner=0 --group=0 --numeric-owner --mtime=@0 -cf - \
    install.sh packaging/config.json packaging/cookiewarden.service LICENSE \
    -C "$work" cookiewarden | gzip -n > "$work/payload"
digest=$(sha256sum "$work/payload" | cut -d' ' -f1)
sed "s/@SHA256@/$digest/" packaging/installer.sh > "$work/$name"
cat "$work/payload" >> "$work/$name"
install -m755 "$work/$name" "dist/$name"
(cd dist && sha256sum "$name" > "$name.sha256")
echo "dist/$name"
