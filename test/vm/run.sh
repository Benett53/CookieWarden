#!/usr/bin/env bash
# Runs the attack tests in QEMU with the installed kernel. Needs no root.
# Requires: go, qemu-system-x86_64, cpio, mkfs.btrfs
set -euo pipefail
cd "$(dirname "$0")/../.."
kernel=${KERNEL:-/usr/lib/modules/$(uname -r)/vmlinuz}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/root"
if [[ -n ${COOKIEWARDEN_BINARY:-} ]]; then
	install -m755 "$COOKIEWARDEN_BINARY" "$work/root/cookiewarden"
else
	CGO_ENABLED=0 go build -o "$work/root/cookiewarden" .
fi
CGO_ENABLED=0 go build -o "$work/root/init" ./test/vm
(cd "$work/root" && find . | cpio -o -H newc --quiet | gzip -1) >"$work/initrd"
truncate -s 256M "$work/home.img"
mkfs.btrfs -q "$work/home.img"
accel=tcg
[ -w /dev/kvm ] && accel=kvm
timeout "${TIMEOUT:-90}" qemu-system-x86_64 -accel "$accel" -cpu max -smp 2 -m 1024 \
	-kernel "$kernel" -initrd "$work/initrd" \
	-append "console=ttyS0 quiet panic=-1 rdinit=/init" \
	-drive "file=$work/home.img,if=virtio,format=raw" \
	-nic none -nographic -no-reboot | tee "$work/log"
grep -q 'RESULT passed=[0-9]* failed=0' "$work/log"
