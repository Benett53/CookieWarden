#!/usr/bin/env bash
# Stage a fresh install and upgrade without touching the host service.
set -euo pipefail
cd "$(dirname "$0")/.."
installer=${1:?pass the path to the release installer}
previous=${2:?pass the previous git revision}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export DESTDIR="$work/root"
bin="$DESTDIR/usr/local/bin/cookiewarden"
conf="$DESTDIR/etc/cookiewarden/config.json"
unit="$DESTDIR/etc/systemd/system/cookiewarden.service"
bash "$installer"
cmp "$conf" packaging/config.json
cmp "$unit" packaging/cookiewarden.service
[[ "$installer" == *"cookiewarden-$("$bin" version)-linux-x86_64.run" ]]
bash "$installer" --uninstall
[[ ! -e $bin && ! -e $conf && ! -e $unit ]]
mkdir "$work/old"
git archive "$previous" | tar -xf - -C "$work/old"
(cd "$work/old" && CGO_ENABLED=0 go build -o cookiewarden . && ./install.sh)
printf '%s\n' '{"mode":"enforce","notify":false}' > "$work/custom"
cp "$work/custom" "$conf"
bash "$installer"
cmp "$work/custom" "$conf"
cmp "$unit" packaging/cookiewarden.service
[[ "$installer" == *"cookiewarden-$("$bin" version)-linux-x86_64.run" ]]
COOKIEWARDEN_BINARY="$bin" test/vm/run.sh
bash "$installer" --uninstall
[[ ! -e $bin && ! -e $conf && ! -e $unit ]]
