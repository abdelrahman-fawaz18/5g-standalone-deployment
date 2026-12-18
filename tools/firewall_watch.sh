#!/bin/bash
# Run as the workstation user in a normal Ubuntu terminal. Only nft needs sudo.
set -eu
umask 077
cd -- "$(dirname -- "$0")/.."
private=.private/inventory
for dir in .private "$private" .private/deployments; do
  test -d "$dir" && test ! -L "$dir" && test -O "$dir" && test "$(stat -c %a "$dir")" = 700 || exit 1
done
test "$EUID" -ne 0
test "$#" -le 1
case "${1:-}" in
  ""|--retries) duration=720 ;;
  --series) duration=1440 ;;
  --uplink) duration=2700 ;;
  *) echo "Usage: bash tools/firewall_watch.sh [--retries|--series|--uplink]" >&2; exit 2 ;;
esac
out=$(mktemp -d "$private/watch-XXXXXXXX")
echo "Saving private observations in $out"
last=
deadline=$((SECONDS+duration))
if test "${1:-}" = --uplink; then
  printf '%s %s\n' "$$" "$(( $(date +%s) + duration ))" > "$out/uplink-watch"
fi
while (( SECONDS < deadline )); do
  state=idle
  if test -f .private/deployments/reference.active; then state=active; fi
  if test "$state" != "$last"; then
    file=$(mktemp "$out/$state-XXXXXXXX.json")
    sudo /usr/sbin/nft -j -s list ruleset > "$file"
    python3 -I -c 'import json,sys; sys.exit(not isinstance(json.load(sys.stdin)["nftables"],list))' < "$file"
    sha256sum "$file" > "$file.sha256"
    printf 'Saved %s observation at %s\n' "$state" "$(date -Is)"
    if test "$last" = active && test -z "${1:-}"; then exit 0; fi
    last="$state"
  fi
  sleep 1
done
echo "Watch ended. Check which observations were recorded."
