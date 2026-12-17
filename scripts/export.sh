#!/bin/bash
# Export the whole configuration as one JSON file (plan §16.3). CLI only can include the
# Let's Encrypt material (--with-tls), so a new box can serve TLS before DNS points to it.
#   sudo export.sh [--with-tls] [--no-history] -o file.json
. "$(dirname "$(readlink -f "$0")")/_common.sh"
out="" tls=0 args=()
while [[ $# -gt 0 ]]; do
    case $1 in
        -o) out=${2:-}; shift ;;
        --with-tls) tls=1 ;;
        --no-history) args+=(--no-history) ;;
        *) echo "usage: $0 [--with-tls] [--no-history] -o file.json" >&2; exit 64 ;;
    esac
    shift
done
[[ -n $out ]] || { echo "usage: $0 [--with-tls] [--no-history] -o file.json" >&2; exit 64; }
read -r -s -p "Export passphrase (at least 16 characters): " p1; echo
read -r -s -p "Repeat: " p2; echo
[[ $p1 == "$p2" ]] || { echo "The passphrases differ." >&2; exit 1; }
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT
if [[ $tls == 1 ]]; then args+=(--tls-stdin); fi
{
    printf '%s\n' "$p1"
    if [[ $tls == 1 ]]; then python3 -I "$APP/bin/tls_material.py" export; fi
} | runuser -u pspm -- env PSPM_ACTOR="root (${SUDO_USER:-root} via export.sh)" php "$APP/bin/export.php" --pass-stdin "${args[@]}" >"$tmp" || exit 1
install -m 0600 "$tmp" "$out" || exit 1
log_script "export to $out (tls=$tls)"
echo "Written: $out ($(du -h "$out" | cut -f1)). Keep it and the passphrase apart."
