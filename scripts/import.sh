#!/bin/bash
# Import an export file on a running box (plan §16.4): preview, confirm with IMPORT, then
# everything in one transaction; Let's Encrypt material is restored by root.
#   sudo import.sh file.json
. "$(dirname "$(readlink -f "$0")")/_common.sh"
file=${1:-}
[[ -r $file ]] || { echo "usage: $0 file.json" >&2; exit 64; }
work=$(mktemp -d) || exit 1
chgrp pspm "$work" && chmod 0750 "$work" && install -g pspm -m 0640 "$file" "$work/import.json" || exit 1
trap 'rm -rf "$work"' EXIT
read -r -s -p "Export passphrase: " pass; echo
run_import() { runuser -u pspm -- env PSPM_IMPORTER="${PSPM_IMPORTER:-}" PSPM_ACTOR="root (${SUDO_USER:-root} via import.sh)" php "$APP/bin/import.php" "$@" --pass-stdin <<<"$pass"; }
run_import preview "$work/import.json" || exit $?
read -r -p "This replaces the configuration and runtime state of this box. Type IMPORT to continue: " ok
[[ $ok == IMPORT ]] || { echo "Nothing changed."; exit 0; }
mkdir -p /var/lib/pspm/backups
bk=/var/lib/pspm/backups/pre-import-$(date +%Y%m%d-%H%M%S).dump
umask 077
PGPASSWORD=$(grep '^POSTGRES_PASSWORD=' /etc/pspm/db-admin.env | cut -d= -f2-) docker exec -e PGPASSWORD pspm-postgres pg_dump -U pspm -d pspm -Fc >"$bk" || { echo "Backup failed, import cancelled." >&2; exit 1; }
echo "Backup of the current state: $bk"
run_import tls "$work/import.json" | python3 -I "$APP/bin/tls_material.py" check || exit 1
run_import apply "$work/import.json" || exit $?
run_import tls "$work/import.json" | python3 -I "$APP/bin/tls_material.py" restore || { echo "Database restored, TLS restore failed." >&2; exit 1; }
log_script "import of $file"
echo "Imported. Runtime state is live; the configuration is in the working copy: mark it ready on Changes, then run sudo /opt/pspm/install.sh"
