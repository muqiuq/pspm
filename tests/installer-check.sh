#!/bin/bash
# Pieces of install.sh that run without a box, in the Debian test image:
#   docker run --rm -v "$PWD":/src:ro pspm-test:trixie bash /src/tests/installer-check.sh
# The certificate phase re-applies only the revision this run applied, and never after the admin
# said No (docs/security-hardening.md §10.2). phases.sh is sourced with stubs for everything the
# phase calls outside itself; apply_configuration records what it was asked to do.
set -uo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
NGX=$tmp/nginx STATUS=$tmp/status ACME_ROOT=$tmp/acme ETC=$tmp/etc LOG_FILE=/dev/null RETRY_CERTS=1
mkdir -p "$NGX/current" "$STATUS" "$ACME_ROOT" "$ETC"
echo '{"pending_certs":[{"name":"pspm-localhost","hosts":["localhost"]}],"acme_email":""}' >"$NGX/current/summary.json"

# stubs: logging, the commands the phase runs, and the apply
phase() { :; }
phase_end() { PHASE_END="$1 ${2:-}"; }
info() { :; }; ok() { :; }; warn() { :; }; note() { :; }
error() { echo "error: $*" >&2; }
run() { shift; "$@"; }
certbot() { return 0; }
letsencrypt_acls() { :; }
curl() { cat "$ACME_ROOT"/.well-known/acme-challenge/pspm-check-* 2>/dev/null; }   # the self-check reads its own token back
APPLY_CALLS=()
apply_configuration() { APPLY_CALLS+=("rev=${1:-} reapply=${CERT_REAPPLY:-0} yes=${ASSUME_YES:-0}"); APPLY_RESULT="stub"; return 0; }
# shellcheck source=/dev/null
. "$src/installer/phases.sh"

fails=0
check() { if [[ $1 == 1 ]]; then echo "ok   $2"; else echo "FAIL $2"; fails=1; fi; }

# 1. revision 7 was applied; revision 8 was committed meanwhile: the re-apply is pinned to 7
APPLY_CALLS=(); APPLIED_REV_ID=7; APPLY_CANCELLED=0; APPLY_REVISION=""
phase_certificates
check "$([[ ${#APPLY_CALLS[@]} == 1 && ${APPLY_CALLS[0]} == 'rev=7 reapply=1 yes=1' ]] && echo 1 || echo 0)" \
    "a new certificate re-applies the revision that was applied, pinned (${APPLY_CALLS[*]:-no call})"
check "$([[ $PHASE_END == ok* && $PHASE_END == *'1 issued'* ]] && echo 1 || echo 0)" "the phase reports the certificate ($PHASE_END)"

# 2. the admin answered No: the certificate is issued, nothing is applied
APPLY_CALLS=(); APPLIED_REV_ID=""; APPLY_CANCELLED=1
phase_certificates
check "$([[ ${#APPLY_CALLS[@]} == 0 ]] && echo 1 || echo 0)" "no re-apply after a cancelled apply (${APPLY_CALLS[*]:-no call})"
check "$([[ $PHASE_END == *'next apply'* ]] && echo 1 || echo 0)" "the phase says nginx uses it at the next apply ($PHASE_END)"

# 3. nothing was applied in this run (e.g. a dry run): no re-apply either
APPLY_CALLS=(); APPLIED_REV_ID=""; APPLY_CANCELLED=0
phase_certificates
check "$([[ ${#APPLY_CALLS[@]} == 0 ]] && echo 1 || echo 0)" "no re-apply when this run applied nothing"

exit $fails
