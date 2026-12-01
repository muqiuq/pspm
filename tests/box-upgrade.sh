#!/bin/bash
# The upgrade test (docs/security-hardening.md §14), inside the systemd box after install.sh of the previous
# release (tests/box-run.sh upgrade): seed with the OLD app, push the working tree (/src) as the next commit
# and run install.sh update, then check with the NEW app that nothing an existing box had is lost.
set -uo pipefail
ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; FAILS=$((${FAILS:-0} + 1)); }
pp() { runuser -u pspm -- php /src/tests/box-upgrade.php "$@"; }
old=$(git -C /opt/pspm rev-parse --short HEAD)
oldver=$(cat /opt/pspm/app/VERSION)
mkcert() { local d=/etc/letsencrypt/live/$1; [[ -f $d/cert.pem ]] && return; mkdir -p "$d"
    openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$2" -addext "subjectAltName=DNS:$2" -days 30 -keyout "$d/privkey.pem" -out "$d/cert.pem" 2>/dev/null; cp "$d/cert.pem" "$d/fullchain.pem"; }
mkcert pspm-up-pspm-test up.pspm.test
lanip=$(ip -o -4 addr show scope global | awk '$2 !~ /^(docker|br-|veth)/ {sub(/\/.*/, "", $4); print $4; exit}')

# ---- 1. the seed, with the app of $oldver
pp seed || { bad "seed with $oldver"; exit 1; }
/opt/pspm/install.sh apply --yes >/root/apply-seed.out 2>&1; rc=$?
[[ $rc == 0 ]] && ok "$oldver: the seeded revisions apply (exit 0)" || bad "$oldver: apply after the seed: exit $rc ($(grep -m1 -E '✗|Result' /root/apply-seed.out))"
openssl pkcs12 -in /var/lib/pspm/tmp/up.p12 -passin "pass:$(cat /var/lib/pspm/tmp/up.pass)" -nodes -out /tmp/up.pem 2>/dev/null
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 403 ]] && ok "$oldver: the revoked certificate is refused ($c)" || bad "$oldver: revoked certificate: $c"
openssl pkcs12 -in /var/lib/pspm/tmp/up-ok.p12 -passin "pass:$(cat /var/lib/pspm/tmp/up-ok.pass)" -nodes -out /tmp/up-ok.pem 2>/dev/null
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up-ok.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 502 || $c == 504 ]] && ok "$oldver: the valid certificate passes the gate (backend unreachable: $c)" || bad "$oldver: valid certificate: $c"
# a security-log line as the old nginx wrote it: no shape fields
printf '{"t":"%s","ip":"198.51.100.77","host":"up.pspm.test","site":"","port":"443","m":"GET","uri":"/old-line","nuri":"/old-line","st":"403","ust":"","ua":"curl/8","bs":"0","out":"denied"}\n' \
    "$(date -u +%FT%TZ)" >> /var/log/nginx/pspm-security.log
old_schema=$(pp schema) || exit 1
live_before=$(readlink -f /etc/pspm/nginx/current)

# ---- 2. the working tree as the next commit on origin; install.sh update
(cd /tmp/w && find . -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} + && (cd /src && tar --exclude=./tests/docker --exclude=./.git -cf - .) | tar -xf - && git add -A && git commit -qm "the hardening" && git push -q origin main) \
    || { bad "pushing the working tree"; exit 1; }
/opt/pspm/install.sh update --yes >/root/update.out 2>&1; rc=$?
new=$(git -C /opt/pspm rev-parse --short HEAD); newver=$(cat /opt/pspm/app/VERSION)
# exit 2 is "OK with warnings" (the box has no real certificates and no NTP)
[[ ( $rc == 0 || $rc == 2 ) && $new != "$old" ]] && ok "install.sh update $oldver → $newver: exit $rc" || bad "install.sh update: exit $rc, $old → $new ($(grep -m3 -E '✗|Result' /root/update.out | paste -sd'|'))"
if (( old_schema < 9 )); then
    grep -q "0009_hardening" /root/update.out && ok "the update named migration 0009" || bad "the update did not name migration 0009: $(grep -i -m3 migrat /root/update.out | paste -sd'|')"
fi
grep -q "CHANGED BY VALIDATION" /root/update.out && bad "the update's apply reported CHANGED BY VALIDATION" || ok "the update's apply: no CHANGED BY VALIDATION line"
grep -q "Rolling back" /var/log/pspm/install-latest.log && bad "the update rolled back: $(grep -m1 'Rolling back' /var/log/pspm/install-latest.log)" || ok "the update did not roll back"

# ---- 3. the checks, with the new app
c=$(curl -sk -o /dev/null -w '%{http_code}' "https://$lanip/"); [[ $c == 303 ]] && ok "the UI is back (by IP from the LAN: $c)" || bad "UI after the update: $c"
runuser -u pspm -- php /srv/pspm/app/current/bin/secscan.php --full >/root/secscan-after.out 2>&1 && ok "the first scan and analysis after the update run" || bad "scan after the update: $(cat /root/secscan-after.out)"
pp check "$old_schema" || bad "stored state after the upgrade"
grep -q 'lock_hours' /var/lib/pspm/state/meta.tsv && ok "the new snapshot keys are published (meta: lock_hours)" || bad "meta.tsv without lock_hours: $(cat /var/lib/pspm/state/meta.tsv)"
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 403 ]] && ok "after the update: the revoked certificate is still refused ($c)" || bad "after the update: revoked certificate: $c"
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up-ok.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 502 || $c == 504 ]] && ok "after the update: the valid certificate still passes ($c)" || bad "after the update: valid certificate: $c"
# A failed refresh keeps the complete policy. A cold start has no policy until a successful sync.
status_code() { curl -sk -o /dev/null -w '%{http_code}' --resolve up.pspm.test:443:127.0.0.1 "https://up.pspm.test/$1" "${@:2}"; }
snapshot=/var/lib/pspm/state/certs.tsv
mv "$snapshot" /root/up-certs.tsv || exit 1
curl -fsS http://127.0.0.1:9080/pspm-sync | jq -e '.synced.certs.ready and .synced.certs.error' >/dev/null \
    && [[ $(status_code status --cert /tmp/up-ok.pem) == 204 && $(status_code status --cert /tmp/up.pem) == 403 ]] \
    && ok "failed refresh keeps the valid certificate in scope and rejects the revoked one" || bad "last complete certificate policy"
systemctl restart nginx && [[ $(status_code status --cert /tmp/up-ok.pem) == 403 && $(status_code status --cert /tmp/up.pem) == 403 && $(status_code health) == 200 ]] \
    && ok "cold start without policy denies certificate access and keeps the public route available" || bad "cold start with missing certificate policy"
mv /root/up-certs.tsv "$snapshot" || exit 1
curl -fsS http://127.0.0.1:9080/pspm-sync | jq -e '.synced.certs.ready and (.synced.certs.error == null)' >/dev/null \
    && [[ $(status_code status --cert /tmp/up-ok.pem) == 204 && $(status_code status --cert /tmp/up.pem) == 403 ]] \
    && ok "restoring the snapshot resumes valid certificate access without a restart" || bad "certificate policy recovery"
# the CA is deleted: its revocations stay, nothing it issued passes (docs/security-hardening.md §10.3)
pp deleteca >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-delca.out 2>&1; rc=$?
[[ $rc == 0 ]] && ok "the CA is deleted and the revision applies (exit 0)" || bad "apply after deleting the CA: exit $rc ($(grep -m1 -E '✗|Result' /root/apply-delca.out))"
grep -q 'OPENS\|CA' /root/apply-delca.out && ok "the review mentions the CA change" || bad "review after deleting the CA: $(grep -E '^  [+~-]' /root/apply-delca.out | paste -sd'|')"
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 403 ]] && ok "deleted CA: the revoked certificate is refused ($c)" || bad "deleted CA, revoked certificate: $c"
c=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/up-ok.pem --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/)
[[ $c == 403 ]] && ok "deleted CA: a certificate it issued is refused too ($c)" || bad "deleted CA, its valid certificate: $c"
# a cancelled apply: nginx keeps the live release and works, while PHP has published the new snapshots
live_now=$(readlink -f /etc/pspm/nginx/current)
pp change >/dev/null
/opt/pspm/install.sh apply </dev/null >/root/apply-cancel.out 2>&1; rc=$?
[[ $rc != 0 && $(readlink -f /etc/pspm/nginx/current) == "$live_now" ]] && ok "an apply without an answer is cancelled (exit $rc); the live release stays" || bad "cancelled apply: exit $rc, release $(readlink -f /etc/pspm/nginx/current) (was $live_now)"
c=$(curl -sk -o /dev/null -w '%{http_code}' --resolve up.pspm.test:443:127.0.0.1 https://up.pspm.test/); [[ $c == 403 ]] && ok "nginx still answers on the old release ($c)" || bad "nginx after the cancelled apply: $c"
systemctl is-active -q nginx php8.4-fpm pspm-secscan.timer pspm-analyse.timer && ok "nginx, php-fpm and the timers are active" || bad "units after the update: $(systemctl is-active nginx php8.4-fpm pspm-secscan.timer pspm-analyse.timer | paste -sd' ')"
[[ $live_before != "$live_now" ]] && ok "the update applied a new nginx release ($(basename "$live_before") → $(basename "$live_now"))" || bad "no new nginx release after the update"
echo "${FAILS:-0} failures"
exit "$(( ${FAILS:-0} > 0 ))"
