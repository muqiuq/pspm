#!/bin/bash
# End-to-end checks inside the systemd test box (after a successful install.sh run).
set -uo pipefail
ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; FAILS=$((${FAILS:-0} + 1)); }
pp() { runuser -u pspm -- php /src/tests/box-e2e.php "$@"; }
# fake Let's Encrypt certificates for the test names (the box cannot get real ones)
for h in cert.pspm.test sso.pspm.test auth.pspm.test; do
    n=pspm-$(echo "$h" | tr . -); [[ $h == auth.pspm.test ]] && n=pspm-signin-x
    d=/etc/letsencrypt/live/$n; [[ -f $d/cert.pem ]] && continue   # once: nginx keeps the loaded ones until a reload
    mkdir -p "$d"
    openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$h" -addext "subjectAltName=DNS:$h" -days 30 -keyout "$d/privkey.pem" -out "$d/cert.pem" 2>/dev/null
    cp "$d/cert.pem" "$d/fullchain.pem"
done
pp setup || exit 1
if runuser -u pspm -- test ! -r /etc/pspm/db-admin.env && grep -qx POSTGRES_USER=pspm_runtime /etc/pspm/db.env; then
    ok "separate runtime role and root-only owner credentials"
else bad "database role separation"; fi
/opt/pspm/install.sh apply --yes > /root/apply-e2e.out 2>&1; echo "apply exit $?"
grep -E "OPENS|✓|!|✗|Result" /root/apply-e2e.out | grep -v "^    [+@ -]"
docker ps --format '{{.Names}} {{.Status}}' | grep -E "oauth|redis" && ok "sign-in containers run" || bad "sign-in containers"
code=$(curl -sk -o /dev/null -w '%{http_code}' --resolve cert.pspm.test:443:127.0.0.1 https://cert.pspm.test/)
[[ $code == 403 ]] && ok "cert-only site without a certificate: 403" || bad "cert-only site without a certificate: $code"
# the certificate overview knows what uses each certificate (from the live release)
sc=$(pp servercerts)
grep -qP '^pspm-cert-pspm-test\tLet.s Encrypt\tsite cert\.pspm\.test\tgreen$' <<<"$sc" && ok "overview: pspm-cert-pspm-test is used by site cert.pspm.test" || bad "overview cert row: $(grep pspm-cert <<<"$sc")"
grep -qP '^pspm-signin-x\t.*\tsign-in host auth\.pspm\.test\t' <<<"$sc" && ok "overview: the sign-in host's certificate" || bad "overview sign-in row: $(grep signin <<<"$sc")"
grep -qP '^ip\.crt\tIP certificate \(self-signed\)\tadmin UI by IP address; SSH tunnel' <<<"$sc" && ok "overview: the IP certificate" || bad "overview IP row: $(grep ip.crt <<<"$sc")"
grep -qP '^E2E Clients\tClient CA \(trusted by nginx\)\t' <<<"$sc" && ok "overview: the client CA nginx trusts" || bad "overview CA row: $sc"
pp issue
openssl pkcs12 -in /var/lib/pspm/tmp/e2e.p12 -passin "pass:$(cat /var/lib/pspm/tmp/e2e.pass)" -nodes -out /tmp/e2e.pem 2>/dev/null
code=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/e2e.pem --resolve cert.pspm.test:443:127.0.0.1 https://cert.pspm.test/)
[[ $code == 502 || $code == 504 ]] && ok "with the issued certificate the gate lets it in (backend unreachable: $code)" || bad "with the certificate: $code"
pp revoke
code=$(curl -sk -o /dev/null -w '%{http_code}' --cert /tmp/e2e.pem --resolve cert.pspm.test:443:127.0.0.1 https://cert.pspm.test/)
[[ $code == 403 ]] && ok "revoked certificate refused on the next request: 403" || bad "revoked certificate: $code"
loc=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Accept: text/html' --resolve sso.pspm.test:443:127.0.0.1 https://sso.pspm.test/page)
[[ $loc == "302 https://auth.pspm.test/oauth2/start?rd=https%3A%2F%2Fsso.pspm.test%2Fpage" ]] && ok "sign-in required: a browser goes to the sign-in host" || bad "sign-in redirect: $loc"
code=$(curl -sk -o /dev/null -w '%{http_code}' -H 'Accept: application/json' --resolve sso.pspm.test:443:127.0.0.1 https://sso.pspm.test/api)
[[ $code == 401 ]] && ok "sign-in required: an API client gets 401" || bad "API client: $code"
loc=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' --resolve auth.pspm.test:443:127.0.0.1 'https://auth.pspm.test/oauth2/start?rd=https%3A%2F%2Fsso.pspm.test%2F')
[[ $loc == "302 https://login.microsoftonline.com/72f988bf-86f1-41af-91ab-2d7cd011db47/"* ]] && ok "the sign-in host hands over to Microsoft (with PKCE)" || bad "sign-in host: $loc"
# response header buffer of a backend (nginx's own 4k default answered 502 for the 12 KB header)
php -S 127.0.0.1:8099 /src/tests/box-backend.php >/dev/null 2>&1 & bigpid=$!
big() { curl -s -o /dev/null -w '%{http_code}' --resolve big.pspm.test:80:127.0.0.1 "http://big.pspm.test/?n=$1"; }
pp bigheader 16 >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-big.out 2>&1
c=$(big 12000); [[ $c == 200 ]] && ok "12 KB response header with the default buffer (16k): 200" || bad "12 KB header, default buffer: $c"
c=$(big 40000); [[ $c == 502 ]] && ok "40 KB response header with the default buffer: 502" || bad "40 KB header, default buffer: $c"
grep -q "upstream sent too big header" /var/log/nginx/error.log && ok "that 502 is logged as 'upstream sent too big header'" || bad "no 'too big header' in error.log"
pp bigheader 64 >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-big2.out 2>&1
grep -q "~ backend big: response header buffer 16k → 64k" /root/apply-big2.out && ok "the review names the buffer change" || bad "review: $(grep 'backend big' /root/apply-big2.out)"
c=$(big 40000); [[ $c == 200 ]] && ok "40 KB response header with the backend set to 64k: 200" || bad "40 KB header, 64k buffer: $c"
# the browser challenge (docs/browser-challenge.md): the key from install.sh, a site with the condition,
# the default difficulty, and a pass that outlives a reload and a restart (the key is on disk)
[[ $(stat -c '%U:%a' /etc/pspm/challenge.key 2>&1) == root:600 ]] && ok "the browser challenge key: created by install.sh, root only" || bad "challenge key: $(stat -c '%U:%a' /etc/pspm/challenge.key 2>&1)"
doc=$(/opt/pspm/install.sh doctor 2>&1)   # doctor exits 1 on problems the box has anyway (the clock)
grep -q '✓.*the browser challenge key exists, root only' <<<"$doc" && ok "doctor: the browser challenge key" || bad "doctor: $(grep -i challenge <<<"$doc")"
made=$(pp challenge) && /opt/pspm/install.sh apply --yes >/root/apply-challenge.out 2>&1
if [[ $made == created ]]; then
    grep -q 'OPENS: new site pow.pspm.test, reachable by: browser challenge' /root/apply-challenge.out && ok "the review: OPENS new site pow.pspm.test, reachable by: browser challenge" \
        || bad "challenge review: $(grep -E 'OPENS|pow' /root/apply-challenge.out)"
else ok "challenge: pow.pspm.test exists from an earlier run (its review was checked then)"; fi
pw() { curl -s --resolve pow.pspm.test:80:127.0.0.1 "$@"; }
c=$(pw -H 'Accept: text/html' -o /tmp/pow.html -w '%{http_code}' 'http://pow.pspm.test/signin-oidc?x=1')
[[ $c == 403 ]] && grep -q 'name="difficulty" value="4"' /tmp/pow.html && ok "challenge: the page, at PBC's default difficulty 4" || bad "challenge page: $c"
pw -D /tmp/pow.h -o /dev/null -X POST --data "$(php /src/tests/challenge-solve.php solve </tmp/pow.html)" http://pow.pspm.test/.pspm/challenge/verify
pc=$(tr -d '\r' </tmp/pow.h | sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p')
[[ $(head -n1 /tmp/pow.h | cut -d' ' -f2) == 303 && $pc == _pspm_pass=* ]] && ok "challenge: solved, the pass is set" || bad "challenge solve: $(head -n1 /tmp/pow.h)"
pj() { pw -H 'Accept: text/html' -H "Cookie: o=1; $pc" 'http://pow.pspm.test/signin-oidc?x=1'; }
jq -e '.cookie == "o=1"' <<<"$(pj)" >/dev/null && ok "challenge: with the pass the backend answers, without the pass cookie" || bad "challenge with pass: $(pj)"
systemctl reload nginx; sleep 1
jq -e '.cookie == "o=1"' <<<"$(pj)" >/dev/null && ok "challenge: the pass outlives a reload" || bad "challenge after reload: $(pj)"
systemctl restart nginx; sleep 2
jq -e '.cookie == "o=1"' <<<"$(pj)" >/dev/null && ok "challenge: the pass outlives a restart (the key is on disk)" || bad "challenge after restart: $(pj)"
grep -q 'no browser challenge key' /var/log/nginx/error.log && bad "nginx logged a missing challenge key" || ok "challenge: nginx found its key"
# an application with its own sign-in on sso.pspm.test (sign-in required): Microsoft's form POST
# to /signin-oidc comes without PSPM's cookie (SameSite=Lax) and must reach the application
cb() { curl -sk --resolve sso.pspm.test:443:127.0.0.1 "$@"; }
if [[ $(cb -o /dev/null -w '%{http_code}' -X POST -d x https://sso.pspm.test/signin-oidc) == 200 ]]; then   # a rerun: the route is there
    pp owncallback off >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-own-off.out 2>&1
fi
code=$(cb -o /dev/null -w '%{http_code}' -X POST -d 'code=x&state=y' https://sso.pspm.test/signin-oidc)
[[ $code == 401 || $code == 302 ]] && ok "before: the callback POST is sent to the sign-in ($code)" || bad "callback before the route: $code"
pp owncallback >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-own.out 2>&1
grep -q "OPENS.*route /signin-oidc /signout-callback-oidc without the required sign-in" /root/apply-own.out && ok "the review names the callback route as opening" || bad "review: $(grep -i opens /root/apply-own.out)"
j=$(cb -X POST -H 'Origin: https://login.microsoftonline.com' -b '_pspm_x=secret; .AspNetCore.Correlation.abc=N' -d 'code=x&state=y' https://sso.pspm.test/signin-oidc)
jq -e '.method == "POST" and .body == "code=x&state=y" and .host == "sso.pspm.test" and .proto == "https" and .xff == "127.0.0.1" and .user == ""' <<<"$j" >/dev/null \
    && ok "the callback POST reaches the application with Host, X-Forwarded-Proto https and X-Forwarded-For" || bad "callback POST: $j"
jq -e '.cookie == ".AspNetCore.Correlation.abc=N"' <<<"$j" >/dev/null && ok "the application gets its cookies, never PSPM's" || bad "cookies at the application: $j"
j=$(cb 'https://sso.pspm.test/signout-callback-oidc?state=z')
jq -e '.method == "GET"' <<<"$j" >/dev/null && ok "the sign-out callback reaches the application" || bad "sign-out callback: $j"
loc=$(cb -o /dev/null -w '%{http_code} %{redirect_url}' -H 'Accept: text/html' https://sso.pspm.test/page)
[[ $loc == "302 https://auth.pspm.test/oauth2/start?rd="* ]] && ok "other paths still require the sign-in" || bad "other paths: $loc"
c=$(cb -o /dev/null -w '%{http_code}' -X POST -d x https://sso.pspm.test/signin-oidc/extra)
[[ $c == 401 || $c == 302 ]] && ok "only the exact paths pass ($c)" || bad "/signin-oidc/extra: $c"
# Let's Encrypt reaches the challenge of a site that requires sign-in (it got 401: no renewal)
mkdir -p /var/www/acme/.well-known/acme-challenge && echo e2e > /var/www/acme/.well-known/acme-challenge/e2e-token
c=$(curl -s -o /dev/null -w '%{http_code}' --resolve sso.pspm.test:80:127.0.0.1 http://sso.pspm.test/.well-known/acme-challenge/e2e-token)
[[ $c == 200 ]] && ok "ACME challenge on a site that requires sign-in: 200" || bad "ACME challenge on the sign-in site: $c"
rm -f /var/www/acme/.well-known/acme-challenge/e2e-token
# request headers: both applications' cookies together. nginx answers the ACME path on port 80
# itself (404), so only nginx's limits count: 32 KB per line, 8 x 32k in all (400 beyond)
fill() { local h=() k; for k in $(seq 1 "$1"); do h+=(-H "X-Fill-$k: $(head -c 30000 /dev/zero | tr '\0' a)"); done; printf '%s\n' "${h[@]}"; }
acme80() { curl -s -o /dev/null -w '%{http_code}' --resolve sso.pspm.test:80:127.0.0.1 "$@" http://sso.pspm.test/.well-known/acme-challenge/none; }
mapfile -t h4 < <(fill 4); mapfile -t h9 < <(fill 9)
c=$(acme80 -H "Cookie: big=$(head -c 30000 /dev/zero | tr '\0' b)" "${h4[@]}")
[[ $c == 404 ]] && ok "request headers of 150 KB with a 30 KB Cookie line accepted: $c" || bad "150 KB request headers: $c"
c=$(acme80 "${h9[@]}"); [[ $c == 400 ]] && ok "request headers of 270 KB refused: $c" || bad "270 KB request headers: $c"
c=$(acme80 -H "Cookie: big=$(head -c 40000 /dev/zero | tr '\0' b)"); [[ $c == 400 ]] && ok "a 40 KB Cookie line refused: $c" || bad "40 KB Cookie line: $c"
# HTTP/2 (curl sends at most 64 KB of headers): a 30 KB cookie reaches the sign-in check (401, not 400)
c=$(cb --http2 -o /dev/null -w '%{http_code}' -H "Cookie: big=$(head -c 30000 /dev/zero | tr '\0' b)" -H "X-Fill-1: $(head -c 30000 /dev/zero | tr '\0' a)" https://sso.pspm.test/x)
[[ $c == 401 ]] && ok "HTTP/2: 60 KB of request headers with a 30 KB cookie accepted: $c" || bad "HTTP/2 request headers: $c"
kill "$bigpid" 2>/dev/null
# entries longer than the kernel's ipset limit are capped, and the set is reloaded before the cap runs out
tmo() { ipset list "$1" | awk -v ip="$2" '$1 == ip {print $3}'; }
pp longterm >/dev/null
php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>/root/agent-e2e.err && ok "agent sync with 30-day entries: exit 0" || bad "agent sync with 30-day entries: $(cat /root/agent-e2e.err)"
t1=$(tmo pspm-allowweb4 203.0.113.7); b1=$(tmo pspm-block4 192.0.2.77)
[[ -n $t1 && $t1 -le 2147483 && $t1 -gt 2147000 ]] && ok "30-day authorisation in the allow-web set, capped: timeout $t1" || bad "allow-web timeout: '${t1}'"
[[ -n $b1 && $b1 -le 2147483 && $b1 -gt 2147000 ]] && ok "30-day block in the block set, capped: timeout $b1" || bad "block timeout: '${b1}'"
sleep 3; php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>&1
t2=$(tmo pspm-allowweb4 203.0.113.7)
[[ -n $t2 && $t2 -lt $t1 ]] && ok "unchanged set is not reloaded before its deadline ($t1 → $t2)" || bad "unexpected reload: $t1 → $t2"
jq '.reload["pspm-allowweb4"] = 0' /var/lib/pspm/agent-state.json > /root/agent-state.json && cat /root/agent-state.json > /var/lib/pspm/agent-state.json
php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>&1
t3=$(tmo pspm-allowweb4 203.0.113.7)
[[ -n $t3 && $t3 -gt $t2 ]] && ok "past its reload deadline the set is reloaded ($t2 → $t3)" || bad "no reload at the deadline: $t2 → $t3"
jq -e '.errors == [] and .sets["pspm-allowweb4"] >= 1 and .sets["pspm-block4"] >= 1' /var/lib/pspm/status/firewall.json >/dev/null \
    && ok "firewall status: no errors" || bad "firewall status: $(jq -c '{sets, errors}' /var/lib/pspm/status/firewall.json)"
# the firewall phase of a block (docs/security-hardening.md §11.1): the ipset entry lasts the phase, nginx refuses for the whole block
ph=$(pp phase); php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>&1
f1=$(tmo pspm-block4 192.0.2.88)
[[ -n $f1 && $f1 -le 12 && $f1 -ge 1 ]] && ok "firewall phase: the ipset entry lasts the phase (published $ph s, timeout $f1 s)" || bad "firewall phase timeout: '$f1' (published $ph)"
ip addr add 192.0.2.88/32 dev lo 2>/dev/null
blk() { curl -s -m 5 --interface 192.0.2.88 --resolve big.pspm.test:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://big.pspm.test/ || true; }
c=$(blk); [[ $c == 000 ]] && ok "nginx refuses the blocked address during the firewall phase (444)" || bad "blocked address at nginx: $c"
sleep 13; php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>&1
f2=$(tmo pspm-block4 192.0.2.88); [[ -z $f2 ]] && ok "after the phase the firewall entry is gone" || bad "entry still in the set after the phase: $f2"
c=$(blk); [[ $c == 000 ]] && ok "… and nginx still refuses it for the rest of the block (444)" || bad "after the phase at nginx: $c"
ip addr del 192.0.2.88/32 dev lo 2>/dev/null
ad=$(pp addresses)
jq -e '.blocked_now.nginx_phase >= 1 and .record_blocks == 1 and .record_history == 1 and .step == 1 and .firewall_until != null and (.precision_sources | index("ai") != null)' <<<"$ad" >/dev/null \
    && ok "address statistics: the block in its nginx phase, the record with its history step" || bad "address statistics: $ad"
# start → callback round trip: oauth2-proxy must get back the CSRF cookie it set at /oauth2/start.
# With it, the fake code fails at Microsoft (500); without it, oauth2-proxy answers 403.
cb() {
    local jar=/tmp/cb.jar loc state
    rm -f "$jar"
    loc=$(curl -sk -c "$jar" -o /dev/null -w '%{redirect_url}' --resolve "auth.pspm.test:443:$1" 'https://auth.pspm.test/oauth2/start?rd=https%3A%2F%2Fsso.pspm.test%2F')
    state=$(sed -n 's/.*[?&]state=\([^&]*\).*/\1/p' <<<"$loc")
    curl -sk -b "$jar" -o /dev/null -w '%{http_code}' --resolve "auth.pspm.test:443:$1" "https://auth.pspm.test/oauth2/callback?code=e2e-fake&state=$state"
}
c=$(cb 127.0.0.1); [[ $c == 500 ]] && ok "sign-in host: the callback gets the CSRF cookie (fake code refused by Microsoft: $c)" || bad "sign-in host callback: $c (403 = CSRF cookie lost)"
pp blocklist >/dev/null
php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null
n=$(ipset list pspm-feed4 | sed -n '/^Members:/,$p' | grep -c timeout)
[[ $n == 2 ]] && ok "blocklist in the firewall: 2 entries (the private one refused)" || bad "blocklist entries: $n"
systemctl start pspm-secscan.service; sleep 2
st=$(runuser -u pspm -- php -r 'require "/srv/pspm/app/current/lib/bootstrap.php"; echo DB::val("SELECT stats FROM scan_runs WHERE kind = '"'"'ingest'"'"' ORDER BY id DESC LIMIT 1");')
[[ $st == *'"lines"'* ]] && ok "the scan read the real nginx security log: $st" || bad "scan: $st"
systemctl start pspm-analyse.service
an=$(runuser -u pspm -- php -r 'require "/srv/pspm/app/current/lib/bootstrap.php"; echo DB::val("SELECT count(*) FROM scan_runs WHERE kind = '"'"'analyse'"'"' AND finished_at IS NOT NULL");')
[[ $an -ge 1 ]] && ok "the analysis runs as its own service (pspm-analyse)" || bad "analysis runs: $an"
systemctl is-active -q pspm-secscan.timer pspm-analyse.timer pspm-notify.timer pspm-blocklists.timer pspm-backup.timer && ok "timers active" || bad "timers"
systemctl start pspm-backup.service && ls /var/lib/pspm/backups/nightly-*/db.dump >/dev/null && ok "nightly backup writes a dump" || bad "backup"
# packages: apt-get update at most once a day, counting from the lists as they are
systemctl is-active -q pspm-apt.timer && ok "pspm-apt.timer active (daily)" || bad "pspm-apt.timer not active"
aj=/var/lib/pspm/status/apt.json; af() { jq -r "$1" "$aj"; }
rm -f "$aj" /var/lib/apt/periodic/update-success-stamp
php /usr/local/lib/pspm/pspm-agent.php apt >/dev/null 2>&1
u1=$(af .update_attempt); l1=$(af .last_update); n1=$(af .upgradable)
[[ $l1 != null && $n1 =~ ^[0-9]+$ ]] && ok "apt: lists refreshed and counted: $n1 upgradable, $(af .security) security" || bad "apt first run: $(jq -c '{last_update, update_error, upgradable}' "$aj")"
sleep 1; php /usr/local/lib/pspm/pspm-agent.php apt >/dev/null 2>&1
[[ $(af .update_attempt) == "$u1" && $(af .last_update) == "$l1" ]] && ok "apt: a second run the same day does not run apt-get update again" || bad "apt second run: $u1 → $(af .update_attempt)"
c1=$(af .checked); touch -d '2 hours ago' "$aj"; sleep 1
php /usr/local/lib/pspm/pspm-agent.php sync >/dev/null 2>&1
[[ $(af .checked) != "$c1" && $(af .update_attempt) == "$u1" ]] && ok "apt: the agent recounts after an hour, without apt-get update" || bad "apt recount: checked $c1 → $(af .checked)"
# the admin host name shared with the sign-in host: one server; the UI keeps the admin access, /oauth2/ is public
lanip=$(ip -o -4 addr show scope global | awk '$2 !~ /^(docker|br-|veth)/ {sub(/\/.*/, "", $4); print $4; exit}')
pp adminhost auth.pspm.test >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-admin.out 2>&1; rc=$?
grep -q "Rolling back" /var/log/pspm/install-latest.log && bad "admin host = sign-in host: rolled back ($(grep -m1 'Rolling back' /var/log/pspm/install-latest.log))" \
    || { [[ $rc == 0 || $rc == 2 ]] && ok "admin host = sign-in host applies (exit $rc), TLS check uses the certificate in use" || bad "admin host apply exit $rc"; }
# UI probes use / (303 to the login page once the gate lets in, 403 otherwise): /login is limited to 10/min
ui() { curl -sk -o /dev/null -w '%{http_code}' --resolve "auth.pspm.test:443:$1" https://auth.pspm.test/; }
c=$(ui "$lanip"); [[ $c == 303 ]] && ok "shared host: the UI answers from the LAN ($lanip): $c" || bad "shared host UI from LAN: $c"
# the Addresses tab (docs/security-hardening.md §11.3) over HTTPS with a signed-in session: it renders, the lookup finds the seeded address
stok=$(pp session)
c=$(curl -sk -o /tmp/addr.html -w '%{http_code}' --resolve "auth.pspm.test:443:$lanip" -b "__Host-pspm=$stok" 'https://auth.pspm.test/security?tab=addresses&q=192.0.2.88')
[[ $c == 200 ]] && grep -q 'Blocked now' /tmp/addr.html && grep -q '192.0.2.88/32' /tmp/addr.html && grep -q 'Block history' /tmp/addr.html && grep -q 'e2e: firewall phase' /tmp/addr.html \
    && ok "the Addresses tab renders and the lookup finds the seeded address" || bad "Addresses tab: $c $(grep -o '<title>[^<]*' /tmp/addr.html | head -n1) $(grep -c 192.0.2.88 /tmp/addr.html) hits"
c=$(curl -sk -o /tmp/addr2.html -w '%{http_code}' --resolve "auth.pspm.test:443:$lanip" -b "__Host-pspm=$stok" 'https://auth.pspm.test/security?tab=addresses&q=nonsense')
[[ $c == 200 ]] && grep -q 'Not an address or network' /tmp/addr2.html && ok "the Addresses tab: a bad lookup says so" || bad "Addresses tab, bad lookup: $c"
c=$(ui 127.0.0.1); [[ $c == 403 ]] && ok "shared host: the UI refuses a non-LAN address: $c" || bad "shared host UI from 127.0.0.1: $c"
loc=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' --resolve auth.pspm.test:443:127.0.0.1 'https://auth.pspm.test/oauth2/start?rd=https%3A%2F%2Fsso.pspm.test%2F')
[[ $loc == "302 https://login.microsoftonline.com/"* ]] && ok "shared host: /oauth2/ is public and hands over to Microsoft" || bad "shared host /oauth2/: $loc"
c=$(cb 127.0.0.1); [[ $c == 500 ]] && ok "shared host: the callback gets the CSRF cookie (fake code refused by Microsoft: $c)" || bad "shared host callback: $c (403 = CSRF cookie lost)"
# access links for the admin UI: a non-LAN address gets the UI only after using the link
pp adminrevoke >/dev/null   # a clean start when the test runs again
pp adminhost auth.pspm.test lan,cleared,cert >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-adminlink.out 2>&1
grep -q "OPENS: admin UI reachable by: lan, cleared, cert" /root/apply-adminlink.out && ok "review: admin UI reachable by access links (OPENS)" || bad "review line for admin links missing"
c=$(ui 127.0.0.1); [[ $c == 403 ]] && ok "admin UI before the link, non-LAN address: $c" || bad "admin UI before the link: $c"
tok=$(pp adminlink)
loc=$(curl -sk -o /dev/null -w '%{http_code} %{redirect_url}' --resolve auth.pspm.test:443:127.0.0.1 "https://auth.pspm.test/.pspm/access/$tok")
[[ $loc == "303 https://auth.pspm.test/" ]] && ok "the admin link clears the address and opens the UI" || bad "admin link: $loc"
c=$(ui 127.0.0.1); [[ $c == 303 ]] && ok "admin UI after the link, same address: $c (to its sign-in page)" || bad "admin UI after the link: $c"
c=$(curl -sk -o /dev/null -w '%{http_code}' --resolve cert.pspm.test:443:127.0.0.1 "https://cert.pspm.test/.pspm/access/$tok")
[[ $c != 303 ]] && ok "the admin link does not work on a site host: $c" || bad "admin link on a site host: $c"
if [[ -n $tok ]] && grep -qF '/.pspm/access/redacted' /var/log/nginx/access.log && grep -qF '/.pspm/access/redacted' /var/log/nginx/pspm-security.log && ! grep -Fq -- "$tok" /var/log/nginx/{access,pspm-security}.log; then
    ok "both nginx logs redact the redeemed access link"
else bad "access link redaction"; fi
pp adminrevoke >/dev/null
c=$(ui 127.0.0.1); [[ $c == 403 ]] && ok "revoked: the admin UI refuses that address again: $c" || bad "admin UI after revoking the link: $c"
# a release in which two servers answer one name is refused (nginx -t only warns)
dupdir=/tmp/dup-release; rm -rf "$dupdir"; cp -a "$(readlink -f /etc/pspm/nginx/current)" "$dupdir"
printf 'server {\n    listen 80;\n    server_name cert.pspm.test;\n    return 404;\n}\n' >> "$dupdir/conf/signin.conf"
d=$(bash -c '. /opt/pspm/installer/common.sh; nginx_duplicate_names "$1"' _ "$dupdir")
[[ $d == '"cert.pspm.test" on 0.0.0.0:80'* ]] && ok "duplicate host names are detected: $d" || bad "duplicate host names: '$d'"
rm -rf "$dupdir"
pp adminhost '' >/dev/null && /opt/pspm/install.sh apply --yes >/dev/null 2>&1
# ---- MCP connector through nginx, php-fpm and install.sh (docs/mcp-connector.md §13 "Box"): tests/box-mcp.php is
# the client, on the SSH-tunnel listener, by IP and on the admin host name; every write one tools/call that saves straight away
mp() {   # one step of tests/box-mcp.php as pspm; its FAIL lines count here
    local o rc; o=$(runuser -u pspm -- php /src/tests/box-mcp.php "$@" 2>&1); rc=$?
    [[ -n $o ]] && printf '%s\n' "$o"
    FAILS=$((${FAILS:-0} + $(grep -c '^FAIL' <<<"$o")))
    (( rc == 0 )) || grep -q '^FAIL' <<<"$o" || bad "box-mcp.php $1: exit $rc"
}
# install.sh apply after an MCP step; the review's OPENS lines must be list_open_changes' (stage ready) and the write summaries'
mapply() {
    local out=/root/apply-mcp-$1.out rc t=/var/lib/pspm/tmp
    /opt/pspm/install.sh apply --yes >"$out" 2>&1; rc=$?
    [[ $rc == 0 ]] && ok "mcp $1: install.sh apply: exit 0" || bad "mcp $1: install.sh apply: exit $rc ($(grep -m1 -E '✗|Result' "$out"))"
    grep -E '^ *OPENS' "$out" | sed 's/^ *//' >"$out.opens"
    cmp -s "$out.opens" $t/box-mcp-opens.txt && ok "mcp $1: the review's OPENS lines are list_open_changes' ($(wc -l <"$out.opens") lines)" \
        || bad "mcp $1: OPENS: install.sh $(paste -sd'|' "$out.opens") / list_open_changes $(paste -sd'|' $t/box-mcp-opens.txt)"
    sort "$out.opens" | cmp -s - <(sort -u $t/box-mcp-summary-opens.txt 2>/dev/null) && ok "mcp $1: … and those of the write answers' summaries" \
        || bad "mcp $1: OPENS in the summaries: $(paste -sd'|' $t/box-mcp-summary-opens.txt 2>/dev/null)"
    rm -f $t/box-mcp-summary-opens.txt
}
# a request to a site from an address: host, LAN address or 127.0.0.1, path; prints the status and the body
web() { curl -sk -m 10 -w '\n%{http_code}' --resolve "$1:443:$2" "https://$1$3"; }
mcert() {   # a fake Let's Encrypt certificate: its name, its host names
    local d=/etc/letsencrypt/live/$1; shift
    [[ -f $d/cert.pem ]] && return
    mkdir -p "$d"
    openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$1" -addext "subjectAltName=$(printf 'DNS:%s,' "$@" | sed 's/,$//')" -days 30 -keyout "$d/privkey.pem" -out "$d/cert.pem" 2>/dev/null
    cp "$d/cert.pem" "$d/fullchain.pem"
}
mcert pspm-mcp-pspm-test mcp.pspm.test www.mcp.pspm.test
mcert pspm-admin admin.pspm.test
install -o pspm -m 0644 /etc/pspm/tls/ip.crt /var/lib/pspm/tmp/box-mcp-ip.crt
install -o pspm -m 0644 /etc/letsencrypt/live/pspm-admin/cert.pem /var/lib/pspm/tmp/box-mcp-admin.crt
php -S 127.0.0.1:8098 /src/tests/box-backend.php >/dev/null 2>&1 & mcppid=$!
mp setup
mp byip "$lanip"
pp adminhost admin.pspm.test >/dev/null && /opt/pspm/install.sh apply --yes >/root/apply-mcp-admin.out 2>&1; rc=$?
[[ $rc == 0 ]] && ok "mcp: admin host name admin.pspm.test applied" || bad "mcp: admin host name apply: exit $rc"
mp protocol "$lanip"
# create_site (on the admin host name), Ready to apply, install.sh
mp create "$lanip"
mapply create
grep -q '^  + site mcp.pspm.test (lan)$' /root/apply-mcp-create.out && grep -q '^  + backend mcp-e2e' /root/apply-mcp-create.out \
    && ok "mcp create: the review lists + site mcp.pspm.test (lan) and + backend mcp-e2e" || bad "mcp create: review: $(grep -E '^  [+~-] ' /root/apply-mcp-create.out)"
mp applied
r=$(web mcp.pspm.test "$lanip" /echo)
jq -e '.host == "mcp.pspm.test" and .proto == "https"' <<<"$(head -n1 <<<"$r")" >/dev/null && [[ ${r##*$'\n'} == 200 ]] \
    && ok "mcp create: the site answers from the LAN through nginx and its backend" || bad "mcp create: the site from the LAN: $r"
c=$(web mcp.pspm.test 127.0.0.1 /echo | tail -n1); [[ $c == 403 ]] && ok "mcp create: its policy lan refuses 127.0.0.1: $c" || bad "mcp create: from 127.0.0.1: $c"
# add_site_hosts and a public route
r=$(web www.mcp.pspm.test "$lanip" /echo); [[ $r != *'"host":"www.mcp.pspm.test"'* ]] && ok "mcp widen: before, www.mcp.pspm.test is not the site (${r##*$'\n'})" || bad "mcp widen: www before: $r"
c=$(web mcp.pspm.test 127.0.0.1 /open/echo | tail -n1); [[ $c == 403 ]] && ok "mcp widen: before, /open/ refuses 127.0.0.1: $c" || bad "mcp widen: /open/ before: $c"
mp widen
mapply widen
grep -q '^  OPENS: site mcp.pspm.test answers new host names: www.mcp.pspm.test$' /root/apply-mcp-widen.out && grep -q '^  OPENS: site mcp.pspm.test: route /open/ is public$' /root/apply-mcp-widen.out \
    && ok "mcp widen: the review: OPENS answers new host names www.mcp.pspm.test, OPENS route /open/ is public" || bad "mcp widen: review: $(grep -E '^  (OPENS|[+~-] )' /root/apply-mcp-widen.out)"
mp applied
r=$(web www.mcp.pspm.test "$lanip" /echo)
jq -e '.host == "www.mcp.pspm.test"' <<<"$(head -n1 <<<"$r")" >/dev/null && ok "mcp widen: the new host name answers (its certificate covers it)" || bad "mcp widen: www after: $r"
r=$(web mcp.pspm.test 127.0.0.1 /open/echo)
jq -e '.host == "mcp.pspm.test" and .xff == "127.0.0.1"' <<<"$(head -n1 <<<"$r")" >/dev/null && ok "mcp widen: the public route answers 127.0.0.1 without the site's policy" || bad "mcp widen: /open/ after: $r"
c=$(web mcp.pspm.test 127.0.0.1 /echo | tail -n1); [[ $c == 403 ]] && ok "mcp widen: the rest of the site still refuses 127.0.0.1: $c" || bad "mcp widen: / after: $c"
# delete_site
mp delete
mapply delete
grep -q '^  - site mcp.pspm.test$' /root/apply-mcp-delete.out && grep -q '^  - backend mcp-e2e$' /root/apply-mcp-delete.out \
    && ok "mcp delete: the review lists - site mcp.pspm.test and - backend mcp-e2e" || bad "mcp delete: review: $(grep -E '^  (OPENS|[+~-] )' /root/apply-mcp-delete.out)"
mp applied gone
for h in mcp.pspm.test www.mcp.pspm.test; do
    r=$(web $h "$lanip" /echo); [[ $r != *'"host":'* ]] && ok "mcp delete: $h no longer answers as the site (${r##*$'\n'})" || bad "mcp delete: $h after: $r"
done
# the tokens never reach a log
tw=$(jq -r '.write // empty' /var/lib/pspm/tmp/box-mcp.json 2>/dev/null); tv=$(jq -r '.read // empty' /var/lib/pspm/tmp/box-mcp.json 2>/dev/null)
if [[ -n $tw && -n $tv ]]; then   # the random part of each token, and anything shaped like a token
    logs=(/var/log/pspm /var/log/nginx /var/log/php8.4-fpm.log); tre='pspm_mcp_[A-Za-z0-9_-]{43}'
    hits=$({ grep -rlF -e "${tw#pspm_mcp_}" -e "${tv#pspm_mcp_}" "${logs[@]}"; grep -rlE "$tre" "${logs[@]}"; } 2>/dev/null | sort -u)
    [[ -z $hits ]] && ok "mcp: no token in /var/log/pspm, the nginx logs or the php-fpm log" || bad "mcp: a token in $hits"
    n=$(journalctl --no-pager -q -u nginx -u php8.4-fpm -u 'pspm-*' 2>/dev/null | grep -F -e "${tw#pspm_mcp_}" -e "${tv#pspm_mcp_}" | wc -l)
    n2=$(journalctl --no-pager -q -u nginx -u php8.4-fpm -u 'pspm-*' 2>/dev/null | grep -cE "$tre")
    [[ $n == 0 && $n2 == 0 ]] && ok "mcp: no token in the journal of nginx, php-fpm and PSPM's units" || bad "mcp: a token in the journal ($n, $n2 lines)"
else bad "mcp: the tokens to look for are missing"; fi
mp teardown
kill "$mcppid" 2>/dev/null
pp adminhost '' >/dev/null && /opt/pspm/install.sh apply --yes >/dev/null 2>&1
echo "${FAILS:-0} failures"
