#!/bin/bash
# Run inside the Debian test image: render the fixture and run nginx -t on it.
set -euo pipefail
rel=/tmp/release
rm -rf "$rel"; mkdir -p "$rel"
php /src/tests/render-fixture.php "$rel"
cp -r /src/nginx/static "$rel/static"
cp -r /src/lua "$rel/lua"
(cd /src && luajit tests/lua-check.lua) || { echo "lua checks failed"; exit 1; }
mkcert() { mkdir -p "$(dirname "$1")"; openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$3" -days 2 -keyout "$2" -out "$1" >/dev/null 2>&1; }
mkcert /etc/letsencrypt/live/pspm-app-example-ch/fullchain.pem /etc/letsencrypt/live/pspm-app-example-ch/privkey.pem app.example.ch
mkcert /etc/letsencrypt/live/pspm-admin/fullchain.pem /etc/letsencrypt/live/pspm-admin/privkey.pem proxy.example.ch
mkcert /etc/pspm/tls/ip.crt /etc/pspm/tls/ip.key 192.168.1.10
mkcert /etc/letsencrypt/live/pspm-signin-peeeeeeee/fullchain.pem /etc/letsencrypt/live/pspm-signin-peeeeeeee/privkey.pem auth.example.ch
mkdir -p /var/lib/pspm/state /var/www/acme /run/php
printf '# pspm snapshot certs\n# serial 1\n# entries 0\n# strict 1\n# managed \n# refused_issuers \n' > /var/lib/pspm/state/certs.tsv
echo "10.0.0.5 app.internal" >> /etc/hosts
printf '# pspm snapshot blocked\n# serial 1\n# entries 1\n# lens4 32\n# lens6 \n203.0.113.7/32\t0\tfw\n' > /var/lib/pspm/state/blocked.tsv
# nginx -t only warns about two servers with one name (and ignores one): fail on it here
ngt() { local out; out=$(nginx -t -p "$1/" -c nginx.conf 2>&1); local rc=$?; echo "$out"; [[ $rc == 0 ]] || return "$rc"; ! grep -q 'conflicting server name' <<<"$out"; }
ngt "$rel"
# the admin host name shared with the sign-in host: one server for both
shared=/tmp/release-shared
rm -rf "$shared"; mkdir -p "$shared"
php /src/tests/render-fixture.php "$shared" shared >/dev/null
cp -r /src/nginx/static "$shared/static"; cp -r /src/lua "$shared/lua"
ngt "$shared"
# an application with its own sign-in: its callbacks pass without PSPM's
own=/tmp/release-own
rm -rf "$own"; mkdir -p "$own"
php /src/tests/render-fixture.php "$own" own >/dev/null
cp -r /src/nginx/static "$own/static"; cp -r /src/lua "$own/lua"
ngt "$own"
grep -A3 'location = /signin-oidc' "$own/sites/app.example.ch.conf"
# without the prefix (plan §7.3): nginx -t, then a running nginx in front of an application at /;
# the site is LAN only (127.0.0.1 is not), some of its routes are public
strip=/tmp/release-strip
rm -rf "$strip"; mkdir -p "$strip"
mkcert /tmp/backend.crt /tmp/backend.key origin.test
openssl s_server -quiet -accept 127.0.0.1:8297 -cert /tmp/backend.crt -key /tmp/backend.key -www >/tmp/test-tls.log 2>&1 & tlspid=$!
php /src/tests/render-fixture.php "$strip" strip >/dev/null
cp -r /src/nginx/static "$strip/static"; cp -r /src/lua "$strip/lua"
ngt "$strip"
php -S 127.0.0.1:8097 /src/tests/echo-backend.php >/tmp/echo-backend.log 2>&1 & echopid=$!
nginx -p "$strip/" -c nginx.conf
sleep 1
fails=0
ok() { echo "ok   $*"; }; bad() { echo "FAIL $*"; fails=$((fails + 1)); }
pr() { curl -s --resolve printer.example.ch:80:127.0.0.1 "$@"; }
get() { pr "http://printer.example.ch$1"; }
hdr() { pr -o /dev/null -D - "http://printer.example.ch$1" | tr -d '\r' | grep -i "^$2:" | cut -d' ' -f2- || true; }
for case in valid wrongname untrusted; do
    want=502
    if [[ $case == valid ]]; then want=200; fi
    code=$(pr -o /dev/null -w '%{http_code}' "http://printer.example.ch/$case/")
    [[ $code == "$want" ]] && ok "HTTPS backend $case returns $code" || bad "HTTPS backend $case returned $code"
done
kill "$tlspid" 2>/dev/null || true
pr -o /dev/null 'http://printer.example.ch/.pspm/access/review-marker-abcdef012345'
pr -o /dev/null 'http://printer.example.ch/%2epspm/access/review-marker-abcdef012345'
pr -o /dev/null 'http://printer.example.ch/site1/callback?code=review-marker-abcdef012345'
for logfile in /var/log/nginx/{access,pspm-security}.log; do
    if grep -Fq 'review-marker' "$logfile" || ! grep -Fq '/.pspm/access/redacted' "$logfile"; then
        bad "missing or unredacted access-link log entry in $logfile"
    else ok "access route logged without token or query in $logfile"; fi
done
j=$(get '/site1/page?x=1')
jq -e '.uri == "/page?x=1" and .prefix == "/site1" and .host == "printer.example.ch"' <<<"$j" >/dev/null \
    && ok "/site1/page?x=1 reaches the application as /page?x=1, with X-Forwarded-Prefix /site1 and the host name" || bad "/site1/page: $j"
j=$(get '/site2/'); jq -e '.uri == "/" and .prefix == "/site2"' <<<"$j" >/dev/null && ok "/site2/ reaches it as /" || bad "/site2/: $j"
j=$(get '/site1/a%20b'); jq -e '.uri == "/a%20b"' <<<"$j" >/dev/null && ok "an encoded path stays encoded" || bad "/site1/a%20b: $j"
j=$(pr -H 'X-Forwarded-Prefix: /evil' 'http://printer.example.ch/site1/'); jq -e '.prefix == "/site1"' <<<"$j" >/dev/null && ok "a client cannot send its own X-Forwarded-Prefix there" || bad "client prefix: $j"
# the redirect comes from Lua after the gate: Location stays relative (absolute_redirect is for nginx's own)
l=$(hdr '/site1?q=2' location); [[ $l == "/site1/?q=2" ]] && ok "/site1 redirects to /site1/ (query kept)" || bad "/site1: $l"
l=$(hdr '/site2' location); [[ $l == "/site2/" ]] && ok "/site2 redirects too: public like its route, on a site that is not" || bad "/site2: $l"
st() { pr -o /dev/null -w '%{http_code}' "http://printer.example.ch$1"; }
for code in 200 204 404 301 302 303 307 308; do
    [[ $(st "/private-$code") == 403 ]] && ok "gate protects the $code action" || bad "unguarded $code action"
    [[ $(st "/public-$code") == "$code" ]] && ok "public $code action keeps its code" || bad "public $code action"
    if (( code >= 301 && code <= 308 )); then
        [[ $(hdr "/public-$code" location) == 'https://destination.example.test/path?q=1' ]] || bad "public $code Location"
        [[ -z $(hdr "/private-$code" location) ]] || bad "private $code exposed Location"
    fi
done
c=$(st /site1abc); [[ $c == 403 ]] && ok "/site1abc is not taken: the site's route, with the site's access (403)" || bad "/site1abc: $c"
c=$(st /site3/x); [[ $c == 403 ]] && ok "/site3/ without an access of its own: the site's (403)" || bad "/site3/x: $c"
# a backend's X-Accel-Redirect lands in another route: that route's policy applies (docs/security-hardening.md §2)
c=$(st /site1/accel-protected); [[ $c == 403 ]] && ok "X-Accel-Redirect from a public route into a protected one is refused (403)" || bad "X-Accel-Redirect to /site3/x: $c"
j=$(get '/site1/accel-public'); jq -e '.uri == "/" and .prefix == "/site2"' <<<"$j" >/dev/null && ok "X-Accel-Redirect into a public route still works" || bad "X-Accel-Redirect to /site2/: $j"
c=$(st /site3); [[ $c == 403 ]] && ok "and its redirect /site3 → /site3/ as well (403, nothing revealed)" || bad "/site3: $c"
c=$(st /); [[ $c == 403 ]] && ok "/ (the site's route): 403" || bad "/: $c"
j=$(get '/other/x'); jq -e '.uri == "/other/x" and .prefix == ""' <<<"$j" >/dev/null && ok "other paths: unchanged, no X-Forwarded-Prefix" || bad "/other/x: $j"
# nginx makes a relative Location absolute (absolute_redirect, on every route)
l=$(hdr /site1/go location); [[ $l == http://printer.example.ch/site1/login ]] && ok "a relative redirect goes under the prefix" || bad "redirect /login: $l"
l=$(hdr /site1/abs location); [[ $l == http://printer.example.ch/site1/login ]] && ok "a redirect to its host name goes under the prefix" || bad "redirect http://host/login: $l"
l=$(hdr /site1/in location); [[ $l == http://printer.example.ch/site1/done ]] && ok "a redirect already under the prefix stays (no /site1/site1/)" || bad "redirect /site1/done: $l"
l=$(hdr /site1/ext location); [[ $l == https://login.microsoftonline.com/tenant/authorize ]] && ok "a redirect to another host stays" || bad "external redirect: $l"
c=$(hdr /site1/cookies set-cookie | paste -sd'|' -)
[[ $c == "a=1; Path=/site1/|b=2; Path=/site1|c=3; Path=/site1/api; HttpOnly" ]] && ok "cookie paths go under the prefix, those already under it stay" || bad "cookies: $c"
nginx -p "$strip/" -c nginx.conf -s stop
kill "$echopid" 2>/dev/null || true
[[ $fails == 0 ]] || { echo "$fails strip-prefix checks failed"; exit 1; }

# One provider for two domains: printer.example.ch and printer.example.org require sign-in; a stand-in
# for oauth2-proxy answers 401, so the gate sends each to the sign-in host of its own domain.
dom=/tmp/release-domains
rm -rf "$dom"; mkdir -p "$dom"
mkcert /etc/letsencrypt/live/pspm-signin-peeeeeeee-auth.example.org/fullchain.pem /etc/letsencrypt/live/pspm-signin-peeeeeeee-auth.example.org/privkey.pem auth.example.org
php /src/tests/render-fixture.php "$dom" domains >/dev/null
cp -r /src/nginx/static "$dom/static"; cp -r /src/lua "$dom/lua"
ngt "$dom" >/dev/null
printf '<?php http_response_code(401);\n' >/tmp/oauth2-401.php
php -S 127.0.0.1:4181 /tmp/oauth2-401.php >/tmp/oauth2-401.log 2>&1 & o2pid=$!
php -S 127.0.0.1:8097 /src/tests/echo-backend.php >/tmp/echo-backend.log 2>&1 & echopid=$!
nginx -p "$dom/" -c nginx.conf
sleep 1
fails=0
loc() { curl -s --resolve "$1:80:127.0.0.1" -H 'Accept: text/html' -o /dev/null -D - "http://$1/x" | tr -d '\r' | sed -n 's/^[Ll]ocation: //p'; }
l=$(loc printer.example.ch); [[ $l == https://auth.example.ch/oauth2/start?rd=* ]] && ok "example.ch signs in at auth.example.ch" || bad "printer.example.ch: $l"
l=$(loc printer.example.org); [[ $l == https://auth.example.org/oauth2/start?rd=https%3A%2F%2Fprinter.example.org%2Fx ]] && ok "example.org signs in at auth.example.org" || bad "printer.example.org: $l"
grep -q 'cookie_domains = \[".example.ch", ".example.org"\]' "$dom/oauth2-proxy/peeeeeeee.cfg" && grep -q 'redirect_url = "/oauth2/callback"' "$dom/oauth2-proxy/peeeeeeee.cfg" \
    && ok "oauth2-proxy: both cookie domains, Microsoft returns to the host the sign-in started on" || bad "oauth2-proxy config: $(grep -E 'cookie_domains|redirect_url' "$dom/oauth2-proxy/peeeeeeee.cfg")"
c=$(curl -sk --resolve auth.example.org:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://auth.example.org/oauth2/start)
[[ $c == 401 ]] && ok "auth.example.org passes /oauth2/ to the provider's oauth2-proxy" || bad "https://auth.example.org/oauth2/start: $c"
nginx -p "$dom/" -c nginx.conf -s stop
kill "$o2pid" "$echopid" 2>/dev/null || true
[[ $fails == 0 ]] || { echo "$fails two-domain sign-in checks failed"; exit 1; }

# The browser challenge (docs/browser-challenge.md §7): the Lua side against the shared vectors, then a
# running nginx in front of the echo backend. printer.example.ch (plain HTTP) and app.example.ch (TLS,
# extra listener 8443) have the condition challenge; printer's /api/ is public, app's /members/ requires
# sign-in after it (no oauth2-proxy runs here: 503). Difficulty 2, 1–3 nonces.
ch=/tmp/release-challenge
rm -rf "$ch"; mkdir -p "$ch"
php /src/tests/render-fixture.php "$ch" challenge >/dev/null
cp -r /src/nginx/static "$ch/static"; cp -r /src/lua "$ch/lua"
ngt "$ch" >/dev/null
fails=0
vec=/tmp/challenge-vectors; rm -rf "$vec"; mkdir -p "$vec"
jq -r '(.sha256[] | "sha\t\(.[0])\t\(.[1])"), (.solve[] | "solve\t\(.salt)\t\(.index)\t\(.difficulty)\t\(.nonce)"),
       (.hmac[] | "hmac\t\(.key_base64 // (.key | @base64))\t\(.data)\t\(.hex)")' /src/tests/fixtures/challenge.json >"$vec/v.tsv"
cat >"$vec/nginx.conf" <<NGX
worker_processes 1;
error_log $vec/error.log warn;
pid $vec/nginx.pid;
load_module /usr/share/nginx/modules/ndk_http_module.so;
load_module /usr/share/nginx/modules/ngx_http_lua_module.so;
events {}
http {
    access_log off;
    lua_package_path "$ch/lua/?.lua;;";
    lua_shared_dict pspm_cfg 1m;
    init_by_lua_block { require("pow").init("/nonexistent") }
    server {
        listen 127.0.0.1:8099;
        location = /t {
            content_by_lua_block {
                local pow = require "pow"
                local n, f = 0, 0
                for line in io.lines("$vec/v.tsv") do
                    local t = {}
                    for x in (line .. "\t"):gmatch("([^\t]*)\t") do t[#t + 1] = x end
                    local good
                    if t[1] == "sha" then good = pow.sha256_hex(t[2]) == t[3]
                    elseif t[1] == "solve" then
                        local i, d, want = tonumber(t[3]), tonumber(t[4]), tonumber(t[5])
                        good = pow.solves(t[2], i, t[5], d)
                        for k = 0, want - 1 do if pow.solves(t[2], i, tostring(k), d) then good = false; break end end
                    elseif t[1] == "hmac" then good = pow.hmac_hex(ngx.decode_base64(t[2]), t[3]) == t[4] end
                    n = n + 1
                    if not good then f = f + 1; ngx.say("FAIL lua vector: ", line) end
                end
                ngx.say(f == 0 and "ok" or "FAIL", " lua: ", n, " vectors")
            }
        }
    }
}
NGX
nginx -p "$vec/" -c "$vec/nginx.conf"
sleep 0.5
out=$(curl -s http://127.0.0.1:8099/t); echo "$out"; grep -q '^ok' <<<"$out" || fails=$((fails + 1))
grep -q 'no browser challenge key in /nonexistent' "$vec/error.log" && ok "no key file: nginx logs it and uses a temporary key" || bad "no message about the missing key"
nginx -p "$vec/" -c "$vec/nginx.conf" -s stop

key=/etc/pspm/challenge.key
install -d -m 0755 /etc/pspm
(umask 077; openssl rand -base64 32 >"$key")
meta() { printf '# pspm snapshot meta\n# serial %s\nchallenge_difficulty\t0\t2\nchallenge_count_min\t0\t1\nchallenge_count_max\t0\t3\n%s' "$1" "${2:-}" >/var/lib/pspm/state/meta.tsv; }
meta 1
php -S 127.0.0.1:8097 /src/tests/echo-backend.php >/tmp/echo-backend.log 2>&1 & echopid=$!
nginx -p "$ch/" -c nginx.conf
sleep 1
P=cccccccc-cccc-4ccc-8ccc-cccccccccccc; A=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa
H='Accept: text/html,application/xhtml+xml'
sec=/var/log/nginx/pspm-security.log
pc() { curl -s --resolve printer.example.ch:80:127.0.0.1 "$@" || true; }
ac() { curl -sk --resolve app.example.ch:443:127.0.0.1 --resolve app.example.ch:8443:127.0.0.1 "$@" || true; }
hv() { tr -d '\r' <"$1" | grep -i "^$2:" | head -n1 | cut -d' ' -f2- || true; }
code() { head -n1 "$1" | cut -d' ' -f2; }
outcome() { local i; for i in $(seq 1 20); do [[ $(tail -n1 "$sec" 2>/dev/null | jq -r .out) == "$1" ]] && return 0; sleep 0.1; done; return 1; }
now=$(date +%s)
pg=/tmp/ch-page.html; hd=/tmp/ch-head.txt; bd=/tmp/ch-body.txt
post() { pc -D "$hd" -o "$bd" -X POST --data "$1" "${@:2}" http://printer.example.ch/.pspm/challenge/verify; }

# 1. the page
pc -H "$H" -D "$hd" -o "$pg" 'http://printer.example.ch/shop/item?id=3'
[[ $(code "$hd") == 403 ]] && grep -q 'name="salt" value="[0-9a-f]\{32\}"' "$pg" && grep -q 'name="url" value="/shop/item?id=3"' "$pg" && grep -q 'name="difficulty" value="2"' "$pg" \
    && ok "a browser without a pass gets the challenge page (403) with the return path" || bad "the page: $(code "$hd") $(head -c 300 "$pg")"
csp=$(hv "$hd" content-security-policy)
[[ $(hv "$hd" cache-control) == no-store && $csp == *"script-src 'self'"* && $csp == *"worker-src 'self'"* && $csp == *"default-src 'none'"* \
    && $(hv "$hd" x-robots-tag) == noindex && $(hv "$hd" x-frame-options) == DENY ]] && ok "the page: no-store, strict CSP, noindex, no frames" || bad "page headers: $(tr -d '\r' <"$hd")"
outcome challenge-needed && ok "security log: challenge-needed" || bad "outcome: $(tail -n1 "$sec")"
grep -q '{{' "$pg" && bad "the page has unfilled placeholders" || ok "every placeholder of the template is filled"
# 2. not a browser
c=$(pc -o "$bd" -w '%{http_code}' -H 'Accept: application/json' http://printer.example.ch/x)
[[ $c == 403 ]] && ! grep -q pspm-pow "$bd" && ok "a request that is not a browser navigation: 403 without the page" || bad "json: $c"
# 3.–6. tampered solutions are refused (they do not use the salt up), then the right one passes, once
body=$(php /src/tests/challenge-solve.php solve <"$pg"); cnt=$(sed -n 's/.*&count=\([0-9]*\)&.*/\1/p' <<<"$body")
tamper() { post "$1"; [[ $(code "$hd") == 403 ]] && grep -q 'did not succeed' "$bd" && ok "refused: $2" || bad "$2: $(code "$hd")"; }
tamper "$(php /src/tests/challenge-solve.php badnonce <"$pg")" "a nonce that is no solution"
tamper "${body/difficulty=2/difficulty=1}" "a lower difficulty"
tamper "${body/&count=$cnt&/&count=$((cnt + 1))&}" "another count"
exp0=$(sed -n 's/.*&expires=\([0-9]*\)&.*/\1/p' <<<"$body")
tamper "${body/&expires=$exp0&/&expires=$((exp0 + 1))&}" "another expiry"
tamper "${body/url=%2Fshop%2Fitem%3Fid%3D3/url=%2Fadmin}" "another return path"
tamper "${body/url=%2Fshop%2Fitem%3Fid%3D3/url=%2F%2Fevil.example}" "a return path to another host"
outcome challenge-invalid && ok "security log: challenge-invalid" || bad "outcome: $(tail -n1 "$sec")"
post "$body"
sc=$(hv "$hd" set-cookie); cookie=${sc%%;*}
[[ $(code "$hd") == 303 && $(hv "$hd" location) == '/shop/item?id=3' ]] && ok "the solution: 303 back to the page" || bad "solution: $(code "$hd") $(hv "$hd" location)"
[[ $sc =~ ^_pspm_pass=v1\.[0-9]+\.[0-9a-f]{64}\;\ Path=/\;\ Max-Age=86400\;\ HttpOnly\;\ SameSite=Lax$ ]] && ok "the pass: HttpOnly, SameSite=Lax, a day; on plain HTTP without Secure" || bad "cookie: $sc"
outcome challenge-passed && ok "security log: challenge-passed" || bad "outcome: $(tail -n1 "$sec")"
tamper "$body" "the same solution a second time"
# 4. the pass lets in, and never reaches the backend
j=$(pc -H "$H" -H "Cookie: x=1; $cookie" 'http://printer.example.ch/shop/item?id=3')
jq -e '.uri == "/shop/item?id=3" and .cookie == "x=1"' <<<"$j" >/dev/null && ok "with the pass: the backend answers, without the pass cookie" || bad "with pass: $j"
outcome challenge && ok "security log: challenge (let in by the pass)" || bad "outcome: $(tail -n1 "$sec")"
# 7. an expired challenge gets a new one; one valid too long is forged
salt=$(openssl rand -hex 16); exp=$((now - 10))
sig=$(php /src/tests/challenge-solve.php sig "$key" "$P" 127.0.0.1 "$salt" 2 1 "$exp" /landing)
post "url=%2Flanding&salt=$salt&difficulty=2&count=1&expires=$exp&sig=$sig&nonces%5B%5D=0"
[[ $(code "$hd") == 303 && $(hv "$hd" location) == /landing && -z $(hv "$hd" set-cookie) ]] && ok "an expired challenge: back to the page for a new one, no pass" || bad "expired: $(code "$hd")"
outcome challenge-expired && ok "security log: challenge-expired" || bad "outcome: $(tail -n1 "$sec")"
exp=$((now + 4000)); sig=$(php /src/tests/challenge-solve.php sig "$key" "$P" 127.0.0.1 "$salt" 2 1 "$exp" /landing)
tamper "url=%2Flanding&salt=$salt&difficulty=2&count=1&expires=$exp&sig=$sig&nonces%5B%5D=0" "a challenge valid longer than 30 minutes"
# 8.–9. the pass belongs to one site and one address
st() { curl -s -o /dev/null -w '%{http_code}' "$@" || true; }
c=$(st --interface 127.0.0.2 --resolve printer.example.ch:80:127.0.0.1 -H "$H" -H "Cookie: $cookie" -H 'X-Forwarded-For: 127.0.0.1' http://printer.example.ch/)
[[ $c == 403 ]] && ok "the pass from another address (X-Forwarded-For changes nothing): challenged again" || bad "other address: $c"
c=$(ac -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: $cookie" https://app.example.ch/)
[[ $c == 403 ]] && ok "the pass of one site on another: challenged again" || bad "other site: $c"
pv() { php /src/tests/challenge-solve.php pass "$key" "$P" 127.0.0.1 "$1"; }
for t in "expired:$((now - 5))" "beyond the lifetime:$((now + 2 * 86400))"; do
    c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: _pspm_pass=$(pv "${t#*:}")" http://printer.example.ch/)
    [[ $c == 403 ]] && ok "a pass ${t%%:*}: challenged again" || bad "pass ${t%%:*}: $c"
done
e=${cookie#_pspm_pass=v1.}; e=${e%%.*}
c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: ${cookie/v1.$e./v1.$((e - 1)).}" http://printer.example.ch/)
[[ $c == 403 ]] && ok "a pass with a changed expiry: challenged again" || bad "changed expiry: $c"
later=$(pv $((now + 7200)))
c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: a=1; _pspm_pass=bogus; _pspm_pass=$later" http://printer.example.ch/)
[[ $c == 200 ]] && ok "a pass signed with the key: let in (also behind a cookie of the same name)" || bad "minted pass: $c"
c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: x_pspm_pass=$later" http://printer.example.ch/)
[[ $c == 403 ]] && ok "a cookie whose name only ends in _pspm_pass is no pass" || bad "x_pspm_pass: $c"
pg2=/tmp/ch-page2.html
pc -H "$H" -H 'X-Forwarded-For: 203.0.113.9' -o "$pg2" http://printer.example.ch/
post "$(php /src/tests/challenge-solve.php solve <"$pg2")" -H 'X-Forwarded-For: 203.0.113.9'
c2=$(hv "$hd" set-cookie); c2=${c2%%;*}
[[ $(code "$hd") == 303 ]] && [[ $(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: $c2" http://printer.example.ch/) == 200 ]] \
    && ok "X-Forwarded-For: the challenge and the pass stay bound to the peer address" || bad "xff: $(code "$hd")"
# 12. a public route on a challenged site
j=$(pc -H "$H" http://printer.example.ch/api/x); jq -e '.uri == "/api/x"' <<<"$j" >/dev/null && ok "a public route: no challenge" || bad "public route: $j"
# assets: public, the template is not among them
c=$(pc -D "$hd" -o "$bd" -w '%{http_code}' http://printer.example.ch/.pspm/challenge/worker.js)
[[ $c == 200 && $(hv "$hd" content-type) == *javascript* && $(hv "$hd" x-content-type-options) == nosniff ]] && grep -q 'function sha256' "$bd" \
    && ok "the worker is served without a pass" || bad "worker.js: $c $(hv "$hd" content-type)"
c=$(pc -o "$bd" -w '%{http_code}' --path-as-is -H "$H" 'http://printer.example.ch/.pspm/challenge/../challenge-page.html')
! grep -q '{{salt}}' "$bd" && ok "the page template is not served as a file ($c)" || bad "template served"
c=$(pc -o /dev/null -w '%{http_code}' -X GET http://printer.example.ch/.pspm/challenge/verify)
[[ $c == 405 ]] && ok "verify takes POST only" || bad "GET verify: $c"
# 11. TLS: the pass is Secure, counts on the extra listener; with required sign-in the challenge comes first
apg=/tmp/ch-app.html
ac -H "$H" -o "$apg" -w '' https://app.example.ch/members/x
grep -q 'name="salt"' "$apg" && ok "sign-in required after the challenge: the challenge first" || bad "members page"
ac -D "$hd" -o "$bd" -X POST --data "$(php /src/tests/challenge-solve.php solve <"$apg")" https://app.example.ch/.pspm/challenge/verify
asc=$(hv "$hd" set-cookie); acookie=${asc%%;*}
[[ $(code "$hd") == 303 && $asc == *'; Secure' ]] && ok "on HTTPS the pass is Secure" || bad "https pass: $asc"
c=$(ac -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: $acookie" https://app.example.ch/members/x)
[[ $c == 503 ]] && outcome signin-unavailable && ok "with the pass, the sign-in check follows (no oauth2-proxy here: 503)" || bad "members with pass: $c"
j=$(ac -H "$H" -H "Cookie: $acookie" https://app.example.ch:8443/x)
jq -e '.uri == "/x"' <<<"$j" >/dev/null && ok "the pass counts on the site's extra listener too" || bad "8443: $j"
# 15. a shorter lifetime ends longer passes at once
meta 2 "$(printf 'challenge_pass\t0\t3600')"
curl -s -o /dev/null http://127.0.0.1:9080/pspm-sync
c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: _pspm_pass=$later" http://printer.example.ch/)
[[ $c == 403 ]] && ok "a shorter pass lifetime in the snapshot: a longer pass no longer counts" || bad "shorter lifetime: $c"
# 16. without the key file: a temporary key, the challenge works, passes signed with the file's key end
nginx -p "$ch/" -c nginx.conf -s stop; sleep 0.5
mv "$key" "$key.off"
nginx -p "$ch/" -c nginx.conf; sleep 1
grep -q 'no browser challenge key in /etc/pspm/challenge.key' /var/log/nginx/error.log && ok "no key file: nginx starts and says so" || bad "no key message"
c=$(pc -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: $cookie" http://printer.example.ch/)
pc -H "$H" -o "$pg" http://printer.example.ch/; post "$(php /src/tests/challenge-solve.php solve <"$pg")"
[[ $c == 403 && $(code "$hd") == 303 ]] && ok "with the temporary key: old passes end, solving works" || bad "temporary key: $c $(code "$hd")"
mv "$key.off" "$key"
# 13. the verify endpoint's rate limit (last: it uses up the burst of 127.0.0.3)
n429=0
for i in $(seq 1 45); do
    c=$(curl -s -o /dev/null -w '%{http_code}' --interface 127.0.0.3 --resolve printer.example.ch:80:127.0.0.1 -X POST --data x=1 http://printer.example.ch/.pspm/challenge/verify || true)
    [[ $c == 429 ]] && n429=$((n429 + 1))
done
[[ $n429 -gt 0 ]] && ok "the verify endpoint is rate-limited ($n429 of 45 answered 429)" || bad "no 429"
nginx -p "$ch/" -c nginx.conf -s stop
sleep 0.5

# The challenge lock (docs/security-hardening.md §1): a locked address gets the challenge on every site
# until it solves one; a honeypot hit a browser made while following another page locks instead of
# blocking. 127.0.0.0/8 is private, exempt from blocks and traps, so this copy of the challenge release
# counts it as public (the geo in static/http.conf, for this test only).
lk=/tmp/release-lock
rm -rf "$lk"; cp -a "$ch" "$lk"
sed -i '/^ *127\.0\.0\.0\/8 *1;/d' "$lk/static/http.conf"
grep -q '127.0.0.0/8' "$lk/static/http.conf" && bad "test setup: 127.0.0.0/8 is still private"
meta 3
printf '# pspm snapshot traps\n# serial 1\nexact|printer.example.ch|/.env\t0\tactive:7\n' >/var/lib/pspm/state/traps.tsv
nginx -p "$lk/" -c nginx.conf; sleep 1
lsync() { curl -s "http://127.0.0.1:9080/pspm-sync${1:-}" || true; }
lsync >/dev/null
XS=(-H 'Sec-Fetch-Mode: no-cors' -H 'Sec-Fetch-Site: cross-site' -H 'Sec-Fetch-Dest: image')
p4() { curl -s --interface 127.0.0.4 --resolve printer.example.ch:80:127.0.0.1 "$@" || true; }
# 1. a lock from PHP's side: the public route answers the challenge page to a navigation, 403 to the rest
r=$(lsync '?lock=127.0.0.4'); jq -e '.locked == true and .key == "127.0.0.4"' <<<"$r" >/dev/null && ok "pspm-sync?lock= locks a client key" || bad "lock: $r"
r=$(lsync '?lock=not-a-key'); grep -q 'not a client key' <<<"$r" && ok "a key that is no client key is refused" || bad "bad key: $r"
p4 -H "$H" -D "$hd" -o "$pg" http://printer.example.ch/api/x
[[ $(code "$hd") == 403 ]] && grep -q 'name="salt"' "$pg" && ok "locked: a public route answers the challenge page" || bad "locked navigation: $(code "$hd")"
outcome locked && ok "security log: locked" || bad "outcome: $(tail -n1 "$sec")"
c=$(p4 -o /dev/null -w '%{http_code}' -H 'Accept: application/json' http://printer.example.ch/api/x); [[ $c == 403 ]] && ok "locked: a request that is not a navigation gets 403" || bad "locked json: $c"
c=$(p4 -o /dev/null -w '%{http_code}' http://printer.example.ch/.pspm/challenge/worker.js); [[ $c == 200 ]] && ok "locked: the challenge's own files are served" || bad "locked worker: $c"
# 2. solving ends the lock: the public route answers again, even without the pass
p4 -D "$hd" -o "$bd" -X POST --data "$(php /src/tests/challenge-solve.php solve <"$pg")" http://printer.example.ch/.pspm/challenge/verify
lc=$(hv "$hd" set-cookie); lc=${lc%%;*}
[[ $(code "$hd") == 303 ]] && ok "locked: the challenge can be solved" || bad "locked solve: $(code "$hd")"
j=$(p4 http://printer.example.ch/api/x); jq -e '.uri == "/api/x"' <<<"$j" >/dev/null && ok "a solved challenge ends the lock (no pass needed on a public route)" || bad "after the solution: $j"
# 3. locked again: a pass from before the lock does not unlock; an admin's unlock does
sleep 1
lsync '?lock=127.0.0.4' >/dev/null
c=$(p4 -o /dev/null -w '%{http_code}' -H "$H" -H "Cookie: $lc" http://printer.example.ch/api/x); [[ $c == 403 ]] && ok "locked again: a pass from before the lock does not unlock" || bad "old pass: $c"
r=$(lsync '?unlock=127.0.0.4'); jq -e '.locked == false' <<<"$r" >/dev/null && [[ $(p4 -o /dev/null -w '%{http_code}' http://printer.example.ch/api/x) == 200 ]] && ok "pspm-sync?unlock= ends a lock" || bad "unlock: $r"
# 4. a honeypot hit: a script is blocked, a browser following another page is locked
c=$(curl -s --interface 127.0.0.5 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://printer.example.ch/.env || true)
c2=$(curl -s --interface 127.0.0.5 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://printer.example.ch/api/x || true)
[[ $c == 000 && $c2 == 000 ]] && outcome blocked && ok "a script that hits a trap: 444, and its next request is blocked" || bad "script trap: $c $c2 $(tail -n1 "$sec" | jq -r .out)"
curl -s --interface 127.0.0.6 --resolve printer.example.ch:80:127.0.0.1 "${XS[@]}" -o /dev/null http://printer.example.ch/.env || true
outcome trap-lock:7 && ok "a browser following another page that hits a trap: 444, outcome trap-lock" || bad "cross-site trap outcome: $(tail -n1 "$sec" | jq -r .out)"
curl -s --interface 127.0.0.6 --resolve printer.example.ch:80:127.0.0.1 -H "$H" -D "$hd" -o "$pg" http://printer.example.ch/api/x || true
[[ $(code "$hd") == 403 ]] && grep -q 'name="salt"' "$pg" && ok "it is locked, not blocked: the challenge page" || bad "cross-site after the trap: $(code "$hd")"
r=$(lsync '?status=1'); jq -e '.loaded.locks.count >= 1' <<<"$r" >/dev/null && ok "status reports the locks" || bad "status: $r"
tail -n1 "$sec" | jq -e '.sfm == "" and .sfs == ""' >/dev/null && ok "security log: sfm and sfs are logged (empty for a navigation without them)" || bad "log fields: $(tail -n1 "$sec")"
lsync >/dev/null
test_pending() { curl -s --interface 127.0.0.5 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://printer.example.ch/api/x || true; }
[[ $(test_pending) == 000 ]] && outcome blocked && ok "an unrelated sync preserves a pending block" || bad "pending block lost"
printf '# release 127.0.0.5/32 %s\n' "$(date +%s.%N)" >>/var/lib/pspm/state/blocked.tsv
lsync >/dev/null
[[ $(test_pending) == 200 ]] && ok "a dismissal releases a pending block" || bad "pending block not dismissed"
# A stale removal cannot clear a later hit. A complete durable block takes over.
curl -s --interface 127.0.0.5 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null http://printer.example.ch/.env || true
lsync >/dev/null
[[ $(test_pending) == 000 ]] && ok "old dismissal cannot release a newer hit" || bad "newer hit lost"
printf '# pspm snapshot blocked\n# serial 2\n# entries 1\n# lens4 32\n127.0.0.5/32\t0\tnginx\n' >/var/lib/pspm/state/blocked.tsv
lsync >/dev/null
[[ $(test_pending) == 000 ]] && ok "published block takes over" || bad "block missing"
printf '# pspm snapshot blocked\n# serial 3\n# entries 1\n' >/var/lib/pspm/state/blocked.tsv
lsync >/dev/null
[[ $(test_pending) == 000 ]] && ok "truncated snapshot keeps last valid block" || bad "lost durable block"
printf '# pspm snapshot blocked\n# serial 4\n# entries 0\n# lens4 \n' >/var/lib/pspm/state/blocked.tsv
lsync >/dev/null
[[ $(test_pending) == 200 ]] && ok "removing a published block ends enforcement" || bad "pending decision outlived durable block"
# 4b. trust per site (docs/security-hardening.md §5): an address authorised on printer is exempt from traps and blocks
#     there, and nowhere else
printf '# pspm snapshot trusted\n# serial 1\n# lens4 32\n# lens6 \n127.0.0.9/32\t0\tauthorised:%s\n' "$P" >/var/lib/pspm/state/trusted.tsv
printf '# pspm snapshot traps\n# serial 3\nexact|printer.example.ch|/.env\t0\tactive:7\nexact|app.example.ch|/.env\t0\tactive:9\n' >/var/lib/pspm/state/traps.tsv
lsync >/dev/null
c=$(curl -s --interface 127.0.0.9 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' -H "$H" http://printer.example.ch/.env || true)
[[ $c == 403 ]] && [[ $(tail -n1 "$sec" | jq -r .out) == challenge-needed ]] && ok "authorised on printer: its trap does not fire there (the policy still applies: the challenge)" || bad "scoped on printer: $c $(tail -n1 "$sec" | jq -r .out)"
curl -sk --interface 127.0.0.9 --resolve app.example.ch:443:127.0.0.1 -o /dev/null https://app.example.ch/.env || true
[[ $(tail -n1 "$sec" | jq -r .out) == trap:9 ]] && ok "authorised on printer only: the trap on app fires (trap:9)" || bad "scoped on app: $(tail -n1 "$sec" | jq -r .out)"
c=$(curl -sk --interface 127.0.0.9 --resolve app.example.ch:443:127.0.0.1 -o /dev/null -w '%{http_code}' https://app.example.ch/x || true)
c2=$(curl -s --interface 127.0.0.9 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://printer.example.ch/api/x || true)
[[ $c == 000 && $c2 == 200 ]] && ok "the block holds on app (444) and not on printer, where the address is authorised" || bad "scoped block: app $c, printer $c2"
rm -f /var/lib/pspm/state/trusted.tsv
# 5. the trap breaker pauses trap blocking; a pinned trap keeps blocking (docs/security-hardening.md §3.1)
meta 4 "$(printf 'traps_pause_until\t0\t%s' $((now + 3600)))"
printf '# pspm snapshot traps\n# serial 2\n# pinned 8\nexact|printer.example.ch|/.env\t0\tactive:7\nexact|printer.example.ch|/.git/config\t0\tactive:8\n' >/var/lib/pspm/state/traps.tsv
lsync >/dev/null
curl -s --interface 127.0.0.7 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null http://printer.example.ch/.env || true
sleep 0.3
[[ $(tail -n1 "$sec" | jq -r .out) == trap-paused:7,* ]] && ok "trap breaker: a hit on an active trap is only recorded (trap-paused, then the gate's decision)" || bad "paused: $(tail -n1 "$sec" | jq -r .out)"
c=$(curl -s --interface 127.0.0.7 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null -w '%{http_code}' http://printer.example.ch/api/x || true)
[[ $c == 200 ]] && ok "trap breaker: the address is not blocked" || bad "paused, next request: $c"
curl -s --interface 127.0.0.8 --resolve printer.example.ch:80:127.0.0.1 -o /dev/null http://printer.example.ch/.git/config || true
outcome trap:8 && ok "trap breaker: a pinned trap keeps blocking" || bad "pinned: $(tail -n1 "$sec" | jq -r .out)"
nginx -p "$lk/" -c nginx.conf -s stop
rm -f /var/lib/pspm/state/traps.tsv
[[ $fails == 0 ]] || { echo "$fails challenge lock checks failed"; exit 1; }
kill "$echopid" 2>/dev/null || true
# what install.sh's verify step refuses after a reload (installer/apply.sh, verify_release)
lerr=$(grep -E '\[(emerg|alert|crit)\]|lua (entry thread aborted|runtime error)' /var/log/nginx/error.log || true)
[[ -z $lerr ]] && ok "the error log has no Lua runtime error and nothing critical" || bad "error.log: $(head -n3 <<<"$lerr")"
[[ $fails == 0 ]] || { echo "$fails browser challenge checks failed"; exit 1; }
echo "--- files"; (cd "$rel" && find . -type f | sort | grep -v -e '^./static' -e '^./lua')
