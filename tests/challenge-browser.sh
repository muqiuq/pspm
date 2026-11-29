#!/bin/bash
# The browser challenge in a real browser (docs/browser-challenge.md §7), on the dev machine:
# nginx with the "challenge" fixture in front of the echo backend in the test image, Chromium
# (Playwright) in the same network namespace. At the default settings (difficulty 4, 1–5 nonces)
# Chromium solves the challenge on HTTPS and on plain HTTP (no crypto.subtle there) and lands on
# the backend; the worker passes the shared vectors in node. Screenshots go to the out dir.
#   tests/challenge-browser.sh [out dir, default .tmp/challenge]
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
out=${1:-.tmp/challenge}
mkdir -p "$out"
name=pspm-challenge-browser
cleanup() { docker rm -f "$name" >/dev/null 2>&1; }
cleanup; trap cleanup EXIT
docker run -d --name "$name" -v "$PWD:/src:ro" pspm-test:trixie bash -c '
    set -e
    rel=/tmp/release; mkdir -p "$rel"
    php /src/tests/render-fixture.php "$rel" challenge >/dev/null
    cp -r /src/nginx/static "$rel/static"; cp -r /src/lua "$rel/lua"
    mkcert() { mkdir -p "$(dirname "$1")"; openssl req -x509 -newkey rsa:2048 -nodes -subj "/CN=$3" -days 2 -keyout "$2" -out "$1" >/dev/null 2>&1; }
    mkcert /etc/letsencrypt/live/pspm-app-example-ch/fullchain.pem /etc/letsencrypt/live/pspm-app-example-ch/privkey.pem app.example.ch
    mkcert /etc/letsencrypt/live/pspm-admin/fullchain.pem /etc/letsencrypt/live/pspm-admin/privkey.pem proxy.example.ch
    mkcert /etc/pspm/tls/ip.crt /etc/pspm/tls/ip.key 192.168.1.10
    mkcert /etc/letsencrypt/live/pspm-signin-peeeeeeee/fullchain.pem /etc/letsencrypt/live/pspm-signin-peeeeeeee/privkey.pem auth.example.ch
    mkdir -p /var/lib/pspm/state /var/www/acme /run/php
    (umask 077; openssl rand -base64 32 >/etc/pspm/challenge.key)
    php -S 127.0.0.1:8097 /src/tests/echo-backend.php >/tmp/echo.log 2>&1 &
    nginx -p "$rel/" -c nginx.conf
    echo READY
    sleep infinity' >/dev/null
for _ in $(seq 1 60); do docker logs "$name" 2>/dev/null | grep -q READY && break; sleep 1; done
docker logs "$name" 2>/dev/null | grep -q READY || { echo "nginx did not start:"; docker logs "$name"; exit 1; }
docker run --rm --network "container:$name" -v "$PWD:/src:ro" -v "$PWD/$out:/out" mcr.microsoft.com/playwright:v1.57.0-noble bash -c '
    node /src/tests/challenge-vectors.js || exit 1
    cd /tmp && npm i -s playwright@1.57.0 >/dev/null 2>&1
    cat >/tmp/run.js <<"JS"
const { chromium } = require("playwright");
let fails = 0;
const ok = (c, what) => { console.log((c ? "ok   " : "FAIL ") + what); if (!c) fails++; };
(async () => {
    const browser = await chromium.launch({ args: ["--host-resolver-rules=MAP printer.example.ch 127.0.0.1, MAP app.example.ch 127.0.0.1"] });
    for (const [url, what] of [["https://app.example.ch/shop/item?id=3", "HTTPS"], ["http://printer.example.ch/shop/item?id=3", "plain HTTP"]]) {
        const ctx = await browser.newContext({ ignoreHTTPSErrors: true });
        const page = await ctx.newPage();
        const errors = [];
        const refused = [];
        page.on("response", (r) => { if (r.status() === 403) refused.push(new URL(r.url()).pathname); });
        // "Failed to load resource" is the 403 of the challenge page itself; CSP refusals and script errors count
        page.on("console", (m) => { if (m.type() === "error" && !m.text().startsWith("Failed to load resource")) errors.push(m.text()); });
        page.on("pageerror", (e) => errors.push(String(e)));
        const t0 = Date.now();
        const first = await page.goto(url);
        ok(first.status() === 403 && (await page.title()) === "Checking your browser", `${what}: the challenge page first`);
        await page.waitForFunction(() => document.body.innerText.includes("\"uri\""), null, { timeout: 60000 }).catch(() => {});
        const text = await page.evaluate(() => document.body.innerText);
        let j = {}; try { j = JSON.parse(text); } catch (e) {}
        ok(j.uri === "/shop/item?id=3" && j.cookie === "", `${what}: solved in ${Date.now() - t0} ms, then the backend, without the pass cookie`);
        ok(errors.length === 0, `${what}: no script or CSP errors` + (errors.length ? ": " + errors.join(" | ") : ""));
        ok(refused.every((p) => p === "/shop/item" || p === "/favicon.ico"), `${what}: only the page itself (and a favicon) answered 403: ${[...new Set(refused)].join(" ")}`);
        const cookies = await ctx.cookies();
        const pass = cookies.find((c) => c.name === "_pspm_pass");
        ok(pass && pass.httpOnly && pass.sameSite === "Lax" && pass.secure === (what === "HTTPS"), `${what}: the pass cookie`);
        const again = await page.goto(url.replace("/shop/item?id=3", "/next"));
        ok(again.status() === 200, `${what}: the next page goes straight through`);
        await ctx.close();
    }
    // screenshots: the page while it works (the worker held back), and when the check cannot start
    for (const scheme of ["light", "dark"]) {
        const ctx = await browser.newContext({ ignoreHTTPSErrors: true, colorScheme: scheme, viewport: { width: 900, height: 600 } });
        const page = await ctx.newPage();
        await page.route("**/.pspm/challenge/worker.js", () => {});   // never answered
        await page.goto("https://app.example.ch/");
        await page.waitForTimeout(500);
        ok(!(await page.isVisible("#pspm-retry")) && (await page.isVisible(".pspm-spinner")), `${scheme}: while it works: the spinner, no Try again`);
        await page.screenshot({ path: `/out/challenge-${scheme}.png` });
        await page.unroute("**/.pspm/challenge/worker.js");
        await page.route("**/.pspm/challenge/worker.js", (r) => r.fulfill({ status: 200, contentType: "text/javascript", body: "throw new Error(\"test\");" }));
        await page.goto("https://app.example.ch/");
        await page.waitForSelector("#pspm-retry:not([hidden])", { timeout: 10000 }).catch(() => {});
        ok(await page.isVisible("#pspm-retry"), `${scheme}: a failing worker shows the error and Try again`);
        await page.screenshot({ path: `/out/challenge-error-${scheme}.png` });
        await ctx.close();
    }
    await browser.close();
    console.log(fails ? `${fails} failed` : "all passed");
    process.exit(fails ? 1 : 0);
})();
JS
    node /tmp/run.js'
