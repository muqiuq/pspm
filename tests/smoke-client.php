<?php
// Drives the UI like a browser: sign-in, password change, TOTP enrolment, then a site.
declare(strict_types=1);
$serverEtc = getenv('PSPM_ETC') ?: '/tmp/etc';   // the server's, for the one step that changes settings directly
putenv('PSPM_ETC=/nonexistent');
require '/src/app/lib/totp.php';
require '/src/app/lib/util.php';

$base = getenv('BASE') ?: 'http://127.0.0.1:8080';
$user = getenv('ADMIN_USER') ?: 'admin';
$cookies = [];
function req(string $method, string $path, array $form = []): array
{
    global $base, $cookies;
    usleep(300000);   // stay below the UI rate limits when run through nginx
    $ch = curl_init($base . $path);
    $hdr = [];
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_SSL_VERIFYPEER => false, CURLOPT_SSL_VERIFYHOST => 0,
        CURLOPT_HTTPHEADER => ['Cookie: ' . implode('; ', array_map(fn($k, $v) => "$k=$v", array_keys($cookies), $cookies))]]);
    if ($method === 'POST') { curl_setopt($ch, CURLOPT_POST, true); curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form)); }
    $res = (string)curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    $hs = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    $head = substr($res, 0, $hs); $body = substr($res, $hs);
    preg_match_all('/^Set-Cookie: ([^=]+)=([^;]*)/mi', $head, $m, PREG_SET_ORDER);
    foreach ($m as [, $k, $v]) { if ($v === '' || $v === 'deleted') unset($cookies[$k]); else $cookies[$k] = $v; }
    preg_match('/^Location: (.*)$/mi', $head, $loc);
    return [$code, $body, trim($loc[1] ?? '')];
}
function csrf(string $html): string { preg_match('/name="_csrf" value="([^"]+)"/', $html, $m); return $m[1] ?? ''; }
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }

[$c, $b] = req('GET', '/');
check($c === 303, 'dashboard redirects to sign-in when signed out');
[$c] = req('POST', '/login', ['username' => $user, 'password' => 'wrong']);
check($c === 200, 'wrong password stays on the sign-in page');
[$c, , $loc] = req('POST', '/login', ['username' => $user, 'password' => getenv('ADMIN_PW')]);
check($c === 303 && $loc === '/login/password', 'right password leads to the password change');
[$c, $b] = req('GET', '/login/password');
$new = 'a-much-better-password-42';
[$c, $b2, $loc] = req('POST', '/login/password', ['_csrf' => csrf($b), 'current' => getenv('ADMIN_PW'), 'password' => $new, 'password2' => $new]);
check($c === 303 && $loc === '/login/enrol', 'password changed, enrolment is next');
[$c, $b] = req('GET', '/');
check($c === 303, 'the dashboard stays closed before OTP enrolment');
[$c, $b] = req('GET', '/login/enrol');
preg_match('#<code class="fs-6 text-break">([A-Z2-7 ]+)</code>#', $b, $m);
$secret = str_replace(' ', '', $m[1] ?? '');
check(strlen($secret) === 32, 'enrolment shows a 160-bit secret');
check(str_contains($b, 'data-otpauth="otpauth://totp/PSPM'), 'enrolment has the otpauth URI for the QR code');
[$c, , $loc] = req('POST', '/login/enrol', ['_csrf' => csrf($b), 'code' => '000000']);
check($c === 200, 'a wrong code is refused');
$otpStep = intdiv(time(), 30);   // a code counts once: later re-authentications wait for the next step
[$c, , $loc] = req('POST', '/login/enrol', ['_csrf' => csrf($b), 'code' => Totp::code($secret, $otpStep)]);
check($c === 303 && $loc === '/', 'the right code completes the sign-in');
[$c, $b] = req('GET', '/');
check($c === 200 && str_contains($b, 'Proxy') && str_contains($b, 'Changes'), 'dashboard renders');
check(!str_contains($b, 'Philipp'), 'the dashboard does not show the full name');
foreach (['/sites', '/backends', '/access', '/certificates', '/signin', '/security', '/security?tab=behaviour', '/security?tab=traps', '/security?tab=blocklists', '/security?tab=trusted', '/security?tab=verdicts', '/security?tab=addresses', '/security?tab=addresses&q=203.0.113.9&sort=until', '/security?tab=addresses&q=2001:db8::/48', '/backup', '/changes', '/settings', '/activity', '/help', '/account', '/about', '/sites/edit', '/backends/edit'] as $p) {
    [$c, $b] = req('GET', $p);
    check($c === 200, "GET $p");
}
[$c, $b] = req('GET', '/backends/edit');
[$c, , $loc] = req('POST', '/backends/edit', ['_csrf' => csrf($b), 'name' => 'app', 'protocol' => 'http', 'keepalive' => '16', 'tls_verify' => 'off',
    'servers' => [['addr' => '10.0.0.5:8080', 'weight' => '1', 'max_fails' => '1', 'fail_timeout' => '10']]]);
check($c === 303, 'backend saved');
[$c, $b] = req('GET', '/backends');
preg_match('#/backends/edit\?id=([0-9a-f-]{36})#', $b, $m);
$bid = $m[1] ?? '';
check($bid !== '', 'backend listed');
[$c, $b] = req('GET', '/sites/edit');
$form = ['_csrf' => csrf($b), 'hosts' => "app.example.ch\nwww.app.example.ch", 'description' => 'Smoke', 'enabled' => '1',
    'conditions' => ['lan', 'cleared'], 'denied' => '403', 'denied_url' => '', 'client_certs' => 'optional',
    'tls_mode' => 'letsencrypt', 'tls_profile' => 'default', 'http2' => '1', 'hsts_mode' => 'default', 'hsts_max_age' => '31536000', 'hsts_sub' => '1',
    'port80' => 'redirect', 'backend' => $bid, 'max_body' => '50m', 'host_header' => 'client', 'host_fixed' => '',
    'connect_timeout' => '10', 'read_timeout' => '60', 'send_timeout' => '60', 'rate' => 'standard', 'limit_conn' => '0', 'websocket' => '1',
    'request_buffering' => '1', 'response_buffering' => '1', 'security' => 'default', 'hide_headers' => '',
    'routes' => [['id' => 'r1', 'match' => 'prefix', 'paths' => '/', 'action' => 'proxy', 'listeners' => ['all'], 'status' => '404', 'redirect_code' => '302'],
                 ['id' => 'r2', 'match' => 'prefix', 'paths' => '/bad path', 'action' => 'proxy', 'listeners' => ['all'], 'status' => '404', 'redirect_code' => '302']]];
[$c, $b] = req('POST', '/sites/edit', $form);
check($c === 200 && str_contains($b, 'Not an allowed path'), 'an invalid path is refused with a message');
$form['routes'][1]['paths'] = '/api/';
$form['routes'][1]['ov_conditions'] = ['public'];
// an application's own sign-in callbacks: the sign-in overridden alone (without access conditions)
$form['routes'][2] = ['id' => 'r3', 'match' => 'exact', 'paths' => '/signin-oidc /signout-callback-oidc', 'action' => 'proxy', 'listeners' => ['all'],
    'status' => '404', 'redirect_code' => '302', 'ov_signin' => 'none'];
// an application that runs at / under /site1/: the path without the prefix, only for a prefix route that proxies
$form['routes'][3] = ['id' => 'r4', 'match' => 'exact', 'paths' => '/site1', 'action' => 'proxy', 'listeners' => ['all'], 'status' => '404', 'redirect_code' => '302', 'strip_prefix' => '1'];
$form['routes'][2]['ov_signin'] = 'required';   // the site has no provider
[$c, $b] = req('POST', '/sites/edit', $form);
check($c === 200 && str_contains($b, 'Only a prefix route that proxies to a backend can pass the path without its prefix.'), 'without the prefix: refused for an exact route');
check(str_contains($b, 'This route signs in: choose the provider') && str_contains($b, '<details class="mt-1" open><summary class="small">Overrides for this route: sign-in required</summary>'),
    'a route that signs in on a site without a provider: refused at the route, its overrides open');
$form['routes'][2]['ov_signin'] = 'none';
$form['routes'][3]['match'] = 'prefix';
[$c, , $loc] = req('POST', '/sites/edit', $form);
check($c === 303, 'site saved');
[, $b] = req('GET', '/sites');
preg_match('#/sites/edit\?id=([0-9a-f-]{36})#', $b, $m);
[, $b] = req('GET', '/sites/edit?id=' . ($m[1] ?? ''));
check((bool)preg_match('#name="routes\[2\]\[ov_signin\]">.*?<option value="none" selected>#s', $b), 'a sign-in override without access conditions is kept');
check(str_contains($b, 'name="routes[3][paths]" value="/site1/"') && str_contains($b, 'name="routes[3][strip_prefix]" value="1" checked>')
    && substr_count($b, '[strip_prefix]" value="1" checked>') === 1, 'without the prefix: kept on its route only, the path with its trailing /');
check(str_contains($b, '<details class="mt-1" open><summary class="small">Overrides for this route: access Public</summary>')
    && str_contains($b, '<details class="mt-1"><summary class="small">Overrides for this route</summary>'), 'route overrides: what is set shows in the summary (open), none: closed');
[$c, $b] = req('GET', '/changes');
check($c === 200 && str_contains($b, 'Ready to apply'), 'changes offers Ready to apply');
check(str_contains($b, 'sites/app.example.ch.conf'), 'the preview diff lists the new site file');
[$c, , $loc] = req('POST', '/changes', ['_csrf' => csrf($b), 'action' => 'ready', 'message' => 'smoke test']);
check($c === 303, 'revision committed');
[$c, $b] = req('GET', '/');
check(str_contains($b, 'is ready'), 'the dashboard says the revision is ready');
[$c, $b] = req('GET', '/settings');
check($c === 200 && str_contains($b, 'applied with install.sh') && str_contains($b, 'takes effect at once') && str_contains($b, 'id="signin-protection"'),
    'settings: configuration and runtime sections');
$runtime = ['action' => 'runtime', 'max_failures' => '7', 'window_mins' => '15', 'ban_hours' => '2',
    'traps_enabled' => '1', 'pki_strict' => '1', 'ai_authorised' => '1', 'smtp_port' => '587', 'smtp_security' => 'starttls', 'ai_daily_cap' => '200', 'ai_aggressiveness' => '0.5',
    'reaction_hours' => '24', 'unknown_threshold' => '5', 'unknown_window' => '60', 'authorised_days' => '30', 'behaviour_hours' => '12', 'watch_locks' => '1', 'lock_hours' => '24',
    'challenge_difficulty' => '5', 'challenge_count_max' => '', 'challenge_pass_hours' => '12'];
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime);
[, $b] = req('GET', '/settings');
check($c === 303 && str_contains($b, 'name="max_failures" value="7"') && str_contains($b, 'name="ban_hours" value="2"'), 'settings: sign-in protection is saved with the runtime settings');
check(str_contains($b, 'name="challenge_difficulty" value="5"') && str_contains($b, 'name="challenge_pass_hours" value="12"') && str_contains($b, 'name="challenge_count_max" value="5"'),
    'settings: the browser challenge is saved with them; a field left empty keeps its value');
check(str_contains($b, 'name="behaviour_hours" value="12"'), 'settings: behaviour search every 12 hours by default');
check(str_contains($b, 'name="ai_aggressiveness" value="0.5"') && str_contains($b, 'only after, within 24 hours, 10 requests by IP address') && str_contains($b, 'blocks from confidence 0.85'),
    'settings: blocking aggressiveness 0.5 by default, with what it means now');
[$c, $b] = req('POST', '/settings', ['_csrf' => csrf($b)] + array_replace($runtime, ['ai_aggressiveness' => '1.5']));
check($c === 200 && str_contains($b, 'a number from 0 to 1'), 'settings: an aggressiveness outside 0–1 is refused');
[$c] = req('POST', '/settings', ['_csrf' => csrf($b)] + array_replace($runtime, ['ai_aggressiveness' => '0,3']));
[, $b] = req('GET', '/settings');
check($c === 303 && str_contains($b, 'name="ai_aggressiveness" value="0.3"') && str_contains($b, 'blocks from confidence 0.89'), 'settings: a decimal comma is fine; the confidence follows (0.95 − 0.2 × 0.3)');
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime);
[, $b] = req('GET', '/settings');
// Models: the main model's field group, its Test button, and the call in the AI log
check(str_contains($b, 'id="models"') && str_contains($b, '>Main model</legend>') && str_contains($b, 'name="test_role" value="main">Save and test'), 'settings: Models card with the main model and Save and test');
check(str_contains($b, '>Injection check</legend>') && str_contains($b, 'name="check_type"') && str_contains($b, 'name="check_threshold"') && str_contains($b, 'value="check">Save and test'),
    'settings: the injection check has its own fields and Save and test');
check(str_contains($b, '>Verification model</legend>') && str_contains($b, 'name="verify_same"') && str_contains($b, 'value="verify">Save and test'), 'settings: the verifier has its own fields and Save and test');
[$c, $b] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + ['ai_base_url' => 'http://ai.example.test/v1', 'ai_model' => 'fake-main']);
check($c === 200 && str_contains($b, 'HTTPS only (plain HTTP only for 127.0.0.1 or localhost)'), 'settings: plain HTTP refused for a remote API');
// a key typed and "Save and test" pressed at once (the test used to run before the key was saved)
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + ['ai_base_url' => 'http://127.0.0.1:8099/v1', 'ai_model' => 'fake-main', 'ai_key' => 'fake-key',
    'test_role' => 'main']);
[, $b] = req('GET', '/settings');
check($c === 303 && str_contains($b, 'Saved. Main model: answered correctly in') && str_contains($b, 'fake-main-2026'), 'settings: Save and test saves the typed key, then tests');
[$c] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + ['ai_base_url' => 'http://127.0.0.1:8099/v1', 'ai_model' => 'fake-main',
    'check_type' => 'classifier', 'check_model' => 'fake-guard-auth', 'check_base_url' => 'http://127.0.0.1:8099/classify-auth', 'check_key' => 'guard-key', 'test_role' => 'check']);
[, $b] = req('GET', '/settings');
check($c === 303 && str_contains($b, 'Saved. Injection check: answered correctly'), 'settings: the injection check with a key typed just now: Save and test works');
[$c, $b] = req('GET', '/security?tab=ailog');
check($c === 200 && str_contains($b, '>Test<') && str_contains($b, 'fake-main') && str_contains($b, 'connection test'), 'AI log: the test call with its request');
// a stored key to another URL needs password and code (docs/security-hardening.md §8); a new key typed with the URL does not.
// The injection check keeps its fields in these POSTs (the form always sends every field), so only the main model moves.
$keep = ['check_type' => 'classifier', 'check_model' => 'fake-guard-auth', 'check_base_url' => 'http://127.0.0.1:8099/classify-auth'];
[, $b] = req('GET', '/settings');
foreach (['check_key' => 'unused-new-key', 'check_key_clear' => '1'] as $field => $value) {
    $edit = array_replace($runtime, $keep, ['ai_base_url' => 'http://127.0.0.1:8099/v1', 'check_same' => '1',
        'check_base_url' => 'https://new.example.test/check', $field => $value]);
    [$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $edit);
    [, $b] = req('GET', '/settings');
    check($c === 303 && $loc === '/reauth?next=%2Fsettings' && !str_contains($b, 'new.example.test'),
        "settings: changing an inactive $field cannot authorize moving the shared main credential");
}
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + $keep + ['ai_base_url' => 'http://127.0.0.1:8098/v1', 'ai_model' => 'fake-main']);
[, $b] = req('GET', '/settings');
check($c === 303 && $loc === '/reauth?next=%2Fsettings' && str_contains($b, 'name="ai_base_url" value="http://127.0.0.1:8099/v1"') && str_contains($b, 'Nothing was saved'),
    'settings: moving the stored key to another API URL is refused without re-authentication, and nothing was saved');
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + $keep + ['ai_base_url' => 'http://127.0.0.1:8098/v1', 'ai_model' => 'fake-main', 'ai_key' => 'fake-key']);
[, $b] = req('GET', '/settings');
check($c === 303 && $loc === '/settings#runtime' && str_contains($b, 'name="ai_base_url" value="http://127.0.0.1:8098/v1"'), 'settings: a key typed with the new URL is saved without re-authentication');
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + ['ai_base_url' => 'http://127.0.0.1:8098/v1', 'ai_model' => 'fake-main']);
check($c === 303 && $loc === '/reauth?next=%2Fsettings', 'settings: a POST that would send the stored check key to another API (its fields missing) is refused too');
[$c, $b] = req('GET', '/reauth?next=/settings');
while (intdiv(time(), 30) <= $otpStep) usleep(300000);   // the enrolment's code step must be over
[$c, , $loc] = req('POST', '/reauth?next=/settings', ['_csrf' => csrf($b), 'password' => $new, 'code' => Totp::code($secret, intdiv(time(), 30))]);
check($c === 303 && $loc === '/settings', 're-authentication with password and code');
[, $b] = req('GET', '/settings');
[$c, , $loc] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + $keep + ['ai_base_url' => 'http://127.0.0.1:8099/v1', 'ai_model' => 'fake-main']);
[, $b] = req('GET', '/settings');
check($c === 303 && $loc === '/settings#runtime' && str_contains($b, 'name="ai_base_url" value="http://127.0.0.1:8099/v1"'), 'settings: after re-authentication the stored key may move');
[, $b] = req('GET', '/settings');
[$c] = req('POST', '/settings', ['_csrf' => csrf($b)] + $runtime + ['ai_model' => '', 'ai_key_clear' => '1', 'check_model' => '', 'check_key_clear' => '1']);   // AI off again for the next checks
[$c, $b] = req('GET', '/');
check(str_contains($b, '<strong>2</strong> can be upgraded, <strong>1 security</strong>') && str_contains($b, 'Reboot required (linux-image-6.12.117+deb13-amd64)'),
    'dashboard: packages to upgrade, security ones, reboot required');
[$c, $b] = req('GET', '/certificates');
check($c === 200 && str_contains($b, 'Server certificates') && str_contains($b, 'pspm-smoke-pspm-test') && str_contains($b, 'renewal is overdue'),
    'certificates: overview with a Let\'s Encrypt certificate whose renewal is overdue');
check(str_contains($b, 'IP certificate (self-signed)') && str_contains($b, 'SSH tunnel (127.0.0.1:9443)'), 'certificates: the IP certificate and what uses it');
[$c, $b] = req('GET', '/access');
check($c === 200 && str_contains($b, 'Create link'), 'access offers links for the site');
[$c, $b] = req('POST', '/access', ['_csrf' => csrf($b), 'action' => 'block', 'ip' => '10.0.0.0/8', 'days' => '1', 'reason' => 'x']);
[$c, $b] = req('GET', '/access');
check(!str_contains($b, '10.0.0.0/8'), 'private ranges cannot be blocked');
// links to the admin UI (the logic: tests/access-check.php; here the page)
check(str_contains($b, 'Links to the admin UI: set an admin host name'), 'access explains how to enable links to the admin UI');
exec('PSPM_ETC=' . escapeshellarg($serverEtc) . ' php -r ' . escapeshellarg('require "/src/app/lib/bootstrap.php"; $g = Settings::global(); $g["admin_host"] = "proxy.pspm.test"; $g["admin_access"] = ["lan", "cleared", "cert"]; Settings::saveGlobal($g);'), $out, $rc);
check($rc === 0, 'admin host name and "access links" set for the admin UI');
[$c, $b] = req('GET', '/access');
check(str_contains($b, '<option value="admin">PSPM admin UI (proxy.pspm.test)</option>'), 'access offers links to the admin UI');
[$c, $b] = req('POST', '/access', ['_csrf' => csrf($b), 'action' => 'create_link', 'site' => 'admin', 'label' => 'smoke admin', 'grant' => '3600', 'after' => '/']);
check($c === 200 && preg_match('#value="https://proxy\.pspm\.test/\.pspm/access/[A-Za-z0-9_-]{20,}"#', $b) === 1 && str_contains($b, 'opens the admin UI'),
    'a link to the admin UI is created and shown once');
check(str_contains($b, '<td>PSPM admin UI</td><td>smoke admin</td>'), 'the link list names the admin UI');
[$c, , $loc] = req('POST', '/logout', ['_csrf' => csrf($b)]);
check($c === 303, 'sign-out');
[$c] = req('GET', '/');
check($c === 303, 'signed out for real');
echo "smoke test passed\n";
