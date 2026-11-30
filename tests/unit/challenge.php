<?php
// The browser challenge (docs/browser-challenge.md §7): validation, presets, settings, renderer,
// review, MCP fields and the shared vectors. Included by tests/unit/run.php (ok(), eq()).
declare(strict_types=1);

$chFix = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/document.json'));
$chFacts = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/facts.json'));
$chBids = array_column($chFix['backends'], 'id');
$chSite = fn(string $host) => array_values(array_filter($chFix['sites'], fn($s) => $s['hosts'][0] === $host))[0];

// ---- validation
[$s, $e] = Validate::site(array_replace_recursive($chSite('printer.example.ch'), ['access' => ['conditions' => ['lan', 'challenge']]]), $chBids);
eq([$s['access']['conditions'], $e], [['lan', 'challenge'], []], 'challenge: a condition like the others');
[$s] = Validate::site(array_replace_recursive($chSite('printer.example.ch'), ['access' => ['conditions' => ['challenge', 'public']]]), $chBids);
eq($s['access']['conditions'], ['public'], 'challenge: public absorbs it');
$app = $chSite('app.example.ch');   // sign-in alternative
$withChallenge = $app; $withChallenge['access']['conditions'] = ['challenge'];
[, $e] = Validate::site($withChallenge, $chBids);
eq($e['access.conditions'] ?? null, Validate::CHALLENGE_ALTERNATIVE, 'challenge: refused with the sign-in alternative');
$req = $withChallenge; $req['access']['signin']['mode'] = 'required';
[, $e] = Validate::site($req, $chBids);
ok(!isset($e['access.conditions']), 'challenge: with sign-in required it is fine (solve, then sign in)');
$route = ['id' => 'rx', 'match' => 'prefix', 'paths' => ['/apply/'], 'listeners' => ['all'], 'action' => 'proxy', 'status' => 404, 'redirect_url' => '', 'redirect_code' => 302];
$ra = $app; $ra['routes'][] = $route + ['overrides' => ['access' => ['conditions' => ['challenge']]]];
[, $e] = Validate::site($ra, $chBids);
eq($e['routes.' . (count($ra['routes']) - 1) . '.access.conditions'] ?? null, Validate::CHALLENGE_ALTERNATIVE, 'challenge on a route: refused when the route signs in as the site does, alternatively');
$ra['routes'][count($ra['routes']) - 1]['overrides']['access']['signin'] = 'none';
[, $e] = Validate::site($ra, $chBids);
ok(!array_filter(array_keys($e), fn($k) => str_contains((string)$k, 'access.conditions')), 'challenge on a route with sign-in none: fine');
$rs = $req; $rs['access']['signin']['mode'] = 'none'; $rs['routes'][] = $route + ['overrides' => ['access' => ['signin' => 'alternative']]];
[, $e] = Validate::site($rs, $chBids);
ok(isset($e['routes.' . (count($rs['routes']) - 1) . '.access.conditions']), 'a route that only switches a challenged site to the sign-in alternative: refused');
[$g] = Validate::global(['admin_access' => ['lan', 'challenge']] + Settings::GLOBAL_DEFAULTS);
eq($g['admin_access'], ['lan'], 'challenge: not offered for the admin UI');
ok(!array_filter(Validate::PRESETS, fn($p) => array_diff($p[1], Validate::CONDITIONS)), 'presets use known conditions only');
ok(isset(Validate::PRESETS['challenge'], Validate::PRESETS['lan_challenge'], Validate::PRESETS['lan_cert_challenge']), 'presets with the browser challenge');
eq(Model::checkDocument(['format' => 1, 'global' => Settings::GLOBAL_DEFAULTS, 'backends' => $chFix['backends'], 'sites' => [$withChallenge + ['id' => $app['id']]],
    'providers' => $chFix['providers'], 'cas' => []]) !== [], true, 'commit: challenge with the sign-in alternative is refused there too');

// ---- settings: the same bounds and defaults in PHP, the runtime defaults and Lua
[$c, $e] = Validate::challenge([]);
eq([$c, $e], [Settings::RUNTIME_DEFAULTS['challenge'], []], 'challenge settings: the defaults are PBC\'s and the runtime defaults');
eq(array_combine(array_keys(Validate::CHALLENGE), array_column(Validate::CHALLENGE, 2)), Settings::RUNTIME_DEFAULTS['challenge'], 'challenge settings: one set of defaults');
[$c, $e] = Validate::challenge(['difficulty' => '0', 'count_min' => '4', 'count_max' => '2', 'ttl' => '30', 'pass_hours' => '721']);
eq($c, ['difficulty' => 4, 'count_min' => 4, 'count_max' => 4, 'ttl' => 300, 'pass_hours' => 24], 'challenge settings: out of bounds keeps the default; the upper count at least the lower');
eq(array_keys($e), ['challenge_difficulty', 'challenge_ttl', 'challenge_pass_hours', 'challenge_count_max'], 'challenge settings: each problem has its field');
$lua = (string)file_get_contents(__DIR__ . '/../../lua/pow.lua');
foreach (Validate::CHALLENGE as $k => [$min, $max, $def]) {
    [$lk, $f] = $k === 'pass_hours' ? ['challenge_pass', 3600] : ["challenge_$k", 1];
    ok(str_contains($lua, "$lk = { " . ($min * $f) . ', ' . ($max * $f) . ', ' . ($def * $f) . ' }'), "lua/pow.lua clamps $lk like PHP");
}
eq([Validate::challengeSeconds(3 * 65536), Validate::challengeSeconds(3 * 16 ** 5), Validate::challengeSeconds(3 * 16 ** 6)], ['0.1 s', '1 s', '20 s'],
    'challenge settings: the expected time on a laptop');

// ---- renderer: the locations wherever a served proxy route can challenge
$cdoc = $chFix;
foreach ($cdoc['sites'] as &$s) {
    if (in_array($s['hosts'][0], ['app.example.ch', 'printer.example.ch'], true)) { $s['access']['conditions'] = ['challenge']; $s['access']['signin']['mode'] = 'none'; }
}
unset($s);
$rr = (new Renderer(['id' => 7, 'document' => $cdoc], $chFacts))->render();
eq($rr['errors'], [], 'challenge: renders');
$servers = function (string $conf): array {
    $out = [];
    foreach (preg_split('/^server \{$/m', $conf) as $blk) if (preg_match('/listen (\d+)( ssl)?;/', $blk, $m)) $out[$m[1]] = $blk;
    return $out;
};
$loc = fn(string $blk) => str_contains($blk, 'location ^~ /.pspm/challenge/ {') && str_contains($blk, 'location = /.pspm/challenge/verify {');
$as = $servers($rr['files']['sites/app.example.ch.conf']);
ok($loc($as['443']) && $loc($as['8443']) && $loc($as['8080']), 'challenge: the locations on 443 and on the extra listeners');
// the challenge lock can answer on any site and listener (docs/security-hardening.md §1.3), so the locations are everywhere
ok($loc($as['80']), 'challenge: the locations also on a port 80 that only redirects (the challenge lock answers there too)');
ok(str_contains($as['80'], 'set $pspm_notraps 1;') && !str_contains($as['443'], 'pspm_notraps'), 'a port 80 that only redirects checks no traps; the TLS server does');
ok(str_contains($as['443'], 'set $pspm_allow challenge;'), 'challenge: in $pspm_allow');
ok($loc($rr['files']['sites/printer.example.ch.conf']), 'challenge: on a plain-HTTP site');
ok($loc($rr['files']['sites/new.example.ch.conf']) && !isset($rr['files']['sites/off.example.ch.conf']), 'challenge: a site without the condition has the locations too (for the lock), a disabled site is not rendered');
ok(!str_contains($rr['files']['sites/printer.example.ch.conf'], 'pspm_notraps'), 'a plain-HTTP site keeps its traps on port 80 (it serves there)');
preg_match('#location = /\.pspm/challenge/verify \{(.*?)\n    \}#s', $as['443'], $vm);
ok(str_contains($vm[1] ?? '', 'set $pspm_signin none;') && str_contains($vm[1] ?? '', 'limit_req zone=pspm_challenge burst=30 nodelay;')
    && str_contains($vm[1] ?? '', 'client_max_body_size 8k;') && str_contains($vm[1] ?? '', 'content_by_lua_file lua/challenge.lua;'), 'challenge: verify is outside the sign-in, rate-limited, small');
ok(str_contains($rr['files']['conf/http-generated.conf'], 'require("pspm").init("/var/lib/pspm/state", "/etc/pspm/challenge.key")'), 'challenge: nginx\'s master reads the key');
$rdoc = $chFix;
foreach ($rdoc['sites'] as &$s) if ($s['hosts'][0] === 'printer.example.ch') $s['routes'][] = $route + ['overrides' => ['access' => ['conditions' => ['challenge']]]];
unset($s);
$rr2 = (new Renderer(['id' => 8, 'document' => $rdoc], $chFacts))->render();
ok($loc($rr2['files']['sites/printer.example.ch.conf']) && str_contains($rr2['files']['sites/printer.example.ch.conf'], 'set $pspm_allow challenge;'), 'challenge on one route only: its location has the condition');
foreach ($rdoc['sites'] as &$s) if ($s['hosts'][0] === 'printer.example.ch') $s['routes'][count($s['routes']) - 1]['action'] = 'status';
unset($s);
$rr3 = (new Renderer(['id' => 9, 'document' => $rdoc], $chFacts))->render();
ok($loc($rr3['files']['sites/printer.example.ch.conf']) && substr_count($rr3['files']['sites/printer.example.ch.conf'], 'location ^~ /.pspm/challenge/ {') === 1,
    'the challenge locations once per server, whatever the routes');

// ---- review: OPENS
$rv = fn(array $o, array $n) => Review::text($o, $n);
$wide = $chFix;
foreach ($wide['sites'] as &$s) if ($s['hosts'][0] === 'printer.example.ch') $s['access']['conditions'] = ['lan', 'cleared', 'challenge'];
unset($s);
ok(str_contains($rv($chFix, $wide), 'OPENS: site printer.example.ch accepts more: lan, cleared, browser challenge (browser challenge: anyone who solves it)'), 'review: a site that adds the challenge');
$fromPublic = $chFix; $toChallenge = $chFix;
foreach ($toChallenge['sites'] as &$s) if ($s['hosts'][0] === 'new.example.ch') $s['access']['conditions'] = ['challenge'];
unset($s);
ok(!str_contains($rv($fromPublic, $toChallenge), 'anyone who solves it'), 'review: public → challenge says nothing about anyone who solves it');
$rt = $chFix;
foreach ($rt['sites'] as &$s) if ($s['hosts'][0] === 'printer.example.ch') $s['routes'][] = $route + ['overrides' => ['access' => ['conditions' => ['challenge']]]];
unset($s);
ok(str_contains($rv($chFix, $rt), 'OPENS: site printer.example.ch: route /apply/ is open to anyone who solves the browser challenge'), 'review: a new route with the challenge');
ok(!str_contains($rv($wide, (function () use ($wide, $route) { foreach ($wide['sites'] as &$s) if ($s['hosts'][0] === 'printer.example.ch') $s['routes'][] = $route + ['overrides' => ['access' => ['conditions' => ['challenge']]]]; return $wide; })()), 'route /apply/'),
    'review: the challenge on a route of a site that has it already opens nothing more');
$ns = $chFix; $ns['sites'][] = array_replace($chSite('printer.example.ch'), ['id' => '99999999-9999-4999-8999-999999999999', 'hosts' => ['form.example.ch'],
    'access' => ['conditions' => ['challenge'], 'denied' => '403', 'denied_url' => '', 'signin' => ['mode' => 'none']]]);
ok(str_contains($rv($chFix, $ns), 'OPENS: new site form.example.ch, reachable by: browser challenge'), 'review: a new site with the challenge, in words');

// ---- MCP: the write tools take the condition, and say what it does
$sch = McpFields::schema('site');
ok(in_array('challenge', $sch['properties']['access']['properties']['conditions']['items']['enum'], true)
    && str_contains($sch['properties']['access']['properties']['conditions']['description'], 'challenge (the browser solved the browser challenge'), 'MCP: site conditions take challenge, described');
$rsch = McpFields::schema('route');
ok(in_array('challenge', $rsch['properties']['overrides']['properties']['access']['properties']['conditions']['items']['enum'], true), 'MCP: route conditions take challenge');

// ---- the shared vectors (PHP's side; Lua: tests/nginx-check.sh, the worker: tests/challenge-vectors.js)
$vec = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/challenge.json'));
foreach ($vec['sha256'] as [$in, $want]) eq(hash('sha256', $in), $want, 'vector: sha256 of ' . strlen($in) . ' characters');
foreach ($vec['solve'] as $v) {
    for ($nn = 0; !str_starts_with(hash('sha256', "{$v['salt']}:{$v['index']}:$nn"), str_repeat('0', $v['difficulty'])); $nn++);
    eq($nn, $v['nonce'], "vector: the first nonce of {$v['salt']}:{$v['index']}, difficulty {$v['difficulty']}");
}
foreach ($vec['hmac'] as $v) eq(hash_hmac('sha256', $v['data'], isset($v['key_base64']) ? base64_decode($v['key_base64']) : $v['key']), $v['hex'], 'vector: HMAC-SHA256');
