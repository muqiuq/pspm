<?php
// Security checks against the smoke-test database (run by tests/smoke.sh).
declare(strict_types=1);
$log = '/tmp/pspm-security.log';
putenv("PSPM_SECLOG=$log");
require '/src/app/lib/bootstrap.php';
putenv('PSPM_ACTOR=security-check');
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }
$now = time();
$lines = [];
$l = fn(array $x) => json_enc($x + ['t' => gmdate('c', $now), 'host' => 'app.example.ch', 'site' => '', 'port' => '443', 'm' => 'GET', 'st' => '404', 'ust' => '', 'ua' => 'curl/8', 'bs' => '200', 'out' => 'denied']);
// a scanner: trap hit (nginx already blocked it) and exploit paths
$lines[] = $l(['ip' => '198.51.200.10', 'uri' => '/.env', 'nuri' => '/.env', 'out' => 'trap:1']);
for ($i = 0; $i < 30; $i++) $lines[] = $l(['ip' => '198.51.200.11', 'uri' => "/wp-login.php?x=$i", 'nuri' => '/wp-login.php']);
// unknown host names
$lines[] = $l(['ip' => '198.51.200.12', 'host' => 'nope.test', 'uri' => '/', 'nuri' => '/', 'out' => 'unknown-block', 'st' => '444']);
// a shadow trap hit that the gate let through: the trap part feeds the traps, the decision after the comma decides
for ($i = 0; $i < 2; $i++) $lines[] = $l(['ip' => '198.51.200.14', 'uri' => '/old.bak', 'nuri' => '/old.bak', 'out' => 'trap-shadow:3,public', 'st' => '200']);
// a certificate holder used from 4 networks: shared credential (authorised: never blocked); authorised on the site it happened on
$siteA = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'; $siteB = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
foreach (['100.1.0.5', '100.2.0.5', '100.3.0.5', '100.4.0.5'] as $ip) for ($i = 0; $i < 3; $i++) $lines[] = $l(['ip' => $ip, 'uri' => '/', 'nuri' => '/', 'st' => '200', 'out' => 'cert', 'fp' => str_repeat('ab', 20), 'site' => $siteA]);
$lines[] = $l(['ip' => '100.1.0.5', 'uri' => '/', 'nuri' => '/', 'st' => '200', 'out' => 'cert', 'fp' => str_repeat('ab', 20), 'site' => $siteB]);
// brute force at a backend login
for ($i = 0; $i < 40; $i++) $lines[] = $l(['ip' => '198.51.200.13', 'm' => 'POST', 'uri' => '/login', 'nuri' => '/login', 'st' => '401', 'ust' => '401', 'out' => 'public']);
// a private address must never be blocked
$lines[] = $l(['ip' => '192.168.5.5', 'uri' => '/.env', 'nuri' => '/.env', 'out' => 'trap:1']);
// a browser following another page (docs/security-hardening.md §1.5): honeypot hits that nginx answered with a lock,
// and exploit paths and 404s, all cross-site; none of it is evidence, and none of it is an attack path
$xs = ['sfm' => 'no-cors', 'sfs' => 'cross-site', 'ua' => 'Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0'];
for ($i = 0; $i < 5; $i++) $lines[] = $l(['ip' => '198.51.200.40', 'uri' => '/.env', 'nuri' => '/.env', 'st' => '444', 'out' => 'trap-lock:1'] + $xs);
for ($i = 0; $i < 10; $i++) $lines[] = $l(['ip' => '198.51.200.40', 'uri' => '/wp-login.php', 'nuri' => '/wp-login.php', 'out' => 'public'] + $xs);
for ($i = 0; $i < 60; $i++) $lines[] = $l(['ip' => '198.51.200.40', 'uri' => "/img/$i.png", 'nuri' => "/img/$i.png", 'out' => 'public'] + $xs);
// the same requests made by a script (no Sec-Fetch headers) are evidence as before
for ($i = 0; $i < 10; $i++) $lines[] = $l(['ip' => '198.51.200.41', 'uri' => '/wp-login.php', 'nuri' => '/wp-login.php', 'out' => 'public']);
// the browser challenge (docs/browser-challenge.md §4.8): 40 first visits get its page (403) on a landing page,
// a scanner gets it on an exploit path, one address tampers with the form, the visitors pass
$ch = ['host' => 'shop.challenge.test', 'site' => 'cccccccc-cccc-4ccc-8ccc-cccccccccccc', 'st' => '403', 'out' => 'challenge-needed'];
for ($i = 1; $i <= 40; $i++) {
    $lines[] = $l(['ip' => "100.9.0.$i", 'uri' => '/', 'nuri' => '/'] + $ch);
    $lines[] = $l(['ip' => "100.9.0.$i", 'm' => 'POST', 'uri' => '/.pspm/challenge/verify', 'nuri' => '/.pspm/challenge/verify', 'st' => '303', 'out' => 'challenge-passed'] + $ch);
    $lines[] = $l(['ip' => "100.9.0.$i", 'uri' => '/', 'nuri' => '/', 'st' => '200', 'out' => 'challenge'] + $ch);
}
$lines[] = $l(['ip' => '100.9.1.1', 'uri' => '/landing', 'nuri' => '/landing', 'out' => 'challenge-expired', 'st' => '303'] + $ch);
$lines[] = $l(['ip' => '198.51.200.31', 'uri' => '/wp-login.php', 'nuri' => '/wp-login.php'] + $ch);
for ($i = 0; $i < 3; $i++) $lines[] = $l(['ip' => '198.51.200.30', 'm' => 'POST', 'uri' => '/.pspm/challenge/verify', 'nuri' => '/.pspm/challenge/verify', 'out' => 'challenge-invalid'] + $ch);
file_put_contents($log, implode("\n", $lines) . "\n");
DB::q("INSERT INTO traps (id, host, kind, path, state, created_by) VALUES (1, '*', 'exact', '/.env', 'active', 'test'), (3, '*', 'exact', '/old.bak', 'shadow', 'test') ON CONFLICT DO NOTHING");
DB::val("SELECT setval('traps_id_seq', greatest((SELECT max(id) FROM traps), 1))");   // the fixed id above must not collide with new traps
$r = SecScan::run(true);
check($r['lines'] === count($lines), 'every log line was read (' . $r['lines'] . ')');
check(Blocks::isBlocked('198.51.200.10/32'), 'trap hit is a lasting block');
check(DB::val("SELECT source FROM blocks WHERE ip = '198.51.200.12/32'") === 'unknown-host', 'unknown-host block recorded');
check(!Blocks::isBlocked('192.168.5.5/32'), 'a private address is never blocked');
check((int)DB::val('SELECT hits FROM traps WHERE id = 1') >= 1, 'trap hits counted');
$sh = json_dec((string)DB::val("SELECT data FROM ip_activity WHERE ip = '198.51.200.14/32' ORDER BY hour DESC LIMIT 1"));
check((int)DB::val('SELECT hits FROM traps WHERE id = 3') === 2 && (int)DB::val("SELECT hits FROM trap_shadow_hits WHERE trap_id = 3 AND ip = '198.51.200.14/32'") === 2
    && (int)($sh['denied'] ?? 0) === 0 && (int)($sh['out']['public'] ?? 0) === 2 && (int)($sh['out']['trap-shadow'] ?? 0) === 2,
    'a shadow hit let through: counted for the trap and for the veto, no denial, both outcomes kept');
check(DB::val("SELECT kind FROM trusted_ips WHERE ip = '100.1.0.5/32'") === 'authorised', 'certificate holder is authorised in the trust registry');
// trust per site (docs/security-hardening.md §5)
check(DB::val("SELECT scopes::text FROM trusted_ips WHERE ip = '100.1.0.5/32'") === "{{$siteA},{$siteB}}" && DB::val("SELECT scopes::text FROM trusted_ips WHERE ip = '100.2.0.5/32'") === "{{$siteA}}",
    'the authorisation applies to the sites it happened on, and a second site is added');
check(Blocks::trustLevel('100.2.0.5') === 'scoped' && Blocks::guard('100.2.0.5', 'block', 0.99) === null, 'an address authorised on some sites is judged like any other');
$aiSet = AI::settings(); $aiSet['mode'] = 'enforce'; Settings::set('ai', $aiSet);   // the smoke client may have left the scan in dry-run
$autoRes = Blocks::auto('100.2.0.5', 'ai', 'test: scoped');
check($autoRes === 'blocked' && (int)DB::val("SELECT firewall::int FROM blocks WHERE ip = '100.2.0.5/32'") === 0, "but blocked in nginx only, never at the firewall ($autoRes)");
Blocks::remove('100.2.0.5/32', 'test', false);
[$tsl] = State::build('trusted');
check(str_contains(implode('', $tsl), "100.1.0.5/32\t") && (bool)preg_match("#100\\.1\\.0\\.5/32\t\\d+\tauthorised:$siteA\\|$siteB\n#", implode('', $tsl)) && (bool)preg_match("#100\\.2\\.0\\.5/32\t\\d+\tauthorised:$siteA\n#", implode('', $tsl)),
    'the trusted snapshot names the sites of each authorisation');
DB::q("INSERT INTO trusted_ips (ip, kind, source, note) VALUES ('100.5.0.5/32', 'trusted', 'admin', 'test')");
check(Blocks::trustLevel('100.5.0.5') === 'trusted' && str_contains(implode('', State::build('trusted')[0]), "100.5.0.5/32\t0\ttrusted\n"), 'an admin-trusted address is trusted everywhere, every port');
DB::q("UPDATE trusted_ips SET scopes = '{*}' WHERE ip = '100.3.0.5/32'");
check(Blocks::trustLevel('100.3.0.5') === 'authorised' && Blocks::guard('100.3.0.5', 'block', 0.99) === 'trusted or authorised', 'an entry from before the scopes (*) stays authorised everywhere');
DB::q("DELETE FROM trusted_ips WHERE ip = '100.5.0.5/32'");
$xa = json_dec((string)DB::val("SELECT data FROM ip_activity WHERE ip = '198.51.200.40/32' ORDER BY hour DESC LIMIT 1"));
check((int)$xa['req'] === 75 && (int)$xa['xs_req'] === 75 && (int)$xa['xs_trap'] === 5 && (int)$xa['xs_exploits'] === 15 && (int)$xa['xs_404'] === 70,
    'cross-site requests are counted apart (75 requests: 5 trap locks, 15 exploit paths including the trap path, 70 not found); got '
    . json_encode(array_intersect_key($xa, array_flip(['req', 'xs_req', 'xs_trap', 'xs_exploits', 'xs_404', 'xs_denied', 'exploits', 's404', 'denied']))));
check((int)$xa['exploits'] === 0 && (int)$xa['s404'] === 0 && (int)$xa['denied'] === 0 && $xa['tags'] === [] && $xa['paths'] === [],
    'and never as evidence: no exploits, no 404s, no denials, no tags, no paths');
check(!Blocks::isBlocked('198.51.200.40/32') && Blocks::evidence(['probes' => 0, 'exploits' => (int)$xa['exploits'], 'denied' => (int)$xa['denied'], 'not_found' => (int)$xa['s404']]) < 1,
    'a browser that only followed another page is never a candidate, let alone blocked');
check(!DB::val("SELECT 1 FROM attack_paths WHERE path = '/img/1.png' OR (path = '/wp-login.php' AND jsonb_exists(data->'ips', '198.51.200.40/32'))"), 'its requests are no attack paths (trap mining never sees them)');
$sa = json_dec((string)DB::val("SELECT data FROM ip_activity WHERE ip = '198.51.200.41/32' ORDER BY hour DESC LIMIT 1"));
check((int)$sa['exploits'] === 10 && (int)$sa['xs_req'] === 0 && isset($sa['tags']['wordpress']), 'the same requests from a script are evidence as before');
check((int)DB::val("SELECT sum((data->>'xs_req')::int) FROM behaviour_hours WHERE actor = '198.51.200.40/32'") === 75
    && (int)DB::val("SELECT coalesce(sum((data->>'s404')::int), 0) FROM behaviour_hours WHERE actor = '198.51.200.40/32'") === 0, 'behaviour features count them apart too');
check((int)DB::val("SELECT count(*) FROM ip_activity") >= 5, 'activity aggregated');
$ap = fn(string $path) => DB::val("SELECT (data->>'refused')::int FROM attack_paths WHERE host = 'shop.challenge.test' AND path = ?", [$path]);
check($ap('/') === null && $ap('/landing') === null, 'browser challenge: its page on a landing page is no attack path (trap mining never sees the site\'s pages)');
check((int)$ap('/wp-login.php') === 1, 'browser challenge: its page on an exploit path still counts as refused');
check((int)DB::val("SELECT sum((data->>'denied')::int) FROM ip_activity WHERE ip = '198.51.200.30/32'") === 3, 'browser challenge: a tampered solution counts as denied');
check((int)DB::val("SELECT coalesce(sum((data->>'denied')::int), 0) FROM ip_activity WHERE ip = '100.9.0.1/32'") === 0, 'browser challenge: a visitor who solves it is never denied');
check(!DB::val("SELECT 1 FROM trusted_ips WHERE ip <<= '100.9.0.0/16'"), 'browser challenge: passing it puts nothing into the trust registry');
$f = DB::one("SELECT * FROM risk_findings WHERE pattern = 'brute_force'");
check($f && $f['actor'] === '198.51.200.13/32' && $f['deadline'] !== null && !$f['authorised'], 'brute force finding with a reaction deadline');
$g = DB::one("SELECT * FROM risk_findings WHERE pattern = 'shared_credential'");
check($g && $g['authorised'] && $g['deadline'] === null, 'shared certificate: an authorised finding without a deadline');
$r2 = SecScan::run(true);
check($r2['lines'] === 0, 'the cursor does not read lines twice');
check((int)DB::val("SELECT count(*) FROM risk_findings WHERE pattern = 'brute_force'") === 1, 'no duplicate finding');
// schedule: the search for findings every 12 hours by default, deadlines every round
check(Behaviour::intervalHours() === 12, 'behaviour: search for findings every 12 hours by default');
$n = 0; $b = Behaviour::analyse($n, false);
check(isset($b['next_search']) && abs(strtotime($b['next_search']) - (time() + 12 * 3600)) < 120, 'behaviour: right after a search the next one is 12 hours away');
// no reaction: the deadline passes and the address is blocked (but never an authorised one) — also between searches
DB::q("UPDATE risk_findings SET deadline = now() - interval '1 minute' WHERE id = ?", [$f['id']]);
$n = 0; $b = Behaviour::analyse($n, false);
check(isset($b['next_search']), 'behaviour: no search in this round');
check(Blocks::isBlocked('198.51.200.13/32'), 'no reaction within the reaction time: blocked (deadlines are checked every round)');
check(DB::val('SELECT status FROM risk_findings WHERE id = ?', [$f['id']]) === 'blocked', 'the finding says blocked');
check(!Blocks::isBlocked('100.1.0.5/32'), 'the authorised actor is not blocked');
check((int)DB::val("SELECT firewall::int FROM blocks WHERE ip = '198.51.200.13/32'") === 0, 'a brute-force finding nobody assessed blocks in nginx only (docs/security-hardening.md §6)');
// a volume pattern nobody assessed: blocked in nginx only when the deadline passes (docs/security-hardening.md §6)
DB::q("INSERT INTO risk_findings (actor_type, actor, pattern, class, risk, confidence, authorised, status, deadline) VALUES ('ip', '198.51.200.70/32', 'enumeration', 'risky', 50, NULL, false, 'open', now() - interval '1 minute')");
$n = 0; Behaviour::analyse($n, false);
check(Blocks::isBlocked('198.51.200.70/32') && (int)DB::val("SELECT firewall::int FROM blocks WHERE ip = '198.51.200.70/32'") === 0
    && str_contains((string)DB::val("SELECT note FROM risk_findings WHERE actor = '198.51.200.70/32'"), 'nginx only'), 'an enumeration finding without an assessment: blocked in nginx only, the finding says so');
SecScan::setState('behaviour_search', ['at' => gmdate('c', time() - 13 * 3600)]);
$n = 0; $b = Behaviour::analyse($n, false);
check(!isset($b['next_search']), 'behaviour: 13 hours after the last search, the round searches again');
Settings::set('behaviour', ['interval_hours' => 3]);
check(Behaviour::nextSearch() - (int)Behaviour::lastSearch() === 3 * 3600, 'behaviour: the interval follows the setting');
Settings::set('behaviour', ['interval_hours' => Behaviour::DEFAULT_INTERVAL_HOURS]);
// an admin removal is respected for 30 days
Blocks::remove('198.51.200.13/32', 'test', false);
check(Blocks::guard('198.51.200.13', 'block', 1.0) !== null, 'after an admin removed a block, the guard refuses for 30 days');
// breakers per source (docs/security-hardening.md §3.1): the decisions, the honeypots, the unknown-host rule, each with its own pause
check(!Blocks::decisionsPaused() && Blocks::paused('trap') === null, 'breakers: nothing paused');
Blocks::trip('decisions', ['run' => 51, 'day' => 0]);
check(Blocks::decisionsPaused() && Blocks::auto('198.51.200.50', 'ai', 'x') === 'would block (dry-run)' && (Settings::get('scan')['breaker_tripped'] ?? false) === true,
    'breakers: a tripped decisions breaker pauses AI and behaviour blocks, and the legacy flag follows');
$bk = Settings::get('scan'); $bk['breakers']['decisions']['until'] = gmdate('c', time() - 1); Settings::set('scan', $bk);
check(!Blocks::decisionsPaused(), 'breakers: the pause ends by itself');
Blocks::trip('decisions', ['run' => 51, 'day' => 0]);
check(strtotime(Blocks::paused('decisions')['until']) - time() > 23 * 3600, 'breakers: a second trip within a day pauses 24 hours');
Blocks::resetBreakers();
check(!Blocks::decisionsPaused() && Blocks::breakers() === [], 'breakers: reset clears them');
Settings::set('scan', array_replace(Settings::get('scan', []), ['breaker_tripped' => true, 'breaker_at' => gmdate('c')]));
check(Blocks::decisionsPaused() && Blocks::paused('decisions')['until'] === null, 'breakers: a legacy breaker_tripped counts as the decisions paused until a reset');
Blocks::resetBreakers();
// the trap breaker counts networks once: 200 addresses of one /48 are one network, 200 /24s are 200
DB::q("INSERT INTO block_history (ip, source, reason, duration_secs, created_by) SELECT ('2001:db8:9:' || to_hex(g) || '::/64')::cidr, 'trap', 'breaker-test', 86400, 'system' FROM generate_series(1, 200) g");
Blocks::checkBreakers();
check(Blocks::paused('trap') === null, 'breakers: 200 trap blocks within one /48 are one network, no trip');
DB::q("INSERT INTO block_history (ip, source, reason, duration_secs, created_by) SELECT ('203.0.' || g || '.1/32')::cidr, 'trap', 'breaker-test', 86400, 'system' FROM generate_series(1, 200) g");
Blocks::checkBreakers();
check(Blocks::paused('trap') !== null && !Blocks::decisionsPaused() && Blocks::paused('unknown-host') === null, 'breakers: 200 networks blocked by traps within an hour pause trap blocking, and only that');
[$ml2] = State::build('meta');
check((bool)preg_match('/traps_pause_until\t0\t[1-9]\d+/', implode('', $ml2)) && str_contains(implode('', $ml2), "unknown_pause_until\t0\t0"), 'meta snapshot: nginx learns the pause, and only for the traps');
Blocks::resetBreakers();
DB::q("DELETE FROM block_history WHERE reason = 'breaker-test'");
// escalation (docs/security-hardening.md §11.2) and the firewall phase (§11.1)
Blocks::add('198.51.200.20', 'ai', 'x', null, true, 'system'); $d1 = (int)DB::val("SELECT duration_secs FROM block_history WHERE ip = '198.51.200.20/32' ORDER BY id DESC LIMIT 1");
$fw1 = (int)DB::val("SELECT extract(epoch FROM firewall_until - created_at) FROM blocks WHERE ip = '198.51.200.20/32'");
Blocks::add('198.51.200.20', 'ai', 'x', null, true, 'system'); $d2 = (int)DB::val("SELECT duration_secs FROM block_history WHERE ip = '198.51.200.20/32' ORDER BY id DESC LIMIT 1");
Blocks::add('198.51.200.20', 'ai', 'x', null, true, 'system'); $d3 = (int)DB::val("SELECT duration_secs FROM block_history WHERE ip = '198.51.200.20/32' ORDER BY id DESC LIMIT 1");
check($d1 === 86400 && $d2 === 7 * 86400 && $d3 === 90 * 86400, 'blocks escalate 1 day → 7 days → 90 days');
check(abs($fw1 - 43200) <= 2, "the firewall phase is half the block (got $fw1 s of 86400)");
[$bl] = State::build('blocked');
$blt = implode('', $bl);
check((bool)preg_match("#198\\.51\\.200\\.20/32\t(\\d+)\tfw\n#", $blt, $fwm) && (bool)preg_match("#198\\.51\\.200\\.20/32\t(\\d+)\tnginx\n#", $blt, $ngm) && (int)$ngm[1] > (int)$fwm[1],
    'the blocked snapshot has two lines for it: fw with the firewall phase, nginx with the whole block');
Blocks::add('198.51.200.21', 'manual', 'whole', 86400, true, 'admin', 1.0);
check(DB::val("SELECT firewall_until FROM blocks WHERE ip = '198.51.200.21/32'") === null && substr_count(implode('', State::build('blocked')[0]), "198.51.200.21/32\t") === 1,
    'a block with the firewall for the whole time: one line, as before');
Blocks::add('198.51.200.21', 'ai', 'again', null, true, 'system');
check(DB::val("SELECT firewall_until FROM blocks WHERE ip = '198.51.200.21/32'") === null, 'an automatic block on top of it keeps the firewall for the whole time');
// persistence: a blocked address that keeps sending exploit requests in the nginx phase is re-armed and stepped up; plain volume is not
Blocks::add('198.51.200.22', 'ai', 'x', null, true, 'system');
Blocks::add('198.51.200.23', 'ai', 'x', null, true, 'system');
DB::q("UPDATE blocks SET firewall_until = now() - interval '1 hour' WHERE ip IN ('198.51.200.22/32', '198.51.200.23/32')");
$more = '';
for ($i = 0; $i < 3; $i++) $more .= $l(['ip' => '198.51.200.22', 'uri' => '/wp-login.php', 'nuri' => '/wp-login.php', 'st' => '444', 'out' => 'blocked']) . "\n";
for ($i = 0; $i < 30; $i++) $more .= $l(['ip' => '198.51.200.23', 'uri' => "/page/$i", 'nuri' => "/page/$i", 'st' => '444', 'out' => 'blocked']) . "\n";
file_put_contents($log, $more, FILE_APPEND);
SecScan::run(true);
$b22 = DB::one("SELECT * FROM blocks WHERE ip = '198.51.200.22/32'"); $b23 = DB::one("SELECT * FROM blocks WHERE ip = '198.51.200.23/32'");
check((int)$b23['nginx_hits'] === 30 && (int)$b23['nginx_attack_hits'] === 0 && strtotime($b23['firewall_until']) < time(), 'plain volume in the nginx phase is counted and changes nothing');
check(strtotime($b22['firewall_until']) >= strtotime($b22['expires_at']) - 2 && strtotime($b22['expires_at']) - time() > 6 * 86400
    && DB::val("SELECT source FROM block_history WHERE ip = '198.51.200.22/32' ORDER BY id DESC LIMIT 1") === 'persist',
    'exploit requests in the nginx phase: the firewall is back for the rest, the block stepped up to 7 days, a persist row in the history');
// address statistics (docs/security-hardening.md §11.3)
$fig = Addresses::figures(30);
check($fig['blocked_now']['total'] >= 4 && $fig['blocked_now']['nginx_phase'] >= 1 && $fig['blocked_now']['persistent'] >= 1 && $fig['rearmed'] === 1 && $fig['repeat_offenders'] >= 1
    && ($fig['precision']['sources']['ai']['blocks'] ?? 0) >= 3 && count($fig['per_day']) === 30 && array_sum(array_map('array_sum', $fig['per_day'])) >= 6,
    'figures: blocks by phase, persistent and re-armed, repeat offenders, blocks per day, precision per source');
check(($fig['networks'][0]['net'] ?? '') === '198.51.200.0/24' && $fig['networks'][0]['addresses'] >= 4 && array_key_exists('rate', $fig['reoffence'][1]) && $fig['reoffence'][1]['rate'] === null && $fig['trust']['scoped'] >= 1,
    'figures: the network with most blocked addresses, the re-offence table, trust counts');
$rec = Addresses::record(Addresses::normalise('198.51.200.22') ?? '');
check($rec['cidr'] === '198.51.200.22/32' && !$rec['is_network'] && count($rec['blocks']) === 1 && $rec['rearms'] === 1 && $rec['history'][0]['source'] === 'persist' && $rec['history'][0]['step'] === 2
    && $rec['history'][1]['step'] === 1 && $rec['activity']['totals']['req'] === 3 && ($rec['activity']['tags']['wordpress'] ?? 0) === 3 && ($rec['activity']['outcomes']['blocked'] ?? 0) === 3
    && isset($rec['activity']['paths']['/wp-login.php']) && $rec['last_seen'] !== null && $rec['first_seen'] !== null,
    'record: the block, the history with steps and the re-arm, the activity with tags, outcomes and paths');
$net = Addresses::record('198.51.200.0/24');
check($net['is_network'] && count($net['blocks']) >= 4 && $net['activity']['addresses'] >= 2 && count($net['history']) >= 6, 'record of a network: the blocks, history and activity of every address in it');
$lists = Addresses::lists('hits');
check(($lists['blocked'][0]['ip'] ?? '') === '198.51.200.23/32' && count($lists['persistent']) >= 1 && count(array_filter($lists['repeat'], fn($x) => $x['ip'] === '198.51.200.20/32' && (int)$x['n'] === 3)) === 1,
    'lists: blocked by requests seen while blocked, persistent addresses, repeat offenders');
check(Addresses::normalise('2001:db8:1:2::9') === '2001:db8:1:2::/64' && Addresses::normalise('203.0.113.9') === '203.0.113.9/32' && Addresses::normalise('203.0.113.9/24') === '203.0.113.0/24'
    && Addresses::normalise('nope') === null && Addresses::normalise('') === null, 'a lookup takes an address (as its client key) or a network');
check(Addresses::record('10.1.2.3/32')['never_blocked'] === true, 'a private address: never blocked, says so');
// snapshots for Lua
[$tl] = State::build('traps');
check(str_contains(implode('', $tl), "exact|*|/.env\t0\tactive:1"), 'traps snapshot for Lua');
[$ml] = State::build('meta');
check(str_contains(implode('', $ml), "unknown_threshold\t0\t5"), 'meta snapshot carries the unknown-host threshold');
Settings::set('challenge', Settings::RUNTIME_DEFAULTS['challenge']);   // the smoke client saved others
$mt = implode('', State::build('meta')[0]);
check(str_contains($mt, "challenge_difficulty\t0\t4") && str_contains($mt, "challenge_count_min\t0\t1") && str_contains($mt, "challenge_count_max\t0\t5")
    && str_contains($mt, "challenge_ttl\t0\t300") && str_contains($mt, "challenge_pass\t0\t86400"), 'meta snapshot: the browser challenge\'s defaults (PBC\'s)');
Settings::set('challenge', ['difficulty' => 9, 'count_min' => 3, 'count_max' => 2, 'ttl' => 600, 'pass_hours' => 2]);
$mt = implode('', State::build('meta')[0]);
check(str_contains($mt, "challenge_difficulty\t0\t4") && str_contains($mt, "challenge_count_min\t0\t3") && str_contains($mt, "challenge_count_max\t0\t3")
    && str_contains($mt, "challenge_ttl\t0\t600") && str_contains($mt, "challenge_pass\t0\t7200"), 'meta snapshot: a stored value out of bounds falls back, the rest is in seconds');
Settings::set('challenge', Settings::RUNTIME_DEFAULTS['challenge']);
// blocklists: parsing refuses private, reserved and too wide networks
[$e, $ref] = Blocklists::parse("# comment\n1.2.3.0/24 ; x\n10.0.0.0/8\n0.0.0.0/0\n203.0.113.5\n5.6.7.8\n2a00:1::/32\n2a00::/8\nbad\n", 'plain', '');
check(array_keys($e) === ['1.2.3.0/24', '5.6.7.8/32', '2a00:1::/32'] && $ref === 5, 'blocklist parser keeps 3 entries, refuses 5');
[$e2] = Blocklists::parse("{\"cidr\":\"9.9.9.0/24\"}\n{\"other\":1}\n", 'jsonl', 'cidr');
check(array_keys($e2) === ['9.9.9.0/24'], 'JSON-lines blocklist');
// an active trap hit by an ordinary visitor (docs/security-hardening.md §4.2): the trap is wrong, the visitor is not blocked
DB::q("INSERT INTO traps (id, host, kind, path, state, created_by) VALUES (2, '*', 'exact', '/old-feed.xml', 'active', 'test') ON CONFLICT DO NOTHING");
DB::q("INSERT INTO ip_activity (ip, hour, data) VALUES ('100.8.0.1/32'::cidr, date_trunc('hour', now()) - interval '1 hour', ?::jsonb) ON CONFLICT (ip, hour) DO UPDATE SET data = excluded.data",
    [json_enc(['req' => 30, 's404' => 1, 'denied' => 0, 's5xx' => 0, 'xs_req' => 0, 'tags' => []])]);
file_put_contents($log, $l(['ip' => '100.8.0.1', 'uri' => '/old-feed.xml', 'nuri' => '/old-feed.xml', 'st' => '444', 'out' => 'trap:2']) . "\n"
    . $l(['ip' => '198.51.200.60', 'uri' => '/old-feed.xml', 'nuri' => '/old-feed.xml', 'st' => '444', 'out' => 'trap:2']) . "\n", FILE_APPEND);
SecScan::run(true);
check(!Blocks::isBlocked('100.8.0.1/32') && DB::val('SELECT state FROM traps WHERE id = 2') === 'disabled' && str_contains((string)DB::val('SELECT note FROM traps WHERE id = 2'), '100.8.0.1'),
    'a visitor who was served 29 pages in the previous hour and then hit an active trap: not blocked, the trap is disabled');
check(Blocks::isBlocked('198.51.200.60/32'), 'an address without such a history that hit the same trap in the same minute is blocked');
check((bool)DB::val("SELECT 1 FROM audit_log WHERE action = 'trap.false' AND object = 'trap:2'"), 'the false trap is in the audit log');
// notifications through Mailpit
$mp = trim((string)gethostbyname('pspm-mailpit-test'));
Settings::set('smtp', ['host' => $mp, 'port' => 1025, 'security' => 'none', 'user' => '', 'pass_enc' => '', 'from' => 'pspm@test.test', 'extra' => ['team@test.test']]);
DB::q("UPDATE users SET email = 'admin@test.test', notify = '[]'::jsonb");
Notify::event('findings', 'Test finding', 'Body text');
[$sent, $failed] = Notify::send();
check($sent >= 1 && $failed === 0, "mail sent through the relay ($sent sent)");
$api = json_decode((string)@file_get_contents("http://$mp:8025/api/v1/messages"), true);
check(($api['total'] ?? 0) >= 1 && str_contains(json_encode($api), '[PSPM]'), 'Mailpit received a [PSPM] mail');
check(!preg_match('#https?://[^ ]*(token|access)#', json_encode($api)), 'no action links or tokens in the mail');
echo "security checks passed\n";
