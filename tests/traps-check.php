<?php
// Honeypots: only the 300 best are active (docs/security-ai-improvements.md §1). Run by
// tests/smoke.sh against the throwaway smoke database; it replaces the traps it finds.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';
putenv('PSPM_ACTOR=traps-check');
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }
$val = fn(string $sql, array $a = []) => DB::val($sql, $a);

// the score
$now = time();
check(Traps::score('fast', '*', 10, $now) === 18.0, 'score: 10 attackers × 1.5 (fast) × 1.2 (all hosts) × 1.0 (seen this week) = 18');
check(Traps::score('standard', 'app.example.ch', 10, $now - 10 * 86400) === 5.0, 'score: seen 10 days ago counts half');
check(Traps::score('standard', 'app.example.ch', 10, 0) === 2.0, 'score: never seen counts 0.2');

// 310 eligible traps with scores 1…310, and 2 pinned ones with a low score
DB::q('DELETE FROM traps');
for ($i = 1; $i <= 310; $i++) {
    DB::q("INSERT INTO traps (host, kind, path, state, score, eligible_at, shadow_since, created_by) VALUES ('*', 'exact', ?, 'shadow', ?, now(), now(), 'test')", ["/t$i", $i]);
}
DB::q("INSERT INTO traps (host, kind, path, state, score, pinned, eligible_at, created_by) VALUES ('*', 'exact', '/pin-1', 'shadow', 0.5, true, now(), 'test'), ('*', 'exact', '/pin-2', 'shadow', 0.5, true, now(), 'test')");
$r = Traps::rank(false);
check((int)$val("SELECT count(*) FROM traps WHERE state = 'active'") === 300, 'exactly 300 traps are active');
check((int)$val("SELECT count(*) FROM traps WHERE pinned AND state = 'active'") === 2, 'pinned traps are always active, even with a low score');
check((float)$val("SELECT min(score) FROM traps WHERE state = 'active' AND NOT pinned") === 13.0, 'the 298 best by score fill the other places');
check($val("SELECT rank FROM traps WHERE path = '/t310'") == 3 && $val("SELECT rank FROM traps WHERE path = '/t1'") == 312, 'ranks: pinned first, then by score');

// the 20 % margin, and swaps only in the daily ranking
DB::q("UPDATE traps SET score = 15 WHERE path = '/t12'");   // worst active is 13; 15 < 13 × 1.2
Traps::rank(true);
check($val("SELECT state FROM traps WHERE path = '/t12'") === 'shadow', 'a waiting trap only a little better does not take a place (20 % margin)');
DB::q("UPDATE traps SET score = 1000 WHERE path = '/t11'");
Traps::rank(false);
check($val("SELECT state FROM traps WHERE path = '/t11'") === 'shadow', 'between daily rankings, nothing is swapped (only free places are filled)');
Traps::rank(true);
check($val("SELECT state FROM traps WHERE path = '/t11'") === 'active' && $val("SELECT state FROM traps WHERE path = '/t13'") === 'shadow'
    && (int)$val("SELECT count(*) FROM traps WHERE state = 'active'") === 300, 'the daily ranking swaps a much better trap in for the worst active one');

// an admin cannot go beyond 300; moving a trap to shadow makes it earn its place again
try { Traps::setState((int)$val("SELECT id FROM traps WHERE path = '/t13'"), 'active'); check(false, 'over 300'); }
catch (InvalidArgumentException $e) { check(str_contains($e->getMessage(), '300 traps are active'), 'activating by hand is refused at 300'); }
Traps::setState((int)$val("SELECT id FROM traps WHERE path = '/t310'"), 'shadow');
check($val("SELECT state FROM traps WHERE path = '/t310'") === 'shadow' && $val("SELECT eligible_at FROM traps WHERE path = '/t310'") === null
    && (int)$val("SELECT count(*) FROM traps WHERE state = 'active'") === 300, 'moved to shadow by hand: it earns its place again; the best waiting one takes the free place');

// the scan round: a trap that passed its shadow period becomes eligible and waits for a place
DB::q("INSERT INTO traps (host, kind, path, state, shadow_since, created_by) VALUES ('*', 'exact', '/late', 'shadow', now() - interval '13 hours', 'test')");
Traps::maintain(false);
check($val("SELECT eligible_at FROM traps WHERE path = '/late'") !== null && $val("SELECT state FROM traps WHERE path = '/late'") === 'shadow'
    && $val("SELECT rank FROM traps WHERE path = '/late'") !== null, 'after its shadow period a trap is eligible and ranked; with no free place it waits');

// the breaker (docs/security-hardening.md §3.1) no longer shadows the traps: 200 networks blocked within an hour pause
// trap blocking in nginx for a while (Blocks::checkBreakers); the traps stay active and ranked, pinned ones keep blocking
DB::q("INSERT INTO block_history (ip, source, reason, duration_secs, created_by) SELECT ('203.0.' || g || '.7/32')::cidr, 'trap', 'test', 86400, 'system' FROM generate_series(1, 200) g");
Blocks::checkBreakers();
Traps::maintain(false);
check(Blocks::paused('trap') !== null && (int)$val("SELECT count(*) FROM traps WHERE state = 'active'") === 300, 'breaker: trap blocking is paused, every active trap stays active');
[, $tm2] = State::build('traps');
check(count(array_filter(explode(',', (string)($tm2['pinned'] ?? '')))) === 2, 'the traps snapshot names the two pinned traps (they keep blocking)');
Blocks::resetBreakers();
DB::q("DELETE FROM block_history WHERE source = 'trap' AND reason = 'test'");

// paths browsers and crawlers request on their own are never traps (docs/security-hardening.md §4.1)
foreach (['/apple-touch-icon-precomposed.png', '/.well-known/security.txt', '/ads.txt', '/favicon-32x32.png', '/sitemap-pages.xml', '/manifest.json'] as $p) {
    check(Traps::validPath('exact', $p) === null, "never a trap: $p");
}
check(Traps::validPath('prefix', '/.we') === null && Traps::validPath('prefix', '/sitem') === null && Traps::validPath('prefix', '/apple-') === null, 'a prefix that covers one of them is refused too');
check(Traps::validPath('exact', '/.env') === '/.env' && Traps::validPath('prefix', '/wp-content/plugins/') === '/wp-content/plugins/', 'exploit paths are fine');
// the sweep: traps on such paths are rejected once after the update
DB::q("DELETE FROM scan_state WHERE key = 'trap_sweep_v1'");
DB::q("INSERT INTO traps (host, kind, path, state, created_by) VALUES ('*', 'exact', '/ads.txt', 'active', 'old'), ('*', 'exact', '/.env', 'active', 'old')");
Traps::maintain(false);
check($val("SELECT state FROM traps WHERE path = '/ads.txt'") === 'rejected' && $val("SELECT state FROM traps WHERE path = '/.env'") === 'active'
    && SecScan::state('trap_sweep_v1')['rejected'] === 1, 'the sweep rejects the crawler path and leaves the exploit path');
// the ordinary-visitor veto (§4.2): a shadow trap requested by somebody who looks like a visitor goes back to proposed; three vetoes reject it
DB::q("INSERT INTO traps (host, kind, path, state, shadow_since, votes, created_by) VALUES ('*', 'exact', '/icon-hd.png', 'shadow', now() - interval '13 hours', 3, 'ai')");
$vid = (int)$val("SELECT id FROM traps WHERE path = '/icon-hd.png'");
$visit = fn(string $ip, int $req, int $s404, array $tags = []) => DB::q("INSERT INTO ip_activity (ip, hour, data) VALUES (?::cidr, date_trunc('hour', now()), ?::jsonb) ON CONFLICT (ip, hour) DO UPDATE SET data = excluded.data",
    [$ip, json_enc(['req' => $req, 's404' => $s404, 'denied' => 0, 's5xx' => 0, 'xs_req' => 0, 'tags' => $tags ? array_fill_keys($tags, 1) : []])]);
$visit('100.7.0.1/32', 20, 2);                        // an ordinary visitor: 18 pages served, one in ten not found
DB::q('INSERT INTO trap_shadow_hits (trap_id, ip, day, hits) VALUES (?, ?::cidr, current_date, 1)', [$vid, '100.7.0.1/32']);
Traps::maintain(false);
check($val('SELECT state FROM traps WHERE id = ?', [$vid]) === 'proposed' && (int)$val('SELECT vetoes FROM traps WHERE id = ?', [$vid]) === 1
    && (int)$val('SELECT votes FROM traps WHERE id = ?', [$vid]) === 0 && str_contains((string)$val('SELECT note FROM traps WHERE id = ?', [$vid]), '100.7.0.1'),
    'veto: an ordinary visitor in shadow sends the trap back to proposed, without votes');
$visit('100.7.0.2/32', 30, 20, ['env']);              // a scanner: mostly 404 and an exploit tag
DB::q("UPDATE traps SET state = 'shadow', shadow_since = now() - interval '13 hours' WHERE id = ?", [$vid]);
DB::q('INSERT INTO trap_shadow_hits (trap_id, ip, day, hits) VALUES (?, ?::cidr, current_date, 1)', [$vid, '100.7.0.2/32']);
Traps::maintain(false);
check($val('SELECT state FROM traps WHERE id = ?', [$vid]) === 'shadow' && (int)$val('SELECT vetoes FROM traps WHERE id = ?', [$vid]) === 1, 'veto: a scanner in shadow is no veto');
DB::q('UPDATE traps SET vetoes = 2 WHERE id = ?', [$vid]);
DB::q('INSERT INTO trap_shadow_hits (trap_id, ip, day, hits) VALUES (?, ?::cidr, current_date, 1) ON CONFLICT DO NOTHING', [$vid, '100.7.0.1/32']);
Traps::maintain(false);
check($val('SELECT state FROM traps WHERE id = ?', [$vid]) === 'rejected', 'veto: the third veto rejects the trap');
// promotion counts known-bad attackers only (§4.3): keys with an exploit tag, a refusal or a block
$visit('100.7.0.3/32', 3, 3, ['git']); $visit('100.7.0.4/32', 3, 3, ['git']); $visit('100.7.0.5/32', 3, 3, ['git']); $visit('100.7.0.6/32', 10, 1);
DB::q("INSERT INTO attack_paths (host, path, day, data) VALUES ('shop.example.test', '/.git/config', current_date, ?::jsonb) ON CONFLICT (host, path, day) DO UPDATE SET data = excluded.data",
    [json_enc(['total' => 4, 'refused' => 4, 'ust' => ['404' => 4], 'ips' => ['100.7.0.3/32' => true, '100.7.0.4/32' => true, '100.7.0.5/32' => true, '100.7.0.6/32' => true]])]);
check(Traps::knownBad(['100.7.0.3/32', '100.7.0.4/32', '100.7.0.5/32', '100.7.0.6/32']) === ['100.7.0.3/32', '100.7.0.4/32', '100.7.0.5/32'], 'known-bad: three scanners, not the visitor that got one 404');
DB::q("INSERT INTO traps (host, kind, path, state, votes, created_by) VALUES ('shop.example.test', 'exact', '/.git/config', 'proposed', 1, 'test')");
Traps::maintain(false);
check($val("SELECT state FROM traps WHERE path = '/.git/config' AND host = 'shop.example.test'") === 'shadow' && (int)$val("SELECT attackers FROM traps WHERE path = '/.git/config' AND host = 'shop.example.test'") === 3,
    'promotion: 3 known-bad attackers and 1 vote take the fast track to shadow (the fourth address, a visitor, does not count)');
DB::q("DELETE FROM ip_activity WHERE ip <<= '100.7.0.0/24'"); DB::q("DELETE FROM attack_paths WHERE host = 'shop.example.test'");
DB::q('DELETE FROM traps');
echo "traps checks passed\n";
