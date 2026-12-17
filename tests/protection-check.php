<?php
// Runs last against the disposable smoke database and the loopback model and sync fixtures.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';
function check(bool $ok, string $what): void
{
    echo ($ok ? 'ok   ' : 'FAIL ') . $what . "\n";
    if (!$ok) exit(1);
}

$log = '/tmp/protection.log';
putenv("PSPM_SECLOG=$log");
DB::q("DELETE FROM scan_state WHERE key IN ('cursor', 'publish_pending')");
try { SecScan::run(false, 'ingest'); check(false, 'missing log'); }
catch (RuntimeException) { check(str_contains((string)SecScan::health()['problem'], 'failed'), 'missing log records a failed run'); }
touch($log);
check(SecScan::run(false, 'ingest')['lines'] === 0, 'an empty log is readable');
$event = fn($ip, $extra = []) => json_enc($extra + ['t' => gmdate('c'), 'ip' => $ip, 'host' => 'review.test', 'out' => 'public', 'st' => '200']) . "\n";
$hits = fn($ip) => (int)DB::val("SELECT sum((data->>'req')::int) FROM ip_activity WHERE ip = ?::cidr", ["$ip/32"]);
$ip = '198.51.215.10';
file_put_contents($log, str_repeat($event($ip), 5));
rename($log, "$log.1");
file_put_contents($log, $event($ip, ['uri' => '/.pspm/access/Secret-Marker?code=other-marker']));
$first = SecScan::ingest(2);
check($first['backlog_bytes'] > 0 && SecScan::state('cursor')['inode'] === fileinode("$log.1"), 'limited read stays on the rotated file');
SecScan::ingest(2);
check(SecScan::ingest(2)['backlog_bytes'] === 0 && SecScan::ingest()['lines'] === 0 && $hits($ip) === 6, 'both logs consumed exactly once');
check(!DB::val("SELECT 1 FROM ip_activity WHERE ip = '198.51.215.10/32' AND data::text ILIKE '%-marker%'")
    && !DB::val("SELECT 1 FROM behaviour_hours WHERE actor = '198.51.215.10/32' AND data::text ILIKE '%-marker%'"), 'legacy token and query removed before aggregation');
file_put_contents($log, rtrim($event($ip)), FILE_APPEND);
check(SecScan::ingest()['lines'] === 0, 'partial last line waits');
file_put_contents($log, "\n", FILE_APPEND);
check(SecScan::ingest()['lines'] === 1 && $hits($ip) === 7, 'completed line consumed once');

file_put_contents($log, 'partial', FILE_APPEND);
rename($log, "$log.1");
touch("$log.1", time() - 120);
file_put_contents($log, $event($ip));
$r = SecScan::ingest();
check($r['invalid_lines'] === 1 && $hits($ip) === 8, 'a broken rotated tail is reported without stalling the live log');

// Force a real SQL failure after the aggregate writes without changing permanent schema.
$blocked = '198.51.215.11';
$before = SecScan::state('cursor');
file_put_contents($log, $event($blocked, ['out' => 'unknown-block']), FILE_APPEND);
DB::q('CREATE TEMP TABLE blocks (LIKE public.blocks INCLUDING ALL, CHECK (false))');
try { SecScan::ingest(); check(false, 'expected write failure'); }
catch (PDOException $e) { check($e->getCode() === '23514', 'simulated block write failure reached'); }
DB::q('DROP TABLE pg_temp.blocks');
check($hits($blocked) === 0 && SecScan::state('cursor') === $before, 'cursor and aggregates rolled back together');
touch('/tmp/sync-fail');
check(!empty(SecScan::ingest()['sync_error']) && SecScan::state('publish_pending'), 'failed publication is queued');
unlink('/tmp/sync-fail');
check(SecScan::ingest()['lines'] === 0 && !SecScan::state('publish_pending') && $hits($blocked) === 1
    && (int)DB::val("SELECT count(*) FROM block_history WHERE ip = '198.51.215.11/32'") === 1, 'retry published one durable block without duplicate events');
file_put_contents($log, $event($blocked, ['out' => 'unknown-block', 'at' => time() - 1]), FILE_APPEND);
Blocks::remove("$blocked/32", 'test', false);
check(SecScan::ingest()['fast_blocks'] === 0 && !Blocks::isBlocked("$blocked/32"), 'late delivery respects explicit removal');

Settings::set('ai', array_replace(AI::DEFAULTS, ['mode' => 'collect', 'daily_cap' => 1000, 'model' => 'fake-watch',
    'base_url' => 'http://127.0.0.1:8099/v1', 'key_enc' => Crypto::seal('fake-key')]));
Settings::set('ai_verify', AI::VERIFY_DEFAULTS);
Settings::set('ai_check', AI::CHECK_DEFAULTS);
$cross = '198.51.215.12';
file_put_contents($log, str_repeat($event($cross, ['uri' => '/img/a.png', 'bs' => '400000', 'sfs' => 'cross-site', 'sfm' => 'no-cors']), 2000), FILE_APPEND);
SecScan::run(true);
$d = json_dec(DB::val("SELECT data FROM behaviour_hours WHERE actor = '198.51.215.12/32' ORDER BY hour DESC LIMIT 1"));
check($d['req'] === 0 && $d['bytes'] === 0 && !array_sum($d['mins']) && $d['xs_req'] === 2000
    && !DB::val("SELECT 1 FROM risk_findings WHERE actor = '198.51.215.12/32'")
    && Blocks::guard($cross, 'block', 1.0) === 'only cross-site requests', '2,000 cross-site requests supply no behavioural evidence');
foreach (['collect', 'dry-run'] as $mode) {
    Settings::setScanMode($mode);
    DB::q("INSERT INTO risk_findings (actor_type, actor, pattern, class, risk, authorised, status, deadline)
        VALUES ('ip', '198.51.215.13/32', 'scraping', 'risky', 60, false, 'open', now() - interval '1 minute')");
    $n = 0;
    Behaviour::analyse($n, false);
    check(!Blocks::isBlocked('198.51.215.13/32') && Blocks::auto('198.51.215.13', 'ai', 'fixture') !== 'blocked', "$mode leaves overdue findings for review");
}
$watch = function (string $ip) use ($log, $event) {
    file_put_contents($log, str_repeat($event($ip, ['uri' => '/.env', 'out' => 'denied', 'st' => '404']), 12), FILE_APPEND);
    SecScan::run(true);
    return DB::val("SELECT outcome FROM ai_verdicts WHERE subject = ? ORDER BY id DESC LIMIT 1", ["$ip/32"]);
};
check($watch('198.51.215.14') === 'watch' && !file_exists('/tmp/test-locks'), 'dry-run watch verdict never calls the live lock endpoint');
Settings::setScanMode('enforce');
check($watch('198.51.216.14') === 'watch (locked)' && str_contains(file_get_contents('/tmp/test-locks'), '198.51.216.14'), 'the same verdict in enforce mode sets a lock');
check(SecScan::health()['problem'] === null, 'completed scanner runs are healthy');
DB::q("INSERT INTO scan_runs (kind, finished_at, stats) VALUES ('ingest', now(), '{\"backlog_bytes\":100}')");
check(str_contains(SecScan::health()['problem'], 'backlog'), 'dashboard and notification health report the backlog');
DB::q("UPDATE scan_runs SET finished_at = now() - interval '1 hour' WHERE kind = 'ingest'");
DB::q("INSERT INTO scan_runs (kind) VALUES ('ingest')");
check(str_contains(SecScan::health()['problem'], 'recent'), 'starting a scan cannot hide stale completion');
$ns = ['loaded' => []];
foreach (DB::all('SELECT * FROM snapshot_serials') as $r) $ns['loaded'][$r['name']] = ['serial' => (string)$r['serial']];
check(State::problem($ns) === null, 'all snapshot versions acknowledged');
$ns['loaded']['blocked']['serial'] = '0';
check(str_contains(State::problem($ns), 'blocked'), 'stale nginx block version reported');

[$feed] = Blocklists::validate(['name' => 'Redirect fixture', 'url' => 'https://127.0.0.1:8449/feed']);
$id = Blocklists::save(null, $feed, 'X-Feed-Test: fixture');
check(Blocklists::run($id)[$feed['name']]['http'] === 302, 'a credentialed feed stops at the redirect');
Blocklists::save($id, $feed, '');
check(Blocklists::run($id)[$feed['name']]['http'] === 200, 'a public feed can still follow HTTPS redirects');
