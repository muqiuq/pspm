<?php
// Inside the systemd box, as pspm: the seed with the previous release's app and the checks with the new
// one (docs/security-hardening.md §14, the upgrade test). tests/box-upgrade.sh drives it. The seed uses
// only what the previous release has: Blocks::add() with six arguments, PKI::createCA/issue/revoke,
// Validate::site, Model::saveSite, Revisions::commit, Settings::set, plain SQL.
declare(strict_types=1);
require '/srv/pspm/app/current/lib/bootstrap.php';
putenv('PSPM_ACTOR=box-upgrade');
$step = $argv[1] ?? 'seed';
$pass = 'up passphrase long enough';
if ($step === 'schema') { echo DB::schemaVersion(); exit; }
if ($step === 'seed') {
    if (DB::val("SELECT 1 FROM site_hosts WHERE host = 'up.pspm.test'")) { echo "already seeded\n"; exit(0); }
    $uid = (int)DB::val('SELECT id FROM users ORDER BY id LIMIT 1');
    // trusted rows from before the scopes: authorised by a certificate, trusted by an admin
    DB::q("INSERT INTO trusted_ips (ip, kind, source, last_seen, expires_at) VALUES ('203.0.113.50/32', 'authorised', 'cert:seedfp', now(), now() + interval '30 days')");
    DB::q("INSERT INTO trusted_ips (ip, kind, source, note) VALUES ('203.0.113.51/32', 'trusted', 'admin', 'seed')");
    // traps in every state, one on a path browsers request on their own (the sweep rejects it after the update)
    foreach ([['proposed', '/seed-proposed'], ['shadow', '/seed-shadow'], ['active', '/seed-active.php'], ['disabled', '/seed-disabled'], ['retired', '/seed-retired'], ['rejected', '/seed-rejected'], ['shadow', '/favicon.ico']] as [$st, $p]) {
        DB::q("INSERT INTO traps (host, kind, path, state, score, eligible_at, shadow_since, created_by) VALUES ('*', 'exact', ?, ?, 1, now(), now(), 'seed')", [$p, $st]);
    }
    // an open finding with a deadline, a tripped breaker as the previous release stored it, a few verdicts, a block
    DB::q("INSERT INTO risk_findings (actor_type, actor, pattern, class, risk, authorised, status, deadline) VALUES ('ip', '203.0.113.60/32', 'enumeration', 'risky', 50, false, 'open', now() + interval '2 hours')");
    Settings::set('scan', array_replace(Settings::get('scan', []), ['breaker_tripped' => true, 'breaker_at' => gmdate('c')]));
    for ($i = 1; $i <= 3; $i++) {
        DB::q("INSERT INTO ai_verdicts (kind, subject, verdict, confidence, reason, evidence, answer, model, outcome) VALUES ('verdict', ?, 'block', 0.9, 'seed', '{}', '{}', 'seed-model', 'blocked')", ["203.0.113.6$i/32"]);
    }
    // Preserve the previous release's effective trust duration and firewall behaviour.
    $before = ['trust_days' => (int)(Settings::get('trust', [])['authorised_days'] ?? (DB::schemaVersion() < 9 ? 30 : 7))];
    Blocks::add('203.0.113.62', 'ai', 'seed: a block from before', 7 * 86400, true, 'system');
    // a CA, a certificate it issued and revoked, one that is valid; a cert-only site using the CA; several revisions
    $caId = PKI::createCA('Up Clients', 10, $pass);
    $allSites = version_compare(pspm_version(), '0.6.1', '<') ? [] : null;
    $r = PKI::issue($caId, $pass, 'revoked@pspm.test', 30, 'up revoked', $allSites, false, $uid);
    file_put_contents('/var/lib/pspm/tmp/up.p12', $r['p12']); file_put_contents('/var/lib/pspm/tmp/up.pass', $r['password']);
    PKI::revoke((string)DB::val("SELECT id FROM client_certs WHERE subject_cn = 'revoked@pspm.test' ORDER BY issued_at DESC LIMIT 1"), 'seed');
    $r = PKI::issue($caId, $pass, 'valid@pspm.test', 30, 'up valid', $allSites, false, $uid);
    file_put_contents('/var/lib/pspm/tmp/up-ok.p12', $r['p12']); file_put_contents('/var/lib/pspm/tmp/up-ok.pass', $r['password']);
    [$bid] = Model::saveBackend(null, Validate::backend(['name' => 'up', 'protocol' => 'http', 'servers' => [['addr' => '10.99.0.6:8080']]])[0], null);
    [$rid, $errs] = Revisions::commit('seed: the backend');
    if ($errs) throw new RuntimeException(implode('; ', $errs));
    $in = Validate::defaultSite();
    $in['hosts'] = ['up.pspm.test']; $in['proxy']['backend'] = $bid; $in['access']['conditions'] = ['cert']; $in['access']['denied'] = '403';
    [$s, $e] = Validate::site($in, [$bid]);
    if ($e) throw new RuntimeException(json_encode($e));
    [$sid, $err] = Model::saveSite(null, $s, null);
    if ($err) throw new RuntimeException($err);
    [$rid, $errs] = Revisions::commit('seed: the site');
    if ($errs) throw new RuntimeException(implode('; ', $errs));
    $cur = Model::site($sid);
    $in = $cur; unset($in['id'], $in['updated_at']);
    $in['routes'][] = ['id' => 'rpub', 'match' => 'prefix', 'paths' => ['/public/'], 'listeners' => ['all'], 'action' => 'proxy', 'overrides' => ['access' => ['conditions' => ['public']]]];
    $in['routes'][] = ['id' => 'rstatus', 'match' => 'exact', 'paths' => ['/status'], 'listeners' => ['all'], 'action' => 'status', 'status' => 204];
    $in['routes'][] = ['id' => 'rhealth', 'match' => 'exact', 'paths' => ['/health'], 'listeners' => ['all'], 'action' => 'status', 'status' => 200, 'overrides' => ['access' => ['conditions' => ['public']]]];
    [$s, $e] = Validate::site($in, [$bid]);
    if ($e) throw new RuntimeException(json_encode($e));
    [, $err] = Model::saveSite($sid, $s, $cur['updated_at']);
    if ($err) throw new RuntimeException($err);
    [$rid, $errs] = Revisions::commit('seed: a public route');
    if ($errs) throw new RuntimeException(implode('; ', $errs));
    if (DB::schemaVersion() === 9) {
        [$id, $token] = Access::createLink($sid, 'previous clearance', 3600, null, 1, '/');
        if (!Access::useLink('up.pspm.test', $token, '203.0.113.92')[0]) throw new RuntimeException('Cannot seed clearance');
        $before['clearance'] = $id;
        DB::q("INSERT INTO risk_findings (actor_type, actor, pattern, class, risk, authorised, status, deadline)
               VALUES ('ip', '203.0.113.93/32', 'ai_disputed', 'risky', 95, false, 'open', now() - interval '1 hour')");
    }
    [, $before['link']] = Access::createLink($sid, 'upgrade visitor', 86400, null, 1, '/');
    PKI::setScope($r['cert']['id'], [$sid]);
    $before['otp_secret'] = Totp::newSecret();
    $before['used_step'] = intdiv(time(), 30) - 1;
    DB::q('UPDATE users SET totp_secret_enc = ?, totp_confirmed = true, totp_last_step = ? WHERE id = ?',
        [Crypto::seal($before['otp_secret']), $before['used_step'], $uid]);
    Auth::startSession($uid, 'full');
    $before['session'] = $_COOKIE[Auth::COOKIE];
    $before['fw_until'] = DB::schemaVersion() >= 9 ? DB::val("SELECT firewall_until FROM blocks WHERE ip = '203.0.113.62/32'") : null;
    Settings::set('ai', array_replace(AI::settings(), ['key_enc' => Crypto::seal('upgrade-test-key')]));
    Settings::set('ai_check', ['type' => 'classifier', 'model' => '', 'same_as_main' => true, 'base_url' => 'https://check.example.test']);
    file_put_contents('/var/lib/pspm/tmp/upgrade-state.json', json_encode($before));
    echo "seeded; revision $rid\n";
} elseif ($step === 'check') {
    $before = json_decode(file_get_contents('/var/lib/pspm/tmp/upgrade-state.json'), true);
    $failures = 0;
    $ok = function (bool $c, string $what) use (&$failures): void { if (!$c) $failures++; echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; };
    $ok(DB::val('SELECT current_user') === 'pspm_runtime' && !is_readable('/etc/pspm/db-admin.env'), 'web user no longer owns PostgreSQL or reads the owner credentials');
    $ok((int)DB::val('SELECT max(version) FROM schema_migrations') >= 10, 'migration 0010 is applied (schema ' . DB::val('SELECT max(version) FROM schema_migrations') . ')');
    $ok(DB::val("SELECT 1 FROM information_schema.columns WHERE table_name = 'blocks' AND column_name = 'firewall_until'") !== null
        && DB::val("SELECT 1 FROM information_schema.tables WHERE table_name = 'trap_shadow_hits'") !== null, 'the new columns and tables exist');
    $bad = [];
    foreach (DB::all('SELECT id, document FROM config_revisions ORDER BY id') as $r) {
        [, $errs, $diffs] = Model::normalizeDocument(json_dec($r['document']));
        if ($errs || $diffs) $bad[] = $r['id'] . ': ' . json_encode($errs ?: $diffs);
    }
    $ok($bad === [], 'every stored revision is valid as stored: no CHANGED BY VALIDATION' . ($bad ? ' — ' . implode('; ', $bad) : ''));
    $ok(DB::val("SELECT scopes::text FROM trusted_ips WHERE ip = '203.0.113.50/32'") === '{*}' && DB::val("SELECT scopes::text FROM trusted_ips WHERE ip = '203.0.113.51/32'") === '{*}',
        'trusted rows from before show {*}: valid everywhere, as before');
    $ok(Blocks::trustLevel('203.0.113.50') === 'authorised' && Blocks::trustLevel('203.0.113.51') === 'trusted', 'their trust levels are authorised and trusted');
    $ok(Blocks::decisionsPaused(), 'the tripped breaker from before counts as the decisions paused');
    if ((int)$argv[2] < 9) $ok((bool)DB::val("SELECT 1 FROM audit_log WHERE action = 'trap.sweep'"), "the sweep's audit entry exists");
    if ((int)$argv[2] < 9) $ok(DB::val("SELECT state FROM traps WHERE path = '/favicon.ico'") === 'rejected' && DB::val("SELECT state FROM traps WHERE path = '/seed-active.php'") === 'active',
        'the sweep rejected the browser path and kept the others');
    $d = json_dec((string)DB::val("SELECT data FROM ip_activity WHERE ip = '198.51.100.77/32' ORDER BY hour DESC LIMIT 1")) ?: [];
    $ok(($d['req'] ?? 0) >= 1 && ($d['xs_req'] ?? -1) === 0 && ($d['denied'] ?? 0) >= 1, 'an old security-log line (no shape fields) ingests with shape none: counted as a request, never as cross-site');
    $b = DB::one("SELECT firewall_until, nginx_hits, nginx_attack_hits, expires_at > now() + interval '6 days' AS long FROM blocks WHERE ip = '203.0.113.62/32'");
    $ok($b && $b['firewall_until'] === $before['fw_until'] && (int)$b['nginx_hits'] === 0 && $b['long'], 'a block from before keeps its expiry: the same firewall expiry, the counters at zero');
    $ok((string)DB::val("SELECT status FROM risk_findings WHERE actor = '203.0.113.60/32'") === 'open', 'an existing finding stays open while decisions are paused');
    $ok((int)DB::val("SELECT count(*) FROM ai_verdicts WHERE model = 'seed-model'") === 3, 'the verdicts from before are kept');
    $ok((int)(Settings::get('trust', [])['authorised_days'] ?? 7) === $before['trust_days'], 'existing trust duration retained');
    $_COOKIE[Auth::COOKIE] = $before['session'];
    Auth::refresh();
    $ok(Auth::full() && (int)Auth::user()['totp_last_step'] === $before['used_step']
        && Auth::verifyOtp(Totp::code($before['otp_secret'], intdiv(time(), 30))), 'existing session, enrolled authenticator and replay counter survive the update');
    if (isset($before['clearance'])) {
        $ok(Blocks::trustLevel('203.0.113.92') === 'scoped'
            && !DB::val("SELECT 1 FROM trusted_ips WHERE ip = '203.0.113.92/32'"), 'live clearance survives without the legacy link trust row');
        Access::revokeLink($before['clearance']);
        $ok(Blocks::trustLevel('203.0.113.92') === null, 'revoking the old link ends its exemption');
        $ok(!Blocks::isBlocked('203.0.113.93/32') && (bool)DB::val("SELECT 1 FROM risk_findings WHERE actor = '203.0.113.93/32'
            AND status = 'open' AND deadline IS NULL"), 'overdue legacy dispute waits for human review');
    }
    $ok(Access::useLink('up.pspm.test', $before['link'], '203.0.113.90')[0]
        && !Access::useLink('up.pspm.test', $before['link'], '203.0.113.91')[0], 'pre-upgrade one-use link grants once');
    $check = AI::model('check');
    $ok($check['base_url'] === 'https://check.example.test' && Crypto::open($check['key_enc']) === 'upgrade-test-key', 'pre-upgrade shared provider key and URL retained');
    $ca = DB::one("SELECT * FROM cas WHERE name = 'Up Clients'");
    $ok($ca && PKI::unwrap($ca['key_wrapped'], $pass, $ca['id'], $ca['fingerprint_sha256']) !== null
        && openssl_pkcs12_read(file_get_contents('/var/lib/pspm/tmp/up-ok.p12'), $bundle, file_get_contents('/var/lib/pspm/tmp/up-ok.pass')),
        'the pre-upgrade CA passphrase and client bundle password still open their keys');
    $ok(count(Addresses::figures(30)['blocked_now']) > 0 && Addresses::record('203.0.113.62/32')['blocks'] !== [], 'the address statistics read the old data');
    $ok(DB::val("SELECT deleted_at FROM cas WHERE name = 'Up Clients'") === null && DB::val("SELECT count(*) FROM client_certs WHERE revoked_at IS NOT NULL") >= 1, 'the CA and its revocation are there');
    exit($failures ? 1 : 0);
} elseif ($step === 'deleteca') {
    // delete the CA (soft: its revocations stay) and commit
    PKI::deleteCA((string)DB::val("SELECT id FROM cas WHERE name = 'Up Clients'"));
    [$rid, $errs] = Revisions::commit('the CA is deleted');
    if ($errs) throw new RuntimeException(implode('; ', $errs));
    echo "revision $rid\n";
} elseif ($step === 'change') {
    // a harmless change to apply (or to cancel)
    $cur = DB::one("SELECT id, updated_at FROM backends WHERE name = 'up'");
    [$b, $e] = Validate::backend(['name' => 'up', 'protocol' => 'http', 'servers' => [['addr' => '10.99.0.7:8080']]]);
    if ($e) throw new RuntimeException(json_encode($e));
    [, $err] = Model::saveBackend($cur['id'], $b, $cur['updated_at']);
    if ($err) throw new RuntimeException($err);
    [$rid, $errs] = Revisions::commit('a changed backend');
    if ($errs) throw new RuntimeException(implode('; ', $errs));
    echo "revision $rid\n";
}
