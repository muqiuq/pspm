<?php
// Exercise overlapping requests on separate PostgreSQL connections in the disposable smoke database.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';

if (($argv[1] ?? '') === 'worker') {
    $request = json_decode(stream_get_contents(STDIN), true, flags: JSON_THROW_ON_ERROR);
    DB::val("SELECT set_config('application_name', ?, false)", [$request['group']]);
    if (isset($request['session'])) {
        $_COOKIE[Auth::COOKIE] = $request['session'];
        $ok = Auth::verifyOtp($request['code'], $request['enrolling']);
    } else {
        [$ok] = Access::useLink('app.example.ch', $request['token'], $request['ip']);
    }
    echo $ok ? 'yes' : 'no';
    exit;
}

/** Hold the credential row until both requests are waiting on PostgreSQL, then let them finish. */
function simultaneous(callable $lock, array $requests, ?callable $beforeCommit = null): int
{
    $group = 'pspm-test-' . Crypto::uuid();
    $workers = [];
    DB::pdo()->beginTransaction();
    try {
        $lock();
        foreach ($requests as $request) {
            $proc = proc_open([PHP_BINARY, __FILE__, 'worker'], [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => STDERR], $pipes);
            if (!$proc) throw new RuntimeException('Could not start a test worker');
            fwrite($pipes[0], json_encode($request + ['group' => $group], JSON_THROW_ON_ERROR));
            fclose($pipes[0]);
            $workers[] = [$proc, $pipes[1]];
        }
        $deadline = microtime(true) + 10;
        do {
            DB::val('SELECT pg_stat_clear_snapshot()');
            $waiting = DB::val("SELECT count(*) FROM pg_stat_activity WHERE application_name = ? AND wait_event_type = 'Lock'", [$group]);
            if ((int)$waiting === count($requests)) break;
            if (microtime(true) >= $deadline) throw new RuntimeException('Requests did not overlap at the credential row');
            usleep(20000);
        } while (true);
        if ($beforeCommit) $beforeCommit();
        DB::pdo()->commit();
    } finally {
        if (DB::pdo()->inTransaction()) DB::pdo()->rollBack();
        $successes = 0;
        foreach ($workers as [$proc, $output]) {
            $answer = stream_get_contents($output);
            fclose($output);
            if (proc_close($proc) !== 0 || !in_array($answer, ['yes', 'no'], true)) throw new RuntimeException('Test worker failed');
            if ($answer === 'yes') $successes++;
        }
    }
    return $successes;
}

$site = DB::val("SELECT site_id FROM site_hosts WHERE host = 'app.example.ch'");
foreach ([false, true] as $revoke) {
    [$id, $token] = Access::createLink($site, 'concurrent redemption', 3600, null, 1, '/');
    $requests = [['token' => $token, 'ip' => '192.0.2.82'], ['token' => $token, 'ip' => '192.0.2.83']];
    $count = simultaneous(fn() => DB::q('SELECT id FROM access_links WHERE id = ? FOR UPDATE', [$id]),
        $requests, $revoke ? fn() => Access::revokeLink($id) : null);
    $expected = $revoke ? 0 : 1;
    if ($count !== $expected || (int)DB::val('SELECT uses FROM access_links WHERE id = ?', [$id]) !== $expected
        || (int)DB::val('SELECT count(*) FROM cleared_ips WHERE link_id = ?', [$id]) !== $expected) {
        throw new RuntimeException('Unexpected concurrent link use count or clearance');
    }
}

$secret = Totp::newSecret();
$uid = (int)DB::val("INSERT INTO users (username, role, password_hash, totp_secret_enc) VALUES ('race-user', 'viewer', 'unused', ?) RETURNING id", [Crypto::seal($secret)]);
Auth::startSession($uid, 'password');
foreach ([true, false] as $enrolling) {
    DB::q('UPDATE users SET totp_confirmed = ?, totp_last_step = 0 WHERE id = ?', [!$enrolling, $uid]);
    $step = intdiv(time(), 30);
    $request = ['session' => $_COOKIE[Auth::COOKIE], 'code' => Totp::code($secret, $step), 'enrolling' => $enrolling];
    $count = simultaneous(fn() => DB::q('SELECT id FROM users WHERE id = ? FOR UPDATE', [$uid]), [$request, $request]);
    if ($count !== 1 || (int)DB::val('SELECT totp_last_step FROM users WHERE id = ? AND totp_confirmed', [$uid]) !== $step) {
        throw new RuntimeException('Expected exactly one successful OTP consumption');
    }
}
DB::q('DELETE FROM users WHERE id = ?', [$uid]);
echo "ok   concurrent one-use links, redemption during revocation, OTP enrolment and OTP verification\n";
