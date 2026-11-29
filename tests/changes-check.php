<?php
// Open changes, the history and the dashboard tiles against the smoke-test database (run by
// tests/smoke.sh near the end; docs/mcp-connector.md §13 "Smoke, status and changes").
// There is no nginx here: a live release is faked under PSPM_ETC, as install.sh leaves it
// (releases/<rel>/revision.json, the symlink current). The pages are fetched from the
// smoke server with sessions made here, for an admin and a viewer.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';
putenv('PSPM_ACTOR=changes-check');
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }

$base = getenv('BASE') ?: 'http://127.0.0.1:8080';
$session = function (int $uid): string {
    $t = bin2hex(random_bytes(16));
    DB::q("INSERT INTO sessions (id_hash, user_id, stage, csrf) VALUES (?, ?, 'full', ?)", [hash('sha256', $t), $uid, bin2hex(random_bytes(8))]);
    return $t;
};
$get = function (string $path, string $token) use ($base): string {
    $ch = curl_init($base . $path);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HTTPHEADER => ['Cookie: ' . Auth::COOKIE . '=' . $token]]);
    $b = (string)curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    check($code === 200, "GET $path ($code)");
    return $b;
};
$admin = $session((int)DB::val("SELECT id FROM users WHERE username = 'admin'"));
$vid = (int)DB::val("INSERT INTO users (username, role, password_hash, must_change_password, totp_confirmed) VALUES ('chk-viewer', 'viewer', 'x', false, true) RETURNING id");
$viewer = $session($vid);

// a live release as install.sh leaves it: releases/<rel>/revision.json (+ files), current → it
$rels = PSPM_NGINX . '/releases';
$live = function (string $rel, ?array $revision, array $files = []) use ($rels): void {
    @mkdir("$rels/$rel", 0755, true);
    if ($revision) file_put_contents("$rels/$rel/revision.json", json_enc($revision));
    foreach ($files as $p => $c) { @mkdir(dirname("$rels/$rel/$p"), 0755, true); file_put_contents("$rels/$rel/$p", $c); }
    @unlink(PSPM_NGINX . '/current');
    symlink("releases/$rel", PSPM_NGINX . '/current');
};
$commit = function (string $msg): int {
    [$id, $errs] = Revisions::commit($msg);
    check($id !== null && !$errs, "revision committed: $msg" . ($errs ? ' (' . implode('; ', $errs) . ')' : ''));
    return $id;
};
$as = function (string $actor, callable $fn) { putenv("PSPM_ACTOR=$actor"); try { return $fn(); } finally { putenv('PSPM_ACTOR=changes-check'); } };
$lines = fn(array $items) => array_map([Review::class, 'line'], $items);
$opens = fn(array $items) => array_merge(...array_column($items, 'opens'));
// the levels the dashboard page shows, by tile title
$pageLevels = function (string $html): array {
    preg_match_all('#<div class="card h-100 border-(\w+) border-2 tile"><div class="card-body position-relative"><h2 class="h6 card-title d-flex justify-content-between">(?:<a [^>]*>)?([^<]+)#', $html, $m, PREG_SET_ORDER);
    $map = ['success' => 'green', 'warning' => 'amber', 'danger' => 'red', 'secondary' => 'grey'];
    $out = [];
    foreach ($m as [, $border, $title]) $out[html_entity_decode($title, ENT_QUOTES)] = $map[$border] ?? $border;
    return $out;
};
$tilesMatch = function (string $state) use ($get, $admin, $viewer, $pageLevels): void {
    foreach (['admin' => $admin, 'viewer' => $viewer] as $role => $token) {
        $page = $pageLevels($get('/', $token));
        $tiles = Dashboard::tiles($role);
        $lib = array_column($tiles, 'level', 'tile');
        check($page && $page === $lib, "$state, $role: the dashboard renders the levels of Dashboard::tiles()" . ($page === $lib ? '' : ': ' . json_enc(['page' => $page, 'tiles' => $lib])));
        check(!array_filter($tiles, fn($t) => !in_array($t['level'], ['green', 'amber', 'red', 'grey'], true) || !is_array($t['facts']) || !$t['lines'] || !array_key_exists('next_tool', $t)),
            "$state, $role: every tile has a level, facts, lines and next_tool");
        $st = Dashboard::status($role);
        $rank = ['grey' => 0, 'green' => 1, 'amber' => 2, 'red' => 3];
        check($st['worst'] === array_reduce($tiles, fn($w, $t) => $rank[$t['level']] > $rank[$w] ? $t['level'] : $w, 'grey')
            && count($st['problems']) === count(array_filter($tiles, fn($t) => in_array($t['level'], ['amber', 'red'], true)))
            && $st['version'] === pspm_version() && array_column($st['tiles'], 'level', 'tile') === $lib, "$state, $role: status: worst level, one problem line per amber or red tile, the tiles");
        $signin = array_column($tiles, 'link', 'tile')['Sign-in'] ?? null;
        if ($signin !== null) check($signin === ($role === 'admin' ? '/signin' : ''), "$state, $role: the Sign-in tile links to /signin for admins only");
    }
};

// ---- nothing applied yet: the newest revision against an empty document, as review.php /dev/null …
@unlink(PSPM_NGINX . '/current');
$r0 = $commit('changes-check: baseline');
$o = Changes::open();
check($o['live_revision'] === null && $o['stages']['edits'] === null && $o['stages']['ready'] !== null, 'nothing applied: no edits, a revision is ready');
$rd = $o['stages']['ready'];
check($rd['revision']['id'] === $r0 && $rd['from_revision'] === null && $rd['items'] === Review::compare(Review::empty(), Revisions::get($r0)['document']),
    'nothing applied: the ready stage compares an empty document with the newest revision');
check(in_array('+ site app.example.ch (lan, cleared)', $lines($rd['items']), true) && in_array('new site app.example.ch, reachable by: lan, cleared', $opens($rd['items']), true),
    'nothing applied: the smoke site is new, with its OPENS line');
check(count($rd['skipped']) === $r0 - 1 && ($rd['skipped'][0]['id'] ?? null) === $r0 - 1, 'nothing applied: the older revisions are skipped (install.sh applies the newest)');
check($o['summary'] === "Revision $r0 is ready. On the server run sudo /opt/pspm/install.sh." && $o['stages']['drift']['findings'][0]['message'] === 'No configuration has been applied yet.',
    'nothing applied: summary in the words of the Changes tile; drift says nothing is applied');

// ---- applied: nothing open
$live('rel-0', Revisions::export($r0));
$o = Changes::open();
check($o['live_revision'] === $r0 && $o['stages']['edits'] === null && $o['stages']['ready'] === null && $o['summary'] === 'Everything is applied.', 'applied: nothing open');
check($o['stages']['drift']['findings'] === Live::drift() && in_array('manifest', array_column($o['stages']['drift']['findings'], 'check'), true), 'applied: drift is Live::drift()');
$tilesMatch('nothing open');
check(array_column(Dashboard::tiles('admin'), 'level', 'tile')['Changes'] === 'green', 'nothing open: the Changes tile is green');

// ---- edits only: who changed what, from the rows (an MCP actor marked)
[$b] = Validate::backend(['name' => 'chk-b', 'protocol' => 'http', 'servers' => [['addr' => '203.0.113.40:8080']]]);
[$bid, $err] = Model::saveBackend(null, $b, null);
check($bid && !$err, 'a backend saved');
$site = Validate::defaultSite();
$site['hosts'] = ['chk.example.test']; $site['access']['conditions'] = ['lan', 'cleared']; $site['proxy']['backend'] = $bid;
[$site, $err] = Validate::site($site, array_keys(Model::backends()));
[$sid, $err2] = $as('alice (MCP)', fn() => Model::saveSite(null, $site, null));
check(!$err && $sid && !$err2, 'a site saved by "alice (MCP)"');
$o = Changes::open();
$ed = $o['stages']['edits'];
check($ed !== null && $o['stages']['ready'] === null && $ed['from_revision'] === $r0 && $o['summary'] === 'Edits are not marked Ready to apply yet.', 'edits only: the edits stage, nothing ready');
$byKind = array_column($ed['items'], null, 'kind');
check($lines($ed['items']) === ['+ site chk.example.test (lan, cleared)', '+ backend chk-b (203.0.113.40:8080)'], 'edits only: exactly the two new objects' . ': ' . json_enc($lines($ed['items'])));
check($byKind['site']['changed_by'] === 'alice (MCP)' && $byKind['site']['via_mcp'] === true && $byKind['backend']['changed_by'] === 'changes-check' && $byKind['backend']['via_mcp'] === false
    && (bool)preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/', (string)$byKind['site']['changed_at']), 'edits only: changed_by, changed_at and via_mcp from the rows');
check($ed['blocking'] === [] && $ed['next'] === 'An admin marks it ready on Changes (Ready to apply).', 'edits only: nothing blocks, the next step');
$html = $get('/changes', $admin);
check(str_contains($html, 'id="open-changes"') && str_contains($html, '<code class="text-body">+ site chk.example.test (lan, cleared)</code> <span class="small text-muted">alice (MCP),')
    && str_contains($html, '<div class="small text-danger ms-3">OPENS: new site chk.example.test, reachable by: lan, cleared</div>'), 'Changes lists the open changes per object, OPENS in red');
check(strpos($html, 'id="open-changes"') < strpos($html, 'What the working copy changes in nginx'), 'Changes: the list is above the nginx file diff');
$tilesMatch('edits only');

// ---- ready only: the pair install.sh compares (live revision.json → newest revision)
$r1 = $commit('changes-check: new site');
$o = Changes::open();
$rd = $o['stages']['ready'];
check($o['stages']['edits'] === null && $rd['revision']['id'] === $r1 && $rd['from_revision'] === $r0 && $rd['skipped'] === []
    && $lines($rd['items']) === ['+ site chk.example.test (lan, cleared)', '+ backend chk-b (203.0.113.40:8080)'], 'ready only: revision ' . $r1 . ' against the live ' . $r0);
file_put_contents('/tmp/chk-new.json', json_enc(Revisions::export($r1)));
exec('php /src/app/bin/review.php ' . escapeshellarg("$rels/rel-0/revision.json") . ' /tmp/chk-new.json', $rv);
check(array_values(array_map(fn($l) => substr($l, 7), preg_grep('/^OPENS: /', $rv))) === $opens($rd['items']) && $opens($rd['items']),
    'ready only: the OPENS lines are the ones install.sh prints for the same pair');
check($o['summary'] === "Revision $r1 is ready. On the server run sudo /opt/pspm/install.sh." && $rd['next'] === 'On the server run sudo /opt/pspm/install.sh.', 'ready only: summary and next step');
check(str_contains($get('/changes', $viewer), "Revision $r1, ready for <code>install.sh</code>"), 'Changes: viewers see the open changes too');

// ---- ready and edits: a public route on the new site
$s = Model::site($sid);
$s['routes'][] = ['id' => 'r2', 'match' => 'prefix', 'paths' => ['/pub/'], 'listeners' => ['all'], 'action' => 'proxy', 'status' => 404, 'redirect_url' => '',
    'redirect_code' => 302, 'overrides' => ['access' => ['conditions' => ['public']]]];
[$s2, $err] = Validate::site($s, array_keys(Model::backends()));
check(!$err && Model::saveSite($sid, $s2, null)[1] === null, 'a public route added');
$o = Changes::open();
check($o['stages']['ready']['revision']['id'] === $r1 && $lines($o['stages']['edits']['items']) === ['~ site chk.example.test: routes']
    && $opens($o['stages']['edits']['items']) === ['site chk.example.test: route /pub/ is public'], 'ready and edits: both stages, the edit with its OPENS line');
check($o['summary'] === "Revision $r1 is ready. On the server run sudo /opt/pspm/install.sh. More edits are not marked ready yet.", 'ready and edits: the summary names both');
$tilesMatch('ready and edits');
check(array_column(Dashboard::tiles('viewer'), 'lines', 'tile')['Changes'] === ["Revision $r1 is ready. On the server run sudo /opt/pspm/install.sh.", 'More edits are not marked ready yet.'],
    'the Changes tile has the summary\'s sentences');

// ---- two revisions newer than the live one: install.sh applies the newest, the other is skipped
$r2 = $commit('changes-check: public route');
$o = Changes::open();
$rd = $o['stages']['ready'];
check($rd['revision']['id'] === $r2 && $rd['from_revision'] === $r0 && array_column($rd['skipped'], 'id') === [$r1] && $rd['skipped'][0]['message'] === 'changes-check: new site',
    "skipped: $r0 → $r2, revision $r1 skipped");

// ---- blocking: what stops Ready to apply, as the Changes page shows it
DB::q("UPDATE sites SET config = jsonb_set(config, '{hosts}', ?::jsonb) WHERE id = ?", [json_enc(['chk.example.test', Settings::global()['admin_host'] ?: 'proxy.pspm.test']), $sid]);
if (Settings::global()['admin_host'] === '') { $g = Settings::global(); $g['admin_host'] = 'proxy.pspm.test'; Settings::saveGlobal($g); }
$o = Changes::open();
$html = $get('/changes', $admin);
preg_match('#<strong>Cannot be applied yet:</strong><ul class="mb-0">(.*?)</ul>#s', $html, $m);
preg_match_all('#<li>(.*?)</li>#s', $m[1] ?? '', $li);
$shown = array_map(fn($x) => html_entity_decode($x, ENT_QUOTES), $li[1]);
check($o['stages']['edits']['blocking'] !== [] && $o['stages']['edits']['blocking'] === $shown, 'blocking: the errors the Changes page shows: ' . implode(' · ', $shown));
check(in_array('Host ' . Settings::global()['admin_host'] . ' is the admin host name.', $o['stages']['edits']['blocking'], true), 'blocking: the admin host name in a site');
Revisions::revertTo($r2);
check(Changes::open()['stages']['edits'] === null, 'reverted to the newest revision: no edits');

// ---- a removed site: who removed it comes from the audit entry
$as('bob', fn() => Model::deleteSite($sid));
$o = Changes::open();
$rm = $o['stages']['edits']['items'];
check($lines($rm) === ['- site chk.example.test'] && $rm[0]['changed_by'] === 'bob' && $rm[0]['via_mcp'] === false && $rm[0]['changed_at'] !== null
    && $rm[0]['attention'] === ['Site chk.example.test is deleted and no longer answers'], 'a removed site: changed_by from the site.delete audit entry, with its attention line');
$r3 = $commit('changes-check: site removed');
$g = Settings::global(); $g['acme_email'] = 'ops@example.test'; Settings::saveGlobal($g);
$r4 = $commit('changes-check: settings');

// ---- drift: a file of the live release edited by hand
$live('rel-0', null, ['conf/chk.conf' => "# changed by hand\n", 'MANIFEST.sha256' => str_repeat('0', 64) . "  conf/chk.conf\n"]);
$o = Changes::open();
$files = array_values(array_filter($o['stages']['drift']['findings'], fn($d) => $d['check'] === 'files'));
check($files && $files[0]['files']['changed'] === ['conf/chk.conf'] && $o['stages']['drift']['findings'] === Live::drift(), 'drift: a changed live file is listed');
$tilesMatch('drift');

// ---- certificates the next apply requests
$live('rel-0', null, ['summary.json' => json_enc(['pending_certs' => [['name' => 'pspm-chk-example-test', 'hosts' => ['chk.example.test'], 'site' => $sid]]])]);
file_put_contents(PSPM_STATUS . '/cert-failures.json', json_enc(['pspm-chk-example-test' => time() - 60]));
$pc = Changes::open()['pending_certificates'];
check(count($pc) === 1 && $pc[0]['hosts'] === ['chk.example.test'] && $pc[0]['failed_at'] !== null && $pc === Live::pendingCertificates(), 'pending certificates, with the last refusal');
unlink(PSPM_STATUS . '/cert-failures.json');

// ---- the database older than the live configuration (after a restore): no ready stage
$ahead = Revisions::export($r4); $ahead['id'] = $r4 + 5;
$live('rel-ahead', $ahead);
$o = Changes::open();
check($o['database_behind'] === true && $o['stages']['ready'] === null && str_starts_with($o['summary'], 'The database is older than the live configuration: revision ' . ($r4 + 5) . ' is live')
    && str_contains($o['summary'], 'load the live configuration'), 'database older than live: no ready stage, the summary says so');
check(str_contains($get('/changes', $admin), 'Load the live configuration as working copy'), 'database older than live: Changes offers to load the live configuration');
$tilesMatch('database older than live');
$live('rel-0', null);

// ---- the history (list_changes)
$applied = fn(int $rev, string $at) => DB::q("INSERT INTO applies (revision_id, release, ssh_user, result, started_at, finished_at) VALUES (?, ?, 'root', 'applied', ?::timestamptz, ?::timestamptz)",
    [$rev, "rel-$rev", $at, $at]);
$applied($r0, '2026-11-01T10:00:00Z');
$applied($r2, '2026-11-02T10:00:00Z');
$h = Changes::history();
$ids = array_column($h['entries'], 'revision');
check($ids === array_slice(range($r4, 1), 0, min(20, $r4)) && $h['next_cursor'] === ($r4 > 20 ? $ids[19] : null), 'history: newest first, 20 by default');
$e = array_column($h['entries'], null, 'revision');
check($e[$r2]['changes'] === Review::compare(Revisions::get($r1)['document'], Revisions::get($r2)['document']) && $e[$r1]['message'] === 'changes-check: new site'
    && $e[$r1]['author'] === 'changes-check', 'history: each revision against the one before');
check($e[$r1]['applies'] === [] && count($e[$r2]['applies']) === 1 && $e[$r2]['applies'][0]['ssh_user'] === 'root' && $e[$r2]['applies'][0]['result'] === 'applied'
    && $e[$r2]['applies'][0]['finished_at'] === '2026-11-02T10:00:00Z', 'history: a revision never applied has no applies; an applied one its apply');
check($e[$r0]['live'] === true && $e[$r1]['live'] === false, 'history: the live revision is marked');
$p1 = Changes::history([], null, 2);
$p2 = Changes::history([], $p1['next_cursor'], 2);
check(array_column($p1['entries'], 'revision') === [$r4, $r3] && $p1['next_cursor'] === $r3 && array_column($p2['entries'], 'revision') === [$r2, $r1], 'history: paging with next_cursor');
check(count(Changes::history([], null, 500)['entries']) === min(100, $r4) && count(Changes::history([], null, 0)['entries']) === 1, 'history: at most 100, at least 1 per page');
$first = Changes::history([], 1)['entries'];
check($first === [] && Changes::history([], 2)['entries'][0]['changes'] === Review::compare(Review::empty(), Revisions::get(1)['document']), 'history: revision 1 against an empty document');
$one = Changes::history(['object' => 'chk.example.test']);
check(array_column($one['entries'], 'revision') === [$r3, $r2, $r1] && !array_filter(array_merge(...array_column($one['entries'], 'changes')), fn($x) => $x['name'] !== 'chk.example.test'),
    'history: one site by host name, only its items');
check(array_column(Changes::history(['object' => $sid])['entries'], 'revision') === [$r3, $r2, $r1], 'history: one site by id');
check(array_column(Changes::history(['object' => 'chk-b'])['entries'], 'revision') === [$r1], 'history: one backend by name');
$set = Changes::history(['object' => 'settings']);
check(($set['entries'][0]['revision'] ?? null) === $r4 && $lines($set['entries'][0]['changes']) === ['~ setting acme_email'], 'history: the settings');
$op = Changes::history(['opens_only' => true]);
check(in_array($r1, array_column($op['entries'], 'revision'), true) && in_array($r2, array_column($op['entries'], 'revision'), true)
    && !in_array($r3, array_column($op['entries'], 'revision'), true) && !array_filter(array_merge(...array_column($op['entries'], 'changes')), fn($x) => !$x['opens']),
    'history: opens_only lists only the revisions and items that widened access');
check(array_column(Changes::history(['object' => 'chk.example.test', 'opens_only' => true])['entries'], 'revision') === [$r2, $r1], 'history: one site, only when it was opened');
foreach ([$r1 => 3, $r2 => 4, $r3 => 5] as $rev => $day) DB::q('UPDATE config_revisions SET created_at = ?::timestamptz WHERE id = ?', ["2026-11-0{$day}T10:00:00.250Z", $rev]);   // a second apart at least
$t2 = Changes::history([], $r2 + 1, 1)['entries'][0]['created_at'];   // as a client reads it: to the second
check($t2 === '2026-11-04T10:00:00Z', 'history: created_at in ISO 8601, UTC');
check(array_column(Changes::history(['until' => $t2, 'object' => 'chk.example.test'])['entries'], 'revision') === [$r2, $r1]
    && array_column(Changes::history(['since' => $t2, 'object' => 'chk.example.test'])['entries'], 'revision') === [$r3, $r2], 'history: since and until');
try { Changes::history(['since' => 'not a time']); check(false, 'a bad time'); } catch (InvalidArgumentException) { check(true, 'history: a bad time is refused'); }

// clean up: the faked releases, the sessions and the viewer
@unlink(PSPM_NGINX . '/current');
exec('rm -rf ' . escapeshellarg($rels));
DB::q('DELETE FROM sessions WHERE id_hash = ?', [hash('sha256', $admin)]);
DB::q('DELETE FROM users WHERE id = ?', [$vid]);
echo "changes checks passed\n";
