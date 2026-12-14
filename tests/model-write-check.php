<?php
// The model functions behind the MCP write tools, against the smoke-test database (run by
// tests/smoke.sh after the access-link checks, with the UI on 127.0.0.1:8080). Every
// object it creates is removed again at the end.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';
putenv('PSPM_ACTOR=model-write-check');
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }

$mcp = ['via' => 'mcp', 'token' => 'smoke', 'tool' => 'test'];
// everything a write can touch, to prove that a dry run (or a refusal) wrote nothing
$state = fn() => json_enc([DB::all('SELECT id, config, updated_at FROM sites ORDER BY id'), DB::all('SELECT host, site_id FROM site_hosts ORDER BY host'),
    DB::all('SELECT id, config, updated_at FROM backends ORDER BY id'),
    DB::all('SELECT id, name, config, updated_at, client_secret_enc, cookie_secret_enc FROM oauth_providers ORDER BY id'),
    DB::all("SELECT value, updated_at FROM settings WHERE key = 'global'"), DB::val('SELECT max(id) FROM audit_log')]);
$unchanged = function (callable $op, string $what) use ($state): array {
    $before = $state();
    $r = $op();
    check($state() === $before, "$what: nothing written");
    return $r;
};
$audit = function (string $action): array {
    $r = DB::one('SELECT actor, object, details FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1', [$action]);
    return $r ? ['details' => json_dec($r['details'])] + $r : [];
};
$cfg = function (array $o): array { unset($o['id'], $o['updated_at']); return $o; };
$same = fn(mixed $a, mixed $b) => json_canonical($a, false) === json_canonical($b, false);   // jsonb keeps no key order
$admin = Settings::global()['admin_host'];
check($admin !== '', "the admin host name is set ($admin)");

echo "--- backends\n";
$bIn = ['name' => 'mw-app', 'servers' => [['addr' => '203.0.113.10:8080']], 'protocol' => 'http'];
$r = $unchanged(fn() => Model::createBackend($bIn, true, $mcp), 'createBackend dry run');
check($r['ok'] && $r['kind'] === 'backend' && $r['id'] === null && $r['before'] === null && $r['after'] === Validate::backend($bIn)[0], 'createBackend dry run: ok, the normalised backend');
$r = Model::createBackend($bIn, false, $mcp);
$bid = (string)$r['id'];
check($r['ok'] && Validate::uuid($bid) && $r['updated_at'] === Model::backend($bid)['updated_at'] && $same($cfg(Model::backend($bid)), $r['after']), 'createBackend saves; updated_at as Model::backend() returns it');
[$uiId] = Model::saveBackend(null, Validate::backend(['name' => 'mw-ui'] + $bIn)[0], null);   // the same input through the editor's path
check($same(array_replace($cfg(Model::backend($uiId)), ['name' => 'mw-app']), $cfg(Model::backend($bid))), 'createBackend stores what the backend editor stores for the same input');
check(($a = $audit('backend.create')) && $a['object'] === 'backend:mw-ui' && DB::val("SELECT details->>'via' FROM audit_log WHERE action = 'backend.create' AND object = 'backend:mw-app'") === 'mcp',
    'the audit entry carries the MCP details');
$r = $unchanged(fn() => Model::createBackend($bIn, false, $mcp), 'createBackend repeated');
check(!$r['ok'] && str_contains((string)$r['error'], 'exists') && $r['id'] === $bid, 'a repeated create: "exists", with the existing id');
$r = $unchanged(fn() => Model::createBackend($bIn + ['servers_extra' => 1, 'tls' => ['x' => 1]], false, $mcp), 'createBackend with unknown fields');
check(!$r['ok'] && $r['error'] === 'Unknown fields: servers_extra, tls.', 'unknown fields are refused, not dropped');
$r = $unchanged(fn() => Model::createBackend(['name' => 'mw-bad', 'servers' => [['addr' => 'nowhere']]], false, $mcp), 'createBackend invalid');
check(!$r['ok'] && isset($r['errors']['servers.0'], $r['errors']['servers']), 'validation errors by field');
check(Model::resolveBackend('mw-app')['id'] === $bid && Model::resolveBackend($bid)['name'] === 'mw-app' && Model::resolveBackend('mw-none') === null, 'resolveBackend: by name or id');
$exp = Model::backend($bid)['updated_at'];
$r = $unchanged(fn() => Model::updateBackend('mw-app', '2000-01-01 00:00:00+00', ['keepalive' => 4], false, $mcp), 'updateBackend stale');
check(!$r['ok'] && $r['error'] === Model::STALE['backend'], 'updateBackend: a stale expected is refused');
$patch = ['servers' => [['addr' => '203.0.113.11:8080'], ['addr' => '203.0.113.12:8080', 'backup' => true]], 'keepalive' => 4];
$r = $unchanged(fn() => Model::updateBackend('mw-app', $exp, $patch, true, $mcp), 'updateBackend dry run');
check($r['ok'] && count($r['after']['servers']) === 2 && $r['after']['servers'][1]['backup'] === true && $r['before']['servers'][0]['addr'] === '203.0.113.10:8080',
    'updateBackend dry run: the servers list replaced as a whole');
$r = Model::updateBackend('mw-app', $exp, $patch, false, $mcp);
check($r['ok'] && $same($cfg(Model::backend($bid)), $r['after']) && $r['after'] === Validate::backend(json_merge_patch($cfg(Model::backend($uiId)), $patch + ['name' => 'mw-app']))[0],
    'updateBackend saves what Validate::backend() gives for the merged input');
check(($a = $audit('backend.update')) && $a['details']['fields'] === ['keepalive', 'servers'] && $a['details']['tool'] === 'test', 'the audit entry names the changed fields');
$r = $unchanged(fn() => Model::updateBackend('mw-app', $exp, ['keepalive' => 8], false, $mcp), 'updateBackend repeated');
check(!$r['ok'] && $r['error'] === Model::STALE['backend'], 'a repeated change fails on expected');
$r = $unchanged(fn() => Model::updateBackend('mw-app', Model::backend($bid)['updated_at'], ['name' => 'mw-ui'], false, $mcp), 'updateBackend to a taken name');
check(!$r['ok'] && ($r['errors']['name'] ?? '') === 'A backend with this name exists.', 'a duplicate name is refused');
$r = Model::updateBackend('mw-app', Model::backend($bid)['updated_at'], ['keepalive' => 4], false, $mcp);
check($r['ok'] && $r['notes'] === ['Nothing changed.'] && $r['updated_at'] === Model::backend($bid)['updated_at'], 'nothing changed: nothing saved, updated_at stays');

echo "--- sites\n";
$sIn = ['hosts' => ['mw.pspm.test'], 'description' => 'model write check', 'access' => ['conditions' => ['lan']]];
$r = $unchanged(fn() => Model::createSite($sIn, 'mw-app', null, true, $mcp), 'createSite dry run');
$ui = Validate::site(json_merge_patch(Validate::defaultSite(), $sIn + ['proxy' => ['backend' => $bid]]), array_keys(Model::backends()));
check($r['ok'] && $r['kind'] === 'site' && $r['after'] === $ui[0] && $ui[1] === [], 'createSite dry run: the site Validate::site() gives for the patch over the defaults');
check($r['after']['access']['denied'] === '403' && $r['after']['access']['conditions'] === ['lan'] && $r['after']['routes'][0]['id'] === 'r1', 'the defaults fill what the patch leaves out');
$r = Model::createSite($sIn, 'mw-app', null, false, $mcp);
$sid = (string)$r['id'];
check($r['ok'] && $same($cfg(Model::site($sid)), $r['after']) && $r['updated_at'] === Model::site($sid)['updated_at'] && $r['after']['proxy']['backend'] === $bid, 'createSite saves');
[$uiSid] = Model::saveSite(null, Validate::site(json_merge_patch(Validate::defaultSite(), ['hosts' => ['mw-ui.pspm.test']] + $sIn + ['proxy' => ['backend' => $bid]]), [$bid])[0], null);
check($same(array_replace($cfg(Model::site($uiSid)), ['hosts' => ['mw.pspm.test']]), $cfg(Model::site($sid))), 'createSite stores what the editor\'s validation and save store for the same input');
$r = $unchanged(fn() => Model::createSite($sIn, 'mw-app', null, false, $mcp), 'createSite repeated');
check(!$r['ok'] && $r['error'] === 'Site mw.pspm.test exists already.' && $r['id'] === $sid, 'a repeated create: "exists", with the existing id');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw2.pspm.test', 'mw.pspm.test']], 'mw-app', null, false, $mcp), 'createSite host taken');
check(!$r['ok'] && str_starts_with($r['errors']['hosts'] ?? '', 'Host name already used by another site: mw.pspm.test'), 'a host name of another site is refused');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw2.pspm.test', $admin]], 'mw-app', null, false, $mcp), 'createSite admin host');
check(!$r['ok'] && ($r['errors']['hosts'] ?? '') === "$admin is the admin host name.", 'the admin host name is refused');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw2.pspm.test']], 'mw-nothing', null, false, $mcp), 'createSite unknown backend');
check(!$r['ok'] && ($r['errors']['backend'] ?? '') === 'There is no backend mw-nothing.', 'an unknown backend is refused');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw2.pspm.test'], 'tls' => ['mode' => 'none', 'cert' => 'x']], 'mw-app', null, false, $mcp), 'createSite unknown field');
check(!$r['ok'] && $r['error'] === 'Unknown field: tls.cert.', 'an unknown site field is refused');
$nb = ['name' => 'mw-new', 'servers' => [['addr' => '203.0.113.20:443']], 'protocol' => 'https', 'tls_verify' => 'system'];
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw-new.pspm.test'], 'tls' => ['mode' => 'none']], null, $nb, true, $mcp), 'createSite with a new backend, dry run');
check($r['ok'] && Validate::uuid($r['new_backend']['id'] ?? null) && $r['after']['proxy']['backend'] === $r['new_backend']['id'] && $r['after']['port80'] === 'serve',
    'createSite with new_backend, dry run: the site points at the new backend; adjusted values show (port 80 served without TLS)');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['bad host'], 'tls' => ['mode' => 'none']], null, $nb, false, $mcp), 'createSite with a new backend, invalid site');
check(!$r['ok'] && isset($r['errors']['hosts']) && !Model::resolveBackend('mw-new'), 'an invalid site creates no backend either');
$r = Model::createSite(['hosts' => ['mw-new.pspm.test'], 'tls' => ['mode' => 'none']], null, $nb, false, $mcp);
$newSid = (string)$r['id'];
$nbRow = Model::resolveBackend('mw-new');
check($r['ok'] && $nbRow && $nbRow['id'] === $r['new_backend']['id'] && Model::site($newSid)['proxy']['backend'] === $nbRow['id'], 'createSite with new_backend: both saved, the site on the new backend');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['mw3.pspm.test']], 'mw-app', $nb, false, $mcp), 'createSite with both backends');
check(!$r['ok'] && str_contains((string)$r['error'], 'not both'), 'an existing and a new backend at once is refused');
check(Model::resolveSite('mw.pspm.test')['id'] === $sid && Model::resolveSite('MW.pspm.test')['id'] === $sid && Model::resolveSite($sid)['id'] === $sid && Model::resolveSite('mw-none.pspm.test') === null,
    'resolveSite: by id or primary host name');

// updateSite
$exp = Model::site($sid)['updated_at'];
$r = $unchanged(fn() => Model::updateSite('mw.pspm.test', '2000-01-01 00:00:00+00', ['enabled' => false], false, $mcp), 'updateSite stale');
check(!$r['ok'] && $r['error'] === Model::STALE['site'], 'updateSite: a stale expected is refused');
$patch = ['access' => ['conditions' => ['lan', 'cert']], 'description' => 'changed', 'limits' => ['max_body' => '50m']];
$r = $unchanged(fn() => Model::updateSite('mw.pspm.test', $exp, $patch, true, $mcp), 'updateSite dry run');
check($r['ok'] && $r['after']['access']['conditions'] === ['lan', 'cert'] && $r['after']['access']['denied'] === '403' && $r['after']['limits']['rate'] === 'standard',
    'updateSite dry run: objects merge key by key');
$r = Model::updateSite('mw.pspm.test', $exp, $patch, false, $mcp);
$cur = $cfg(Model::site($sid));
check($r['ok'] && $same($cur, $r['after']) && $r['after'] === Validate::site(json_merge_patch($r['before'], $patch), [$bid, $uiId, $nbRow['id']])[0], 'updateSite saves what Validate::site() gives for the merged site');
check(($a = $audit('site.update')) && $a['actor'] === 'model-write-check' && $a['details']['fields'] === ['description', 'access.conditions', 'limits.max_body'] && $a['details']['via'] === 'mcp',
    'the audit entry names the changed fields');
$r = $unchanged(fn() => Model::updateSite('mw.pspm.test', $exp, ['description' => 'again'], false, $mcp), 'updateSite repeated');
check(!$r['ok'] && $r['error'] === Model::STALE['site'], 'a repeated change fails on expected');
$r = $unchanged(fn() => Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['access' => ['conditions' => ['cert']], 'client_certs' => 'off'], false, $mcp), 'updateSite cert without certificates');
check(!$r['ok'] && isset($r['errors']['client_certs']), 'a policy with cert on a site that does not request certificates is refused');
$r = $unchanged(fn() => Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['access' => ['signin' => ['mode' => 'required', 'provider' => '00000000-0000-4000-8000-000000000009']]], false, $mcp), 'updateSite unknown provider');
check(!$r['ok'] && ($r['errors']['access.signin.provider'] ?? '') === 'Choose a sign-in provider (Sign-in page).', 'sign-in at a provider that does not exist is refused');
$r = Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['routes' => [['id' => 'r1', 'paths' => ['/']], ['id' => 'r1', 'paths' => ['/api/']], ['paths' => ['/x/']]]], false, $mcp);
check($r['ok'] && array_column($r['after']['routes'], 'id') === ['r1', 'r2', 'r3'], 'route ids stay unique: a repeated or missing id gets the next free one');

// addSiteHosts
$exp = Model::site($sid)['updated_at'];
$r = Model::addSiteHosts('mw.pspm.test', $exp, ['WWW.mw.pspm.test', 'mw.pspm.test'], false, $mcp);
check($r['ok'] && Model::site($sid)['hosts'] === ['mw.pspm.test', 'www.mw.pspm.test'] && $r['notes'] === ['mw.pspm.test is already a host name of this site.'],
    'addSiteHosts: appended, hosts[0] stays, a name the site has is a note');
check(($a = $audit('site.update')) && $a['details']['hosts_added'] === ['www.mw.pspm.test'] && $a['details']['fields'] === ['hosts'], 'the audit entry lists the added host names');
$r = $unchanged(fn() => Model::addSiteHosts('mw.pspm.test', Model::site($sid)['updated_at'], ['www.mw.pspm.test'], false, $mcp), 'addSiteHosts retry');
check($r['ok'] && $r['notes'] === ['www.mw.pspm.test is already a host name of this site.', 'Nothing changed.'], 'a retry is safe: reported, nothing saved');
$r = $unchanged(fn() => Model::addSiteHosts('mw.pspm.test', Model::site($sid)['updated_at'], ['mw-new.pspm.test'], false, $mcp), 'addSiteHosts host of another site');
check(!$r['ok'] && str_contains($r['errors']['hosts'] ?? '', 'mw-new.pspm.test'), 'a host name of another site is refused');

echo "--- routes\n";
$exp = Model::site($sid)['updated_at'];
$route = ['match' => 'prefix', 'paths' => ['/app/'], 'action' => 'proxy', 'strip_prefix' => true, 'overrides' => ['read_timeout' => 300, 'backend' => $nbRow['id']]];
$r = $unchanged(fn() => Model::setRoute('mw.pspm.test', $exp, $route, true, $mcp), 'setRoute dry run');
check($r['ok'] && end($r['after']['routes'])['id'] === 'r4' && end($r['after']['routes'])['strip_prefix'] === true && $r['notes'] === ['Route r4 added at the end.'], 'setRoute without an id: appended with the next free id');
$r = Model::setRoute('mw.pspm.test', $exp, $route, false, $mcp);
check($r['ok'] && array_column(Model::site($sid)['routes'], 'id') === ['r1', 'r2', 'r3', 'r4'] && $audit('site.update')['details']['route'] === 'r4', 'setRoute saves the new route');
$r = Model::setRoute('mw.pspm.test', $r['updated_at'], ['id' => 'r2', 'match' => 'exact', 'paths' => ['/api'], 'action' => 'status', 'status' => 410], false, $mcp);
$r2 = Model::site($sid)['routes'][1];
check($r['ok'] && $r2['id'] === 'r2' && $r2['action'] === 'status' && $r2['status'] === 410 && $r2['match'] === 'exact' && $r['notes'] === ['Route r2 replaced.'], 'setRoute with an id: the route replaced whole');
$r = $unchanged(fn() => Model::setRoute('mw.pspm.test', Model::site($sid)['updated_at'], ['id' => 'r9', 'paths' => ['/z/']], false, $mcp), 'setRoute unknown id');
check(!$r['ok'] && str_contains((string)$r['error'], 'has no route r9'), 'setRoute with an id the site does not have is refused');
$r = $unchanged(fn() => Model::setRoute('mw.pspm.test', Model::site($sid)['updated_at'], ['paths' => ['/login/'], 'overrides' => ['access' => ['signin' => 'required']]], false, $mcp), 'setRoute sign-in without provider');
check(!$r['ok'] && str_starts_with($r['errors']['routes.4.signin'] ?? '', 'This route signs in'), 'a route that signs in on a site without a provider is refused (the whole site validated again)');
$r = $unchanged(fn() => Model::setRoute('mw.pspm.test', Model::site($sid)['updated_at'], ['paths' => ['/a/'], 'overrides' => ['host' => 'x']], false, $mcp), 'setRoute unknown field');
check(!$r['ok'] && $r['error'] === 'Unknown field: overrides.host.', 'an unknown route field is refused');
$r = Model::removeRoute('mw.pspm.test', Model::site($sid)['updated_at'], 'r3', false, $mcp);
check($r['ok'] && array_column(Model::site($sid)['routes'], 'id') === ['r1', 'r2', 'r4'] && $audit('site.update')['details']['route']['paths'] === ['/x/'], 'removeRoute; the audit entry keeps the route');
$r = Model::setRoute('mw.pspm.test', Model::site($sid)['updated_at'], ['paths' => ['/b/']], false, $mcp);
check($r['ok'] && array_column(Model::site($sid)['routes'], 'id') === ['r1', 'r2', 'r4', 'r5'], 'the next free id is one more than the highest (a removed id is not reused)');
$r = $unchanged(fn() => Model::removeRoute('mw.pspm.test', Model::site($sid)['updated_at'], 'r3', false, $mcp), 'removeRoute again');
check(!$r['ok'] && str_contains((string)$r['error'], 'already gone'), 'removing a removed route: "already gone"');
$r = Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['routes' => [Model::site($sid)['routes'][0]]], false, $mcp);
check($r['ok'] && count(Model::site($sid)['routes']) === 1, 'the order and number of routes change with updateSite');
$r = $unchanged(fn() => Model::removeRoute('mw.pspm.test', Model::site($sid)['updated_at'], 'r1', false, $mcp), 'removeRoute last');
check(!$r['ok'] && ($r['errors']['routes'] ?? '') === 'An enabled site needs at least one route.', 'the last route of an enabled site cannot be removed');

echo "--- deleting, the audit entry, revert\n";
$r = $unchanged(fn() => Model::removeBackend('mw-app', Model::backend($bid)['updated_at'], false, $mcp), 'removeBackend in use');
check(!$r['ok'] && str_starts_with((string)$r['error'], 'Still used by: ') && str_contains($r['error'], 'mw-ui.pspm.test') && str_contains($r['error'], 'mw.pspm.test'), 'a backend in use is refused, with the sites');
$r = $unchanged(fn() => Model::removeSite('mw-new.pspm.test', '2000-01-01 00:00:00+00', false, $mcp), 'removeSite stale');
check(!$r['ok'] && $r['error'] === Model::STALE['site'], 'removeSite: a stale expected is refused');
$r = $unchanged(fn() => Model::removeSite('mw-new.pspm.test', Model::site($newSid)['updated_at'], true, $mcp), 'removeSite dry run');
check($r['ok'] && $r['before']['hosts'] === ['mw-new.pspm.test'] && $r['after'] === null, 'removeSite dry run: what goes');
[$rev, $errs] = Revisions::commit('model write check');
check($rev && !$errs, "a revision with the new sites ($rev" . ($errs ? ': ' . implode('; ', $errs) : '') . ')');
$keep = Model::site($newSid);
$r = Model::removeSite('mw-new.pspm.test', $keep['updated_at'], false, $mcp);
check($r['ok'] && !Model::site($newSid) && !DB::val("SELECT 1 FROM site_hosts WHERE host = 'mw-new.pspm.test'"), 'removeSite deletes the site and its host names');
$a = $audit('site.delete');
check($a['object'] === 'site:mw-new.pspm.test' && $same($a['details']['config'], ['id' => $newSid] + $cfg($keep)) && $a['details']['via'] === 'mcp', 'the audit entry holds the deleted configuration');
$r = $unchanged(fn() => Model::removeSite('mw-new.pspm.test', $keep['updated_at'], false, $mcp), 'removeSite again');
check(!$r['ok'] && $r['error'] === 'Site mw-new.pspm.test is already gone.', 'a delete of a deleted site: "already gone"');
$r = Model::removeBackend('mw-new', Model::resolveBackend('mw-new')['updated_at'], false, $mcp);
check($r['ok'] && !Model::resolveBackend('mw-new') && $audit('backend.delete')['details']['config']['servers'][0]['addr'] === '203.0.113.20:443', 'removeBackend once unused; the audit entry holds the configuration');
$r = $unchanged(fn() => Model::removeBackend('mw-new', '', false, $mcp), 'removeBackend again');
check(!$r['ok'] && $r['error'] === 'Backend mw-new is already gone.', 'a delete of a deleted backend: "already gone"');
Revisions::revertTo($rev);
check($same($cfg(Model::site($newSid)), $cfg($keep)) && Model::resolveBackend('mw-new') && Model::resolveSite('mw-new.pspm.test')['id'] === $newSid, 'Revisions::revertTo() brings the removed site and backend back');

echo "--- sign-in providers\n";
$pIn = ['name' => 'MW staff', 'tenant_id' => '0000aaaa-11bb-22cc-33dd-444444eeeeee', 'client_id' => '0000aaaa-11bb-22cc-33dd-555555ffffff', 'signin_host' => 'auth.mw.pspm.test',
    'email_domains' => ['pspm.test']];
$r = $unchanged(fn() => Signin::createProvider($pIn + ['client_secret' => 'x'], false, $mcp), 'createProvider with a secret');
check(!$r['ok'] && $r['error'] === Signin::NO_SECRET_INPUT, 'a client secret is never accepted');
$r = $unchanged(fn() => Signin::createProvider($pIn, true, $mcp), 'createProvider dry run');
[$uiP] = Signin::validate($pIn);
check($r['ok'] && $r['kind'] === 'signin_provider' && array_diff_key($r['after'], ['port' => 1]) === array_diff_key($uiP, ['port' => 1]) && $r['after']['port'] === Signin::nextPort(),
    'createProvider dry run: what Signin::validate() gives, with the port it would get');
$r = $unchanged(fn() => Signin::createProvider(['signin_host' => $admin] + $pIn, false, $mcp), 'createProvider on the admin host');
check(!$r['ok'] && ($r['errors']['signin_host'] ?? '') === Signin::ADMIN_HOST_MCP, 'the admin host name as sign-in host is refused through MCP');
$r = Signin::createProvider($pIn, false, $mcp);
$pid = (string)$r['id'];
$row = DB::one('SELECT client_secret_enc, cookie_secret_enc, config FROM oauth_providers WHERE id = ?', [$pid]);
check($r['ok'] && $row['client_secret_enc'] === null && str_starts_with((string)$row['cookie_secret_enc'], 'v1:') && json_dec($row['config'])['port'] === $r['after']['port']
    && $r['updated_at'] === Signin::provider($pid)['updated_at'] && Signin::provider($pid)['has_secret'] === false, 'createProvider: saved without a client secret; port and cookie secret as the UI assigns them');
$r = $unchanged(fn() => Signin::createProvider($pIn, false, $mcp), 'createProvider repeated');
check(!$r['ok'] && $r['error'] === 'Provider MW staff exists already.' && $r['id'] === $pid, 'a repeated create: "exists", with the existing id');
check(Signin::resolve('MW staff')['id'] === $pid && Signin::resolve('mw staff')['id'] === $pid && Signin::resolve($pid)['name'] === 'MW staff', 'Signin::resolve: by id or name');
[, $errs] = Revisions::commit('needs the secret');
check(in_array('Provider MW staff has no client secret yet: enter it on Sign-in.', $errs, true), 'Ready to apply refuses while a provider has no client secret');
$p0 = Signin::provider($pid);
$r = $unchanged(fn() => Signin::updateProvider('MW staff', '2000-01-01 00:00:00+00', ['session_hours' => 12], false, $mcp), 'updateProvider stale');
check(!$r['ok'] && $r['error'] === Model::STALE['signin_provider'], 'updateProvider: a stale expected is refused');
$r = $unchanged(fn() => Signin::updateProvider('MW staff', $p0['updated_at'], ['client_secret' => 'x'], false, $mcp), 'updateProvider with a secret');
check(!$r['ok'] && $r['error'] === Signin::NO_SECRET_INPUT, 'updateProvider: no secret either');
$r = $unchanged(fn() => Signin::updateProvider('MW staff', $p0['updated_at'], ['port' => 5000], false, $mcp), 'updateProvider port');
check(!$r['ok'] && $r['error'] === 'Unknown field: port.', 'the port is not writable');
$r = Signin::updateProvider('MW staff', $p0['updated_at'], ['session_hours' => 12, 'email_domains' => ['pspm.test', 'mw.pspm.test']], false, $mcp);
$row2 = DB::one('SELECT client_secret_enc, cookie_secret_enc FROM oauth_providers WHERE id = ?', [$pid]);
$p1 = Signin::provider($pid);
check($r['ok'] && $p1['session_hours'] === 12 && $p1['email_domains'] === ['pspm.test', 'mw.pspm.test'] && $p1['port'] === $p0['port']
    && $row2['cookie_secret_enc'] === $row['cookie_secret_enc'] && $row2['client_secret_enc'] === null && $audit('signin.update')['details']['fields'] === ['email_domains', 'session_hours'],
    'updateProvider: merged; the port and both secrets stay');
// a site that signs in only on a route, outside the cookie domain: caught at save time now (it used to wait for Ready to apply)
$r = $unchanged(fn() => Model::updateSite('mw-ui.pspm.test', Model::site($uiSid)['updated_at'], ['hosts' => ['mw-ui.pspm.test', 'mw-ui.other.test'], 'access' => ['signin' => ['provider' => $pid]],
    'routes' => [['paths' => ['/'], 'overrides' => ['access' => ['signin' => 'required']]]]], false, $mcp), 'a route that signs in, a host outside the cookie domain');
check(!$r['ok'] && ($r['errors']['access.signin.provider'] ?? '') === 'mw-ui.pspm.test, mw-ui.other.test are outside the cookie domain of provider MW staff (mw.pspm.test): add that domain to the provider under More domains (Sign-in).',
    'a route that signs in: every host must be inside the cookie domain');
// more domains: other.test gets its own sign-in host; the same site passes then; without them the stored form is as before
$p2 = Signin::provider($pid);
$r = Signin::updateProvider('MW staff', $p2['updated_at'], ['extra_domains' => [['signin_host' => 'auth.other.test']]], false, $mcp);
$xcfg = json_dec(DB::val('SELECT config FROM oauth_providers WHERE id = ?', [$pid]));
check($r['ok'] && $xcfg['extra_domains'] === [['signin_host' => 'auth.other.test', 'cookie_domain' => 'other.test']] && $audit('signin.update')['details']['fields'] === ['extra_domains'],
    'updateProvider: one more domain, the cookie domain from the sign-in host');
$r = Model::updateSite('mw-ui.pspm.test', Model::site($uiSid)['updated_at'], ['hosts' => ['ui.mw.pspm.test', 'mw-ui.other.test'], 'access' => ['signin' => ['provider' => $pid]],
    'routes' => [['paths' => ['/'], 'overrides' => ['access' => ['signin' => 'required']]]]], true, $mcp);
check($r['ok'], 'a site in both domains of the provider passes (dry run): ' . json_encode($r['errors'] ?? $r['error'] ?? null));
$r = $unchanged(fn() => Model::updateSite('mw-ui.pspm.test', Model::site($uiSid)['updated_at'], ['hosts' => ['mw-ui.pspm.test', 'auth.other.test']], false, $mcp), 'a site on a more sign-in host');
check(!$r['ok'] && str_contains(json_encode($r['errors'] ?? $r['error'] ?? ''), 'auth.other.test is the sign-in host of provider MW staff'), 'a site may not use a more sign-in host');
$r = Signin::updateProvider('MW staff', Signin::provider($pid)['updated_at'], ['extra_domains' => []], false, $mcp);
check($r['ok'] && !array_key_exists('extra_domains', json_dec(DB::val('SELECT config FROM oauth_providers WHERE id = ?', [$pid]))),
    'updateProvider: without more domains the stored form has no extra_domains (as before)');
$r = Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['access' => ['signin' => ['mode' => 'alternative', 'provider' => $pid]]], false, $mcp);
check($r['ok'], 'a site signs in at the provider');
$r = $unchanged(fn() => Model::addSiteHosts('mw.pspm.test', Model::site($sid)['updated_at'], ['mw.other.test'], false, $mcp), 'addSiteHosts outside the cookie domain');
check(!$r['ok'] && str_contains($r['errors']['access.signin.provider'] ?? '', 'mw.other.test is outside the cookie domain of provider MW staff'), 'addSiteHosts: a host outside the provider\'s cookie domain is refused');
$r = $unchanged(fn() => Model::createSite(['hosts' => ['auth.mw.pspm.test']], 'mw-app', null, false, $mcp), 'createSite on a sign-in host');
check(!$r['ok'] && ($r['errors']['hosts'] ?? '') === 'auth.mw.pspm.test is the sign-in host of provider MW staff.', 'a sign-in host cannot be a site\'s host name');
$r = $unchanged(fn() => Signin::removeProvider('MW staff', Signin::provider($pid)['updated_at'], false, $mcp), 'removeProvider in use');
check(!$r['ok'] && $r['error'] === 'Still used by: mw.pspm.test', 'a provider in use is refused');

echo "--- proxy settings\n";
$g0 = Settings::global();
$gExp = (string)Settings::globalUpdatedAt();
foreach (['admin_host' => 'evil.pspm.test', 'admin_access' => ['public'], 'lan_ranges' => ['0.0.0.0/0']] as $k => $v) {
    $r = $unchanged(fn() => Settings::updateProxySettings($gExp, ['acme_email' => 'ops@pspm.test', $k => $v], false, $mcp), "updateProxySettings $k");
    check(!$r['ok'] && str_starts_with((string)$r['error'], "Not writable through MCP: $k."), "$k is refused and stays as stored");
}
$r = $unchanged(fn() => Settings::updateProxySettings('2000-01-01 00:00:00+00', ['acme_email' => 'ops@pspm.test'], false, $mcp), 'updateProxySettings stale');
check(!$r['ok'] && $r['error'] === Model::STALE['setting'], 'updateProxySettings: a stale expected is refused');
$r = $unchanged(fn() => Settings::updateProxySettings($gExp, ['acme_email' => 'not an address'], false, $mcp), 'updateProxySettings invalid');
check(!$r['ok'] && isset($r['errors']['acme_email']), 'an invalid value is refused by Validate::global()');
$gp = ['acme_email' => 'ops@pspm.test', 'hsts' => ['max_age' => 600], 'rate_strict' => ['rate' => 5]];
$r = $unchanged(fn() => Settings::updateProxySettings($gExp, $gp, true, $mcp), 'updateProxySettings dry run');
check($r['ok'] && $r['id'] === 'global' && $r['kind'] === 'setting' && $r['after']['hsts'] === ['enabled' => $g0['hsts']['enabled'], 'max_age' => 600, 'include_subdomains' => $g0['hsts']['include_subdomains']]
    && $r['after']['rate_strict'] === ['rate' => 5, 'burst' => $g0['rate_strict']['burst']], 'updateProxySettings dry run: merged key by key');
$r = Settings::updateProxySettings($gExp, $gp, false, $mcp);
$g1 = DB::one("SELECT value, updated_at, updated_by FROM settings WHERE key = 'global'");
check($r['ok'] && $same(json_dec($g1['value']), $r['after']) && $same($r['after'], array_replace(Validate::global(json_merge_patch($g0, $gp))[0], array_intersect_key($g0, ['admin_host' => 1, 'admin_access' => 1, 'lan_ranges' => 1])))
    && $r['updated_at'] === $g1['updated_at'] && $g1['updated_by'] === 'model-write-check', 'updateProxySettings saves what Validate::global() gives; updated_by is the actor');
check($same(array_intersect_key(json_dec($g1['value']), ['admin_host' => 1, 'admin_access' => 1, 'lan_ranges' => 1]), array_intersect_key($g0, ['admin_host' => 1, 'admin_access' => 1, 'lan_ranges' => 1])),
    'admin_host, admin_access and lan_ranges are unchanged after the write');
check($audit('settings.update')['details']['fields'] === ['acme_email', 'hsts.max_age', 'rate_strict.rate'], 'the audit entry names the changed settings');
$r = Settings::updateProxySettings($r['updated_at'], ['hsts' => null, 'rate_strict' => null], false, $mcp);
check($r['ok'] && $r['after']['hsts'] === Settings::GLOBAL_DEFAULTS['hsts'] && $r['after']['rate_strict'] === Settings::GLOBAL_DEFAULTS['rate_strict'], 'null removes a setting: back to its default');
check(Settings::saveGlobal($g0, '2000-01-01 00:00:00+00') === 'Someone else changed the settings meanwhile. Reload and edit again.', 'Settings::saveGlobal() with a stale expected refuses');
check(Settings::saveGlobal($g0, (string)Settings::globalUpdatedAt()) === null && $same(Settings::global(), $g0), 'and saves with the current one');

echo "--- the pages\n";
$token = Crypto::token(32); $csrf = Crypto::token(24);
DB::q("INSERT INTO sessions (id_hash, user_id, stage, csrf, ip, user_agent, reauth_at) VALUES (?, (SELECT id FROM users WHERE username = 'admin'), 'full', ?, '127.0.0.1', 'model-write-check', now())",
    [hash('sha256', $token), $csrf]);
$ui = function (string $method, string $path, array $form = []) use ($token, $csrf): array {
    $ch = curl_init('http://127.0.0.1:8080' . $path);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => ['Cookie: ' . Auth::COOKIE . '=' . $token]]);
    if ($method === 'POST') { curl_setopt($ch, CURLOPT_POST, true); curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query(['_csrf' => $csrf] + $form)); }
    $res = (string)curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE); $hs = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    $flash = preg_match('/^Set-Cookie: __Host-pspm-flash=([^;]+)/mi', substr($res, 0, $hs), $m) ? json_dec((string)base64_decode(rawurldecode($m[1])))[1] : null;
    return [$code, substr($res, $hs), $flash];
};
[$c, $b] = $ui('GET', '/signin');
check($c === 200 && str_contains($b, 'Client secret missing') && str_contains($b, 'href="/signin?id=' . $pid . '">Enter the client secret'), 'Sign-in shows "Client secret missing" with the way to enter it');
[$c, $b] = $ui('GET', '/signin?id=' . $pid);
preg_match('/name="updated_at" value="([^"]*)"/', $b, $m);
check($c === 200 && str_contains($b, 'Client secret (missing: enter it)') && ($m[1] ?? '') === Signin::provider($pid)['updated_at'], 'the edit form asks for the missing secret and carries updated_at');
$p = Signin::provider($pid);
$form = ['action' => 'save', 'id' => $pid, 'updated_at' => html_entity_decode($m[1]), 'name' => $p['name'], 'tenant_id' => $p['tenant_id'], 'client_id' => $p['client_id'],
    'signin_host' => $p['signin_host'], 'cookie_domain' => $p['cookie_domain'], 'email_domains' => implode(' ', $p['email_domains']), 'groups_claim' => $p['groups_claim'],
    'email_claim' => $p['email_claim'], 'session_hours' => $p['session_hours'], 'recheck_minutes' => $p['recheck_minutes'], 'start_url' => $p['start_url']];
[$c] = $ui('POST', '/signin', ['updated_at' => '2000-01-01 00:00:00+00', 'client_secret' => 'smoke-client-secret'] + $form);
check($c === 200 && !Signin::provider($pid)['has_secret'], 'the provider form refuses a stale updated_at');
[$c, , $fl] = $ui('POST', '/signin', ['client_secret' => 'smoke-client-secret'] + $form);
$p2 = Signin::provider($pid);
check($c === 303 && $p2['has_secret'] && $same($cfg($p2), array_replace($cfg($p), ['has_secret' => true])) && Crypto::open(DB::val('SELECT client_secret_enc FROM oauth_providers WHERE id = ?', [$pid])) === 'smoke-client-secret',
    'saving only the secret works: the rest stays as it was');
[, $b] = $ui('GET', '/signin');
check(!str_contains($b, 'Client secret missing'), 'no longer missing');
[$rev2, $errs] = Revisions::commit('model write check: the secret is there');
check($rev2 && !$errs, 'Ready to apply works again once the secret is saved');
// deleting from the lists: with the updated_at the list was rendered with
[$c, $b] = $ui('GET', '/sites');
check(str_contains($b, 'name="updated_at" value="' . h(Model::site($uiSid)['updated_at']) . '"'), 'the site list renders the delete button with updated_at');
[$c, , $fl] = $ui('POST', '/sites', ['action' => 'delete', 'id' => $uiSid, 'updated_at' => '2000-01-01 00:00:00+00']);
check($c === 303 && $fl === 'Someone else changed this site meanwhile. Reload and try again.' && Model::site($uiSid), 'deleting a site that changed since the list was rendered is refused');
$keepUi = Model::site($uiSid);
[$c, , $fl] = $ui('POST', '/sites', ['action' => 'delete', 'id' => $uiSid, 'updated_at' => $keepUi['updated_at']]);
$a = $audit('site.delete');
check($c === 303 && !Model::site($uiSid) && $a['actor'] === 'admin' && $same($a['details']['config'], ['id' => $uiSid] + $cfg($keepUi)), 'a UI delete: the audit entry holds the configuration too');
[$c, , $fl] = $ui('POST', '/backends', ['action' => 'delete', 'id' => $uiId, 'updated_at' => '2000-01-01 00:00:00+00']);
check($fl === 'Someone else changed this backend meanwhile. Reload and try again.' && Model::backend($uiId), 'deleting a backend that changed meanwhile is refused');
[$c, , $fl] = $ui('POST', '/backends', ['action' => 'delete', 'id' => $uiId, 'updated_at' => Model::backend($uiId)['updated_at']]);
check(!Model::backend($uiId) && $audit('backend.delete')['details']['config']['name'] === 'mw-ui', 'and deleted with the current one');
// the global settings form passes expected
[$c, $b] = $ui('GET', '/settings');
preg_match('/name="global_updated_at" value="([^"]*)"/', $b, $m);
check(($m[1] ?? null) === h((string)Settings::globalUpdatedAt()), 'the settings form carries the updated_at of the global settings');
$g = Settings::global();
$gForm = ['admin_host' => $g['admin_host'], 'admin_access' => $g['admin_access'], 'acme_email' => 'ui@pspm.test', 'lan_ranges' => implode("\n", $g['lan_ranges']),
    'tls_profile' => $g['tls_profile'], 'security_headers' => '1', 'error_pages' => '1', 'hsts_enabled' => '1', 'hsts_max_age' => $g['hsts']['max_age'], 'hsts_sub' => '1',
    'std_rate' => $g['rate_standard']['rate'], 'std_burst' => $g['rate_standard']['burst'], 'strict_rate' => $g['rate_strict']['rate'], 'strict_burst' => $g['rate_strict']['burst']];
$r = Settings::updateProxySettings((string)Settings::globalUpdatedAt(), ['acme_email' => 'mcp@pspm.test'], false, $mcp);   // saved meanwhile
[$c, $b] = $ui('POST', '/settings', ['global_updated_at' => html_entity_decode($m[1])] + $gForm);
check($c === 200 && str_contains($b, 'Someone else changed the settings meanwhile. Reload and edit again.') && json_dec(DB::val("SELECT value FROM settings WHERE key = 'global'"))['acme_email'] === 'mcp@pspm.test',
    'the settings form does not overwrite a change saved meanwhile');
[$c] = $ui('POST', '/settings', ['global_updated_at' => (string)Settings::globalUpdatedAt()] + $gForm);
check($c === 303 && json_dec(DB::val("SELECT value FROM settings WHERE key = 'global'"))['acme_email'] === 'ui@pspm.test', 'and saves with the current updated_at');
DB::q('DELETE FROM sessions WHERE id_hash = ?', [hash('sha256', $token)]);

echo "--- two writers at once\n";
$env = DB::env();
$other = new PDO((string)getenv('PSPM_DB_DSN'), $env['POSTGRES_USER'] ?? 'pspm', $env['POSTGRES_PASSWORD'] ?? '', [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$exp = Model::site($sid)['updated_at'];
$other->beginTransaction();   // a UI save in progress: the row locked and changed, not committed yet
$other->prepare('SELECT 1 FROM sites WHERE id = ? FOR UPDATE')->execute([$sid]);
$other->prepare("UPDATE sites SET config = jsonb_set(config, '{description}', '\"ui\"'), updated_at = now() WHERE id = ?")->execute([$sid]);
$code = 'require "/src/app/lib/bootstrap.php"; putenv("PSPM_ACTOR=writer-2"); echo json_enc(Model::updateSite($argv[1], $argv[2], ["description" => "mcp"], false, ["via" => "mcp"]));';
$proc = proc_open(['php', '-r', $code, '--', $sid, $exp], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
usleep(1500000);
check(proc_get_status($proc)['running'], 'the second writer waits for the row lock');
$other->commit();
$out = stream_get_contents($pipes[1]); $err = stream_get_contents($pipes[2]);
proc_close($proc);
$r2 = json_decode((string)$out, true);
check(($r2['error'] ?? null) === Model::STALE['site'] && Model::site($sid)['description'] === 'ui', 'then sees the first save and refuses its stale expected: nothing overwritten' . ($err ? " ($err)" : ''));

echo "--- clean up\n";
$r = Model::updateSite('mw.pspm.test', Model::site($sid)['updated_at'], ['access' => ['signin' => ['mode' => 'none', 'provider' => '']]], false, $mcp);
$ok = $r['ok'];
$ok = $ok && Signin::removeProvider('MW staff', Signin::provider($pid)['updated_at'], false, $mcp)['ok'];
check($ok && !Signin::provider($pid) && $audit('signin.delete')['details']['config']['name'] === 'MW staff' && !isset($audit('signin.delete')['details']['config']['client_secret_enc']),
    'removeProvider once unused; the audit entry holds the configuration, no secret');
$r = $unchanged(fn() => Signin::removeProvider('MW staff', '', false, $mcp), 'removeProvider again');
check(!$r['ok'] && $r['error'] === 'Provider MW staff is already gone.', 'a delete of a deleted provider: "already gone"');
foreach (['mw.pspm.test', 'mw-new.pspm.test'] as $h) $ok = $ok && Model::removeSite($h, Model::resolveSite($h)['updated_at'], false, $mcp)['ok'];
foreach (['mw-app', 'mw-new'] as $n) $ok = $ok && Model::removeBackend($n, Model::resolveBackend($n)['updated_at'], false, $mcp)['ok'];
Settings::saveGlobal($g0);
check($ok && !DB::val("SELECT 1 FROM sites WHERE name LIKE 'mw%.pspm.test'") && !DB::val("SELECT 1 FROM backends WHERE name LIKE 'mw-%'") && $same(Settings::global(), $g0),
    'the objects of this check are gone, the settings as before');
echo "model write checks passed\n";
