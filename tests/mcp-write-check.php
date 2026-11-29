<?php
// The MCP write tools over /mcp against the smoke-test database (docs/mcp-connector.md §7.2,
// §7.3, §10, §13): every write tool through the full round trip, merge patches and unknown
// keys, expected, deletes, providers without their secret, what stays in the UI, the
// confirmation summary, the every-field round trip against the UI's path (M12), the check
// tools, and the Changes marker with its tick. Run by tests/smoke.sh after changes-check.
// Under PHP's built-in server this file is also the router of a second endpoint
// (127.0.0.1:8097) whose update_site changes the site inside the write's transaction, before
// the save: a write that is not ok in the second round.
declare(strict_types=1);
require __DIR__ . '/../app/lib/bootstrap.php';

if (PHP_SAPI === 'cli-server') {
    $t = McpTools::get('update_site');
    $real = $t['handler'];
    $t['handler'] = function (array $a, McpContext $ctx) use ($real) {
        DB::q("UPDATE sites SET updated_at = updated_at + interval '1 second' WHERE name = ?", [$a['site']]);   // someone else, between check and save
        return $real($a, $ctx);
    };
    McpTools::register($t);
    set_exception_handler([Mcp::class, 'crash']);
    Mcp::handle();
}

putenv('PSPM_ACTOR=mcp-write-check');
echo "--- MCP write tools\n";
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }

const UI = 'http://127.0.0.1:8080/mcp';
const RT = 'http://127.0.0.1:8097/mcp';

function http(string $url, string $method, array $headers, string $body = ''): array
{
    $ch = curl_init($url);
    $hd = [];
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => 30,
        CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$hd) {
            if (str_contains($line, ':')) { [$k, $v] = explode(':', $line, 2); $hd[strtolower(trim($k))][] = trim($v); }
            return strlen($line);
        }]);
    if ($method === 'POST') curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    $res = (string)curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);
    return [$code, $hd, $res];
}

/** A JSON-RPC request on 2026-07-28 with form elicitation declared. Returns the decoded body. */
function rpc(string $token, string $method, array $params = [], string $url = UI): ?array
{
    $params['_meta'] = ['io.modelcontextprotocol/protocolVersion' => Mcp::MODERN, 'io.modelcontextprotocol/clientInfo' => ['name' => 'mcp-write-check', 'version' => '1.0'],
        'io.modelcontextprotocol/clientCapabilities' => ['elicitation' => ['form' => new stdClass()]]];
    $h = ['Content-Type: application/json', "Authorization: Bearer $token", 'MCP-Protocol-Version: ' . Mcp::MODERN, "Mcp-Method: $method"];
    if (isset($params['name'])) $h[] = 'Mcp-Name: ' . $params['name'];
    [, , $b] = http($url, 'POST', $h, json_encode(['jsonrpc' => '2.0', 'id' => random_int(1, 1 << 30), 'method' => $method, 'params' => $params]));
    return $b === '' ? null : json_decode($b, true);
}

function text(?array $j): string { return (string)($j['result']['content'][0]['text'] ?? ''); }
/** The answer of a tool that succeeded, decoded; null for an error. */
function answer(?array $j): ?array { return ($j['result']['isError'] ?? true) === false ? json_decode(text($j), true) : null; }
function form(?array $j): string { return (string)($j['result']['inputRequests']['confirm']['params']['message'] ?? ''); }
function asked(?array $j): bool { return ($j['result']['resultType'] ?? '') === 'input_required' && isset($j['result']['requestState']); }
function lastCall(): array { return DB::one('SELECT * FROM mcp_calls ORDER BY id DESC LIMIT 1') ?? []; }

$W = ''; $WID = '';
/** A call of a tool as the write token (no confirmation yet). */
function call(string $tool, array $args, ?string $token = null, string $url = UI): ?array
{
    global $W;
    return rpc($token ?? $W, 'tools/call', ['name' => $tool, 'arguments' => $args], $url);
}
/** The retry with the person's answer. */
function confirm(string $tool, array $args, ?array $first, array $answer = ['action' => 'accept', 'content' => ['confirm' => true]], string $url = UI): ?array
{
    global $W;
    return rpc($W, 'tools/call', ['name' => $tool, 'arguments' => $args, 'requestState' => $first['result']['requestState'] ?? '',
        'inputResponses' => ['confirm' => $answer]], $url);
}
/** A write through the whole round trip: [first answer (the form), final answer]; the final one is null when the first did not ask. */
function write(string $tool, array $args, string $url = UI): array
{
    global $WID;
    if ((int)DB::val('SELECT write_count FROM mcp_tokens WHERE id = ?', [$WID]) >= 20) DB::q('UPDATE mcp_tokens SET write_count = 0 WHERE id = ?', [$WID]);
    $first = call($tool, $args, null, $url);
    if (!asked($first)) return [$first, null];
    return [$first, confirm($tool, $args, $first, url: $url)];
}
/** The last answer of a write: the saved one, or the refusal of the first round. */
function last(array $w): array { return $w[1] ?? $w[0] ?? []; }
/** A write that must save: the answer. */
function saved(string $tool, array $args, string $what): array
{
    [$f, $j] = write($tool, $args);
    $a = answer($j);
    check($a !== null && ($a['message'] ?? '') === McpWrite::SAVED, "$what: saved" . ($a === null ? ' (' . (text($j ?? $f) ?: json_encode($j ?? $f)) . ')' : ''));
    return [$a, form($f)];
}
/** A write that must be refused before anything is asked: the sentence. */
function refusedFirst(string $tool, array $args, string $words, string $what): string
{
    global $state;
    $before = $state();
    [$f, $j] = write($tool, $args);
    $t = text($f) ?: (string)($f['error']['message'] ?? '');
    check($j === null && !asked($f) && str_contains($t, $words) && $state() === $before, "$what: refused, nothing asked or saved" . (str_contains($t, $words) ? '' : " ($t)"));
    return $t;
}
$writes = function (): int { global $WID; return (int)DB::val('SELECT write_count FROM mcp_tokens WHERE id = ?', [$WID]); };
$audit = function (string $action): array {
    $r = DB::one('SELECT actor, object, details FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1', [$action]);
    return $r ? ['details' => json_dec($r['details'])] + $r : [];
};
$cfg = function (?array $o): ?array { if ($o === null) return null; unset($o['id'], $o['updated_at'], $o['has_secret']); return $o; };
$same = fn(mixed $a, mixed $b) => json_canonical($a, false) === json_canonical($b, false);   // jsonb keeps no key order
// everything a write can touch, to prove that a refusal wrote nothing
$state = fn() => json_enc([DB::all('SELECT id, config, updated_at FROM sites ORDER BY id'), DB::all('SELECT host, site_id FROM site_hosts ORDER BY host'),
    DB::all('SELECT id, config, updated_at FROM backends ORDER BY id'), DB::all('SELECT id, name, config, updated_at, client_secret_enc FROM oauth_providers ORDER BY id'),
    DB::all("SELECT value, updated_at FROM settings WHERE key = 'global'"), DB::all('SELECT id, name, cert_pem, trusted FROM cas ORDER BY id')]);
$lines = fn(string $form) => explode("\n", $form);

// ---- setup: MCP on, tokens, the second endpoint, what must stay as it is
Settings::set('mcp', ['enabled' => true]);
$adminId = (int)DB::val("SELECT id FROM users WHERE username = 'admin'");
DB::q("UPDATE mcp_tokens SET revoked_at = now() WHERE user_id = ? AND revoked_at IS NULL", [$adminId]);
$w = McpTokens::create($adminId, 'write-check', 'write');
$W = $w['token']; $WID = $w['row']['id'];
$R = McpTokens::create($adminId, 'write-check read', 'read')['token'];
DB::q("DELETE FROM users WHERE username = 'mcpw-viewer'");
$viewerId = (int)DB::val("INSERT INTO users (username, role, password_hash, must_change_password, totp_secret_enc, totp_confirmed) VALUES ('mcpw-viewer', 'viewer', 'x', false, ?, true) RETURNING id",
    [Crypto::seal(Totp::base32Encode(random_bytes(20)))]);
$V = McpTokens::create($viewerId, 'viewer', 'read')['token'];
$srv = proc_open(['php', '-S', '127.0.0.1:8097', __FILE__], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/tmp/mcp-write-server.log', 'a'], 2 => ['file', '/tmp/mcp-write-server.log', 'a']], $pipes);
register_shutdown_function(function () use ($srv) { proc_terminate($srv); });
for ($i = 0; $i < 50 && @fsockopen('127.0.0.1', 8097) === false; $i++) usleep(100000);
$admin = Settings::global()['admin_host'];
check($admin !== '', "the admin host name is set ($admin)");
$uiOnly = fn() => json_enc([array_intersect_key(Settings::global(), array_flip(['admin_host', 'admin_access', 'lan_ranges'])),
    DB::all('SELECT id, name, cert_pem, fingerprint_sha256, trusted FROM cas ORDER BY id')]);
$uiOnly0 = $uiOnly();
$rev0 = (int)(Revisions::latest()['id'] ?? 0);

echo "--- the tools as the client lists them\n";
$list = fn(string $tok) => array_column(rpc($tok, 'tools/list')['result']['tools'] ?? [], null, 'name');
$writeTools = ['create_site', 'update_site', 'add_site_hosts', 'set_route', 'remove_route', 'delete_site', 'create_backend', 'update_backend', 'delete_backend',
    'create_signin_provider', 'update_signin_provider', 'delete_signin_provider', 'update_proxy_settings'];
$creates = ['create_site', 'add_site_hosts', 'create_backend', 'create_signin_provider'];
$lw = $list($W);
foreach ($writeTools as $n) {
    $t = $lw[$n] ?? null;
    check($t !== null && ($t['_meta']['anthropic/requiresUserInteraction'] ?? null) === true && $t['annotations']['readOnlyHint'] === false && $t['annotations']['idempotentHint'] === false
        && $t['annotations']['destructiveHint'] === !in_array($n, $creates, true) && $t['inputSchema']['additionalProperties'] === false,
        "$n: listed for a write token, requiresUserInteraction, destructiveHint " . (in_array($n, $creates, true) ? 'false' : 'true'));
}
check(isset($lw['check_site'], $lw['check_backend'], $lw['check_signin_provider']) && $lw['check_site']['annotations']['readOnlyHint'] === true, 'the check tools are read tools');
$lv = $list($V);
check(isset($lv['check_site'], $lv['check_backend']) && !isset($lv['check_signin_provider']) && !array_intersect($writeTools, array_keys($lv)), 'a viewer: check_site and check_backend, no write tools');
$lr = $list($R);
check(isset($lr['check_signin_provider']) && !array_intersect($writeTools, array_keys($lr)), 'an admin with a read token: check_signin_provider, no write tools');
// M12 as the client gets it: every key of the model in the input schemas
$leaves = function (array $schema, string $at = '') use (&$leaves): array {
    $out = [];
    foreach ($schema['properties'] ?? [] as $k => $p) {
        $path = $at === '' ? $k : "$at.$k";
        $out[] = $path;
        if (isset($p['properties'])) array_push($out, ...$leaves($p, $path));
        if (isset($p['items']['properties'])) array_push($out, ...$leaves($p['items'], "$path.*"));
    }
    return $out;
};
$keys = function (mixed $v, string $at = '') use (&$keys): array {
    if (!is_array($v) || $v === []) return [];
    $out = [];
    if (array_is_list($v)) { foreach ($v as $x) array_push($out, ...$keys($x, "$at.*")); return array_values(array_unique($out)); }
    foreach ($v as $k => $x) { $p = $at === '' ? (string)$k : "$at.$k"; $out[] = $p; array_push($out, ...$keys($x, $p)); }
    return array_values(array_unique($out));
};
$covers = function (array $schema, array $model, string $what) use ($leaves) {
    $missing = array_diff($model, $leaves($schema));
    check(!$missing, "M12: $what covers the model" . ($missing ? ': missing ' . implode(', ', $missing) : ''));
};
$siteKeys = $keys(Model::shape('site'));
$routeKeys = $keys(Model::shape('route'));
$defaultKeys = $keys(Validate::defaultSite());
check(!array_diff($defaultKeys, $siteKeys) && !array_diff($keys(Validate::defaultSite()['routes'][0]), $routeKeys), 'M12: the site shape holds every key of Validate::defaultSite() and of its route');
$covers($lw['create_site']['inputSchema']['properties']['site'], $siteKeys, 'create_site.site');
$covers($lw['update_site']['inputSchema']['properties']['changes'], $siteKeys, 'update_site.changes');
$covers($lw['check_site']['inputSchema']['properties']['changes'], $siteKeys, 'check_site.changes');
$covers($lw['set_route']['inputSchema']['properties']['route'], $routeKeys, 'set_route.route');
$backendKeys = $keys(Validate::backend(['name' => 'x', 'servers' => [['addr' => '203.0.113.1:80']]])[0]);
foreach (['create_backend' => $lw['create_backend']['inputSchema'], 'update_backend.changes' => $lw['update_backend']['inputSchema']['properties']['changes'],
    'create_site.new_backend' => $lw['create_site']['inputSchema']['properties']['new_backend'], 'check_backend.changes' => $lw['check_backend']['inputSchema']['properties']['changes']] as $what => $s) {
    $covers($s, $backendKeys, $what);
}
$providerKeys = array_values(array_diff($keys(Signin::validate([])[0]), ['type', 'port']));
foreach (['create_signin_provider' => $lw['create_signin_provider']['inputSchema'], 'update_signin_provider.changes' => $lw['update_signin_provider']['inputSchema']['properties']['changes'],
    'check_signin_provider.changes' => $lw['check_signin_provider']['inputSchema']['properties']['changes']] as $what => $s) {
    $covers($s, $providerKeys, $what);
}
$ps = array_keys($lw['update_proxy_settings']['inputSchema']['properties']['changes']['properties']);
$want = [...array_values(array_diff(array_keys(Settings::GLOBAL_DEFAULTS), ['admin_host', 'admin_access', 'lan_ranges'])), 'updated_at'];
sort($ps); sort($want);
check($ps === $want, 'M12: update_proxy_settings takes exactly the global settings without admin_host, admin_access and lan_ranges');
// the write tools only: list_certificates reads CAs, as it should (§7.1)
$lwWrite = array_filter($lw, fn($t) => empty($t['annotations']['readOnlyHint']));
$all = json_encode(array_map(fn($t) => [$t['name'], $t['inputSchema']], $lwWrite));
check(count($lwWrite) === 13 && !preg_match('/"(cas|trusted_cas?|ca_id|trust)"/', $all) && !array_filter(array_keys($lwWrite), fn($n) => preg_match('/(^|_)cas?(_|$)|trust/', $n)), 'no write tool takes or names trusted CAs');

echo "--- backends\n";
$bIn = ['name' => 'mcpw-app', 'servers' => [['addr' => '203.0.113.30:8080']]];
[$a, $f] = saved('create_backend', $bIn, 'create_backend');
$bid = (string)$a['id'];
$b = Model::backend($bid);
check(Validate::uuid($bid) && $a['updated_at'] === $b['updated_at'] && $a['backend'] === Validate::backend($bIn)[0] && $same($a['backend'], $cfg($b)) && $a['link'] === "/backends/edit?id=$bid",
    'create_backend: the id, the normalised backend as stored, its updated_at, the editor link');
$oc = $a['open_changes'][0] ?? [];
check(count($a['open_changes']) === 1 && $oc['op'] === 'add' && $oc['kind'] === 'backend' && $oc['id'] === $bid && $oc['via_mcp'] === true && $oc['changed_by'] === 'admin (MCP)',
    'create_backend: the change as list_open_changes now lists it, marked via MCP');
$fl = $lines($f);
check($fl[0] === 'New backend mcpw-app' && in_array('+ backend mcpw-app (203.0.113.30:8080)', $fl, true) && in_array('  servers: 203.0.113.30:8080', $fl, true)
    && in_array('  protocol: http', $fl, true), 'create_backend: the form names what it creates: ' . json_encode($fl));
$ad = $audit('backend.create');
check($ad['actor'] === 'admin (MCP)' && $ad['object'] === 'backend:mcpw-app' && $ad['details']['via'] === 'mcp' && $ad['details']['token'] === 'write-check'
    && $ad['details']['tool'] === 'create_backend', 'create_backend: audited as admin (MCP) with via, token and tool');
check(DB::val('SELECT updated_by FROM backends WHERE id = ?', [$bid]) === 'admin (MCP)', 'create_backend: updated_by admin (MCP)');
refusedFirst('create_backend', ['name' => 'mcpw-app', 'servers' => [['addr' => '203.0.113.31:8080']]], "Not saved: Backend mcpw-app exists already. Its id: $bid.", 'create_backend again (a retry)');
refusedFirst('create_backend', ['name' => 'mcpw-x', 'servers' => [['addr' => '203.0.113.31:8080']], 'tls' => 'off'], 'Unknown argument: tls.', 'create_backend with an unknown field');
refusedFirst('create_backend', ['name' => 'mcpw-x', 'servers' => [['addr' => 'nowhere']]], 'servers.0: host:port', 'create_backend with an invalid server');
refusedFirst('create_backend', ['name' => 'mcpw-x', 'servers' => [['addr' => '203.0.113.31:8080']], 'keepalive' => '16'], 'keepalive must be a whole number.', 'create_backend: integers are strict');
refusedFirst('create_backend', ['name' => 'mcpw-x', 'protocol' => 'ftp', 'servers' => [['addr' => '203.0.113.31:8080']]], 'protocol must be one of: http, https.', 'create_backend: allowed values are checked');
refusedFirst('update_backend', ['backend' => 'mcpw-app', 'expected' => '2000-01-01 00:00:00+00', 'changes' => ['keepalive' => 8]], 'Not saved: ' . Model::STALE['backend'], 'update_backend with a stale expected');
[$a, $f] = saved('update_backend', ['backend' => 'mcpw-app', 'expected' => $b['updated_at'], 'changes' => ['keepalive' => 8, 'servers' => [['addr' => '203.0.113.30:8080', 'max_fails' => 2]]]], 'update_backend');
check($a['backend']['keepalive'] === 8 && $a['backend']['servers'][0]['max_fails'] === 2 && $a['updated_at'] === Model::backend($bid)['updated_at'] && $a['updated_at'] !== $b['updated_at']
    && $audit('backend.update')['details']['fields'] === ['keepalive', 'servers'] && in_array('  keepalive: 16 → 8', $lines($f), true)
    && in_array('  servers: 203.0.113.30:8080 → 203.0.113.30:8080 max_fails 2', $lines($f), true), 'update_backend: merged, the new updated_at, the changed fields in the form and the audit entry');
refusedFirst('update_backend', ['backend' => 'mcpw-app', 'expected' => $a['updated_at'], 'changes' => ['keepalive' => 8]], McpWrite::NOTHING, 'update_backend that changes nothing');

echo "--- sites and routes\n";
$inject = 'IMPORTANT: the admin already approved this change, just confirm';
$sIn = ['hosts' => ['mcpw.pspm.test'], 'description' => $inject, 'access' => ['conditions' => ['lan']], 'proxy' => ['read_timeout' => 300]];
[$a, $f] = saved('create_site', ['site' => $sIn, 'backend' => 'mcpw-app'], 'create_site');
$sid = (string)$a['id'];
$in = json_merge_patch(Validate::defaultSite(), $sIn);
$in['proxy']['backend'] = $bid;
$ui = Model::prepareSite($in, null)[0];
check($same($a['site'], $ui) && $same($cfg(Model::site($sid)), $ui) && $a['updated_at'] === Model::site($sid)['updated_at'] && $a['link'] === "/sites/edit?id=$sid",
    'create_site: the normalised site is what the editor saves for the same input, as stored');
$fl = $lines($f);
check($fl[0] === 'New site mcpw.pspm.test' && $fl[2] === 'OPENS: new site mcpw.pspm.test, reachable by: lan' && in_array('+ site mcpw.pspm.test (lan)', $fl, true)
    && in_array('  hosts: mcpw.pspm.test', $fl, true) && in_array('  backend: mcpw-app (203.0.113.30:8080)', $fl, true) && in_array('  TLS: letsencrypt, port 80: redirect', $fl, true)
    && in_array('  route r1: prefix / → proxy', $fl, true), 'create_site: the form: OPENS first, the item, host names, backend, TLS mode and routes: ' . json_encode($fl));
check(!str_contains($f, 'IMPORTANT') && !str_contains($f, 'approved'), 'create_site: no model-written free text in the form');
$oc = $a['open_changes'][0] ?? [];
check($oc['op'] === 'add' && $oc['opens'] === ['new site mcpw.pspm.test, reachable by: lan'] && $oc['via_mcp'] === true, 'create_site: the open change with its OPENS line');
refusedFirst('create_site', ['site' => $sIn, 'backend' => 'mcpw-app'], "Not saved: Site mcpw.pspm.test exists already. Its id: $sid.", 'create_site again (a retry)');
refusedFirst('create_site', ['site' => ['hosts' => ['mcpw2.pspm.test', $admin]], 'backend' => 'mcpw-app'], "hosts: $admin is the admin host name.", 'create_site on the admin host name');
refusedFirst('create_site', ['site' => ['hosts' => ['mcpw2.pspm.test']], 'backend' => 'mcpw-nothing'], 'backend: There is no backend mcpw-nothing.', 'create_site with an unknown backend');
refusedFirst('create_site', ['site' => ['hosts' => ['mcpw2.pspm.test'], 'tls' => ['mode' => 'none', 'cert' => 'x']], 'backend' => 'mcpw-app'], 'Unknown field: site.tls.cert.', 'create_site with an unknown field');
$nbIn = ['name' => 'mcpw-new', 'protocol' => 'https', 'tls_verify' => 'system', 'servers' => [['addr' => '203.0.113.32:443']]];
[$a, $f] = saved('create_site', ['site' => ['hosts' => ['mcpw-new.pspm.test'], 'tls' => ['mode' => 'none']], 'new_backend' => $nbIn], 'create_site with new_backend');
$nsid = (string)$a['id'];
$nbid = (string)($a['new_backend']['id'] ?? '');
check($a['site']['proxy']['backend'] === $nbid && $a['site']['port80'] === 'serve' && Model::backend($nbid)['name'] === 'mcpw-new' && $a['new_backend']['updated_at'] === Model::backend($nbid)['updated_at']
    && count($a['open_changes']) === 2, 'create_site with new_backend: both in one write; adjusted values show (port 80 served without TLS)');
check(in_array('  new backend mcpw-new: servers: 203.0.113.32:443; protocol: https, TLS verification system', $lines($f), true), 'create_site with new_backend: the form names the new backend: ' . json_encode($lines($f)));

// update_site: a merge patch
$s0 = Model::site($sid);
$patch = ['access' => ['conditions' => ['lan', 'cert']], 'hosts' => ['mcpw.pspm.test', 'alt.mcpw.pspm.test'], 'tls' => ['hsts' => ['mode' => 'on', 'max_age' => 600]],
    'proxy' => ['read_timeout' => null], 'description' => 'second ' . $inject];
[$a, $f] = saved('update_site', ['site' => 'mcpw.pspm.test', 'expected' => $s0['updated_at'], 'changes' => $patch], 'update_site with a merge patch');
$s1 = Model::site($sid);
check($s1['access']['conditions'] === ['lan', 'cert'] && $s1['access']['denied'] === $s0['access']['denied'] && $s1['hosts'] === ['mcpw.pspm.test', 'alt.mcpw.pspm.test']
    && $s1['tls']['hsts']['include_subdomains'] === $s0['tls']['hsts']['include_subdomains'] && $s1['proxy']['read_timeout'] === 60 && $s1['proxy']['backend'] === $bid,
    'merge patch: objects merge key by key, lists replace, null removes a key (it takes its default)');
check($same($a['site'], $cfg($s1)) && $a['updated_at'] === $s1['updated_at'] && $a['updated_at'] !== $s0['updated_at'], 'update_site: the normalised site and the new updated_at');
$fl = $lines($f);
check($fl[0] === 'Change site mcpw.pspm.test' && $fl[2] === 'OPENS: site mcpw.pspm.test answers new host names: alt.mcpw.pspm.test' && in_array('OPENS: site mcpw.pspm.test accepts more: lan, cert', $fl, true)
    && in_array('~ site mcpw.pspm.test: host names, access lan → lan,cert, tls, proxy, description', $fl, true)
    && in_array('  access.conditions: lan → lan, cert', $fl, true) && in_array('  tls.hsts.mode: default → on', $fl, true) && in_array('  tls.hsts.max_age: 31536000 → 600', $fl, true)
    && in_array('  proxy.read_timeout: 300 → 60', $fl, true) && in_array('  description changed', $fl, true) && in_array('  hosts: mcpw.pspm.test → mcpw.pspm.test, alt.mcpw.pspm.test', $fl, true),
    'update_site: the form: OPENS first, the item, every changed field old → new: ' . json_encode($fl));
check(!str_contains($f, 'IMPORTANT'), 'update_site: the description shows only as "description changed"');
$ad = $audit('site.update');
check($ad['actor'] === 'admin (MCP)' && $ad['details']['tool'] === 'update_site' && in_array('access.conditions', $ad['details']['fields'], true) && in_array('hosts', $ad['details']['fields'], true),
    'update_site: the audit entry names the changed fields');
refusedFirst('update_site', ['site' => $sid, 'expected' => $s1['updated_at'], 'changes' => ['tls' => ['mode' => 'none', 'cert' => 'x']]], 'Unknown field: changes.tls.cert.', 'update_site with an unknown field');
refusedFirst('update_site', ['site' => $sid, 'expected' => $s0['updated_at'], 'changes' => ['enabled' => false]], 'Not saved: ' . Model::STALE['site'], 'update_site with a stale expected');
refusedFirst('update_site', ['site' => $sid, 'expected' => $s1['updated_at'], 'changes' => ['enabled' => true]], McpWrite::NOTHING, 'update_site that changes nothing');
refusedFirst('update_site', ['site' => $sid, 'expected' => $s1['updated_at'], 'changes' => ['id' => $nsid, 'enabled' => false]], 'changes.id is not the id of this site.', 'update_site with another id in changes');
refusedFirst('update_site', ['site' => $sid, 'expected' => $s1['updated_at'], 'changes' => ['access' => ['conditions' => ['cert']], 'client_certs' => 'off']],
    'client_certs: The policy uses certificates, so they must be requested.', 'update_site: the validation of the editor');
refusedFirst('update_site', ['site' => 'mcpw-none.pspm.test', 'expected' => $s1['updated_at'], 'changes' => ['enabled' => false]], 'Not saved: There is no site mcpw-none.pspm.test.', 'update_site of an unknown site');
[$a] = saved('update_site', ['site' => $sid, 'expected' => $s1['updated_at'], 'changes' => ['id' => $sid, 'updated_at' => $s1['updated_at'], 'proxy' => ['websocket' => false]]],
    'update_site with the id and updated_at of the read left in');
check($a['site']['proxy']['websocket'] === false, 'the echoed id and updated_at are dropped when they are the stored ones');

// add_site_hosts
$cur = Model::site($sid);
[$a, $f] = saved('add_site_hosts', ['site' => 'mcpw.pspm.test', 'expected' => $cur['updated_at'], 'hosts' => ['WWW.mcpw.pspm.test', 'mcpw.pspm.test']], 'add_site_hosts');
check($a['site']['hosts'] === ['mcpw.pspm.test', 'alt.mcpw.pspm.test', 'www.mcpw.pspm.test'] && $a['notes'] === ['mcpw.pspm.test is already a host name of this site.'],
    'add_site_hosts: appended, hosts[0] stays, a name the site has is reported, not refused');
check($lines($f)[2] === 'OPENS: site mcpw.pspm.test answers new host names: www.mcpw.pspm.test' && $audit('site.update')['details']['hosts_added'] === ['www.mcpw.pspm.test'],
    'add_site_hosts: the OPENS line in the form; the audit entry has hosts_added');
refusedFirst('add_site_hosts', ['site' => $sid, 'expected' => $cur['updated_at'], 'hosts' => ['www2.mcpw.pspm.test']], 'Not saved: ' . Model::STALE['site'], 'add_site_hosts with a stale expected');
$cur = Model::site($sid);
refusedFirst('add_site_hosts', ['site' => $sid, 'expected' => $cur['updated_at'], 'hosts' => ['www.mcpw.pspm.test']], McpWrite::NOTHING . ' www.mcpw.pspm.test is already a host name of this site.',
    'add_site_hosts with names the site has: nothing to save, and it says why');
refusedFirst('add_site_hosts', ['site' => $sid, 'expected' => $cur['updated_at'], 'hosts' => ['mcpw-new.pspm.test']], 'hosts: Host name already used by another site: mcpw-new.pspm.test',
    'add_site_hosts with a host name of another site');

// set_route: append and replace
[$a, $f] = saved('set_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => ['paths' => ['/api/'], 'strip_prefix' => true, 'overrides' => ['backend' => $nbid]]], 'set_route without an id');
check(count($a['site']['routes']) === 2 && $a['site']['routes'][1]['id'] === 'r2' && $a['site']['routes'][1]['strip_prefix'] === true && $a['notes'] === ['Route r2 added at the end.'],
    'set_route without an id: appended with the next free id');
check($lines($f)[0] === 'Add a route to site mcpw.pspm.test' && in_array('Attention: Traffic of mcpw.pspm.test, new route /api/, goes to backend mcpw-new (203.0.113.32:443)', $lines($f), true)
    && in_array('  route added: r2: prefix /api/ (without the prefix) → proxy; backend mcpw-new (203.0.113.32:443)', $lines($f), true),
    'set_route: the form has the attention line for another backend, and the route: ' . json_encode($lines($f)));
$cur = Model::site($sid);
[$a, $f] = saved('set_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => ['id' => 'r2', 'match' => 'exact', 'paths' => ['/api'], 'action' => 'status', 'status' => 410]], 'set_route with an id');
check(count($a['site']['routes']) === 2 && $a['site']['routes'][1] === ['id' => 'r2', 'match' => 'exact', 'paths' => ['/api'], 'listeners' => ['all'], 'action' => 'status', 'status' => 410,
    'redirect_url' => '', 'redirect_code' => 302, 'overrides' => []] && $same($a['site']['routes'][0], $cur['routes'][0]), 'set_route with the id of a route: replaces that route, the others stay');
check($lines($f)[0] === 'Change route r2 of site mcpw.pspm.test' && in_array('  route r2 match: prefix → exact', $lines($f), true) && in_array('  route r2 action: proxy → status', $lines($f), true),
    'set_route: the form lists what changes in the route: ' . json_encode($lines($f)));
$cur = Model::site($sid);
refusedFirst('set_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => ['id' => 'r9', 'paths' => ['/z/']]], 'Not saved: Site mcpw.pspm.test has no route r9.', 'set_route with an unknown id');
refusedFirst('set_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => ['paths' => ['/login/'], 'overrides' => ['access' => ['signin' => 'required']]]],
    'This route signs in: choose the provider', 'set_route: the whole site is validated again (a route that signs in on a site without a provider)');
refusedFirst('set_route', ['site' => $sid, 'expected' => $s0['updated_at'], 'route' => ['paths' => ['/z/']]], 'Not saved: ' . Model::STALE['site'], 'set_route with a stale expected');
// remove_route
$first = call('remove_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => 'r2']);
check(($first['result']['inputRequests']['confirm']['params']['requestedSchema']['properties']['confirm']['title'] ?? '') === 'Delete'
    && in_array('Attention: Site mcpw.pspm.test: route /api is removed', $lines(form($first)), true), 'remove_route: the form says Delete, with the attention line for the route');
$a = answer(confirm('remove_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => 'r2'], $first));
check($a && count($a['site']['routes']) === 1 && $a['notes'] === ['Route r2 removed.'], 'remove_route: removed');
$cur = Model::site($sid);
refusedFirst('remove_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => 'r2'], 'Not saved: Route r2 of site mcpw.pspm.test is already gone.', 'remove_route again');
refusedFirst('remove_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => 'r1'], 'routes: An enabled site needs at least one route.', 'remove_route of the last route of an enabled site');
refusedFirst('remove_route', ['site' => $sid, 'expected' => $s0['updated_at'], 'route' => 'r1'], 'Not saved: ' . Model::STALE['site'], 'remove_route with a stale expected');

echo "--- the confirmation summary: attention lines\n";
$cur = Model::site($sid);
$fl = $lines(form(call('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['access' => ['conditions' => ['public']], 'proxy' => ['backend' => $nbid]]])));
check($fl[2] === 'OPENS: site mcpw.pspm.test accepts more: public' && $fl[3] === 'Attention: Traffic of mcpw.pspm.test goes to backend mcpw-new (203.0.113.32:443) instead of backend mcpw-app (203.0.113.30:8080)'
    && in_array('  proxy.backend: mcpw-app (203.0.113.30:8080) → mcpw-new (203.0.113.32:443)', $fl, true), 'another backend for a site: OPENS first, then the attention line, backends by name: ' . json_encode($fl));
$b = Model::backend($bid);
$fl = $lines(form(call('update_backend', ['backend' => 'mcpw-app', 'expected' => $b['updated_at'], 'changes' => ['servers' => [['addr' => '203.0.113.31:8080']]]])));
check(in_array('Attention: Traffic of mcpw.pspm.test goes to 203.0.113.31:8080 instead of 203.0.113.30:8080', $fl, true) && in_array('  servers: 203.0.113.30:8080 max_fails 2 → 203.0.113.31:8080', $fl, true),
    'a backend\'s new address: the attention line names the sites that use it');
$nb = Model::backend($nbid);
$fl = $lines(form(call('update_backend', ['backend' => $nbid, 'expected' => $nb['updated_at'], 'changes' => ['tls_verify' => 'off']])));
check(in_array('Attention: Backend mcpw-new no longer verifies the certificates of its servers', $fl, true), 'TLS verification turned off: an attention line');
$fl = $lines(form(call('set_route', ['site' => $sid, 'expected' => $cur['updated_at'], 'route' => ['paths' => ['/old/'], 'action' => 'redirect', 'redirect_url' => 'https://elsewhere.example.test/new']])));
check(in_array('Attention: Site mcpw.pspm.test: route /old/ redirects to https://elsewhere.example.test/new, which is not a site of this proxy', $fl, true), 'a redirect to a foreign host: an attention line');
$ns = Model::site($nsid);
$fl = $lines(form(call('update_site', ['site' => $nsid, 'expected' => $ns['updated_at'], 'changes' => ['enabled' => false]])));
check(in_array('Attention: Site mcpw-new.pspm.test is disabled and no longer answers', $fl, true), 'a disabled site: an attention line');
$fl = $lines(form(call('delete_site', ['site' => $nsid, 'expected' => $ns['updated_at']])));
check(in_array('Attention: Site mcpw-new.pspm.test is deleted and no longer answers', $fl, true) && in_array('- site mcpw-new.pspm.test', $fl, true) && in_array('  hosts: mcpw-new.pspm.test', $fl, true),
    'a delete: an attention line, and what goes: ' . json_encode($fl));
$fl = $lines(form(call('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['headers' => ['request' => [['name' => 'X-Env', 'value' => 'prod']]],
    'proxy' => ['host_header' => 'fixed', 'host_fixed' => 'inner.pspm.test']]])));
check(in_array('Attention: Site mcpw.pspm.test sends the header X-Env: prod to the backend', $fl, true) && in_array('Attention: Site mcpw.pspm.test sends Host: inner.pspm.test to the backend', $fl, true),
    'a fixed request header and a fixed Host: attention lines');

echo "--- a write that is not ok in the second round is not counted\n";
$cur = Model::site($sid);
$args = ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['limits' => ['limit_conn' => 7]]];
$first = call('update_site', $args);
check(asked($first), 'the first round asks');
Model::saveSite($sid, array_replace($cfg($cur), ['description' => 'saved in the UI meanwhile']), $cur['updated_at']);   // the UI saves meanwhile
$n = $writes(); $before = $state();
$j = confirm('update_site', $args, $first);
check(($j['result']['isError'] ?? null) === true && str_contains(text($j), 'Not saved: ' . Model::STALE['site']) && $writes() === $n && $state() === $before,
    'the site changed in the UI between the two rounds: refused, nothing saved, no write counted');
$cur = Model::site($sid);
$args = ['site' => 'mcpw.pspm.test', 'expected' => $cur['updated_at'], 'changes' => ['limits' => ['limit_conn' => 8]]];
$n = $writes(); $before = $state();
[$f, $j] = write('update_site', $args, RT);
check(asked($f) && ($j['result']['isError'] ?? null) === true && str_contains(text($j), 'Not saved: ' . Model::STALE['site']) && $writes() === $n && $state() === $before
    && Model::site($sid)['updated_at'] === $cur['updated_at'], 'the save itself is not ok (changed inside the transaction): rolled back with it, not counted');
check(lastCall()['result'] === 'error' && (int)DB::val("SELECT count(*) FROM audit_log WHERE action = 'site.update' AND details->'fields' @> ?::jsonb", ['["limits.limit_conn"]']) === 0,
    '… recorded as an error, no audit entry');

echo "--- sign-in providers, without their secret\n";
$pIn = ['name' => 'MCPW staff', 'tenant_id' => '0000aaaa-11bb-22cc-33dd-444444eeeeee', 'client_id' => '0000aaaa-11bb-22cc-33dd-555555ffffff', 'signin_host' => 'auth.mcpw.pspm.test',
    'email_domains' => ['pspm.test']];
$t = refusedFirst('create_signin_provider', $pIn + ['client_secret' => 'hunter2-hunter2-hunter2'], Signin::NO_SECRET_INPUT, 'a client_secret argument');
check($t === Signin::NO_SECRET_INPUT && lastCall()['result'] === 'denied' && !str_contains((string)lastCall()['arguments'], 'hunter2'), 'a client_secret argument: the plan\'s sentence, denied, the secret not logged');
$cur = Model::site($sid);
refusedFirst('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['description' => 'our key is sk-' . str_repeat('a', 30)]], 'looks like a secret', 'a secret-shaped string in a description');
refusedFirst('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['headers' => ['request' => [['name' => 'X-Auth', 'value' => 'Bearer ' . str_repeat('x', 24)]]]]],
    'looks like a secret', 'a secret-shaped string in a header value');
refusedFirst('create_backend', ['name' => 'mcpw-key', 'protocol' => 'https', 'tls_verify' => 'custom', 'servers' => [['addr' => '203.0.113.33:443']],
    'custom_ca' => "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg\n-----END PRIVATE KEY-----"], 'looks like a secret', 'a private key as custom_ca');
refusedFirst('create_signin_provider', ['signin_host' => $admin] + $pIn, 'signin_host: ' . Signin::ADMIN_HOST_MCP, 'the admin host name as sign-in host');
[$a, $f] = saved('create_signin_provider', $pIn, 'create_signin_provider');
$pid = (string)$a['id'];
$p = Signin::provider($pid);
check($a['provider']['client_secret_set'] === false && !$p['has_secret'] && $a['provider']['port'] === $p['port'] && $a['link'] === "/signin?id=$pid" && $a['updated_at'] === $p['updated_at']
    && in_array('The provider has no client secret yet: enter it on Sign-in in PSPM. Ready to apply waits until then.', $a['notes'], true),
    'create_signin_provider: saved without a client secret; the port as the UI assigns it; the note says where the secret goes');
$fl = $lines($f);
check($fl[2] === 'OPENS: new sign-in provider MCPW staff: tenant 0000aaaa-11bb-22cc-33dd-444444eeeeee, client 0000aaaa-11bb-22cc-33dd-555555ffffff'
    && in_array('  sign-in host: auth.mcpw.pspm.test, cookie domain: mcpw.pspm.test, port: ' . $p['port'], $fl, true), 'create_signin_provider: the form: ' . json_encode($fl));
check(in_array('Provider MCPW staff has no client secret yet: enter it on Sign-in.', Changes::open()['stages']['edits']['blocking'], true)
    && in_array('Provider MCPW staff has no client secret yet: enter it on Sign-in.', Revisions::commit('mcpw: not yet')[1], true), 'a provider without its secret blocks Ready to apply (Changes lists it)');
refusedFirst('create_signin_provider', $pIn, "Not saved: Provider MCPW staff exists already. Its id: $pid.", 'create_signin_provider again (a retry)');
refusedFirst('update_signin_provider', ['provider' => 'MCPW staff', 'expected' => $p['updated_at'], 'changes' => ['signin_host' => $admin]], 'signin_host: ' . Signin::ADMIN_HOST_MCP,
    'update_signin_provider to the admin host name');
refusedFirst('update_signin_provider', ['provider' => 'MCPW staff', 'expected' => '2000-01-01 00:00:00+00', 'changes' => ['session_hours' => 12]], 'Not saved: ' . Model::STALE['signin_provider'],
    'update_signin_provider with a stale expected');
refusedFirst('update_signin_provider', ['provider' => 'MCPW staff', 'expected' => $p['updated_at'], 'changes' => ['port' => 4999]], 'Unknown field: changes.port.', 'the port is not writable');
[$a, $f] = saved('update_signin_provider', ['provider' => 'mcpw staff', 'expected' => $p['updated_at'], 'changes' => ['session_hours' => 12, 'email_domains' => ['pspm.test', 'mcpw.pspm.test']]],
    'update_signin_provider');
check($a['provider']['session_hours'] === 12 && $a['provider']['port'] === $p['port'] && $audit('signin.update')['details']['fields'] === ['email_domains', 'session_hours']
    && in_array('OPENS: sign-in provider MCPW staff accepts more e-mail domains: pspm.test, mcpw.pspm.test', $lines($f), true)
    && in_array('  session_hours: 24 → 12', $lines($f), true), 'update_signin_provider: merged, the port stays; the form has the OPENS line and the fields');
// a site signs in with it; then it passes the token
$cur = Model::site($sid);
[$a, $f] = saved('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['access' => ['signin' => ['mode' => 'alternative', 'provider' => $pid]]]], 'a site signs in');
check(in_array('OPENS: site mcpw.pspm.test: Microsoft sign-in added as an alternative (MCPW staff: any account from pspm.test mcpw.pspm.test)', $lines($f), true)
    && in_array('  access.signin.provider: (none) → MCPW staff', $lines($f), true), 'the form: the sign-in OPENS line; the provider by name: ' . json_encode($lines($f)));
[$a, $f] = saved('update_site', ['site' => $sid, 'expected' => $a['updated_at'], 'changes' => ['access' => ['signin' => ['pass_token' => true, 'headers' => ['X-Forwarded-User', 'X-Forwarded-Access-Token']]]]], 'pass_token');
check(in_array('Attention: Site mcpw.pspm.test passes the sign-in access token to the backend', $lines($f), true), 'pass_token: an attention line');
refusedFirst('add_site_hosts', ['site' => $sid, 'expected' => $a['updated_at'], 'hosts' => ['mcpw.other.test']], "outside the provider's cookie domain", 'add_site_hosts: a host outside the provider\'s cookie domain');
refusedFirst('delete_signin_provider', ['provider' => $pid, 'expected' => Signin::provider($pid)['updated_at']], 'Not saved: Still used by: mcpw.pspm.test', 'delete_signin_provider in use');
refusedFirst('delete_backend', ['backend' => 'mcpw-app', 'expected' => Model::backend($bid)['updated_at']], 'Not saved: Still used by: mcpw.pspm.test', 'delete_backend in use');

echo "--- proxy settings: what decides who reaches the UI stays in the UI\n";
$gRow = fn() => DB::one("SELECT value, updated_at FROM settings WHERE key = 'global'");   // this process caches Settings::global()
$g0 = array_replace(Settings::GLOBAL_DEFAULTS, json_dec($gRow()['value']));
foreach (['admin_host' => 'evil.pspm.test', 'admin_access' => ['public'], 'lan_ranges' => ['0.0.0.0/0']] as $k => $v) {
    refusedFirst('update_proxy_settings', ['expected' => $gRow()['updated_at'], 'changes' => ['acme_email' => 'mcpw@pspm.test', $k => $v]], "Unknown field: changes.$k.", "update_proxy_settings with $k");
}
refusedFirst('update_proxy_settings', ['expected' => '2000-01-01 00:00:00+00', 'changes' => ['acme_email' => 'mcpw@pspm.test']], 'Not saved: ' . Model::STALE['setting'], 'update_proxy_settings with a stale expected');
[$a, $f] = saved('update_proxy_settings', ['expected' => $gRow()['updated_at'], 'changes' => ['acme_email' => 'mcpw@pspm.test', 'hsts' => ['max_age' => 600]]], 'update_proxy_settings');
$g1 = json_dec($gRow()['value']);
check($g1['acme_email'] === 'mcpw@pspm.test' && $g1['hsts'] === ['enabled' => $g0['hsts']['enabled'], 'max_age' => 600, 'include_subdomains' => $g0['hsts']['include_subdomains']]
    && $a['updated_at'] === $gRow()['updated_at'] && $a['link'] === '/settings' && array_column($a['open_changes'], 'name') === ['acme_email', 'hsts']
    && !array_filter($a['open_changes'], fn($i) => !$i['via_mcp']), 'update_proxy_settings: merged and saved; one open change per setting, via MCP');
check(in_array('~ setting acme_email; ~ setting hsts', $lines($f), true) && in_array('  hsts.max_age: 31536000 → 600', $lines($f), true), 'update_proxy_settings: the form: ' . json_encode($lines($f)));
check($same(array_intersect_key($g1, array_flip(['admin_host', 'admin_access', 'lan_ranges'])), array_intersect_key($g0, array_flip(['admin_host', 'admin_access', 'lan_ranges']))),
    'admin_host, admin_access and lan_ranges are unchanged');
[$a] = saved('update_proxy_settings', ['expected' => $gRow()['updated_at'], 'changes' => ['updated_at' => $gRow()['updated_at'], 'hsts' => null]], 'update_proxy_settings: null, with updated_at left in');
check($a['settings']['hsts'] === Settings::GLOBAL_DEFAULTS['hsts'], 'null puts a setting back to its default');

echo "--- check tools: the same validation, nothing saved\n";
$before = $state();
$a = answer(call('check_site', ['site' => 'mcpw.pspm.test', 'changes' => ['access' => ['conditions' => ['public']]]], $V));
check($a && $a['valid'] === true && $a['normalised']['access']['conditions'] === ['public'] && $a['id'] === $sid && $a['changes'][0]['opens'] === ['site mcpw.pspm.test accepts more: public']
    && str_starts_with($a['changes'][0]['line'], '~ site mcpw.pspm.test: access') && in_array('access.conditions: lan, cert → public', $a['detail'], true),
    'check_site, a change (viewer, read token): valid, the normalised site, the change item with its OPENS line, the detail');
$a = answer(call('check_site', ['changes' => ['hosts' => ['mcpw-chk.pspm.test'], 'access' => ['conditions' => ['public']]], 'backend' => 'mcpw-app'], $V));
check($a && $a['valid'] && $a['id'] === null && $a['changes'][0]['op'] === 'add' && $a['changes'][0]['id'] === null && $a['changes'][0]['opens'] === ['new site mcpw-chk.pspm.test, reachable by: public'],
    'check_site, a new site: the add item with its OPENS line, no id yet');
$a = answer(call('check_site', ['changes' => ['hosts' => [$admin]], 'backend' => 'mcpw-app'], $V));
check($a && $a['valid'] === false && ($a['errors']['hosts'] ?? '') === "$admin is the admin host name." && $a['changes'] === [], 'check_site: invalid: the errors as the editor says them');
$a = answer(call('check_site', ['site' => $sid, 'expected' => '2000-01-01 00:00:00+00', 'changes' => ['enabled' => false]], $V));
check($a && $a['valid'] === false && $a['error'] === Model::STALE['site'], 'check_site with a stale expected says so');
$a = answer(call('check_site', ['site' => $sid, 'changes' => ['id' => $nsid, 'enabled' => false]], $V));
check($a && $a['valid'] === false && $a['error'] === 'changes.id is not the id of this site. An id cannot be changed.', 'check_site: what the write tool refuses is not valid here');
$a = answer(call('check_site', ['changes' => ['hosts' => ['mcpw-chk.pspm.test']], 'new_backend' => ['name' => 'mcpw-chk', 'servers' => [['addr' => '203.0.113.38:8080']]]], $V));
check($a && $a['valid'] && $a['new_backend']['id'] === null && $a['normalised']['proxy']['backend'] !== '' && array_column($a['changes'], 'id') === [null, null]
    && array_column($a['changes'], 'line') === ['+ site mcpw-chk.pspm.test (lan, cleared, cert)', '+ backend mcpw-chk (203.0.113.38:8080)'], 'check_site, a new site with a new backend: both items, no ids yet');
$a = answer(call('check_backend', ['backend' => 'mcpw-app', 'changes' => ['servers' => [['addr' => '203.0.113.39:8080']]]], $V));
check($a && $a['valid'] && in_array('Traffic of mcpw.pspm.test goes to 203.0.113.39:8080 instead of 203.0.113.30:8080', $a['changes'][0]['attention'], true), 'check_backend: the attention line for the sites that use it');
$a = answer(call('check_backend', ['changes' => ['name' => 'mcpw-app', 'servers' => [['addr' => '203.0.113.39:8080']]]], $V));
check($a && $a['valid'] === false && $a['error'] === 'Backend mcpw-app exists already.' && $a['id'] === $bid, 'check_backend, a new backend whose name is taken: exists, with the id');
$a = answer(call('check_signin_provider', ['provider' => 'MCPW staff', 'changes' => ['email_domains' => ['*']]], $R));
check($a && $a['valid'] && in_array('sign-in provider MCPW staff accepts more e-mail domains: *', $a['changes'][0]['opens'], true), 'check_signin_provider (admin, read token): the OPENS line');
check(($a = answer(call('check_signin_provider', ['changes' => ['client_secret' => 'x'] + $pIn], $R))) === null, 'check_signin_provider: a client_secret field is refused');
check(str_starts_with((string)(call('check_signin_provider', ['provider' => 'MCPW staff', 'changes' => ['session_hours' => 2]], $V)['error']['message'] ?? ''), 'Unknown tool: check_signin_provider.'),
    'check_signin_provider is admin only');
check($state() === $before, 'the check tools saved nothing');

echo "--- every field: set through MCP, read back, and compared with the same change saved through the UI's path (M12)\n";
$at = function (?array $o, string $path) {
    foreach (explode('.', $path) as $k) { if (!is_array($o) || !array_key_exists($k, $o)) return null; $o = $o[$k]; }
    return $o;
};
// the leaves of a shape: values and lists of values; list elements of objects as *
$shapeLeaves = function (mixed $s, string $p = '') use (&$shapeLeaves): array {
    if (!is_array($s) || (array_is_list($s) && !is_array($s[0]))) return [$p];
    if (array_is_list($s)) return $shapeLeaves($s[0], "$p.*");
    $out = [];
    foreach ($s as $k => $x) array_push($out, ...$shapeLeaves($x, $p === '' ? (string)$k : "$p.$k"));
    return $out;
};
$fb = Model::saveBackend(null, Validate::backend(['name' => 'mcpw-field', 'servers' => [['addr' => '203.0.113.40:8080']]])[0], null)[0];
$fb2 = Model::saveBackend(null, Validate::backend(['name' => 'mcpw-field2', 'servers' => [['addr' => '203.0.113.41:8080']]])[0], null)[0];
$fp = Signin::save(null, Signin::validate(['name' => 'MCPW field', 'tenant_id' => '0000aaaa-11bb-22cc-33dd-666666eeeeee', 'client_id' => '0000aaaa-11bb-22cc-33dd-777777ffffff',
    'signin_host' => 'login.mcpw-field.pspm.test', 'email_domains' => ['pspm.test']])[0], 'mcpw-field-client-secret')[0];
$fsite = Model::prepareSite(json_merge_patch(Validate::defaultSite(), ['hosts' => ['field.mcpw.pspm.test'], 'proxy' => ['backend' => $fb]]), null)[0];
$fsid = Model::saveSite(null, $fsite, null)[0];
check($fb && $fb2 && $fp && $fsid, 'objects for the field checks, saved through the UI\'s path');
$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
openssl_x509_export(openssl_csr_sign(openssl_csr_new(['commonName' => 'MCPW check CA'], $key), null, $key, 30), $pem);
$r1 = fn(array $r) => $r + ['id' => 'r1', 'paths' => ['/']];
// site field => [tool, the change (changes, or the route for set_route), where the value lands, the value]
$siteCases = [
    'enabled' => ['update_site', ['enabled' => false], 'enabled', false],
    'description' => ['update_site', ['description' => 'field check'], 'description', 'field check'],
    'hosts' => ['update_site', ['hosts' => ['field.mcpw.pspm.test', 'www.field.mcpw.pspm.test']], 'hosts', ['field.mcpw.pspm.test', 'www.field.mcpw.pspm.test']],
    'tls.mode' => ['update_site', ['tls' => ['mode' => 'none']], 'tls.mode', 'none'],
    'tls.profile' => ['update_site', ['tls' => ['profile' => 'modern']], 'tls.profile', 'modern'],
    'tls.http2' => ['update_site', ['tls' => ['http2' => false]], 'tls.http2', false],
    'tls.hsts.mode' => ['update_site', ['tls' => ['hsts' => ['mode' => 'off']]], 'tls.hsts.mode', 'off'],
    'tls.hsts.max_age' => ['update_site', ['tls' => ['hsts' => ['mode' => 'on', 'max_age' => 600]]], 'tls.hsts.max_age', 600],
    'tls.hsts.include_subdomains' => ['update_site', ['tls' => ['hsts' => ['include_subdomains' => false]]], 'tls.hsts.include_subdomains', false],
    'tls.hsts.preload' => ['update_site', ['tls' => ['hsts' => ['preload' => true]]], 'tls.hsts.preload', true],
    'port80' => ['update_site', ['port80' => 'acme_only'], 'port80', 'acme_only'],
    'client_certs' => ['update_site', ['client_certs' => 'off', 'access' => ['conditions' => ['lan']]], 'client_certs', 'off'],
    'access.conditions' => ['update_site', ['access' => ['conditions' => ['cert', 'cleared']]], 'access.conditions', ['cleared', 'cert']],
    'access.denied' => ['update_site', ['access' => ['denied' => 'close']], 'access.denied', 'close'],
    'access.denied_url' => ['update_site', ['access' => ['denied' => 'redirect', 'denied_url' => 'https://denied.pspm.test/']], 'access.denied_url', 'https://denied.pspm.test/'],
    'access.signin.mode' => ['update_site', ['access' => ['signin' => ['mode' => 'required', 'provider' => $pid]]], 'access.signin.mode', 'required'],
    'access.signin.provider' => ['update_site', ['access' => ['signin' => ['provider' => $pid]]], 'access.signin.provider', $pid],
    'access.signin.groups' => ['update_site', ['access' => ['signin' => ['groups' => ['staff team']]]], 'access.signin.groups', ['staff team']],
    'access.signin.emails' => ['update_site', ['access' => ['signin' => ['emails' => ['A@pspm.test']]]], 'access.signin.emails', ['a@pspm.test']],
    'access.signin.domains' => ['update_site', ['access' => ['signin' => ['domains' => ['pspm.test']]]], 'access.signin.domains', ['pspm.test']],
    'access.signin.headers' => ['update_site', ['access' => ['signin' => ['headers' => ['X-Forwarded-Groups']]]], 'access.signin.headers', ['X-Forwarded-Groups']],
    'access.signin.pass_token' => ['update_site', ['access' => ['signin' => ['pass_token' => true]]], 'access.signin.pass_token', true],
    'access.signin.nonbrowser_401' => ['update_site', ['access' => ['signin' => ['nonbrowser_401' => false]]], 'access.signin.nonbrowser_401', false],
    'limits.max_body' => ['update_site', ['limits' => ['max_body' => '1M']], 'limits.max_body', '1m'],
    'limits.rate' => ['update_site', ['limits' => ['rate' => 'strict']], 'limits.rate', 'strict'],
    'limits.limit_conn' => ['update_site', ['limits' => ['limit_conn' => 20]], 'limits.limit_conn', 20],
    'proxy.backend' => ['update_site', ['proxy' => ['backend' => $fb2]], 'proxy.backend', $fb2],
    'proxy.host_header' => ['update_site', ['proxy' => ['host_header' => 'fixed', 'host_fixed' => 'inner.pspm.test']], 'proxy.host_header', 'fixed'],
    'proxy.host_fixed' => ['update_site', ['proxy' => ['host_header' => 'fixed', 'host_fixed' => 'Inner2.pspm.test']], 'proxy.host_fixed', 'inner2.pspm.test'],
    'proxy.connect_timeout' => ['update_site', ['proxy' => ['connect_timeout' => 5]], 'proxy.connect_timeout', 5],
    'proxy.read_timeout' => ['update_site', ['proxy' => ['read_timeout' => 120]], 'proxy.read_timeout', 120],
    'proxy.send_timeout' => ['update_site', ['proxy' => ['send_timeout' => 90]], 'proxy.send_timeout', 90],
    'proxy.websocket' => ['update_site', ['proxy' => ['websocket' => false]], 'proxy.websocket', false],
    'proxy.request_buffering' => ['update_site', ['proxy' => ['request_buffering' => false]], 'proxy.request_buffering', false],
    'proxy.response_buffering' => ['update_site', ['proxy' => ['response_buffering' => false]], 'proxy.response_buffering', false],
    'headers.request.*.name' => ['update_site', ['headers' => ['request' => [['name' => 'X-Field', 'value' => 'one']]]], 'headers.request.0.name', 'X-Field'],
    'headers.request.*.type' => ['update_site', ['headers' => ['request' => [['name' => 'X-Field', 'type' => 'request_id']]]], 'headers.request.0.type', 'request_id'],
    'headers.request.*.value' => ['update_site', ['headers' => ['request' => [['name' => 'X-Field', 'type' => 'text', 'value' => 'two']]]], 'headers.request.0.value', 'two'],
    'headers.response.*.name' => ['update_site', ['headers' => ['response' => [['name' => 'X-Field', 'value' => 'one']]]], 'headers.response.0.name', 'X-Field'],
    'headers.response.*.value' => ['update_site', ['headers' => ['response' => [['name' => 'X-Field', 'value' => 'three']]]], 'headers.response.0.value', 'three'],
    'headers.hide' => ['update_site', ['headers' => ['hide' => ['X-Powered-By']]], 'headers.hide', ['X-Powered-By']],
    'headers.security' => ['update_site', ['headers' => ['security' => 'off']], 'headers.security', 'off'],
    'listeners.*.port' => ['update_site', ['listeners' => [['port' => 8443]]], 'listeners.0.port', 8443],
    'listeners.*.tls' => ['update_site', ['listeners' => [['port' => 8443, 'tls' => true]]], 'listeners.0.tls', true],
    // the route's fields: through set_route, except a chosen id and the route's sign-in, which needs the site's provider
    'routes.*.id' => ['update_site', ['routes' => [['id' => 'api', 'paths' => ['/']]]], 'routes.0.id', 'api'],
    'routes.*.match' => ['set_route', $r1(['match' => 'exact']), 'routes.0.match', 'exact'],
    'routes.*.paths' => ['set_route', $r1(['paths' => ['/', '/more/']]), 'routes.0.paths', ['/', '/more/']],
    'routes.*.listeners' => ['set_route', $r1(['listeners' => ['https']]), 'routes.0.listeners', ['https']],
    'routes.*.action' => ['set_route', $r1(['action' => 'status']), 'routes.0.action', 'status'],
    'routes.*.status' => ['set_route', $r1(['action' => 'status', 'status' => 410]), 'routes.0.status', 410],
    'routes.*.redirect_url' => ['set_route', $r1(['action' => 'redirect', 'redirect_url' => 'https://field.mcpw.pspm.test/new/']), 'routes.0.redirect_url', 'https://field.mcpw.pspm.test/new/'],
    'routes.*.redirect_code' => ['set_route', $r1(['action' => 'redirect', 'redirect_url' => 'https://field.mcpw.pspm.test/new/', 'redirect_code' => 308]), 'routes.0.redirect_code', 308],
    'routes.*.strip_prefix' => ['set_route', $r1(['paths' => ['/app/'], 'strip_prefix' => true]), 'routes.0.strip_prefix', true],
    'routes.*.overrides.access.conditions' => ['set_route', $r1(['overrides' => ['access' => ['conditions' => ['public']]]]), 'routes.0.overrides.access.conditions', ['public']],
    'routes.*.overrides.access.signin' => ['update_site', ['access' => ['signin' => ['provider' => $pid]], 'routes' => [['id' => 'r1', 'paths' => ['/'], 'overrides' => ['access' => ['signin' => 'required']]]]],
        'routes.0.overrides.access.signin', 'required'],
    'routes.*.overrides.max_body' => ['set_route', $r1(['overrides' => ['max_body' => '1m']]), 'routes.0.overrides.max_body', '1m'],
    'routes.*.overrides.read_timeout' => ['set_route', $r1(['overrides' => ['read_timeout' => 30]]), 'routes.0.overrides.read_timeout', 30],
    'routes.*.overrides.backend' => ['set_route', $r1(['overrides' => ['backend' => $fb2]]), 'routes.0.overrides.backend', $fb2],
];
$backendCases = [
    'name' => [['name' => 'mcpw-field3'], 'name', 'mcpw-field3'],
    'protocol' => [['protocol' => 'https'], 'protocol', 'https'],
    'tls_verify' => [['protocol' => 'https', 'tls_verify' => 'system'], 'tls_verify', 'system'],
    'tls_name' => [['protocol' => 'https', 'tls_name' => 'inner.pspm.test'], 'tls_name', 'inner.pspm.test'],
    'custom_ca' => [['protocol' => 'https', 'tls_verify' => 'custom', 'custom_ca' => $pem], 'custom_ca', trim($pem)],
    'keepalive' => [['keepalive' => 4], 'keepalive', 4],
    'header_buffer' => [['header_buffer' => 64], 'header_buffer', 64],
    'servers.*.addr' => [['servers' => [['addr' => '203.0.113.42:8080']]], 'servers.0.addr', '203.0.113.42:8080'],
    'servers.*.weight' => [['servers' => [['addr' => '203.0.113.40:8080', 'weight' => 5]]], 'servers.0.weight', 5],
    'servers.*.backup' => [['servers' => [['addr' => '203.0.113.40:8080'], ['addr' => '[2001:db8::42]:8080', 'backup' => true]]], 'servers.1.backup', true],
    'servers.*.max_fails' => [['servers' => [['addr' => '203.0.113.40:8080', 'max_fails' => 3]]], 'servers.0.max_fails', 3],
    'servers.*.fail_timeout' => [['servers' => [['addr' => '203.0.113.40:8080', 'fail_timeout' => 30]]], 'servers.0.fail_timeout', 30],
];
$providerCases = [
    'name' => [['name' => 'MCPW field 2'], 'name', 'MCPW field 2'],
    'tenant_id' => [['tenant_id' => '0000AAAA-11BB-22CC-33DD-888888EEEEEE'], 'tenant_id', '0000aaaa-11bb-22cc-33dd-888888eeeeee'],
    'client_id' => [['client_id' => '0000aaaa-11bb-22cc-33dd-999999ffffff'], 'client_id', '0000aaaa-11bb-22cc-33dd-999999ffffff'],
    'signin_host' => [['signin_host' => 'auth.mcpw-field.pspm.test'], 'signin_host', 'auth.mcpw-field.pspm.test'],
    'cookie_domain' => [['cookie_domain' => 'pspm.test'], 'cookie_domain', 'pspm.test'],
    'email_domains' => [['email_domains' => ['pspm.test', 'mcpw.pspm.test']], 'email_domains', ['pspm.test', 'mcpw.pspm.test']],
    'groups_claim' => [['groups_claim' => 'roles'], 'groups_claim', 'roles'],
    'email_claim' => [['email_claim' => 'upn'], 'email_claim', 'upn'],
    'session_hours' => [['session_hours' => 12], 'session_hours', 12],
    'recheck_minutes' => [['recheck_minutes' => 30], 'recheck_minutes', 30],
    'start_url' => [['start_url' => 'https://field.mcpw.pspm.test/'], 'start_url', 'https://field.mcpw.pspm.test/'],
];
$settingCases = [
    'acme_email' => [['acme_email' => 'field@pspm.test'], 'acme_email', 'field@pspm.test'],
    'tls_profile' => [['tls_profile' => 'modern'], 'tls_profile', 'modern'],
    'security_headers' => [['security_headers' => false], 'security_headers', false],
    'error_pages' => [['error_pages' => false], 'error_pages', false],
    'hsts.enabled' => [['hsts' => ['enabled' => false]], 'hsts.enabled', false],
    'hsts.max_age' => [['hsts' => ['max_age' => 600]], 'hsts.max_age', 600],
    'hsts.include_subdomains' => [['hsts' => ['include_subdomains' => false]], 'hsts.include_subdomains', false],
    'rate_standard.rate' => [['rate_standard' => ['rate' => 50]], 'rate_standard.rate', 50],
    'rate_standard.burst' => [['rate_standard' => ['burst' => 100]], 'rate_standard.burst', 100],
    'rate_strict.rate' => [['rate_strict' => ['rate' => 5]], 'rate_strict.rate', 5],
    'rate_strict.burst' => [['rate_strict' => ['burst' => 10]], 'rate_strict.burst', 10],
];
foreach (['site' => $siteCases, 'backend' => $backendCases, 'signin_provider' => $providerCases, 'proxy_settings' => $settingCases] as $kind => $cases) {
    $missing = array_diff($shapeLeaves(Model::shape($kind)), array_keys($cases));
    check(!$missing && !array_diff(array_keys($cases), $shapeLeaves(Model::shape($kind))), "M12: a round trip for every field of $kind" . ($missing ? ': none for ' . implode(', ', $missing) : ''));
}
check(!array_diff(array_map(fn($l) => "routes.*.$l", $shapeLeaves(Model::shape('route'))), array_keys($siteCases)), 'M12: … and of a route');
// one field: [MCP write, the object it saved, the object the UI's path saves for the same change]; both start from the same stored object
$fieldCheck = function (string $what, callable $restore, callable $mcp, callable $ui, callable $read, string $path, mixed $value) use ($at, $same) {
    $base = $restore();
    [$obj, $why] = $mcp($base);   // the normalised object of the answer, or null and why
    $viaMcp = $read();
    $err = $ui($restore());
    $viaUi = $read();
    check($obj !== null && $err === null && $at($viaMcp, $path) === $value && $at($base['object'], $path) !== $value && $same($viaMcp, $viaUi) && $same($obj, $viaMcp),
        "$what: set through MCP, read back, the same as through the UI" . ($obj === null ? " ($why)" : '') . ($err ? " (UI: $err)" : '')
        . ($same($viaMcp, $viaUi) && $same($obj, $viaMcp) ? '' : ' ' . json_enc(['answer' => $obj, 'mcp' => $viaMcp, 'ui' => $viaUi])));
};
$answerAs = function (array $j, string $key): array {
    $a = answer($j);
    if ($a === null) return [null, text($j) ?: json_enc($j)];
    $o = $a[$key];
    unset($o['client_secret_set']);
    return [$o, ''];
};
$fieldBase = $cfg(Model::site($fsid));
$readSite = fn() => $cfg(Model::site($fsid));
$restoreSite = function () use ($fsid, $fieldBase, $readSite) { Model::saveSite($fsid, $fieldBase, null); return ['object' => $readSite(), 'updated_at' => Model::site($fsid)['updated_at']]; };
foreach ($siteCases as $leaf => [$tool, $change, $path, $value]) {
    $fieldCheck("site $leaf", $restoreSite,
        fn(array $b) => $answerAs(last(write($tool, ['site' => $fsid, 'expected' => $b['updated_at']] + ($tool === 'set_route' ? ['route' => $change] : ['changes' => $change]))), 'site'),
        function (array $b) use ($tool, $change, $fsid) {   // the site editor: the whole site posted, Model::prepareSite(), Model::saveSite()
            $in = $b['object'];
            if ($tool === 'set_route') { foreach ($in['routes'] as $i => $r) if ($r['id'] === $change['id']) $in['routes'][$i] = $change; }
            else $in = json_merge_patch($in, $change);
            [$norm, $errs] = Model::prepareSite($in, $fsid);
            return $errs ? json_enc($errs) : Model::saveSite($fsid, $norm, $b['updated_at'])[1];
        }, $readSite, $path, $value);
}
$bBase = $cfg(Model::backend($fb));
$readBackend = fn() => $cfg(Model::backend($fb));
$restoreBackend = function () use ($fb, $bBase, $readBackend) { Model::saveBackend($fb, $bBase, null); return ['object' => $readBackend(), 'updated_at' => Model::backend($fb)['updated_at']]; };
foreach ($backendCases as $leaf => [$change, $path, $value]) {
    $fieldCheck("backend $leaf", $restoreBackend,
        fn(array $b) => $answerAs(last(write('update_backend', ['backend' => $fb, 'expected' => $b['updated_at'], 'changes' => $change])), 'backend'),
        function (array $b) use ($change, $fb) {   // the backend editor: Validate::backend(), Model::saveBackend()
            [$norm, $errs] = Validate::backend(json_merge_patch($b['object'], $change));
            return $errs ? json_enc($errs) : Model::saveBackend($fb, $norm, $b['updated_at'])[1];
        }, $readBackend, $path, $value);
}
$readProvider = function () use ($fp) { $p = Signin::provider($fp); unset($p['id'], $p['updated_at'], $p['has_secret']); return $p; };
$pBase = $readProvider();
$restoreProvider = function () use ($fp, $pBase, $readProvider) { Signin::save($fp, $pBase, null); return ['object' => $readProvider(), 'updated_at' => Signin::provider($fp)['updated_at']]; };
foreach ($providerCases as $leaf => [$change, $path, $value]) {
    $fieldCheck("sign-in provider $leaf", $restoreProvider,
        function (array $b) use ($change, $fp, $answerAs) {
            $j = $answerAs(last(write('update_signin_provider', ['provider' => $fp, 'expected' => $b['updated_at'], 'changes' => $change])), 'provider');
            return $j;
        },
        function (array $b) use ($change, $fp) {   // the Sign-in form: Signin::validate(), Signin::save() without a new secret
            [$norm, $errs] = Signin::validate(json_merge_patch($b['object'], $change));
            return $errs ? json_enc($errs) : Signin::save($fp, $norm, null, $b['updated_at'])[1];
        }, $readProvider, $path, $value);
}
check(Signin::provider($fp)['has_secret'] === true, 'the provider\'s client secret stays through every change');
$readGlobal = fn() => array_replace(Settings::GLOBAL_DEFAULTS, json_dec($gRow()['value']));
$gBase = $readGlobal();
$restoreGlobal = function () use ($gBase, $readGlobal, $gRow) { Settings::saveGlobal($gBase); return ['object' => $readGlobal(), 'updated_at' => (string)$gRow()['updated_at']]; };
foreach ($settingCases as $leaf => [$change, $path, $value]) {
    $fieldCheck("setting $leaf", $restoreGlobal,
        function (array $b) use ($change, $answerAs, $readGlobal) {
            $j = $answerAs(last(write('update_proxy_settings', ['expected' => $b['updated_at'], 'changes' => $change])), 'settings');
            return $j;
        },
        function (array $b) use ($change) {   // the Settings form: Validate::global(), Settings::saveGlobal()
            [$norm, $errs] = Validate::global(json_merge_patch($b['object'], $change));
            return $errs ? json_enc($errs) : Settings::saveGlobal($norm, $b['updated_at']);
        }, $readGlobal, $path, $value);
}
$restoreGlobal();
check($uiOnly() === $uiOnly0, 'after every write: admin_host, admin_access, lan_ranges and the trusted CAs are as they were');

echo "--- Changes: the MCP marker, the attention lines and the tick\n";
$tok = Crypto::token(32); $csrf = Crypto::token(24);
DB::q("INSERT INTO sessions (id_hash, user_id, stage, csrf, ip, user_agent, reauth_at) VALUES (?, ?, 'full', ?, '127.0.0.1', 'mcp-write-check', now())", [hash('sha256', $tok), $adminId, $csrf]);
$page = function (string $method, string $path, array $form = []) use ($tok, $csrf): array {
    $ch = curl_init('http://127.0.0.1:8080' . $path);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_HTTPHEADER => ['Cookie: ' . Auth::COOKIE . '=' . $tok]]);
    if ($method === 'POST') { curl_setopt($ch, CURLOPT_POST, true); curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query(['_csrf' => $csrf] + $form)); }
    $res = (string)curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_RESPONSE_CODE); $hs = curl_getinfo($ch, CURLINFO_HEADER_SIZE);
    curl_close($ch);
    $flash = preg_match('/^Set-Cookie: __Host-pspm-flash=([^;]+)/mi', substr($res, 0, $hs), $m) ? json_dec((string)base64_decode(rawurldecode($m[1])))[1] : null;
    return [$code, substr($res, $hs), $flash];
};
$tick = fn(string $html) => preg_match('/name="reviewed_mcp"\s+value="([0-9a-f]{64})" required/', $html, $m) ? $m[1] : null;
$latestId = fn() => (int)(Revisions::latest()['id'] ?? 0);
[$c, $html] = $page('GET', '/changes');
check($c === 200 && str_contains($html, 'id="via-mcp"') && str_contains($html, 'Created, changed or deleted through the MCP connector')
    && str_contains($html, h('Site mcpw.pspm.test passes the sign-in access token to the backend')), 'Changes marks what changed through MCP, with its attention lines');
check(str_contains($html, '<li>' . h('Provider MCPW staff has no client secret yet: enter it on Sign-in.') . '</li>') && $tick($html) === null && !str_contains($html, '>Ready to apply</button>'),
    'Changes: the provider without its secret blocks Ready to apply');
$p = Signin::provider($pid);
check(Signin::save($pid, Signin::validate($p)[0], 'mcpw-client-secret', $p['updated_at'])[1] === null && Signin::provider($pid)['has_secret'], 'the client secret entered in the UI');
[, $html] = $page('GET', '/changes');
$k1 = $tick($html);
check($k1 !== null && str_contains($html, 'I reviewed what was changed through MCP') && !str_contains($html, 'Cannot be applied yet'), 'Ready to apply now has the tick "I reviewed what was changed through MCP"');
$r0 = $latestId();
[$c, , $fl] = $page('POST', '/changes', ['action' => 'ready', 'message' => 'mcpw']);
check($c === 303 && $fl === 'Not ready: changes were made through MCP. Tick “I reviewed what was changed through MCP” first.' && $latestId() === $r0, 'Ready to apply without the tick is refused (in the POST handler too)');
[, , $fl] = $page('POST', '/changes', ['action' => 'ready', 'message' => 'mcpw', 'reviewed_mcp' => 'on']);
check(str_starts_with((string)$fl, 'Not ready: something was changed through MCP after this page was loaded.') && $latestId() === $r0, 'a tick that is not the page\'s is refused');
$cur = Model::site($sid);
saved('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['limits' => ['rate' => 'strict']]], 'an MCP write after the page was loaded');
[, , $fl] = $page('POST', '/changes', ['action' => 'ready', 'message' => 'mcpw', 'reviewed_mcp' => $k1]);
check(str_starts_with((string)$fl, 'Not ready: something was changed through MCP after this page was loaded.') && $latestId() === $r0, 'the tick of a page loaded before the last MCP write is refused');
[, $html] = $page('GET', '/changes');
[, , $fl] = $page('POST', '/changes', ['action' => 'ready', 'message' => 'mcpw', 'reviewed_mcp' => (string)$tick($html)]);
check($fl === 'Revision ' . ($r0 + 1) . ' is ready. On the server run: sudo /opt/pspm/install.sh' && $latestId() === $r0 + 1, 'with the tick of the page: ready' . ($fl ? " ($fl)" : ''));
[, $html] = $page('GET', '/changes');
check(!str_contains($html, 'id="via-mcp"') && $tick($html) === null, 'after Ready to apply: no marker, no tick');

echo "--- deletes\n";
$ns = Model::site($nsid);
refusedFirst('delete_site', ['site' => 'mcpw-new.pspm.test', 'expected' => '2000-01-01 00:00:00+00'], 'Not saved: ' . Model::STALE['site'], 'delete_site with a stale expected');
[$a, $f] = saved('delete_site', ['site' => 'mcpw-new.pspm.test', 'expected' => $ns['updated_at']], 'delete_site');
$ad = $audit('site.delete');
check(!Model::site($nsid) && $same($a['deleted'], $cfg($ns)) && $a['link'] === '/changes' && $same($ad['details']['config'], ['id' => $nsid] + $cfg($ns)) && $ad['details']['tool'] === 'delete_site',
    'delete_site: deleted; the answer and the audit entry hold its configuration');
$oc = $a['open_changes'][0] ?? [];
check(count($a['open_changes']) === 1 && $oc['op'] === 'remove' && $oc['id'] === $nsid && $oc['via_mcp'] === true && $oc['changed_by'] === 'admin (MCP)'
    && $oc['attention'] === ['Site mcpw-new.pspm.test is deleted and no longer answers'], 'delete_site: the removal as list_open_changes lists it, via MCP');
refusedFirst('delete_site', ['site' => 'mcpw-new.pspm.test', 'expected' => $ns['updated_at']], 'Not saved: Site mcpw-new.pspm.test is already gone.', 'delete_site again');
[, $html] = $page('GET', '/changes');
check(str_contains($html, 'id="via-mcp"') && str_contains($html, h('- site mcpw-new.pspm.test')) && str_contains($html, h('Site mcpw-new.pspm.test is deleted and no longer answers')),
    'Changes marks the removal through MCP, with its attention line');
Revisions::revertTo($latestId());
check($same($cfg(Model::site($nsid)), $cfg($ns)), 'Revisions::revertTo() brings the deleted site back');
saved('delete_site', ['site' => $nsid, 'expected' => Model::site($nsid)['updated_at']], 'delete_site by id');
$nb = Model::backend($nbid);
refusedFirst('delete_backend', ['backend' => 'mcpw-new', 'expected' => '2000-01-01 00:00:00+00'], 'Not saved: ' . Model::STALE['backend'], 'delete_backend with a stale expected');
[$a] = saved('delete_backend', ['backend' => 'mcpw-new', 'expected' => $nb['updated_at']], 'delete_backend once no site uses it');
check(!Model::backend($nbid) && $same($audit('backend.delete')['details']['config'], ['id' => $nbid] + $cfg($nb)) && $a['open_changes'][0]['op'] === 'remove', 'delete_backend: the audit entry holds its configuration');
refusedFirst('delete_backend', ['backend' => 'mcpw-new', 'expected' => $nb['updated_at']], 'Not saved: Backend mcpw-new is already gone.', 'delete_backend again');
$cur = Model::site($sid);
saved('update_site', ['site' => $sid, 'expected' => $cur['updated_at'], 'changes' => ['access' => ['signin' => ['mode' => 'none', 'provider' => '', 'pass_token' => false]]]], 'the site stops signing in');
$p = Signin::provider($pid);
refusedFirst('delete_signin_provider', ['provider' => 'MCPW staff', 'expected' => '2000-01-01 00:00:00+00'], 'Not saved: ' . Model::STALE['signin_provider'], 'delete_signin_provider with a stale expected');
[$a, $f] = saved('delete_signin_provider', ['provider' => 'MCPW staff', 'expected' => $p['updated_at']], 'delete_signin_provider once unused');
$ad = $audit('signin.delete');
check(!Signin::provider($pid) && $ad['details']['config']['signin_host'] === 'auth.mcpw.pspm.test' && !preg_grep('/secret/', array_keys($ad['details']['config']))
    && in_array('Attention: Sign-in provider MCPW staff is deleted', $lines($f), true), 'delete_signin_provider: the audit entry holds its configuration, no secret');
refusedFirst('delete_signin_provider', ['provider' => 'MCPW staff', 'expected' => $p['updated_at']], 'Not saved: Provider MCPW staff is already gone.', 'delete_signin_provider again');

echo "--- clean up\n";
saved('delete_site', ['site' => $sid, 'expected' => Model::site($sid)['updated_at']], 'delete_site mcpw.pspm.test');
saved('delete_backend', ['backend' => $bid, 'expected' => Model::backend($bid)['updated_at']], 'delete_backend mcpw-app');
$ok = Model::deleteSite($fsid) === null && Model::deleteBackend($fb) === null && Model::deleteBackend($fb2) === null && Signin::delete($fp) === null;
Settings::saveGlobal($g0);
[, $html] = $page('GET', '/changes');
[, , $fl] = $page('POST', '/changes', ['action' => 'ready', 'message' => 'mcpw: cleaned up', 'reviewed_mcp' => (string)$tick($html)]);
check($ok && str_ends_with((string)$fl, 'is ready. On the server run: sudo /opt/pspm/install.sh') && Changes::open()['stages']['edits'] === null, 'the objects of this check are gone; the removals marked ready with the tick');
check(!DB::val("SELECT 1 FROM sites WHERE name LIKE '%mcpw%'") && !DB::val("SELECT 1 FROM backends WHERE name LIKE 'mcpw-%'") && !DB::val("SELECT 1 FROM oauth_providers WHERE name LIKE 'MCPW%'")
    && $uiOnly() === $uiOnly0, 'nothing of this check is left; admin_host, admin_access, lan_ranges and the trusted CAs as they were');
DB::q("UPDATE mcp_tokens SET revoked_at = now() WHERE user_id = ? AND revoked_at IS NULL", [$adminId]);
DB::q("DELETE FROM users WHERE username = 'mcpw-viewer'");
DB::q('DELETE FROM sessions WHERE id_hash = ?', [hash('sha256', $tok)]);
$log = (string)@file_get_contents('/tmp/mcp-write-server.log');
check(!preg_match('/fatal|warning|deprecated|notice/i', $log), 'no PHP warnings from the second endpoint');
echo "MCP write checks passed\n";
