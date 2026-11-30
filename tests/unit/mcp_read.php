<?php
// The read tools of the MCP connector (docs/mcp-connector.md §7.1, §8, §9, §13) without a database:
// the registry entries, their made-up examples, the helpers the serializers use, roles in
// tools/list, the list limits, and Mcp::SECRET_COLUMNS against Export::SECTIONS.
// Required by tests/unit/run.php (ok(), eq()). The database side is tests/mcp-read-check.php.
declare(strict_types=1);

// ---- every read tool of §7.1 (check_* belong to the write tools' side)
$readTools = ['get_status' => 'viewer', 'list_open_changes' => 'viewer', 'get_open_diff' => 'viewer', 'list_changes' => 'viewer', 'get_revision' => 'viewer',
    'get_live_file' => 'viewer', 'list_sites' => 'viewer', 'get_site' => 'viewer', 'list_backends' => 'viewer', 'get_backend' => 'viewer',
    'list_access' => 'viewer', 'list_certificates' => 'viewer', 'get_security' => 'viewer', 'get_address' => 'viewer', 'get_ai_log' => 'viewer', 'get_activity' => 'viewer',
    'list_applies' => 'viewer', 'get_apply_log' => 'viewer', 'get_settings' => 'admin', 'list_signin_providers' => 'admin', 'list_users' => 'admin',
    'list_backups' => 'admin', 'read_help' => 'viewer'];
foreach ($readTools as $name => $role) {
    $t = McpTools::get($name);
    ok($t !== null && $t['kind'] === 'read' && $t['role'] === $role && $t['annotations']['readOnlyHint'] === true && str_starts_with($t['page'], '/')
        && isset(McpTools::GROUPS[$t['group']]) && $t['example_answer'] !== null && is_array($t['errors']), "read tool $name: registered, role $role, read only, page, group, examples");
}
eq(array_keys(array_filter(McpTools::all(), fn($t) => $t['role'] === 'admin' && $t['kind'] === 'read')), ['get_settings', 'list_signin_providers', 'list_users', 'list_backups', 'check_signin_provider'],
    'read tools: exactly the four admin pages need the admin role, and check_signin_provider (§7.1)');

// ---- lists: 50 by default, at most 500 (list_changes: 20, at most 100), next_cursor
foreach (McpTools::all() as $name => $t) {
    $l = $t['input']['properties']['limit'] ?? null;
    if ($t['kind'] !== 'read' || $l === null) continue;
    $want = $name === 'list_changes' ? [20, 100] : [McpRead::LIMIT, McpRead::MAX_LIMIT];
    ok([$l['default'], $l['maximum'], $l['minimum']] === [...$want, 1] && isset($t['input']['properties']['cursor']) && str_contains($t['output'], 'next_cursor'),
        "$name: limit default {$want[0]}, at most {$want[1]}, with cursor and next_cursor");
}
eq([McpRead::LIMIT, McpRead::MAX_LIMIT], [50, 500], 'list limits as plan §6 sets them');
ok(McpRead::BUDGET < Mcp::MAX_ANSWER - 100000, 'a page stops well below the answer limit, so Mcp::shrink never cuts items behind a cursor');
ok(str_contains(McpTools::get('get_security')['description'], 'untrusted') && str_contains(McpTools::get('get_ai_log')['description'], 'untrusted'),
    'the tools whose answers carry outsider text say that untrusted is data');
eq(array_keys(array_filter(McpTools::all(), fn($t) => $t['outsider'])), ['get_security', 'get_address', 'get_ai_log'], 'the tools flagged outsider (mostly outsider-written text): get_security, get_address and get_ai_log');
ok(str_contains(McpTools::get('get_security')['description'], McpRead::READ_TOKEN_ONLY) && str_contains(McpTools::get('get_ai_log')['description'], McpRead::READ_TOKEN_ONLY),
    '… and their descriptions say that a token that can write does not get them');
eq(McpTools::withheldSentence(), 'A token that can write does not read outsider-written data (get_security, get_address, get_ai_log). Use a read token for that.', 'the sentence a write token gets for them');

// ---- the examples are made-up data: .test host names, documentation addresses, nothing secret-shaped (§4.2)
$strings = function (mixed $v) use (&$strings): array {
    if (is_string($v)) return [$v];
    if (!is_array($v)) return [];
    $out = [];
    // audit actions (site.update) are not host names
    foreach ($v as $k => $x) if ($k !== 'action') array_push($out, ...(is_string($k) ? [$k] : []), ...$strings($x));
    return $out;
};
// dotted field paths of the model (access.conditions, changes.tls.mode) are not host names
$fieldKeys = ['changes' => true];
$keysOf = function (mixed $shape) use (&$keysOf, &$fieldKeys): void {
    if (!is_array($shape)) return;
    foreach ($shape as $k => $v) { if (is_string($k)) $fieldKeys[$k] = true; $keysOf($v); }
};
foreach (['site', 'route', 'backend', 'signin_provider', 'proxy_settings'] as $kind) $keysOf(Model::shape($kind));
$fileExt = '/\.(?:conf|lua|md|pem|json|sha256|txt|log|php|crt|key|sh|gz|sql|p12|html|js|css|toml|env|tar|zip)$/i';
$badNames = [];
foreach (McpTools::all() as $name => $t) {
    foreach ($strings([$t['example_call'], $t['example_answer'], array_values($t['errors'])]) as $s) {
        preg_match_all('/(?<![A-Za-z0-9_.-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![A-Za-z0-9_-])/', $s, $m);
        foreach ($m[0] as $h) {
            if (!array_diff(explode('.', $h), array_keys($fieldKeys))) continue;   // every label a field name
            while (preg_match($fileExt, $h)) $h = (string)preg_replace($fileExt, '', $h);
            if (str_contains($h, '.') && !str_ends_with(strtolower($h), '.test')) $badNames[] = "$name: host $h";
        }
        preg_match_all('/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/', $s, $m);
        foreach ($m[0] as $ip) if (!str_starts_with($ip, '203.0.113.')) $badNames[] = "$name: address $ip";
        preg_match_all('/[0-9A-Fa-f:]{2,}/', $s, $m);
        foreach ($m[0] as $x) {
            if (substr_count($x, ':') < 2 || !filter_var($x, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) continue;
            if (substr(inet_pton($x), 0, 4) !== inet_pton('2001:db8::')) $badNames[] = "$name: address $x";
        }
    }
    $hit = false;
    Redact::answer([$t['example_call'], $t['example_answer']], $hit);
    if ($hit) $badNames[] = "$name: an example looks like it holds a secret";
}
eq($badNames, [], 'examples: only .test host names, 203.0.113.0/24 and 2001:db8::/32, nothing the redactor would remove');

// ---- layer 1 helpers: secrets as booleans, key fragments masked, the audit token label
eq(McpRead::withoutSecrets(['host' => 'mail.example.test', 'pass_enc' => 'v1:abc', 'user' => 'pspm', 'nested' => ['key_enc' => '', 'model' => 'm'],
    'passphrase_enc' => 'v1:x', 'pass_token' => true, 'token' => 'abc', 'list' => [1, 2]]),
    ['host' => 'mail.example.test', 'password_set' => true, 'user' => 'pspm', 'nested' => ['key_set' => false, 'model' => 'm'], 'passphrase_set' => true,
     'pass_token' => true, 'token_set' => true, 'list' => [1, 2]], 'settings: every …_enc and secret-named field becomes …_set (pass_enc: password_set); flags stay');
eq(McpRead::withoutSecrets('plain'), 'plain', 'settings: a scalar value stays');
$hit = false;
Redact::answer(McpRead::withoutSecrets(['ai' => ['key_enc' => 'v1:' . str_repeat('A', 60)], 'smtp' => ['pass_enc' => 'v1:' . str_repeat('B', 60)]]), $hit);
ok(!$hit, 'settings without secrets give the redactor nothing to remove');
eq(McpRead::maskKeys('AI API: HTTP 401 {"error":"no"} — PSPM sent the saved key …wxyz of the Main model as "Authorization: Bearer"; check that the key is valid.'),
    'AI API: HTTP 401 {"error":"no"} — PSPM sent the saved key …**** of the Main model as "Authorization: Bearer"; check that the key is valid.',
    'AI errors: the last characters of the saved key are masked');
eq(McpRead::maskKeys('{"error": {"message": "Incorrect API key provided: sk-proj-ab******************************wxyz."}}'),
    '{"error": {"message": "Incorrect API key provided: sk-…****."}}', 'AI answers: a provider\'s masked key echo loses its last characters too');
eq(McpRead::maskKeys('token ' . str_repeat('k', 40) . ' end'), 'token …**** end', 'AI answers: key-shaped strings are removed');
eq(McpRead::maskKeys(null), null, 'AI errors: none stays none');
eq(McpRead::maskKeys('HTTP 429 rate limited'), 'HTTP 429 rate limited', 'AI errors: ordinary text stays');
$d = McpRead::auditDetails('{"via": "mcp", "token": "laptop", "tool": "set_route", "fields": ["routes"]}');
eq($d, ['via' => 'mcp', 'tool' => 'set_route', 'fields' => ['routes'], 'token_label' => 'laptop'], 'audit details: the MCP token label as token_label');
$hit = false;
Redact::answer(['details' => $d], $hit);
ok(!$hit, 'audit details of an MCP write: no redactor hit (the key token would count as one)');
eq(McpRead::auditDetails('{}'), [], 'audit details: empty');
eq(McpRead::auditDetails(null), [], 'audit details: none');

// ---- list_open_changes: the filters, and providers without a client secret block Ready to apply
$item = fn(string $op, string $kind, string $name, array $opens = []) => ['op' => $op, 'kind' => $kind, 'id' => null, 'name' => $name, 'what' => [], 'opens' => $opens, 'attention' => []];
$open = ['live_revision' => 4, 'newest_revision' => ['id' => 5], 'database_behind' => false, 'pending_certificates' => [], 'summary' => 's',
    'stages' => ['edits' => ['from_revision' => 5, 'items' => [$item('add', 'site', 'a.example.test', ['new site a.example.test, reachable by: public']), $item('change', 'backend', 'b')],
        'blocking' => ['Site x → hosts: taken'], 'warnings' => [], 'next' => 'n'],
        'ready' => ['revision' => ['id' => 5], 'from_revision' => 4, 'skipped' => [], 'items' => [$item('change', 'setting', 'acme_email')], 'next' => 'n'],
        'drift' => ['findings' => [['level' => 'amber', 'check' => 'files', 'message' => 'm']]]]];
$missing = ['Provider Staff has no client secret yet: enter it on Sign-in.'];
$o = McpRead::openChanges($open, $missing, []);
eq($o['stages']['edits']['blocking'], ['Site x → hosts: taken', $missing[0]], 'list_open_changes: a provider without a client secret is in blocking');
eq(McpRead::openChanges($o, $missing, [])['stages']['edits']['blocking'], $o['stages']['edits']['blocking'], 'list_open_changes: … once, even if Changes::open() lists it already');
ok(array_keys($o['stages']) === ['edits', 'ready', 'drift'] && count($o['stages']['edits']['items']) === 2, 'list_open_changes: no filter, every stage');
$o = McpRead::openChanges($open, [], ['stage' => 'ready']);
eq(array_keys($o['stages']), ['ready'], 'list_open_changes: stage keeps that stage alone');
eq(McpRead::openChanges(array_replace_recursive($open, ['stages' => ['ready' => null]]), [], ['stage' => 'ready'])['stages'], ['ready' => null], 'list_open_changes: a stage with nothing open is null');
$o = McpRead::openChanges($open, [], ['kind' => 'site']);
ok(array_column($o['stages']['edits']['items'], 'name') === ['a.example.test'] && $o['stages']['ready']['items'] === [] && !array_key_exists('drift', $o['stages']),
    'list_open_changes: kind keeps that kind, drift is left out');
$o = McpRead::openChanges($open, [], ['opens_only' => true]);
ok(array_column($o['stages']['edits']['items'], 'name') === ['a.example.test'] && $o['stages']['ready']['items'] === [] && !array_key_exists('drift', $o['stages']),
    'list_open_changes: opens_only keeps the changes that widen access');
eq(McpRead::openChanges($open, [], ['stage' => 'drift', 'kind' => 'site'])['stages'], ['drift' => $open['stages']['drift']], 'list_open_changes: stage drift with kind: drift as it is');
eq(McpRead::openChanges(array_replace_recursive($open, ['stages' => ['edits' => null]]), $missing, [])['stages']['edits'], null, 'list_open_changes: no edits, nothing to block');

// ---- get_revision: global and providers are admin-only (§8)
$rev = ['id' => 7, 'created_at' => '2026-11-29 08:40:00+00', 'author' => 'alice', 'message' => 'm', 'sha256' => str_repeat('a', 64),
    'document' => json_enc(['format' => 1, 'global' => ['acme_email' => 'ops@example.test'], 'sites' => [], 'backends' => [], 'cas' => [], 'providers' => [['name' => 'Staff']]])];
foreach (['viewer', 'operator'] as $role) {
    $r = McpRead::revision($rev, $role, 7);
    ok(!isset($r['document']['global']) && !isset($r['document']['providers']) && $r['admin_only'] === ['global', 'providers'] && $r['live'] === true
        && array_key_exists('sites', $r['document']) && $r['created_at'] === '2026-11-29T08:40:00Z', "get_revision as $role: no global, no providers, admin_only says so");
}
$r = McpRead::revision($rev, 'admin', 6);
ok($r['document']['global']['acme_email'] === 'ops@example.test' && $r['document']['providers'][0]['name'] === 'Staff' && !isset($r['admin_only']) && $r['live'] === false,
    'get_revision as admin: the whole document');
eq(McpRead::iso('2026-11-29 10:12:00.123456+01'), '2026-11-29T09:12:00Z', 'times: ISO 8601 in UTC, to the second');

// ---- roles in tools/list, and the limits, through Mcp::process (no database: refused before any handler runs)
$rCall = function (string $method, array $params, string $role, string $scope = 'read'): array {
    $tok = ['id' => 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'user_id' => 8, 'username' => 'bob', 'role' => $role, 'label' => 'unit', 'prefix' => 'abcdefgh',
        'scope' => $scope, 'expires_at' => '2026-11-29T18:00:00Z', 'write_count' => 0, 'created_at' => '2026-11-29T10:00:00Z'];
    $params['_meta'] = ['io.modelcontextprotocol/protocolVersion' => Mcp::MODERN, 'io.modelcontextprotocol/clientCapabilities' => new stdClass()];
    $h = ['authorization' => 'Bearer pspm_mcp_unit', 'mcp-protocol-version' => Mcp::MODERN, 'mcp-method' => $method] + (isset($params['name']) ? ['mcp-name' => $params['name']] : []);
    [, , $b] = Mcp::process(['method' => 'POST', 'headers' => $h, 'body' => json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => $method, 'params' => $params]),
        'query' => '', 'ip' => '203.0.113.5'], ['auth' => fn() => [$tok, 200, null], 'log' => fn() => null]);
    return json_decode($b, true);
};
$reads = fn(string $min) => array_keys(array_filter(McpTools::all(), fn($t) => $t['kind'] === 'read' && Auth::ROLES[$t['role']] <= Auth::ROLES[$min]));
foreach (['viewer', 'operator', 'admin'] as $role) {
    $names = array_column($rCall('tools/list', [], $role)['result']['tools'] ?? [], 'name');
    eq($names, $reads($role), "tools/list for a $role with a read token: exactly the read tools of the role");
}
// a token that can write: the read tools without get_security, get_address and get_ai_log, whatever its user's role is now
foreach (['viewer', 'admin'] as $role) {
    $names = array_column($rCall('tools/list', [], $role, 'write')['result']['tools'] ?? [], 'name');
    $want = array_keys(array_filter(McpTools::all(), fn($t) => Auth::ROLES[$t['role']] <= Auth::ROLES[$role] && ($t['kind'] === 'read' || $role === 'admin')
        && !in_array($t['name'], ['get_security', 'get_address', 'get_ai_log'], true)));
    eq($names, $want, "tools/list for a $role with a write token: no get_security, no get_address, no get_ai_log" . ($role === 'admin' ? ', the write tools' : ''));
    foreach (['get_security', 'get_address', 'get_ai_log'] as $name) {
        $j = $rCall('tools/call', ['name' => $name, 'arguments' => []], $role, 'write');
        ok(($j['result']['isError'] ?? null) === true && ($j['result']['content'][0]['text'] ?? '') === McpTools::withheldSentence(),
            "$name with a write token ($role): refused with the sentence, before any handler runs");
    }
}
foreach (['get_settings', 'list_signin_providers', 'list_users', 'list_backups'] as $name) {
    foreach (['viewer', 'operator'] as $role) {
        $j = $rCall('tools/call', ['name' => $name, 'arguments' => []], $role);
        ok(($j['error']['code'] ?? 0) === Mcp::INVALID_PARAMS && str_starts_with($j['error']['message'], "Unknown tool: $name."), "$name is refused for a $role, as an unknown tool");
    }
}
$j = $rCall('tools/call', ['name' => 'list_sites', 'arguments' => ['limit' => 501]], 'viewer');
ok($j['result']['isError'] === true && str_contains($j['result']['content'][0]['text'], 'limit must be at most 500.'), 'a list takes at most 500 items');
$j = $rCall('tools/call', ['name' => 'get_activity', 'arguments' => ['cursor' => '1 OR 1=1']], 'viewer');
ok($j['result']['isError'] === true && str_contains($j['result']['content'][0]['text'], 'cursor has the wrong form.'), 'a cursor is digits only');
$j = $rCall('tools/call', ['name' => 'get_live_file', 'arguments' => ['path' => '../../app.key']], 'viewer');
ok($j['result']['isError'] === true && (str_contains($j['result']['content'][0]['text'], 'manifest') || str_contains($j['result']['content'][0]['text'], 'Nothing is applied')),
    'get_live_file: a path outside the release is not read (no live release here, or not in the manifest)');
$j = $rCall('tools/call', ['name' => 'get_live_file', 'arguments' => ['path' => '/etc/pspm/app key']], 'viewer');
ok($j['result']['isError'] === true && str_contains($j['result']['content'][0]['text'], 'path has the wrong form.'), 'get_live_file: no free path');

// ---- Mcp::SECRET_COLUMNS extends Export::SECTIONS by the tables export leaves out, and no more (§8)
$exportSecret = []; $exported = [];
foreach (Export::SECTIONS as $tables) foreach ($tables as [$table, , $cols]) {
    $exported[] = $table;
    if ($cols) $exportSecret[$table] = array_merge($exportSecret[$table] ?? [], array_keys($cols));
}
foreach (Export::HISTORY as [$table]) $exported[] = $table;
$notExported = ['sessions', 'nonces', 'mcp_tokens'];
foreach (Mcp::SECRET_COLUMNS as $table => $cols) {
    if (in_array($table, $notExported, true)) ok(!in_array($table, $exported, true), "SECRET_COLUMNS: $table is one of the tables export leaves out");
    else eq(mcp_read_sorted($cols), mcp_read_sorted($exportSecret[$table] ?? []), "SECRET_COLUMNS: $table has exactly the secret columns of Export::SECTIONS");
}
foreach ($exportSecret as $table => $cols) ok(isset(Mcp::SECRET_COLUMNS[$table]), "SECRET_COLUMNS covers $table of Export::SECTIONS");
ok(!in_array('mcp_calls', $exported, true) && !isset(Mcp::SECRET_COLUMNS['mcp_calls']), 'mcp_calls: neither exported nor secret (arguments are redacted before they are stored)');

function mcp_read_sorted(array $l): array { sort($l); return $l; }
