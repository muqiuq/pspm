<?php
// Inside the systemd test box, as pspm: the MCP connector through the real nginx, php-fpm and
// install.sh (docs/mcp-connector.md §13 "Box"). A scripted client on the SSH-tunnel listener
// (https://127.0.0.1:9443/mcp), by IP and on the admin host name. Every write is one tools/call that
// saves to the working copy straight away, without elicitation (§7.3); one of them on 2025-11-25.
// A write token gets no outsider-written data (§7.4). tests/box-e2e.sh runs one step per call and
// install.sh between them. Prints ok/FAIL lines; argv[2] is the box's LAN address. For the shell:
// /var/lib/pspm/tmp/box-mcp.json (the tokens), box-mcp-opens.txt (the OPENS lines of
// list_open_changes, stage ready), box-mcp-summary-opens.txt (those of the writes' summaries).
declare(strict_types=1);
require '/srv/pspm/app/current/lib/bootstrap.php';
putenv('PSPM_ACTOR=box-mcp');

const TMP = '/var/lib/pspm/tmp';
const SITE = 'mcp.pspm.test';
const WWW = 'www.mcp.pspm.test';
const ADMIN = 'admin.pspm.test';
const BACKEND = 'mcp-e2e';
const BACKEND_ADDR = '127.0.0.1:8098';   // tests/box-backend.php, started by tests/box-e2e.sh
const ADMIN_USER = 'box-mcp-admin';
const VIEWER_USER = 'box-mcp-viewer';
const LEGACY = '2025-11-25';
const OUTSIDER = ['get_ai_log', 'get_security'];   // their answers are mostly outsider-written text: not for a write token
const WITHHELD = 'A token that can write does not read outsider-written data (get_security, get_address, get_ai_log). Use a read token for that.';

$step = $argv[1] ?? '';
$lan = $argv[2] ?? '';
$FAILS = 0;
function check(bool $c, string $what): bool
{
    global $FAILS;
    echo ($c ? 'ok   ' : 'FAIL ') . "mcp: $what\n";
    if (!$c) $FAILS++;
    return $c;
}

/** The listeners /mcp is on: the SSH tunnel, the admin host name (from the LAN address or from 127.0.0.1), by IP. */
function ep(string $which): array
{
    global $lan;
    $ip = [CURLOPT_CAINFO => TMP . '/box-mcp-ip.crt'];   // the self-signed IP certificate as the trust anchor, as a client would use it
    return match ($which) {
        'tunnel' => ['url' => 'https://127.0.0.1:9443/mcp', 'opt' => $ip],
        'admin' => ['url' => 'https://' . ADMIN . '/mcp', 'opt' => [CURLOPT_CAINFO => TMP . '/box-mcp-admin.crt', CURLOPT_RESOLVE => [ADMIN . ":443:$lan"]]],
        'admin-lo' => ['url' => 'https://' . ADMIN . '/mcp', 'opt' => [CURLOPT_CAINFO => TMP . '/box-mcp-admin.crt', CURLOPT_RESOLVE => [ADMIN . ':443:127.0.0.1']]],
        'ip' => ['url' => "https://$lan/mcp", 'opt' => $ip],
    };
}

function meta(array|stdClass $caps): array
{
    return ['io.modelcontextprotocol/protocolVersion' => Mcp::MODERN, 'io.modelcontextprotocol/clientInfo' => ['name' => 'box-mcp', 'version' => '1.0'],
        'io.modelcontextprotocol/clientCapabilities' => $caps];
}

function headers(?string $token, string $method, ?string $name = null): array
{
    $h = ['Content-Type: application/json', 'Accept: application/json, text/event-stream', 'MCP-Protocol-Version: ' . Mcp::MODERN, "Mcp-Method: $method"];
    if ($token !== null) $h[] = "Authorization: Bearer $token";
    if ($name !== null) $h[] = "Mcp-Name: $name";
    return $h;
}

/** One HTTP request. Returns [status (0: no answer), headers (lower-case names), body]. */
function http(array $ep, string $method, array $headers, string $body = ''): array
{
    $ch = curl_init($ep['url']);
    $hd = [];
    curl_setopt_array($ch, $ep['opt'] + [CURLOPT_RETURNTRANSFER => true, CURLOPT_CUSTOMREQUEST => $method, CURLOPT_HTTPHEADER => $headers, CURLOPT_TIMEOUT => 30,
        CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$hd) {
            if (str_contains($line, ':')) { [$k, $v] = explode(':', $line, 2); $hd[strtolower(trim($k))] = trim($v); }
            return strlen($line);
        }]);
    if ($method === 'POST') curl_setopt($ch, CURLOPT_POSTFIELDS, $body);
    $res = curl_exec($ch);
    $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    if ($res === false) $hd['x-curl-error'] = curl_error($ch);
    curl_close($ch);
    return [$code, $hd, (string)$res];
}

/** A JSON-RPC request on 2026-07-28; $o: caps (default: none), headers. Returns [status, headers, decoded body]. */
function rpc(array $ep, ?string $token, string $method, array $params = [], array $o = []): array
{
    $params['_meta'] = meta($o['caps'] ?? new stdClass());
    $msg = ['jsonrpc' => '2.0', 'id' => random_int(1, 1 << 30), 'method' => $method, 'params' => $params];
    [$st, $hd, $b] = http($ep, 'POST', array_merge(headers($token, $method, $params['name'] ?? null), $o['headers'] ?? []), json_encode($msg));
    return [$st, $hd, $b === '' ? null : json_decode($b, true)];
}

function text(?array $j): string { return (string)($j['result']['content'][0]['text'] ?? ''); }
/** A read tool's answer, decoded; null for an error. */
function read(string $tool, array $args = [], string $who = 'write', string $at = 'tunnel'): ?array
{
    [$st, , $j] = rpc(ep($at), tokens()[$who], 'tools/call', ['name' => $tool, 'arguments' => $args]);
    $a = $st === 200 && ($j['result']['isError'] ?? true) === false ? json_decode(text($j), true) : null;
    if ($a === null) echo "     $tool: $st " . (text($j) ?: json_encode($j)) . "\n";
    return $a;
}
function tokens(): array { static $t; return $t ??= (json_decode((string)@file_get_contents(TMP . '/box-mcp.json'), true) ?: ['write' => '', 'read' => '']); }

/** A request of a 2025-11-25 client: no _meta, the revision in the header once initialize has agreed on it. Returns [status, decoded body]. */
function legacy(string $at, string $token, array $msg): array
{
    $h = ['Content-Type: application/json', 'Accept: application/json, text/event-stream', "Authorization: Bearer $token"];
    if ($msg['method'] !== 'initialize') $h[] = 'MCP-Protocol-Version: ' . LEGACY;
    [$st, , $b] = http(ep($at), 'POST', $h, json_encode(['jsonrpc' => '2.0'] + $msg));
    return [$st, $b === '' ? null : json_decode($b, true)];
}

/** A write's summary: a list of lines, the OPENS lines first, then the attention lines, one item line, its detail (indented). */
function summaryOk(mixed $l): bool
{
    if (!is_array($l) || !$l || !array_is_list($l) || array_filter($l, fn($x) => !is_string($x))) return false;
    $rank = array_map(fn(string $x) => match (true) { str_starts_with($x, 'OPENS: ') => 0, str_starts_with($x, 'Attention: ') => 1, str_starts_with($x, '  ') => 3, default => 2 }, $l);
    $sorted = $rank;
    sort($sorted);
    return $rank === $sorted && count(array_keys($rank, 2, true)) === 1;
}

/**
 * A write as a client sends it: one tools/call, no elicitation, no second round; it saves to the working copy
 * straight away. On 2026-07-28, or with $legacy on 2025-11-25 (initialize, notifications/initialized, then the call).
 * Returns [the summary's lines, the answer (null: not saved)]. The summary's OPENS lines are collected.
 */
function write(string $tool, array $args, string $what, string $at = 'tunnel', bool $legacy = false): array
{
    $W = tokens()['write'];
    $saves = fn() => (int)DB::val("SELECT count(*) FROM audit_log WHERE details->>'via' = 'mcp'");
    $n0 = $saves();
    $how = $legacy ? "$at, " . LEGACY : $at;
    if ($legacy) {
        [$st, $j] = legacy($at, $W, ['id' => 1, 'method' => 'initialize', 'params' => ['protocolVersion' => LEGACY, 'capabilities' => new stdClass(),
            'clientInfo' => ['name' => 'box-mcp-old', 'version' => '1.0']]]);
        $init = $st === 200 && ($j['result']['protocolVersion'] ?? '') === LEGACY;
        [$st, $j] = legacy($at, $W, ['method' => 'notifications/initialized']);
        check($init && $st === 202 && $j === null, "$tool ($how): initialize without any capability, notifications/initialized gets 202 ($st)");
        [$st, $j] = legacy($at, $W, ['id' => 2, 'method' => 'tools/call', 'params' => ['name' => $tool, 'arguments' => $args]]);
    } else {
        [$st, , $j] = rpc(ep($at), $W, 'tools/call', ['name' => $tool, 'arguments' => $args]);
    }
    $r = $j['result'] ?? [];
    $a = $st === 200 && ($r['isError'] ?? true) === false ? json_decode(text($j), true) : null;
    $one = !isset($r['inputRequests']) && !isset($r['requestState']) && ($legacy ? !isset($r['resultType']) : ($r['resultType'] ?? '') === 'complete');
    $c = DB::one("SELECT tool, write, result FROM mcp_calls WHERE method = 'tools/call' ORDER BY id DESC LIMIT 1") ?? [];
    check($a !== null && $one && ($a['message'] ?? '') === McpWrite::SAVED && $saves() > $n0 && ($c['tool'] ?? '') === $tool && ($c['write'] ?? false) === true
        && ($c['result'] ?? '') === 'ok', "$tool ($how): one tools/call saves straight away: $what"
        . ($a === null ? ' (' . $st . ' ' . (text($j) ?: json_encode($j)) . ')' : ($one ? '' : ' (' . json_encode(array_diff_key($r, ['content' => 1])) . ')')));
    $sum = $a['summary'] ?? null;
    check(summaryOk($sum), "$tool ($how): the answer has summary: the OPENS lines first, then attention, the item, its detail: " . json_encode($sum));
    $lines = is_array($sum) ? array_values(array_filter($sum, 'is_string')) : [];
    foreach ($lines as $l) if (str_starts_with($l, 'OPENS: ')) file_put_contents(TMP . '/box-mcp-summary-opens.txt', "$l\n", FILE_APPEND);
    return [$lines, $a];
}

/** How many keys of an answer hold outsider-written text ("untrusted", "untrusted_…"; untrusted_removed is the mark that they went). */
function untrustedKeys(mixed $v): int
{
    if (!is_array($v)) return 0;
    $n = 0;
    foreach ($v as $k => $x) $n += (is_string($k) && str_starts_with($k, 'untrusted') && $k !== 'untrusted_removed' ? 1 : 0) + untrustedKeys($x);
    return $n;
}
function removedMark(mixed $v): bool
{
    if (!is_array($v)) return false;
    if (($v['untrusted_removed'] ?? null) === true) return true;
    foreach ($v as $x) if (removedMark($x)) return true;
    return false;
}

/** Ready to apply, as Changes does it: the MCP edits are what the tick names, then Revisions::commit(). */
function ready(string $message): int
{
    $mcp = array_values(array_filter(Changes::editItems(), fn($it) => !empty($it['via_mcp'])));
    check($mcp && !array_filter($mcp, fn($it) => $it['changed_by'] !== ADMIN_USER . ' (MCP)'), 'Changes marks the edits as made through MCP, by ' . ADMIN_USER . ' (MCP) (the tick names them)');
    $before = (int)(Revisions::latest()['id'] ?? 0);
    [$rid, $errs] = Revisions::commit($message);
    check($rid > $before && !$errs, "Ready to apply: a new revision $rid" . ($errs ? ' (' . implode('; ', $errs) . ')' : ''));
    return (int)$rid;
}

/** list_open_changes after Ready to apply: stage ready with this revision, nothing in edits. Writes its OPENS lines for the shell. */
function openReady(int $rid, array $expect): void
{
    $o = read('list_open_changes', [], 'read');
    $r = $o['stages']['ready'] ?? null;
    $live = (int)(Live::revision()['id'] ?? 0);
    check($r !== null && ($r['revision']['id'] ?? 0) === $rid && ($r['from_revision'] ?? null) === $live && array_key_exists('edits', $o['stages']) && $o['stages']['edits'] === null
        && ($r['next'] ?? '') === Changes::NEXT_READY && str_contains((string)($o['summary'] ?? ''), "Revision $rid is ready"),
        "list_open_changes (viewer): stage ready, revision $rid against the live $live, no edits left: " . json_encode($o['summary'] ?? $o));
    $items = array_map(fn($it) => "{$it['op']} {$it['kind']} {$it['name']}", $r['items'] ?? []);
    sort($items); sort($expect);
    check($items === $expect, 'list_open_changes: the items ' . implode(', ', $items));
    $opens = [];
    foreach ($r['items'] ?? [] as $it) foreach ($it['opens'] as $l) $opens[] = "OPENS: $l";
    file_put_contents(TMP . '/box-mcp-opens.txt', $opens ? implode("\n", $opens) . "\n" : '');
    file_put_contents(TMP . '/box-mcp-rev.txt', "$rid\n");
}

function site(): ?array { return read('get_site', ['site' => SITE]); }

try {
    if ($step === 'setup') {
        // a previous run that stopped half-way: its site and backend go first (applied with the next revision)
        $sid = DB::val('SELECT site_id FROM site_hosts WHERE host = ?', [SITE]);
        if ($sid) Model::deleteSite((string)$sid);
        $bid = DB::val('SELECT id FROM backends WHERE name = ?', [BACKEND]);
        if ($bid) Model::deleteBackend((string)$bid);
        if ($sid || $bid) echo "     cleaned up a previous run: revision " . Revisions::commit('box-mcp: clean up a previous run')[0] . "\n";
        Settings::set('mcp', ['enabled' => true]);
        // users who could use a token: a confirmed authenticator, no pending password change (there is no UI session here)
        $uid = [];
        foreach ([ADMIN_USER => 'admin', VIEWER_USER => 'viewer'] as $name => $role) {
            DB::q('DELETE FROM users WHERE username = ?', [$name]);   // their tokens go with them
            $uid[$role] = (int)DB::val("INSERT INTO users (username, role, password_hash, must_change_password, totp_secret_enc, totp_confirmed)
                VALUES (?, ?, ?, false, ?, true) RETURNING id", [$name, $role, password_hash(Crypto::token(16), PASSWORD_ARGON2ID), Crypto::seal(Totp::base32Encode(random_bytes(20)))]);
        }
        $w = McpTokens::create($uid['admin'], 'box laptop', 'write');
        $r = McpTokens::create($uid['viewer'], 'box viewer', 'read');
        $f = TMP . '/box-mcp.json';
        @unlink($f);
        touch($f); chmod($f, 0600);
        file_put_contents($f, json_encode(['write' => $w['token'], 'read' => $r['token'], 'write_id' => $w['row']['id'], 'read_id' => $r['row']['id']]));
        @unlink(TMP . '/box-mcp-summary-opens.txt');
        check(Mcp::enabled() && $w['row']['scope'] === 'write' && $r['row']['scope'] === 'read',
            'switched on; a write token for ' . ADMIN_USER . ' (admin), a read token for ' . VIEWER_USER . ' (viewer)');
    } elseif ($step === 'byip') {
        // no admin host name in effect: the UI, and /mcp, answer by IP to private addresses (with the IP certificate)
        [$st, $hd, $j] = rpc(ep('ip'), tokens()['read'], 'server/discover');
        check($st === 200 && ($j['result']['supportedVersions'] ?? null) === Mcp::VERSIONS, "by IP (https://$lan/mcp, the IP certificate trusted as it is): server/discover: $st " . ($hd['x-curl-error'] ?? ''));
    } elseif ($step === 'protocol') {
        $W = tokens()['write']; $V = tokens()['read'];
        // the SSH tunnel
        [$st, $hd, $j] = rpc(ep('tunnel'), $V, 'server/discover');
        check($st === 200 && ($j['result']['supportedVersions'] ?? null) === Mcp::VERSIONS && str_contains((string)($j['result']['instructions'] ?? ''), 'Ready to apply')
            && ($hd['content-type'] ?? '') === 'application/json' && ($hd['cache-control'] ?? '') === 'no-store',
            'tunnel (https://127.0.0.1:9443/mcp, the IP certificate trusted as it is): server/discover through nginx and php-fpm: ' . $st . ' ' . ($hd['x-curl-error'] ?? ''));
        $c = DB::one('SELECT host(ip) AS ip, client, result FROM mcp_calls ORDER BY id DESC LIMIT 1') ?? [];
        check(($c['ip'] ?? '') === '127.0.0.1' && ($c['client'] ?? '') === 'box-mcp 1.0' && ($c['result'] ?? '') === 'ok', 'mcp_calls has the call with the address nginx passed on: ' . json_encode($c));
        [$st, , $j] = rpc(ep('tunnel'), $W, 'tools/list');
        $tools = array_column($j['result']['tools'] ?? [], null, 'name');
        $forced = array_keys(array_filter($tools, fn($t) => isset($t['_meta']['anthropic/requiresUserInteraction'])));
        check(isset($tools['create_site'], $tools['delete_site'], $tools['set_route']) && !$forced,
            'tunnel: tools/list for the write token has the write tools, none with requiresUserInteraction (' . count($tools) . ' tools)' . ($forced ? ': ' . implode(', ', $forced) : ''));
        check(!array_intersect(OUTSIDER, array_keys($tools)), 'the write token: tools/list has no ' . implode(', ', OUTSIDER) . ' (outsider-written data)');
        [$st, $hd] = http(ep('tunnel'), 'GET', ["Authorization: Bearer $V"]);
        check($st === 405, "tunnel: GET /mcp: $st");
        [$st] = rpc(ep('tunnel'), $V, 'tools/list', [], ['headers' => ['Origin: https://evil.example.test']]);
        check($st === 403, "tunnel: a request with an Origin header: $st");
        [$st, $hd, $j] = rpc(ep('tunnel'), null, 'tools/list');
        check($st === 401 && ($hd['www-authenticate'] ?? '') === 'Bearer realm="pspm"' && ($j['error']['code'] ?? 0) === Mcp::UNAUTHORIZED, "tunnel: no token: $st with WWW-Authenticate");
        // a client of an older revision starts with initialize; its notification gets 202 through nginx
        $legacy = fn(array $msg) => http(ep('tunnel'), 'POST', ['Content-Type: application/json', 'Accept: application/json, text/event-stream', "Authorization: Bearer $V",
            'MCP-Protocol-Version: 2025-11-25'], json_encode(['jsonrpc' => '2.0'] + $msg));
        [$st, , $b] = $legacy(['id' => 1, 'method' => 'initialize', 'params' => ['protocolVersion' => '2025-11-25', 'capabilities' => new stdClass(), 'clientInfo' => ['name' => 'old', 'version' => '1']]]);
        check($st === 200 && (json_decode($b, true)['result']['protocolVersion'] ?? '') === '2025-11-25', "tunnel: initialize (2025-11-25): $st");
        [$st, , $b] = $legacy(['method' => 'notifications/initialized']);
        check($st === 202 && $b === '', "tunnel: notifications/initialized: $st, no body");
        // nginx refuses a body over 256 KB itself, with a JSON-RPC error
        [$st, $hd, $b] = http(ep('tunnel'), 'POST', headers($V, 'tools/list'), json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list',
            'params' => ['_meta' => meta(new stdClass()), 'pad' => str_repeat('x', 300000)]]));
        $j = json_decode($b, true);
        check($st === 413 && ($j['error']['code'] ?? 0) === Mcp::INVALID_REQUEST && str_starts_with($hd['content-type'] ?? '', 'application/json') && ($hd['cache-control'] ?? '') === 'no-store',
            "tunnel: a 300 KB request: $st from nginx with a JSON-RPC error: " . substr($b, 0, 120));
        // the admin host name: from the LAN, and from an address its access policy (lan, cert) does not let in
        [$st, $hd, $j] = rpc(ep('admin'), $W, 'server/discover');
        check($st === 200 && ($j['result']['supportedVersions'] ?? null) === Mcp::VERSIONS && DB::val('SELECT host(ip) FROM mcp_calls ORDER BY id DESC LIMIT 1') === $lan,
            "admin host (https://" . ADMIN . "/mcp from the LAN address $lan, recorded with it): server/discover: $st " . ($hd['x-curl-error'] ?? ''));
        [$st, , $j] = rpc(ep('admin'), $V, 'tools/call', ['name' => 'list_sites', 'arguments' => []]);
        check($st === 200 && ($j['result']['isError'] ?? true) === false, "admin host: list_sites as the viewer: $st");
        $n = (int)DB::val('SELECT count(*) FROM mcp_calls');
        [$st, , ] = rpc(ep('admin-lo'), $W, 'server/discover');
        check($st === 403 && (int)DB::val('SELECT count(*) FROM mcp_calls') === $n, "admin host from 127.0.0.1 (not in its policy lan, cert): $st from the gate, before PHP");
        [$st, $hd, $j] = rpc(ep('ip'), $W, 'server/discover');
        check($st !== 200 && !isset($j['result']), "by IP while the admin host name is in effect: not answered ($st " . ($hd['x-curl-error'] ?? '') . ')');
        // the viewer's read token
        [, , $j] = rpc(ep('tunnel'), $V, 'tools/list');
        $vt = $j['result']['tools'] ?? [];
        $writes = array_filter($vt, fn($t) => ($t['annotations']['readOnlyHint'] ?? false) !== true);
        check($vt && !$writes && in_array('list_open_changes', array_column($vt, 'name'), true), 'the viewer\'s read token: tools/list has no write tools (' . count($vt) . ' read tools)'
            . ($writes ? ': ' . implode(', ', array_column($writes, 'name')) : ''));
        check(!array_diff(OUTSIDER, array_column($vt, 'name')), 'the viewer\'s read token: tools/list has ' . implode(', ', OUTSIDER));
        [$st, , $j] = rpc(ep('tunnel'), $V, 'tools/call', ['name' => 'create_site', 'arguments' => ['site' => ['hosts' => ['viewer.pspm.test']], 'backend' => 'app']]);
        check($st === 200 && ($j['error']['code'] ?? 0) === Mcp::INVALID_PARAMS && str_starts_with((string)($j['error']['message'] ?? ''), 'Unknown tool: create_site.')
            && !DB::val("SELECT 1 FROM site_hosts WHERE host = 'viewer.pspm.test'"), 'the viewer\'s read token: create_site is refused as an unknown tool, nothing saved');
        // limit_req zone pspm_mcp: 5 requests/s per address, burst 20
        $mh = curl_multi_init(); $hs = []; $nostore = [];
        $body = json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'server/discover', 'params' => ['_meta' => meta(new stdClass())]]);
        for ($i = 0; $i < 40; $i++) {
            $ch = curl_init(ep('tunnel')['url']);
            curl_setopt_array($ch, ep('tunnel')['opt'] + [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_POSTFIELDS => $body,
                CURLOPT_HTTPHEADER => headers($V, 'server/discover'), CURLOPT_TIMEOUT => 30,
                CURLOPT_HEADERFUNCTION => function ($ch, $line) use (&$nostore) { if (preg_match('/^cache-control:\s*no-store/i', $line)) $nostore[spl_object_id($ch)] = true; return strlen($line); }]);
            curl_multi_add_handle($mh, $ch); $hs[] = $ch;
        }
        do { $mst = curl_multi_exec($mh, $running); if ($running) curl_multi_select($mh, 1.0); } while ($running && $mst === CURLM_OK);
        $codes = []; $bad = [];
        foreach ($hs as $ch) {
            $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            $codes[$code] = ($codes[$code] ?? 0) + 1;
            if ($code === 429) {
                $j = json_decode((string)curl_multi_getcontent($ch), true);
                if (($j['jsonrpc'] ?? '') !== '2.0' || ($j['error']['code'] ?? 0) !== Mcp::INVALID_REQUEST || !str_starts_with((string)($j['error']['message'] ?? ''), 'Too many requests')
                    || !str_starts_with((string)curl_getinfo($ch, CURLINFO_CONTENT_TYPE), 'application/json') || empty($nostore[spl_object_id($ch)])) $bad[] = curl_multi_getcontent($ch);
            }
            curl_multi_remove_handle($mh, $ch);
        }
        curl_multi_close($mh);
        ksort($codes);
        check(($codes[429] ?? 0) > 0 && ($codes[200] ?? 0) > 0 && ($codes[200] ?? 0) <= 21 && ($codes[200] ?? 0) + ($codes[429] ?? 0) === 40 && !$bad,
            'limit_req zone pspm_mcp: 40 parallel requests, ' . json_encode($codes) . ', each 429 with a JSON-RPC error body and no-store' . ($bad ? ': ' . $bad[0] : ''));
        sleep(5);   // the zone drains at 5 requests/s
        // a write token reads no outsider-written data (§7.4): get_security and get_ai_log are refused
        foreach (OUTSIDER as $n) {
            [$st, , $j] = rpc(ep('tunnel'), $W, 'tools/call', ['name' => $n, 'arguments' => []]);
            $c = DB::one('SELECT tool, result FROM mcp_calls ORDER BY id DESC LIMIT 1') ?? [];
            check($st === 200 && ($j['result']['isError'] ?? false) === true && text($j) === WITHHELD && ($c['tool'] ?? '') === $n && ($c['result'] ?? '') === 'denied',
                "the write token: calling $n is refused with \"" . WITHHELD . "\", logged denied: $st " . (text($j) ?: json_encode($j)));
        }
        check(read('get_security', [], 'read') !== null, 'the viewer\'s read token: get_security answers');
        // every other answer to a write token loses its untrusted parts; the read token's answer keeps them
        foreach (['get_activity' => ['limit' => 100], 'get_status' => []] as $n => $args) {
            $wa = read($n, $args, 'write');
            $ra = read($n, $args, 'read');
            check($wa !== null && untrustedKeys($wa) === 0 && (untrustedKeys($ra) === 0 || removedMark($wa)),
                "the write token: $n has no untrusted key" . (untrustedKeys($ra) ? ' and says untrusted_removed (the read token\'s answer has ' . untrustedKeys($ra) . ')' : '')
                . ($wa !== null && untrustedKeys($wa) ? ': ' . untrustedKeys($wa) . ' left' : ''));
        }
    } elseif ($step === 'create') {
        // through the admin host name, from the LAN
        [$fl, $a] = write('create_site', ['site' => ['hosts' => [SITE], 'access' => ['conditions' => ['lan'], 'denied' => '403']],
            'new_backend' => ['name' => BACKEND, 'protocol' => 'http', 'servers' => [['addr' => BACKEND_ADDR]]]], SITE . ' (lan) with a new backend ' . BACKEND, 'admin');
        check(($fl[0] ?? '') === 'OPENS: new site ' . SITE . ', reachable by: lan'
        && ($fl[1] ?? '') === '+ site ' . SITE . ' (lan); + backend ' . BACKEND . ' (' . BACKEND_ADDR . ')' && in_array('  new backend ' . BACKEND . ': servers: ' . BACKEND_ADDR . '; protocol: http', $fl, true),
            'create_site: the summary starts with the OPENS line, then the item and the new backend: ' . json_encode($fl));
        $oc = array_column($a['open_changes'] ?? [], null, 'kind');
        check(($oc['site']['op'] ?? '') === 'add' && ($oc['site']['via_mcp'] ?? null) === true && ($oc['backend']['op'] ?? '') === 'add',
            'create_site: the answer lists the site and the backend as open changes, via MCP');
        $o = read('list_open_changes', ['stage' => 'edits']);
        $e = $o['stages']['edits'] ?? null;
        check($e !== null && !$e['blocking'] && count(array_filter($e['items'], fn($it) => $it['via_mcp'] && $it['changed_by'] === ADMIN_USER . ' (MCP)')) === 2,
            'list_open_changes: stage edits with the two items, via MCP, nothing blocking');
        $rid = ready('box-mcp: ' . SITE . ' through MCP');
        openReady($rid, ['add site ' . SITE, 'add backend ' . BACKEND]);
    } elseif ($step === 'applied') {
        // after install.sh: nothing open, the history has the apply
        $rid = (int)@file_get_contents(TMP . '/box-mcp-rev.txt');
        // drift: the box's Debian default site in sites-enabled is an info finding, nothing PSPM changed
        $o = read('list_open_changes');
        $drift = array_filter($o['stages']['drift']['findings'] ?? [], fn($f) => $f['level'] !== 'info');
        check($o !== null && array_key_exists('edits', $o['stages']) && $o['stages']['edits'] === null && array_key_exists('ready', $o['stages']) && $o['stages']['ready'] === null
            && !$drift && ($o['live_revision'] ?? 0) === $rid, "after the apply: list_open_changes has no open changes (edits, ready; no drift above info), live revision $rid: "
            . json_encode($o['stages'] ?? $o));
        $h = read('list_changes', ['limit' => 1], 'read');
        $e = $h['entries'][0] ?? [];
        $opens = [];
        foreach ($e['changes'] ?? [] as $it) foreach ($it['opens'] as $l) $opens[] = "OPENS: $l\n";
        check(($e['revision'] ?? 0) === $rid && ($e['live'] ?? false) === true && ($e['applies'][0]['result'] ?? '') === 'applied'
            && ($e['applies'][0]['ssh_user'] ?? '') === 'root' && implode('', $opens) === (string)@file_get_contents(TMP . '/box-mcp-opens.txt'),
            "list_changes (viewer): revision $rid is live, applied by root, with the same OPENS lines: " . json_encode($e['applies'] ?? $h));
        if (($argv[2] ?? '') !== 'gone') {
            $s = site();
            check(($s['applied'] ?? false) === true && ($s['differs'] ?? null) === [] && ($s['pending_certificate'] ?? true) === false && ($s['live']['revision'] ?? 0) === $rid,
                'get_site: the site is applied as saved, its certificate is there');
        }
    } elseif ($step === 'widen') {
        // a host name (from a 2025-11-25 client) and a public route on a site whose policy is lan
        $s = site();
        [$fl] = write('add_site_hosts', ['site' => SITE, 'expected' => (string)($s['updated_at'] ?? ''), 'hosts' => [WWW]], 'host name ' . WWW, 'tunnel', true);
        check(($fl[0] ?? '') === 'OPENS: site ' . SITE . ' answers new host names: ' . WWW, 'add_site_hosts (' . LEGACY . '): the summary starts with the OPENS line: ' . json_encode($fl));
        $s = site();
        check(in_array(WWW, $s['hosts'] ?? [], true), 'get_site: the host name from the ' . LEGACY . ' write is saved in the working copy');
        [$fl, $a] = write('set_route', ['site' => SITE, 'expected' => (string)($s['updated_at'] ?? ''), 'route' => ['paths' => ['/open/'], 'overrides' => ['access' => ['conditions' => ['public']]]]],
            'route /open/ public');
        check(in_array('OPENS: site ' . SITE . ': route /open/ is public', $fl, true) && ($a['site']['routes'][1]['overrides']['access']['conditions'] ?? null) === ['public']
            && ($a['site']['access']['conditions'] ?? null) === ['lan'], 'set_route: the summary has the OPENS line; the site stays lan, the route is public');
        $rid = ready('box-mcp: ' . WWW . ', a public route');
        openReady($rid, ['change site ' . SITE]);
    } elseif ($step === 'delete') {
        $s = site();
        [$fl, $a] = write('delete_site', ['site' => SITE, 'expected' => (string)($s['updated_at'] ?? '')], 'site ' . SITE . ' deleted');
        check(in_array('- site ' . SITE, $fl, true) && in_array('Attention: Site ' . SITE . ' is deleted and no longer answers', $fl, true)
            && ($a['deleted']['hosts'] ?? null) === [SITE, WWW], 'delete_site: the summary names what goes; the answer has the deleted configuration: ' . json_encode($fl));
        $b = read('get_backend', ['backend' => BACKEND]);
        write('delete_backend', ['backend' => BACKEND, 'expected' => (string)($b['updated_at'] ?? '')], 'backend ' . BACKEND . ' deleted');
        $rid = ready('box-mcp: ' . SITE . ' deleted');
        openReady($rid, ['remove site ' . SITE, 'remove backend ' . BACKEND]);
    } elseif ($step === 'teardown') {
        $t = tokens();
        $tre = 'pspm_mcp_[A-Za-z0-9_-]{43}';
        check(!DB::val("SELECT count(*) FROM mcp_calls WHERE concat_ws(' ', arguments::text, error, client) ~ ?", [$tre])
            && !DB::val('SELECT count(*) FROM audit_log WHERE details::text ~ ?', [$tre]), 'no token in mcp_calls or the audit log');
        $c = DB::one("SELECT count(*) AS calls, count(*) FILTER (WHERE write AND result = 'asked') AS asked, count(*) FILTER (WHERE write AND result = 'ok') AS saved
            FROM mcp_calls WHERE token_id = ?", [$t['write_id']]);
        $w = (int)DB::val('SELECT write_count FROM mcp_tokens WHERE id = ?', [$t['write_id']]);
        check((int)$c['asked'] === 0 && (int)$c['saved'] === 5 && $w === 5, "mcp_calls: the write token saved 5 times, none asked first, write_count $w ({$c['calls']} calls)");
        McpTokens::revoke($t['write_id']); McpTokens::revoke($t['read_id']);
        [$st, , $j] = rpc(ep('tunnel'), $t['write'], 'tools/list');
        check($st === 401 && str_contains((string)($j['error']['message'] ?? ''), 'was revoked at'), "revoked: the write token gets $st");
        Settings::set('mcp', ['enabled' => false]);
        [$st, , $j] = rpc(ep('tunnel'), $t['read'], 'tools/list');
        check($st === 403 && ($j['error']['message'] ?? '') === Mcp::OFF, "switched off: $st and the sentence");
        DB::q('DELETE FROM users WHERE username IN (?, ?)', [ADMIN_USER, VIEWER_USER]);
        foreach (['box-mcp.json', 'box-mcp-opens.txt', 'box-mcp-summary-opens.txt', 'box-mcp-rev.txt'] as $f) @unlink(TMP . "/$f");
    } else {
        fwrite(STDERR, "usage: box-mcp.php setup | byip <lan ip> | protocol <lan ip> | create <lan ip> | applied [gone] | widen | delete | teardown\n");
        exit(2);
    }
} catch (Throwable $e) {
    check(false, "step $step: " . get_class($e) . ': ' . $e->getMessage() . ' at ' . basename($e->getFile()) . ':' . $e->getLine());
}
exit($FAILS ? 1 : 0);
