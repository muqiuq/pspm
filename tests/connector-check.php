<?php
// The MCP connector page (docs/mcp-connector.md §4, §5, §10, §13 "the page" and "the reference")
// against the smoke server: Tokens with re-authentication, shown once, All tokens; Tools generated
// from the registry and checked per role against tools/list (with a read-and-write token, the tools
// the registry marks outsider are withheld); Setup; Calls; the switch in Settings;
// the navbar badge and the dashboard tile. Each user signs in through the UI like a person, with
// password and code (the smoke client's way). Run by tests/smoke.sh.
// Under PHP's built-in server this file is also the router of a second endpoint (127.0.0.1:8097)
// whose registry has three more tools, made up for this test: a write tool with nested objects,
// lists of objects and a map, an operator tool and an admin tool. The page must document any registry.
declare(strict_types=1);
require '/src/app/lib/bootstrap.php';

/** The test-only tools of the second endpoint. */
function demo_tools(): array
{
    $none = fn() => throw new McpToolError('Test only.');
    $site = ['type' => 'object', 'description' => 'A merge patch on the site.', 'properties' => [
        'enabled' => ['type' => 'boolean', 'description' => 'Whether the site answers.'],
        'hosts' => ['type' => 'array', 'description' => 'Host names; the first one names the site.', 'minItems' => 1, 'maxItems' => 50,
            'items' => ['type' => 'string', 'pattern' => '^[a-z0-9.-]+$', 'maxLength' => 253]],
        'access' => ['type' => 'object', 'description' => 'Who may reach the site.', 'properties' => [
            'conditions' => ['type' => 'array', 'description' => 'Any of them lets a request in.', 'items' => ['type' => 'string', 'enum' => ['lan', 'cleared', 'cert', 'public']]],
            'signin' => ['type' => 'object', 'description' => 'Microsoft sign-in.', 'properties' => [
                'mode' => ['type' => 'string', 'enum' => ['none', 'required'], 'default' => 'none', 'description' => 'Whether visitors sign in.'],
                'provider' => ['type' => ['string', 'null'], 'description' => 'The provider\'s id or name.']]]]],
        'routes' => ['type' => 'array', 'description' => 'The routes, in order.', 'items' => ['type' => 'object', 'required' => ['id'], 'properties' => [
            'id' => ['type' => 'string', 'description' => 'Unique within the site.', 'maxLength' => 20],
            'match' => ['type' => 'string', 'enum' => ['prefix', 'exact'], 'description' => 'How the paths match.'],
            'read_timeout' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 3600, 'default' => 60, 'description' => 'Seconds to wait for the backend.']]]],
        'headers' => ['type' => 'object', 'description' => 'Request headers sent upstream, by name.', 'additionalProperties' => ['type' => 'string', 'maxLength' => 500, 'description' => 'The value sent.']],
    ]];
    return [
        ['name' => 'demo_update_site', 'title' => 'Change a site (test)', 'description' => "Changes a site of the working copy.\nTest only.", 'group' => 'write_sites',
            'kind' => 'write', 'role' => 'admin', 'page' => '/sites/edit',
            'input' => ['type' => 'object', 'required' => ['site', 'expected', 'changes'], 'properties' => [
                'site' => ['type' => 'string', 'description' => 'The site: its id or primary host name.', 'minLength' => 1],
                'expected' => ['type' => 'string', 'description' => 'The updated_at read with get_site.'],
                'changes' => $site]],
            'output' => 'The saved site and its new updated_at.', 'example_call' => ['site' => 'app.example.test', 'expected' => '2026-11-29T09:12:00Z',
                'changes' => ['access' => ['conditions' => ['lan']], 'routes' => [['id' => 'r1', 'match' => 'prefix']], 'headers' => ['X-Env' => 'test']]],
            'example_answer' => ['id' => '5d0c0000-0000-4000-8000-000000000001', 'updated_at' => '2026-11-29T09:13:00Z'],
            'errors' => ['stale' => 'Someone else changed this site meanwhile. Read it again with get_site.'], 'annotations' => [],
            'prepare' => fn() => ['errors' => ['site' => 'Test only.']], 'handler' => $none],
        ['name' => 'demo_list_things', 'title' => 'List things (test)', 'description' => 'Lists things for operators.', 'group' => 'security', 'kind' => 'read',
            'role' => 'operator', 'page' => '/security?tab=traps',
            'input' => ['type' => 'object', 'properties' => [
                'limit' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 500, 'default' => 50, 'description' => 'How many.'],
                'since' => ['type' => 'string', 'format' => 'date-time', 'description' => 'From this time on.']]],
            'output' => 'items and next_cursor.', 'example_call' => ['limit' => 10], 'example_answer' => ['items' => [['address' => '203.0.113.7']], 'next_cursor' => null],
            'errors' => [], 'annotations' => [], 'handler' => $none],
        ['name' => 'demo_admin_read', 'title' => 'Read admin things (test)', 'description' => 'Admins only.', 'group' => 'admin', 'kind' => 'read', 'role' => 'admin',
            'page' => '/users', 'input' => ['type' => 'object'], 'output' => 'users.', 'example_call' => [], 'example_answer' => ['users' => [['name' => 'alice']]],
            'errors' => [], 'annotations' => [], 'handler' => $none],
    ];
}

if (PHP_SAPI === 'cli-server') {
    foreach (demo_tools() as $t) McpTools::register($t);
    $path = (string)parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
    if ($path === '/mcp') { set_exception_handler([Mcp::class, 'crash']); Mcp::handle(); }
    if ($path === '/connector') { require PSPM_APP . '/pages/connector.php'; exit; }
    http_response_code(404);
    exit;
}

putenv('PSPM_ACTOR=connector-check');
echo "--- MCP connector page\n";
function check(bool $c, string $what): void { echo ($c ? 'ok   ' : 'FAIL ') . $what . "\n"; if (!$c) exit(1); }
function csrf(string $html): string { preg_match('/name="_csrf" value="([^"]+)"/', $html, $m); return $m[1] ?? ''; }

const BASE = 'http://127.0.0.1:8080';
const OFF = 'The MCP connector is switched off. An admin can switch it on in Settings → MCP connector.';
// the notes on the Tools tab, as the registry words them (the literals: before the registry had them)
define('WRITE_NOTE', McpTools::WRITE_NOTE);
define('OUTSIDER_NOTE', McpTools::OUTSIDER_NOTE);

/** One browser with its own cookies; the smoke client's req() per user. */
final class Browser
{
    private array $cookies = [];
    public function __construct(public readonly string $user, public readonly string $password, private readonly string $secret, public readonly int $id) {}

    /** [status, body, Location, headers with lower-case names] */
    public function req(string $method, string $path, array $form = []): array
    {
        $ch = curl_init(str_starts_with($path, 'http://') ? $path : BASE . $path);   // a full URL: the second endpoint
        curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_FOLLOWLOCATION => false, CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTPHEADER => ['Cookie: ' . implode('; ', array_map(fn($k, $v) => "$k=$v", array_keys($this->cookies), $this->cookies))]]);
        if ($method === 'POST') { curl_setopt($ch, CURLOPT_POST, true); curl_setopt($ch, CURLOPT_POSTFIELDS, http_build_query($form)); }
        $res = (string)curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $hs = (int)curl_getinfo($ch, CURLINFO_HEADER_SIZE);
        curl_close($ch);
        $head = substr($res, 0, $hs);
        preg_match_all('/^Set-Cookie: ([^=]+)=([^;]*)/mi', $head, $m, PREG_SET_ORDER);
        foreach ($m as [, $k, $v]) { if ($v === '' || $v === 'deleted') unset($this->cookies[$k]); else $this->cookies[$k] = $v; }
        $hd = [];
        foreach (explode("\r\n", $head) as $l) if (str_contains($l, ':')) { [$k, $v] = explode(':', $l, 2); $hd[strtolower(trim($k))] = trim($v); }
        return [$code, substr($res, $hs), $hd['location'] ?? '', $hd];
    }

    /** GET that must answer 200; the body. */
    public function page(string $path): string
    {
        [$c, $b] = $this->req('GET', $path);
        check($c === 200, "$this->user: GET $path ($c)");
        return $b;
    }

    /** POST a form of $path (with its CSRF field). */
    public function post(string $path, array $form): array
    {
        return $this->req('POST', $path, $form + ['_csrf' => $this->csrf]);
    }
    public string $csrf = '';

    /** A current code. The replay step is reset first, so a sign-in and a re-authentication can follow within one 30-second step. */
    public function code(): string
    {
        DB::q('UPDATE users SET totp_last_step = 0 WHERE id = ?', [$this->id]);
        return Totp::code($this->secret, intdiv(time(), 30));
    }

    public function signIn(): void
    {
        [$c, , $loc] = $this->req('POST', '/login', ['username' => $this->user, 'password' => $this->password]);
        check($c === 303 && $loc === '/login/otp', "$this->user: the password leads to the code");
        [, $b] = $this->req('GET', '/login/otp');
        [$c, , $loc] = $this->req('POST', '/login/otp', ['_csrf' => csrf($b), 'code' => $this->code()]);
        check($c === 303 && $loc === '/', "$this->user: signed in with password and code");
        $this->csrf = csrf($this->page('/'));
    }

    /** Password and code again (Confirm it is you), coming from the connector page. */
    public function reauth(): void
    {
        $b = $this->page('/reauth?next=%2Fconnector');
        [$c, , $loc] = $this->req('POST', '/reauth?next=%2Fconnector', ['_csrf' => csrf($b), 'password' => $this->password, 'code' => $this->code()]);
        check($c === 303 && $loc === '/connector', "$this->user: password and code confirmed, back to the connector");
    }
}

function user(string $name, string $role): Browser
{
    DB::q('DELETE FROM users WHERE username = ?', [$name]);
    $pw = "$name-password-2026";
    $secret = Totp::newSecret();
    $id = (int)DB::val("INSERT INTO users (username, role, password_hash, must_change_password, totp_secret_enc, totp_confirmed)
        VALUES (?, ?, ?, false, ?, true) RETURNING id", [$name, $role, password_hash($pw, PASSWORD_ARGON2ID), Crypto::seal($secret)]);
    return new Browser($name, $pw, $secret, $id);
}

/** tools/list (2026-07-28) with a token: the tool names. */
function listed(string $url, string $token): array
{
    $params = ['_meta' => ['io.modelcontextprotocol/protocolVersion' => Mcp::MODERN, 'io.modelcontextprotocol/clientInfo' => ['name' => 'connector-check', 'version' => '1'],
        'io.modelcontextprotocol/clientCapabilities' => new stdClass()]];
    $ch = curl_init($url);
    curl_setopt_array($ch, [CURLOPT_RETURNTRANSFER => true, CURLOPT_POST => true, CURLOPT_TIMEOUT => 20,
        CURLOPT_POSTFIELDS => json_encode(['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list', 'params' => $params]),
        CURLOPT_HTTPHEADER => ['Content-Type: application/json', 'Accept: application/json, text/event-stream', "Authorization: Bearer $token",
            'MCP-Protocol-Version: ' . Mcp::MODERN, 'Mcp-Method: tools/list']]);
    $j = json_decode((string)curl_exec($ch), true);
    curl_close($ch);
    $names = array_column($j['result']['tools'] ?? [], 'name');
    sort($names);
    return $names;
}

/** The tools the Tools tab shows, those marked "your role may call this", and those withheld from the read-and-write token the page assumes. */
function marked(string $html): array
{
    preg_match_all('/<article class="card mb-3" id="tool-([a-z0-9_]+)" data-tool="\1" data-yours="([01])"( data-withheld="1")?>/', $html, $m, PREG_SET_ORDER);
    $all = array_column($m, 1);
    $yours = array_column(array_filter($m, fn($x) => $x[2] === '1'), 1);
    $held = array_column(array_filter($m, fn($x) => ($x[3] ?? '') !== ''), 1);
    sort($all); sort($yours); sort($held);
    return [$all, $yours, $held];
}

/** The tools the registry marks outsider (their answer is mostly outsider-written text) that this role reaches. */
function outsider(array $tools, string $role): array
{
    $n = array_map('strval', array_keys(array_filter($tools, fn($t) => (bool)($t['outsider'] ?? false) && (Auth::ROLES[$role] ?? 0) >= Auth::ROLES[$t['role']])));
    sort($n);
    return $n;
}

/** One tool's card on the Tools tab. */
function card(string $html, string $name): string
{
    $s = strpos($html, '<article class="card mb-3" id="tool-' . $name . '"');
    return $s === false ? '' : substr($html, $s, strpos($html, '</article>', $s) - $s);
}

/** The dashboard tile with this title: [level, body]. */
function tile(string $html, string $title): array
{
    $map = ['success' => 'green', 'warning' => 'amber', 'danger' => 'red', 'secondary' => 'grey'];
    if (!preg_match('#<div class="card h-100 border-(\w+) border-2 tile"><div class="card-body position-relative"><h2 class="h6 card-title d-flex justify-content-between">(?:<a [^>]*>)?'
        . preg_quote(h($title), '#') . '<.*?<div class="small">(.*?)</div></div></div></div>#s', $html, $m)) return [null, ''];
    return [$map[$m[1]] ?? $m[1], $m[2]];
}

/** Every parameter of a schema, nested objects and lists walked: path => description (the page's path form, e.g. routes[].id). */
function params(array $s, string $prefix = ''): array
{
    $out = [];
    foreach ($s['properties'] ?? [] as $k => $p) {
        $path = $prefix === '' ? (string)$k : "$prefix.$k";
        $out[$path] = $p['description'] ?? null;
        $out += nested($p, $path);
    }
    return $out;
}
function nested(array $p, string $path): array
{
    $out = isset($p['properties']) ? params($p, $path) : [];
    if (is_array($p['items'] ?? null)) $out += nested($p['items'], $path . '[]');
    if (is_array($p['additionalProperties'] ?? null)) { $out["$path.*"] = $p['additionalProperties']['description'] ?? 'Any key, with a value of this kind.'; $out += nested($p['additionalProperties'], "$path.*"); }
    return $out;
}

$prevSwitch = DB::val("SELECT value FROM settings WHERE key = 'mcp'");

// ---- the reference's rule: every tool is documented
try { $tools = McpTools::all(); $why = ''; } catch (Throwable $e) { $tools = []; $why = $e->getMessage(); }
check($tools !== [] && $why === '', 'the registry loads (its check refuses a tool without description, parameter descriptions, example call or a valid input schema)' . ($why ? ": $why" : ''));
$gaps = [];
foreach ($tools as $n => $t) {
    if (trim((string)$t['description']) === '') $gaps[] = "$n: description";
    foreach (params($t['input']) as $p => $d) if (!is_string($d) || trim($d) === '') $gaps[] = "$n: $p has no description";
    if (!is_array($t['example_call'])) $gaps[] = "$n: example call";
    if ($t['example_answer'] === null || $t['example_answer'] === [] || $t['example_answer'] === '') $gaps[] = "$n: example answer";
}
check(!$gaps, 'every tool has a description, a description for every parameter, an example call and an example answer (' . count($tools) . ' tools)' . ($gaps ? ': ' . implode('; ', $gaps) : ''));
$names = array_map('strval', array_keys($tools));
sort($names);
const UNTIL = '(?:\d{4}-\d\d-\d\d )?\d\d:\d\d';   // 17:42 today, otherwise with the date

// ---- three users, signed in like people
$viewer = user('cc-viewer', 'viewer');
$operator = user('cc-operator', 'operator');
$admin = user('cc-admin', 'admin');
foreach ([$viewer, $operator, $admin] as $b) $b->signIn();
$count = fn(int $uid) => (int)DB::val('SELECT count(*) FROM mcp_tokens WHERE user_id = ?', [$uid]);

// ---- switched off: Tools and Setup stay readable, Tokens explains
Settings::set('mcp', ['enabled' => false]);
$b = $viewer->page('/');
check(str_contains($b, '<a class="dropdown-item" href="/account">Account</a></li><li><a class="dropdown-item" href="/connector">MCP connector</a>'), 'the user menu has MCP connector, next to Account');
$b = $viewer->page('/connector');
check(str_contains($b, '<h1 class="h4 mb-1">MCP connector') && substr_count($b, 'class="nav-link') >= 4 && str_contains($b, 'href="/connector?tab=setup"') && str_contains($b, 'href="/connector?tab=calls"'),
    'the page has the tabs Tokens, Tools, Setup, Calls');
check(str_contains($b, h(OFF)) && !str_contains($b, 'name="label"'), 'MCP off: Tokens says "' . OFF . '" and offers no token');
check(str_contains($b, '<strong>8 hours</strong>'), 'Tokens explains the 8 hours (from app/help/mcp.md)');
[, $tb] = $viewer->req('GET', '/connector?tab=tools');
[$shown] = marked($tb);
check($shown === $names, 'MCP off: Tools still renders every tool');
$sb = $viewer->page('/connector?tab=setup');
check(str_contains($sb, 'value="http://127.0.0.1:8080/mcp"') && str_contains($sb, 'claude mcp add-json --scope user pspm'), 'MCP off: Setup still renders, with this box\'s URL');
[$c, , $loc] = $viewer->post('/connector', ['action' => 'create', 'label' => 'off', 'scope' => 'read']);
check($c === 303 && $count($viewer->id) === 0, 'MCP off: creating a token is refused');

// ---- the switch in Settings (admin only)
[$c] = $viewer->post('/settings', ['action' => 'mcp', 'mcp_enabled' => '1']);
check($c === 403 && DB::val("SELECT value->>'enabled' FROM settings WHERE key = 'mcp'") === 'false', 'Settings → MCP connector: refused for a viewer');
$b = $admin->page('/settings');
check(str_contains($b, 'id="mcp"') && str_contains($b, 'When on, MCP clients such as Claude Code and VS Code chat reach PSPM at /mcp with a token from MCP connector → Tokens; when off, every call is refused.')
    && preg_match('#name="mcp_enabled" value="1">#', $b) === 1, 'Settings → MCP connector: the switch, off, with one sentence on what it does');
[$c, , $loc] = $admin->post('/settings', ['action' => 'mcp', 'mcp_enabled' => '1']);
check($c === 303 && $loc === '/settings#mcp' && DB::val("SELECT value->>'enabled' FROM settings WHERE key = 'mcp'") === 'true', 'the admin switches it on');
$a = DB::one("SELECT actor, details FROM audit_log WHERE action = 'settings.mcp' ORDER BY id DESC LIMIT 1");
check($a && $a['actor'] === 'cc-admin' && json_decode($a['details'], true) === ['enabled' => true], 'audit: settings.mcp with enabled, by the admin');
check(str_contains($admin->page('/settings'), 'name="mcp_enabled" value="1" checked>'), 'Settings shows it switched on');

// ---- Tokens: password and code before creating, shown once
$b = $viewer->page('/connector');
check(!str_contains($b, h(OFF)) && str_contains($b, 'href="/reauth?next=%2Fconnector">Confirm it is you</a>') && !str_contains($b, 'name="label"'),
    'Tokens asks for password and code before it offers the form');
[$c, , $loc] = $viewer->post('/connector', ['action' => 'create', 'label' => 'sneaky', 'scope' => 'read']);
check($c === 303 && $loc === '/reauth?next=%2Fconnector' && $count($viewer->id) === 0, 'creating without password and code: sent to Confirm it is you, nothing created');
$rb = $viewer->page('/reauth?next=%2Fconnector');
[$c] = $viewer->req('POST', '/reauth?next=%2Fconnector', ['_csrf' => csrf($rb), 'password' => $viewer->password, 'code' => '000000']);
check($c === 200 && !str_contains($viewer->page('/connector'), 'name="label"'), 'a wrong code confirms nothing');
DB::q('UPDATE users SET failed_logins = 0 WHERE id = ?', [$viewer->id]);
$viewer->reauth();
$b = $viewer->page('/connector');
check(str_contains($b, 'name="label"') && str_contains($b, 'id="scope_read" value="read" checked>')
    && str_contains($b, 'id="scope_write" value="write" disabled>') && str_contains($b, 'Your role cannot change the configuration.'),
    'the form: label, Read only chosen, Read and write disabled for a viewer with "Your role cannot change the configuration."');
[$c, $b] = $viewer->post('/connector', ['action' => 'create', 'label' => 'forced', 'scope' => 'write']);
check($c === 200 && str_contains($b, '<div class="alert alert-danger py-2">Your role cannot change the configuration.</div>') && $count($viewer->id) === 0,
    'Read and write sent anyway by a viewer: refused');
$form = ['action' => 'create', 'label' => 'cc laptop', 'scope' => 'read', 'user_id' => (string)$admin->id];
[$c, $b] = $viewer->post('/connector', $form);
preg_match('/value="(pspm_mcp_[A-Za-z0-9_-]{43})" id="newtoken"/', $b, $m);
$V = $m[1] ?? '';
$row = DB::one("SELECT id, user_id, scope, token_hash FROM mcp_tokens WHERE label = 'cc laptop'");
check($c === 200 && $V !== '' && $row && hash('sha256', $V) === $row['token_hash'], 'the token is shown once, after creating');
check((int)$row['user_id'] === $viewer->id && $row['scope'] === 'read', 'it belongs to the user who created it (a user_id in the form changes nothing), Read only');
check(str_contains($b, 'data-copy="#newtoken"') && preg_match('#Valid until <strong>' . UNTIL . '</strong> \(8 hours\)#', $b) === 1, 'with a copy button and "Valid until 17:42 (8 hours)"');
check(str_contains($b, 'value="http://127.0.0.1:8080/mcp" id="mcpurl-new"') && str_contains($b, 'security add-generic-password -U -a pspm -s pspm-mcp -w')
    && str_contains($b, 'href="/connector?tab=setup"'), 'with the client steps for the URL the browser used');
$b = $viewer->page('/connector');
check(!str_contains($b, $V) && !str_contains($b, 'id="newtoken"'), 'the token does not appear on reload');
check(preg_match('#<td>cc laptop <span[^>]*>' . preg_quote(substr($V, 9, 8), '#') . '…</span></td><td><span class="badge text-bg-secondary">Read only</span></td>#', $b) === 1
    && preg_match('#expires in <span data-left="(\d+)">7 h (\d+) min</span>#', $b, $mm) === 1 && (int)$mm[1] > 28000, 'the list: label with its prefix, scope, "expires in 7 h … min" with the countdown');
check(str_contains($b, '<span class="text-muted">never</span></td><td>0</td><td class="text-nowrap">—</td>'), 'the list: never used, 0 calls, no writes for a read token');
[$c, , $loc] = $viewer->post('/connector', $form);
check($c === 303 && $loc === '/reauth?next=%2Fconnector' && $count($viewer->id) === 1, 'the same form sent again (a reload of the answer) asks for password and code again: one confirmation, one token');
[$c] = $viewer->req('GET', '/connector?view=all');
check($c === 403, 'All tokens: refused for a viewer');

// ---- an admin's read-and-write token: badge, tile, All tokens
// redactor hits of earlier checks (they are bugs, or a canary test) count 30 days: moved back, so the tile's levels below are this file's
DB::q("UPDATE mcp_calls SET at = at - interval '31 days' WHERE redactor_hit");
check(!str_contains($admin->page('/'), 'MCP writing'), 'no badge while no write token is valid');
$admin->reauth();
$b = $admin->page('/connector');
check(str_contains($b, 'id="scope_write" value="write">') && !str_contains($b, 'Your role cannot change the configuration.')
    && str_contains($b, 'It saves without asking and gets no outsider-written data, so read security data with a read token.') && !str_contains($b, 'asks you in the client'),
    'an admin may choose Read and write: it saves without asking and gets no outsider-written data');
check(str_contains($b, '<strong>Two tokens, two sessions.</strong>'), 'Tokens: two tokens, two sessions (from app/help/mcp.md)');
[$c, $b] = $admin->post('/connector', ['action' => 'create', 'label' => 'cc write', 'scope' => 'write']);
preg_match('/value="(pspm_mcp_[A-Za-z0-9_-]{43})" id="newtoken"/', $b, $m);
$AW = $m[1] ?? '';
$aw = DB::one("SELECT id, scope FROM mcp_tokens WHERE label = 'cc write'");
check($c === 200 && $AW !== '' && $aw['scope'] === 'write' && str_contains($b, '<span class="badge text-bg-warning">Read and write</span>'), 'an admin creates a read-and-write token');
$b = $admin->page('/');
check(preg_match('#<li class="nav-item dropdown me-lg-2" id="mcp-writing">.*?MCP writing · <span data-left="\d+">7 h \d+ min</span>#s', $b) === 1, 'the navbar badge: "MCP writing · 7 h … min"');
check(preg_match('#<strong>cc-admin</strong> · cc write · until ' . UNTIL . ' · 0 of 25 writes</span><form method="post" action="/connector" class="d-inline" data-confirm="[^"]+">#', $b) === 1,
    'the badge lists who, which token, until when, the writes, with Revoke');
[$lv, $body] = tile($b, 'MCP');
check($lv === 'amber' && str_contains($body, 'Writing: cc-admin (cc write) until ') && str_contains($body, 'Switched on'), 'the dashboard tile MCP: amber while a write token is valid, who and until when');
$vb = $viewer->page('/');
check(!str_contains($vb, 'MCP writing') && tile($vb, 'MCP')[0] === 'amber', 'a viewer: no badge (not their token), the same tile');
$b = $admin->page('/connector?view=all');
check(str_contains($b, '<h2 class="h6 mt-2">All tokens</h2>') && str_contains($b, '<td>cc-viewer</td><td>cc laptop') && str_contains($b, '<td>cc-admin</td><td>cc write'),
    'All tokens: everyone\'s tokens with their user');
check(!str_contains($b, 'name="label"') && !str_contains($b, 'value="create"') && substr_count($b, 'value="revoke"') >= 2, 'All tokens: Revoke only, no way to create');
[$c, , $loc] = $viewer->post('/connector', ['action' => 'revoke', 'id' => $aw['id']]);
check($c === 303 && DB::val('SELECT revoked_at IS NULL FROM mcp_tokens WHERE id = ?', [$aw['id']]) === true, 'a viewer cannot revoke someone else\'s token');
[$c, , $loc] = $admin->post('/connector', ['action' => 'revoke', 'id' => $row['id'], 'back' => '/connector?view=all']);
check($c === 303 && $loc === '/connector?view=all' && DB::val('SELECT revoked_at IS NOT NULL FROM mcp_tokens WHERE id = ?', [$row['id']]) === true, 'All tokens: an admin revokes a viewer\'s token');
$b = $admin->page('/connector?view=all');
check(str_contains($b, 'Token cc laptop of cc-viewer revoked. Its client stops working at once.') && str_contains($b, 'id="mcp-writing"')
    && !str_contains($admin->page('/connector?view=all'), 'revoked. Its client stops'), 'the result shows once, also on a page with the badge');
$b = $viewer->page('/connector');
check(preg_match('#<tr data-token="' . $row['id'] . '" class="table-secondary" data-ended="1">.*?revoked ' . UNTIL . '#s', $b) === 1,
    'the viewer\'s list: the revoked token greyed, "revoked 17:42"');

// ---- Tools: the registry, per role
$O = McpTokens::create($operator->id, 'cc operator', 'read')['token'];
$V2 = McpTokens::create($viewer->id, 'cc viewer 2', 'read')['token'];
$AR = McpTokens::create($admin->id, 'cc admin read', 'read')['token'];
/**
 * The Tools tab of $base against its registry: exactly the registry; per role, the tools marked "your role may call this"
 * equal tools/list with that role's token. With a read-and-write token (the admin's page) the tools the registry marks
 * outsider are withheld and marked as for a read token, and the admin's read token lists exactly those and the read tools
 * marked. Every tool with its texts, every parameter, the examples, the errors, its page. Returns the admin's page.
 */
function toolsTab(string $base, array $tools, array $who, string $label): string
{
    $names = array_map('strval', array_keys($tools));
    sort($names);
    $html = '';
    foreach ($who as [$br, $tok, $what, $readTok]) {
        $html = $br->page("$base/connector?tab=tools");
        [$all, $yours, $held] = marked($html);
        check($all === $names, "$label, $br->user: the Tools tab lists exactly the registry (" . count($all) . ' tools)');
        $list = listed("$base/mcp", $tok);
        check($list !== [] && $yours === $list, "$label, $br->user: the tools marked \"your role may call this\" equal tools/list with $what (" . implode(', ', $list) . ')'
            . ($yours === $list ? '' : ': page ' . implode(', ', $yours)));
        $want = $readTok === null ? [] : outsider($tools, (string)DB::val('SELECT role FROM users WHERE id = ?', [$br->id]));
        check($held === $want, "$label, $br->user: withheld from $what: " . ($want ? implode(', ', $want) . ' (the registry\'s outsider tools)' : 'none')
            . ($held === $want ? '' : ': page ' . (implode(', ', $held) ?: 'none')));
        if ($readTok === null) continue;
        $both = [...array_filter($yours, fn($n) => $tools[$n]['kind'] === 'read'), ...$held];
        sort($both);
        $rl = listed("$base/mcp", $readTok);
        check($rl === $both, "$label, $br->user: tools/list with a read token of the same user is the read tools marked plus the withheld ones (" . count($rl) . ' tools)'
            . ($rl === $both ? '' : ': page ' . implode(', ', $both) . ' / tools/list ' . implode(', ', $rl)));
        foreach ($held as $n) {
            check(str_contains(card($html, $n), 'not with a read-and-write token') && str_contains(card($html, $n), 'with a read token your role may call this'),
                "$label, $br->user: $n is marked \"not with a read-and-write token\" and \"with a read token your role may call this\"");
        }
        check(!$held || str_contains($html, implode(' and ', array_map(fn($n) => '<code>' . $n . '</code>', $held)) . ' only come with a read token'),
            "$label, $br->user: the Tools tab says which tools only come with a read token");
    }
    foreach ($tools as $n => $t) {
        $cd = card($html, (string)$n);
        $miss = [];
        foreach ([h($t['title']), nl2br(h($t['description'])), h($t['output']), h(json_enc(['name' => $n, 'arguments' => $t['example_call'] === [] ? new stdClass() : $t['example_call']], true)),
            h(json_enc($t['example_answer'], true))] as $want) if (!str_contains($cd, $want)) $miss[] = mb_substr(html_entity_decode($want), 0, 40);
        foreach (params($t['input']) as $p => $d) if (!str_contains($cd, '<tr data-param="' . h($p) . '">') || !str_contains($cd, '<td>' . h((string)$d) . '</td></tr>')) $miss[] = "parameter $p";
        foreach ($t['errors'] as $code => $sentence) if (!str_contains($cd, h($sentence))) $miss[] = "error $code";
        if ($t['kind'] === 'write' && !str_contains($cd, h(WRITE_NOTE))) $miss[] = 'the write sentence';
        if ((bool)($t['outsider'] ?? false) !== str_contains($cd, h(OUTSIDER_NOTE))) $miss[] = ($t['outsider'] ?? false) ? 'the outsider sentence' : 'no outsider sentence';
        if (str_contains($cd, 'confirmation in the client')) $miss[] = 'no confirmation in the client';
        if (isset($t['input']['properties']['expected']) && !str_contains($cd, 'pass the <code>updated_at</code> from')) $miss[] = 'the updated_at sentence';
        if (!str_contains($cd, 'Mirrors: <a href="' . h($t['page']) . '">') && str_starts_with($t['page'], '/')) $miss[] = 'the link to its page';
        check($miss === [], "$label: $n with title, description, answer, every parameter, examples, errors and its page" . ($miss ? ' — missing: ' . implode(', ', $miss) : ''));
    }
    return $html;
}
$who = [[$viewer, $V2, 'a read token', null], [$operator, $O, 'a read token', null], [$admin, $AW, 'a read-and-write token', $AR]];
toolsTab(BASE, $tools, $who, 'Tools');
$html = $admin->page('/connector?tab=tools');

// the same page over a registry with nested objects, lists of objects, a map, a write tool with expected, operator and admin tools
$srv = proc_open(['php', '-S', '127.0.0.1:8097', __FILE__], [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/tmp/connector-server.log', 'a'], 2 => ['file', '/tmp/connector-server.log', 'a']], $pipes);
register_shutdown_function(function () use ($srv) { proc_terminate($srv); });
for ($i = 0; $i < 50 && @fsockopen('127.0.0.1', 8097) === false; $i++) usleep(100000);
foreach (demo_tools() as $t) McpTools::register($t);
$demo = toolsTab('http://127.0.0.1:8097', McpTools::all(), $who, 'Tools, a larger registry');
McpTools::reset();
$cd = card($demo, 'demo_update_site');
foreach (['<tr data-param="changes.access.signin.mode">' => 'nested objects', '<tr data-param="changes.routes[].read_timeout">' => 'lists of objects',
    '<tr data-param="changes.headers.*">' => 'a map', '<td>list of strings</td>' => 'list types', '<td>object (any keys)</td>' => 'map types',
    '<td>string or null</td>' => 'type lists', 'each: one of: lan, cleared, cert, public' => 'allowed values of list items', '1–50 entries' => 'list sizes',
    '<code>60</code></td><td class="text-break">1–3600</td>' => 'default and range',
    isset($tools['get_site']) ? '<a href="#tool-get_site"><code>get_site</code></a> as <code>expected</code>' : 'from <code>get_site</code> as <code>expected</code>' => 'the read tool whose updated_at it needs'] as $want => $what) {
    check(str_contains($cd, $want), "Tools, a larger registry: $what");
}
[$dAll, $dYours, $dHeld] = marked($demo);
check(array_values(array_diff($dAll, $dYours)) === $dHeld && str_contains(card($demo, 'demo_admin_read'), 'Needs admin') && str_contains(card($demo, 'demo_list_things'), 'Needs operator or admin')
    && str_contains(card($demo, 'demo_list_things'), 'format date-time'), 'Tools, a larger registry: the role each tool needs; an admin may call every tool'
    . ($dHeld ? ' (' . implode(', ', $dHeld) . ' with a read token)' : ''));
check(str_contains($demo, '<strong>Write: sites and routes:</strong>') && strpos($demo, '<h2 class="h5">Security</h2>') < strpos($demo, '<h2 class="h5">Write: sites and routes</h2>'),
    'Tools, a larger registry: grouped in the order of McpTools::GROUPS, with an index');
$vd = $viewer->page('http://127.0.0.1:8097/connector?tab=tools');
check(str_contains(card($vd, 'demo_update_site'), 'not for your role (viewer)'), 'Tools, a larger registry: a viewer sees the write tool, marked not for their role');
$log = (string)@file_get_contents('/tmp/connector-server.log');
check(!preg_match('/fatal|warning|deprecated|notice/i', $log), 'no PHP warnings from the second endpoint');
check(str_contains($html, 'data-tool-search') && str_contains($html, 'data-tool-count'), 'Tools: the search box');
check(!array_filter(Mcp::VERSIONS, fn($v) => !str_contains($html, $v)) && str_contains($html, 'Requests at most 256 KB') && str_contains($html, 'Answers at most 512 KB')
    && str_contains($html, 'https://127.0.0.1:9443/mcp') && !array_filter(explode("\n", Mcp::INSTRUCTIONS), fn($l) => !str_contains($html, '<div>' . h($l) . '</div>')),
    'Tools: the URLs, the protocol revisions, the limits and the server instructions as the client gets them, line by line');
if ($rp = array_values(array_filter($tools, fn($t) => isset($t['input']['properties']['page']['enum'])))) {
    check(str_contains(card($html, $rp[0]['name']), 'one of: ' . h(implode(', ', $rp[0]['input']['properties']['page']['enum']))), 'Tools: allowed values of a parameter');
}

// ---- Setup: this box's URL, the clients, the IP certificate
$b = $viewer->page('/connector?tab=setup');
foreach (['value="http://127.0.0.1:8080/mcp" id="mcpurl"' => 'the URL the browser used', 'claude mcp add-json --scope user pspm' => 'Claude Code: claude mcp add-json',
    '&quot;url&quot;: &quot;http://127.0.0.1:8080/mcp&quot;, &quot;headersHelper&quot;: &quot;$HOME/.local/bin/pspm-mcp-headers&quot;' => 'with the URL and the headersHelper filled in',
    'security find-generic-password -s pspm-mcp -w' => 'the helper reads the keychain',
    "\n# t=\$(secret-tool lookup service pspm-mcp) || exit 1" => 'the helper keeps its comment lines (the Linux variant)', 'security add-generic-password -U -a pspm -s pspm-mcp -w' => 'the daily step, macOS',
    'secret-tool store --label=' => 'the daily step, Linux', '&quot;type&quot;: &quot;promptString&quot;' => 'VS Code: mcp.json with a promptString input',
    'Bearer ${input:pspm-token}' => 'VS Code: the header from the input', 'NODE_EXTRA_CA_CERTS=/path/to/pspm-ip.crt' => 'NODE_EXTRA_CA_CERTS',
    'Keep the write tools out of the allow rules to keep Claude Code' => 'Claude Code: its permission settings decide whether it asks before a write tool',
    'with the tick <em>I reviewed what was changed through MCP</em>' => 'nothing goes live before Ready to apply on Changes, with the MCP tick, and install.sh'] as $want => $what) {
    check(str_contains($b, $want), "Setup: $what");
}
$crtFile = is_readable(PSPM_STATUS . '/ip.crt') ? PSPM_STATUS . '/ip.crt' : PSPM_ETC . '/tls/ip.crt';
$fp = Live::x509Info((string)file_get_contents($crtFile))['fingerprint'];
check(str_contains($b, 'href="/connector?download=ip-cert"') && str_contains($b, '<code class="text-break" id="ip-fingerprint">' . $fp . '</code>'), 'Setup: the IP certificate to download, next to its SHA-256 fingerprint');
[$c, $pem, , $hd] = $viewer->req('GET', '/connector?download=ip-cert');
check($c === 200 && str_starts_with($pem, '-----BEGIN CERTIFICATE-----') && !str_contains($pem, 'PRIVATE') && Live::x509Info($pem)['fingerprint'] === $fp
    && str_contains($hd['content-disposition'] ?? '', 'pspm-ip.crt'), 'the download is the certificate with that fingerprint, and nothing else');
check(listed('http://127.0.0.1:8080/mcp', $V2) !== [], 'the URL on Setup answers MCP');

// ---- Calls
$b = $viewer->page('/connector?tab=calls');
check(str_contains($b, '<td>cc viewer 2</td><td><span class="text-muted">tools/list</span>') && str_contains($b, '<td>connector-check 1</td><td>127.0.0.1</td>') && !str_contains($b, 'cc write'),
    'Calls: the own calls (token, method, client, address), not anyone else\'s');
[$c] = $viewer->req('GET', '/connector?tab=calls&view=all');
check($c === 403, 'Calls: everyone\'s calls refused for a viewer');
$b = $admin->page('/connector?tab=calls&view=all');
check(str_contains($b, '<td>cc-viewer</td>') && str_contains($b, '<td>cc-admin</td>') && str_contains($b, '<th>User</th>'), 'Calls: an admin switches to everyone\'s');
$b = $admin->page('/activity?show=mcp');
check(str_contains($b, '>MCP calls</a>') && str_contains($b, '<td>cc-operator</td>'), 'Activity: MCP calls for admins');
[$c] = $viewer->req('GET', '/activity?show=mcp');
check($c === 403 && !str_contains($viewer->page('/activity'), 'MCP calls'), 'Activity: not for a viewer');

// ---- Revoke from the badge; the tile's levels
$b = $admin->page('/connector?tab=tools');
preg_match('#<li class="nav-item dropdown me-lg-2" id="mcp-writing">.*?<form method="post" action="/connector"[^>]*>(.*?)</form>#s', $b, $m);
preg_match_all('#<input type="hidden" name="([^"]+)" value="([^"]*)">#', $m[1] ?? '', $f, PREG_SET_ORDER);
$fields = array_column(array_map(fn($x) => [$x[1], html_entity_decode($x[2])], $f), 1, 0);
check(($fields['id'] ?? '') === $aw['id'] && ($fields['back'] ?? '') === '/connector?tab=tools', 'the badge\'s Revoke names the token and the page it was pressed on');
[$c, , $loc] = $admin->req('POST', '/connector', $fields);
$b = $admin->page('/');
check($c === 303 && $loc === '/connector?tab=tools' && !str_contains($b, 'MCP writing') && tile($b, 'MCP')[0] === 'green', 'Revoke in the badge: the token ends, the badge goes, the tile is green');
$hit = (int)DB::val("INSERT INTO mcp_calls (token_id, user_id, ip, method, tool, result, redactor_hit) VALUES (NULL, ?, '127.0.0.1', 'tools/call', 'read_help', 'ok', true) RETURNING id", [$admin->id]);
[$lv, $body] = tile($admin->page('/'), 'MCP');
check($lv === 'red' && str_contains($body, 'Redactor hits in 30 days: 1'), 'the tile: red on a redactor hit in the last 30 days');
$admin->post('/settings', ['action' => 'mcp']);
check(DB::val("SELECT value->>'enabled' FROM settings WHERE key = 'mcp'") === 'false' && tile($admin->page('/'), 'MCP')[0] === 'red', 'switched off: still red while the hit is recent');
DB::q('DELETE FROM mcp_calls WHERE id = ?', [$hit]);
[$lv, $body] = tile($admin->page('/'), 'MCP');
check($lv === 'grey' && str_contains($body, 'Switched off (Settings → MCP connector)'), 'the tile: grey when switched off');

// ---- Help
$b = $viewer->page('/help/mcp');
check(str_contains($b, '<a href="/connector">MCP connector</a>') && str_contains($b, 'https://&lt;this box&gt;/mcp'), 'Help: the MCP connector page, linking to /connector');
check(str_contains($viewer->page('/help'), 'href="/help/mcp"'), 'Help: the overview links to it');

// cleanup: the users go, their sessions and tokens with them; the switch as before
DB::q("DELETE FROM users WHERE username IN ('cc-viewer', 'cc-operator', 'cc-admin')");
if ($prevSwitch === null) DB::q("DELETE FROM settings WHERE key = 'mcp'");
else DB::q("UPDATE settings SET value = ?::jsonb WHERE key = 'mcp'", [$prevSwitch]);
echo "MCP connector page checks passed\n";
