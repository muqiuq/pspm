<?php
// The MCP connector (docs/mcp-connector.md §4): Tokens, Tools (the reference, generated from the
// registry tools/list is built from), Setup (app/help/mcp.md with this box's address) and Calls.
// Every role sees it. All tokens and everyone's calls are for admins.
declare(strict_types=1);

$u = Auth::require('viewer');
$me = (int)$u['id'];
$admin = Auth::can('admin');
$on = Mcp::enabled();
$tabs = ['tokens' => 'Tokens', 'tools' => 'Tools', 'setup' => 'Setup', 'calls' => 'Calls'];
$tab = isset($tabs[(string)get('tab')]) ? (string)get('tab') : 'tokens';
$all = get('view') === 'all';   // Tokens → All tokens, Calls → everyone's
if ($all && !$admin) page_error(403, 'Only admins see everyone\'s tokens and calls.');
const CONNECTOR_OFF = 'The MCP connector is switched off. An admin can switch it on in Settings → MCP connector.';

// ---- the self-signed IP certificate (public), for clients that connect by IP address or through the tunnel
$ipFile = is_readable(PSPM_STATUS . '/ip.crt') ? PSPM_STATUS . '/ip.crt' : PSPM_ETC . '/tls/ip.crt';
$ipPem = is_readable($ipFile) && preg_match('/-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----/s', (string)file_get_contents($ipFile), $m) ? $m[0] . "\n" : '';
$ipInfo = $ipPem !== '' ? Live::x509Info($ipPem) : null;
if (get('download') === 'ip-cert') {
    if (!$ipInfo) page_error(404, 'There is no IP certificate yet: install.sh creates it.');
    header('Content-Type: application/x-pem-file');
    header('Content-Disposition: attachment; filename="pspm-ip.crt"');
    header('Cache-Control: no-store');
    echo $ipPem;
    exit;
}

// ---- the address the browser used: admin host name, IP address or SSH tunnel
$hostHdr = strtolower(trim((string)($_SERVER['HTTP_HOST'] ?? '')));
if (!preg_match('/^(?:[a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\])(?::\d{1,5})?$/', $hostHdr)) $hostHdr = '';
$bare = str_starts_with($hostHdr, '[') ? substr($hostHdr, 1, (int)strpos($hostHdr, ']') - 1) : explode(':', $hostHdr)[0];
$kind = match ($_SERVER['PSPM_LISTENER'] ?? 'dev') {
    'admin' => 'admin',
    'loopback' => 'tunnel',
    'ip' => 'ip',
    default => in_array($bare, ['127.0.0.1', '::1', 'localhost'], true) ? 'tunnel' : (IP::valid($bare) ? 'ip' : 'admin'),
};
$scheme = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off' ? 'https' : 'http';
$mcpUrl = $hostHdr !== '' ? "$scheme://$hostHdr/mcp" : 'https://<this box>/mcp';
$kindWords = [
    'admin' => 'the admin host name. Its certificate is from Let\'s Encrypt, so clients need nothing more.',
    'ip' => 'an IP address. Clients must trust PSPM\'s self-signed IP certificate (Setup → IP certificate). By IP, the UI and MCP answer only private addresses, and only while no admin host name is in effect.',
    'tunnel' => 'the SSH tunnel. Clients must trust PSPM\'s self-signed IP certificate (Setup → IP certificate), and the tunnel must be open while they work.',
][$kind];

/** app/help/mcp.md by its "## " sections (title => Markdown), with this box's MCP URL in place of https://<this box>/mcp. */
function connector_help(string $url): array
{
    $md = str_replace('https://<this box>/mcp', $url, (string)@file_get_contents(PSPM_APP . '/help/mcp.md'));
    $out = ['' => ''];
    $cur = '';
    $code = false;   // inside ``` a line starting with # is a comment, not a heading
    foreach (explode("\n", $md) as $i => $line) {
        if (str_starts_with($line, '```')) $code = !$code;
        if ($i === 0 && str_starts_with($line, '# ')) continue;   // the page title
        if (!$code && preg_match('/^## (.+)$/', $line, $mm)) $cur = trim($mm[1]);
        $out[$cur] = ($out[$cur] ?? '') . $line . "\n";
    }
    return $out;
}
$help = connector_help($mcpUrl);
$section = fn(string $title) => Markdown::render($help[$title] ?? '');

// ---- actions
$new = null;
$createError = '';
$form = ['label' => '', 'scope' => 'read'];
if (is_post()) {
    $a = (string)post('action');
    if ($a === 'create') {
        if (!$on) { flash(CONNECTOR_OFF, 'danger'); redirect('/connector'); }
        Auth::requireReauth();   // password and code within the last 5 minutes, otherwise to /reauth and back here
        $form = ['label' => (string)post('label'), 'scope' => post('scope') === 'write' ? 'write' : 'read'];
        try {
            $new = McpTokens::create($me, $form['label'], $form['scope']);   // always for the signed-in user: there is no user field
            // one confirmation, one token: the next token, or this form sent again, asks for password and code again
            DB::q('UPDATE sessions SET reauth_at = NULL WHERE id_hash = ?', [Auth::session()['id_hash']]);
            Auth::refresh();
            $tab = 'tokens';
            $all = false;
        } catch (InvalidArgumentException $e) {
            $createError = $e->getMessage();
        }
    } elseif ($a === 'revoke') {
        $id = (string)post('id');
        $row = McpTokens::row($id);
        $ok = $row && McpTokens::revoke($id, $admin ? null : $me);   // admins revoke any token, everyone else their own
        flash($ok ? 'Token ' . $row['label'] . ((int)$row['user_id'] !== $me ? ' of ' . $row['username'] : '') . ' revoked. Its client stops working at once.'
            : 'This token cannot be revoked: it is not yours, or it has ended already.', $ok ? 'success' : 'danger');
        redirect(local_path((string)post('back', '/connector')));
    }
}

$scopeBadge = fn(string $s) => $s === 'write' ? badge('amber', 'Read and write') : badge('grey', 'Read only');
page_start('MCP connector');
echo '<h1 class="h4 mb-1">MCP connector <span class="small align-middle">' . ($on ? badge('green', 'switched on') : badge('grey', 'switched off')) . '</span></h1>'
    . '<p class="small text-muted mb-3">MCP clients such as Claude Code and VS Code chat read PSPM with a token from this page, and with a read-and-write token an admin\'s client '
    . 'also changes the configuration. Nothing goes live without <em>Ready to apply</em> and <code>install.sh</code>. <a href="/help/mcp">Help</a></p>';
echo '<ul class="nav nav-tabs mb-3">';
foreach ($tabs as $k => $l) echo '<li class="nav-item"><a class="nav-link' . ($k === $tab ? ' active' : '') . '" href="/connector?tab=' . h($k) . '">' . h($l) . '</a></li>';
echo '</ul>';

// ======================================================================== Tokens
if ($tab === 'tokens') {
    if ($new) {
        $t = $new['row'];
        echo '<div class="alert alert-success" id="new-token"><p class="mb-2"><strong>Token ' . h($t['label']) . '</strong> created, ' . $scopeBadge($t['scope'])
            . '. It is shown once: copy it now and hand it to your client.</p>'
            . '<div class="input-group"><input class="form-control font-monospace" readonly value="' . h($new['token']) . '" id="newtoken" autocomplete="off" spellcheck="false">'
            . '<button class="btn btn-outline-secondary" type="button" data-copy="#newtoken">Copy</button></div>'
            . '<p class="mt-2 mb-0">Valid until <strong>' . h(mcp_until($t['expires_at'])) . '</strong> (' . McpTokens::LIFETIME_HOURS . ' hours). It cannot be extended.</p></div>';
        echo '<div class="card mb-4"><div class="card-header"><h2 class="h6">Hand it to your client</h2><div class="small text-muted">For the address you use now: '
            . h($kindWords) . '</div></div><div class="card-body help">'
            . '<div class="input-group input-group-sm mb-3"><span class="input-group-text">MCP URL</span><input class="form-control font-monospace" readonly value="' . h($mcpUrl) . '" id="mcpurl-new">'
            . '<button class="btn btn-outline-secondary" type="button" data-copy="#mcpurl-new">Copy</button></div>'
            . $section('Claude Code: every day')
            . '<p class="mb-0"><strong>VS Code chat:</strong> clear the stored token in <code>mcp.json</code> and restart the server; VS Code asks for the new one. '
            . 'First time on this computer? Set up the client once: <a href="/connector?tab=setup">Setup</a>.</p></div></div>';
    }
    $mine = McpTokens::forUser($me);
    $valid = count(array_filter($mine, fn($t) => $t['valid']));
    echo '<div class="row g-4"><div class="col-xl-8">';
    if ($admin) {
        echo '<ul class="nav nav-pills small mb-3"><li class="nav-item"><a class="nav-link py-1' . (!$all ? ' active' : '') . '" href="/connector">Your tokens</a></li>'
            . '<li class="nav-item"><a class="nav-link py-1' . ($all ? ' active' : '') . '" href="/connector?view=all">All tokens</a></li></ul>';
    }
    if (!$all) {
        // creating
        echo '<div class="card mb-3" id="create"><div class="card-header"><h2 class="h6">New token</h2><div class="small text-muted">Valid for '
            . McpTokens::LIFETIME_HOURS . ' hours from creation. It cannot be extended or renewed.</div></div><div class="card-body">';
        if (!$on) {
            echo '<div class="alert alert-secondary mb-0" id="mcp-off">' . h(CONNECTOR_OFF) . ($admin ? ' <a href="/settings#mcp">Open Settings</a>' : '') . '</div>';
        } elseif ($valid >= McpTokens::MAX_PER_USER) {
            echo '<p class="mb-0">You have ' . McpTokens::MAX_PER_USER . ' valid tokens, the most there can be. Revoke one first.</p>';
        } elseif (!Auth::reauthFresh()) {
            echo '<p>Creating a token asks for your password and a current code, every time.</p>'
                . '<a class="btn btn-primary btn-sm" href="/reauth?next=' . h(rawurlencode('/connector')) . '">Confirm it is you</a>';
        } else {
            if ($createError !== '') echo '<div class="alert alert-danger py-2">' . h($createError) . '</div>';
            $w = $form['scope'] === 'write' && $admin;
            echo '<form method="post" action="/connector" autocomplete="off">' . csrf_field() . '<input type="hidden" name="action" value="create">'
                . f_text('label', 'Label', $form['label'], [], 'Which client or computer it is for, e.g. laptop. At most 60 characters.', 'text', '',
                    ['maxlength' => '60', 'required' => 'required'])
                . '<div class="mb-3"><span class="form-label d-block">Scope</span>'
                . '<div class="form-check"><input class="form-check-input" type="radio" name="scope" id="scope_read" value="read"' . ($w ? '' : ' checked') . '>'
                . '<label class="form-check-label" for="scope_read">Read only</label><div class="form-text mt-0">Reads what your role sees in the UI.</div></div>'
                . '<div class="form-check"><input class="form-check-input" type="radio" name="scope" id="scope_write" value="write"' . ($admin ? ($w ? ' checked' : '') : ' disabled') . '>'
                . '<label class="form-check-label" for="scope_write">Read and write</label><div class="form-text mt-0">'
                . ($admin ? 'Also changes sites, routes, backends, sign-in providers and proxy settings in the working copy, at most ' . McpTokens::WRITE_CAP
                    . ' times. It saves without asking and gets no outsider-written data, so read security data with a read token.' : 'Your role cannot change the configuration.')
                . '</div></div></div><button class="btn btn-primary btn-sm">Create token</button>'
                . '<span class="small text-muted ms-2">The next token asks for password and code again.</span></form>';
        }
        echo '</div></div>';
    }
    // the list
    $rows = $all ? McpTokens::all() : $mine;
    echo '<h2 class="h6 mt-2">' . ($all ? 'All tokens' : 'Your tokens') . '</h2>';
    if ($all) echo '<p class="small text-muted">Everyone\'s tokens. Admins can revoke any of them; nobody can create a token for someone else.</p>';
    $back = $all ? '/connector?view=all' : '/connector';
    echo '<div class="table-responsive"><table class="table table-sm small align-middle" id="tokens"><thead><tr>' . ($all ? '<th>User</th>' : '')
        . '<th>Label</th><th>Scope</th><th>Created</th><th>Expires</th><th>Last used</th><th>Calls</th><th>Writes</th><th></th></tr></thead><tbody>';
    foreach ($rows as $t) {
        $ended = !$t['valid'];
        echo '<tr data-token="' . h($t['id']) . '"' . ($ended ? ' class="table-secondary" data-ended="1"' : '') . '>' . ($all ? '<td>' . h($t['username']) . '</td>' : '')
            . '<td>' . h($t['label']) . ' <span class="text-muted font-monospace" title="The first characters after pspm_mcp_">' . h($t['prefix']) . '…</span></td>'
            . '<td>' . $scopeBadge($t['scope']) . '</td><td class="text-nowrap">' . h(fmt_time($t['created_at'])) . '</td><td class="text-nowrap">';
        if ($t['revoked_at']) echo 'revoked ' . h(mcp_until($t['revoked_at']));
        elseif ($ended) echo 'expired ' . h(mcp_until($t['expires_at']));
        else echo 'expires in <span data-left="' . (int)$t['expires_in_secs'] . '">' . h(mcp_left((int)$t['expires_in_secs'])) . '</span>'
            . '<div class="text-muted">at ' . h(mcp_until($t['expires_at'])) . '</div>';
        echo '</td><td>' . ($t['last_used_at'] ? h(ago($t['last_used_at'])) . '<div class="text-muted text-break">' . h(implode(' · ', array_filter([$t['last_used_ip'], $t['last_client']]))) . '</div>'
                : '<span class="text-muted">never</span>')
            . '</td><td>' . (int)$t['calls'] . '</td><td class="text-nowrap">' . ($t['scope'] === 'write' ? (int)$t['write_count'] . ' of ' . McpTokens::WRITE_CAP : '—') . '</td><td>'
            . ($ended ? '' : post_button('/connector', 'Revoke', ['action' => 'revoke', 'id' => $t['id'], 'back' => $back], 'btn-outline-danger btn-sm',
                'Revoke the token ' . $t['label'] . ($all && (int)$t['user_id'] !== $me ? ' of ' . $t['username'] : '') . '? Its client stops working at once.'))
            . '</td></tr>';
    }
    if (!$rows) echo '<tr><td colspan="' . ($all ? 9 : 8) . '" class="text-muted">No tokens.</td></tr>';
    echo '</tbody></table></div><p class="small text-muted">Expired and revoked tokens stay here, greyed, for ' . McpTokens::KEEP_DAYS . ' days.</p>';
    echo '</div><div class="col-xl-4 help small">' . $section('Tokens') . '</div></div>';
}

// ======================================================================== Tools
/** The JSON Schema type in words: "string", "list of strings", "integer or null", "object (any keys)". */
function connector_type(array $p): string
{
    $plural = ['string' => 'strings', 'integer' => 'whole numbers', 'number' => 'numbers', 'boolean' => 'booleans', 'object' => 'objects', 'array' => 'lists', 'null' => 'nulls'];
    $types = (array)($p['type'] ?? []);
    if (!$types) return isset($p['enum']) || array_key_exists('const', $p) ? 'value' : 'any';
    $w = [];
    foreach ($types as $t) {
        if ($t === 'array') {
            $it = is_array($p['items'] ?? null) ? (array)($p['items']['type'] ?? []) : [];
            $w[] = 'list' . ($it ? ' of ' . implode(' or ', array_map(fn($x) => $plural[$x] ?? $x, $it)) : '');
        } elseif ($t === 'object' && is_array($p['additionalProperties'] ?? null)) {
            $w[] = 'object (any keys)';
        } elseif ($t === 'integer') {
            $w[] = 'whole number';
        } else {
            $w[] = $t;
        }
    }
    return implode(' or ', $w);
}

/** What a value may be: enum, const, ranges, lengths, entries, pattern, format; for a list of plain values its items too. */
function connector_allowed(array $p, string $each = ''): array
{
    $v = fn($x) => is_string($x) ? $x : json_enc($x);
    $o = [];
    if (isset($p['enum'])) $o[] = $each . 'one of: ' . implode(', ', array_map($v, $p['enum']));
    if (array_key_exists('const', $p)) $o[] = $each . 'always ' . $v($p['const']);
    $range = fn($lo, $hi, string $unit) => $lo !== null && $hi !== null ? ($lo === $hi ? "exactly $lo$unit" : "{$lo}–{$hi}{$unit}")
        : ($lo !== null ? "at least $lo$unit" : "at most $hi$unit");
    if (isset($p['minimum']) || isset($p['maximum'])) $o[] = $each . $range($p['minimum'] ?? null, $p['maximum'] ?? null, '');
    if (($p['minLength'] ?? null) === 1 && !isset($p['maxLength'])) $o[] = $each . 'not empty';
    elseif (isset($p['minLength']) || isset($p['maxLength'])) $o[] = $each . $range($p['minLength'] ?? null, $p['maxLength'] ?? null, ' characters');
    if (isset($p['minItems']) || isset($p['maxItems'])) $o[] = $range($p['minItems'] ?? null, $p['maxItems'] ?? null, ' entries');
    if (isset($p['pattern'])) $o[] = $each . 'pattern ' . $p['pattern'];
    if (isset($p['format'])) $o[] = $each . 'format ' . $p['format'];
    if (isset($p['items']) && is_array($p['items']) && !isset($p['items']['properties'])) array_push($o, ...connector_allowed($p['items'], 'each: '));
    return $o;
}

/** The parameters, nested objects and lists walked: one row each, path like routes[].overrides.access. */
function connector_params(array $schema, string $prefix = '', int $depth = 0): array
{
    $rows = [];
    $req = (array)($schema['required'] ?? []);
    foreach ($schema['properties'] ?? [] as $name => $p) {
        if (!is_array($p)) continue;
        $path = $prefix === '' ? (string)$name : "$prefix.$name";
        $rows[] = ['path' => $path, 'name' => (string)$name, 'depth' => $depth, 'type' => connector_type($p), 'required' => in_array($name, $req, true),
            'default' => array_key_exists('default', $p) ? json_enc($p['default']) : '', 'allowed' => connector_allowed($p), 'description' => (string)($p['description'] ?? '')];
        array_push($rows, ...connector_children($p, $path, $depth + 1));
    }
    return $rows;
}

function connector_children(array $p, string $path, int $depth): array
{
    $rows = [];
    if (isset($p['properties'])) array_push($rows, ...connector_params($p, $path, $depth));
    if (isset($p['items']) && is_array($p['items'])) {
        $it = $p['items'];
        if (isset($it['properties']) || isset($it['items']) || is_array($it['additionalProperties'] ?? null)) array_push($rows, ...connector_children($it, $path . '[]', $depth));
    }
    if (is_array($p['additionalProperties'] ?? null)) {
        $ap = $p['additionalProperties'];
        $rows[] = ['path' => "$path.*", 'name' => '*', 'depth' => $depth, 'type' => connector_type($ap), 'required' => false,
            'default' => array_key_exists('default', $ap) ? json_enc($ap['default']) : '', 'allowed' => connector_allowed($ap),
            'description' => (string)($ap['description'] ?? 'Any key, with a value of this kind.')];
        array_push($rows, ...connector_children($ap, "$path.*", $depth + 1));
    }
    return $rows;
}

/** The UI page a tool mirrors, as a link named like the navigation. */
function connector_page_link(string $page): string
{
    if (!str_starts_with($page, '/')) return h($page);
    $path = (string)parse_url($page, PHP_URL_PATH);
    $label = $page;
    foreach (NAV as [$href, $l]) if ($href === $path || ($href !== '/' && str_starts_with($path, $href . '/'))) { $label = $l; break; }
    $label = ['/sites/edit' => 'Site editor', '/backends/edit' => 'Backend editor', '/connector' => 'MCP connector', '/account' => 'Account'][$path] ?? $label;
    return '<a href="' . h($page) . '">' . h($label) . '</a>';
}

if ($tab === 'tools') {
    try {
        $tools = McpTools::all();
    } catch (Throwable $e) {
        $tools = [];
        echo '<div class="alert alert-danger">The tool registry has an error, so no tool can be listed: ' . h($e->getMessage()) . '</div>';
    }
    // a context like a call of this user: admins as with a read-and-write token, everyone else as with a read token
    $ctxArgs = ['user' => ['id' => $me, 'username' => $u['username'], 'role' => $u['role']], 'role' => $u['role'],
        'token' => ['id' => '', 'label' => '', 'prefix' => '', 'scope' => $admin ? 'write' : 'read', 'expires_at' => '', 'write_count' => 0],
        'actor' => $u['username'] . ' (MCP)', 'clientName' => null, 'clientVersion' => null, 'protocol' => Mcp::MODERN];
    $ctx = new McpContext(...$ctxArgs);
    // tools whose answer is mostly outsider-written text (get_security, get_address, get_ai_log): a read-and-write token does not get them
    $outsider = array_map('strval', array_keys(array_filter($tools, fn($t) => (bool)($t['outsider'] ?? false))));
    sort($outsider);
    $withheld = fn(array $t) => McpTools::withheld($t, $ctx);
    $writeNote = McpTools::WRITE_NOTE;
    $outsiderNote = McpTools::OUTSIDER_NOTE;
    $byGroup = [];
    foreach ($tools as $t) $byGroup[$t['group']][] = $t;
    $readFor = ['write_sites' => 'get_site', 'write_backends' => 'get_backend', 'write_signin' => 'list_signin_providers', 'write_settings' => 'get_settings'];
    $roleWords = ['viewer' => 'Any role', 'operator' => 'Needs operator or admin', 'admin' => 'Needs admin'];
    $sum = Live::summary() ?? [];
    $adminHost = (string)($sum['admin']['host'] ?? '');
    $adminIn = (bool)($sum['admin']['in_effect'] ?? false) && $adminHost !== '';
    $ipUrl = $kind === 'ip' ? $mcpUrl : 'https://<box address>/mcp';
    $lim = fn(string $c, int $d) => defined(Mcp::class . "::$c") ? (int)constant(Mcp::class . "::$c") : $d;
    ?>
    <div class="row g-3 mb-4">
      <div class="col-lg-6"><div class="card h-100"><div class="card-header"><h2 class="h6">Where this box answers MCP</h2></div><div class="card-body small">
        <ul class="mb-2">
          <?php if ($adminIn): ?><li><code>https://<?= h($adminHost) ?>/mcp</code>: the admin host name, from wherever the admin access policy lets in.
            Let's Encrypt certificate, so no client setup. MCP clients send no client certificate, so a policy with client certificates only does not let them in.</li>
          <?php else: ?><li><code><?= h($ipUrl) ?></code>: by IP address, from private addresses, while no admin host name is in effect. Self-signed IP certificate (<a href="/connector?tab=setup#ip-certificate">Setup</a>).</li><?php endif; ?>
          <li><code>https://127.0.0.1:9443/mcp</code>: through the SSH tunnel (<code>ssh -L 9443:127.0.0.1:9443 …</code>). The same self-signed certificate.</li>
          <li>Not from claude.ai or Claude Desktop custom connectors: they connect from Anthropic's cloud, and the UI is never on a public address.</li>
        </ul>
        <div>You use <code><?= h($mcpUrl) ?></code> now: <?= h($kindWords) ?></div>
      </div></div></div>
      <div class="col-lg-6"><div class="card h-100"><div class="card-header"><h2 class="h6">Protocol and limits</h2></div><div class="card-body small">
        <ul class="mb-0">
          <li>Protocol revisions: <strong><?= h(Mcp::MODERN) ?></strong> (current), and <?= h(implode(', ', Mcp::LEGACY)) ?> for clients that start
            with <code>initialize</code>. Reading and writing work the same on all of them: a write is one call that saves to the working copy.</li>
          <li>Streamable HTTP: one JSON-RPC request per POST to <code>/mcp</code>, answered with JSON, never a stream. Tools only.</li>
          <li>Requests at most <?= intdiv(Mcp::MAX_BODY, 1024) ?> KB; a call stops after 30 seconds.</li>
          <li>Answers at most <?= intdiv(Mcp::MAX_ANSWER, 1024) ?> KB, otherwise shortened and marked <code>truncated: true</code>.</li>
          <li>Lists: <?= $lim('LIST_DEFAULT', 50) ?> items by default, at most <?= $lim('LIST_MAX', 500) ?>, with <code>next_cursor</code> for the next page.</li>
          <li>Rate: 5 requests per second per address, bursts of 20.</li>
          <li>Tokens: valid <?= McpTokens::LIFETIME_HOURS ?> hours, at most <?= McpTokens::MAX_PER_USER ?> per user; at most <?= McpTokens::WRITE_CAP ?> writes per read-and-write token.</li>
        </ul>
      </div></div></div>
      <div class="col-12"><div class="card"><div class="card-header"><h2 class="h6">Server instructions</h2><div class="small text-muted">What every client gets when it connects, word for word.</div></div>
        <div class="card-body font-monospace small" id="instructions"><?php foreach (explode("\n", Mcp::INSTRUCTIONS) as $l): ?><div><?= h($l) ?></div><?php endforeach; ?></div></div></div>
    </div>
    <div class="row g-2 align-items-center mb-3">
      <div class="col-md-6"><input type="search" class="form-control" placeholder="Search the tools: name, words, parameters" aria-label="Search the tools" data-tool-search></div>
      <div class="col-auto small text-muted" data-tool-count><?= count($tools) . (count($tools) === 1 ? ' tool' : ' tools') ?></div>
    </div>
    <p class="small text-muted">Generated from the registry the client gets its tool list from, so it cannot differ from what the client sees.
      Tools marked <?= badge('green', 'your role may call this') ?> are in your role's tool list<?= $admin ? ' with a read-and-write token' : '' ?>.
      <?php if ($outsider): ?><?= implode(' and ', array_map(fn($n) => '<code>' . h($n) . '</code>', $outsider)) ?> only come with a read token: a read-and-write token gets no outsider-written data.<?php endif; ?></p>
    <nav class="small mb-4" id="tool-index"><?php foreach (McpTools::GROUPS as $g => $gl): if (empty($byGroup[$g])) continue; ?>
      <div><strong><?= h($gl) ?>:</strong> <?= implode(' · ', array_map(fn($t) => '<a href="#tool-' . h($t['name']) . '"><code>' . h($t['name']) . '</code></a>', $byGroup[$g])) ?></div>
    <?php endforeach; ?></nav>
    <?php
    foreach (McpTools::GROUPS as $g => $gl) {
        if (empty($byGroup[$g])) continue;
        echo '<section class="mb-4" data-tool-group><h2 class="h5">' . h($gl) . '</h2>';
        foreach ($byGroup[$g] as $t) {
            $write = $t['kind'] === 'write';
            $held = $withheld($t);   // an admin's role reaches it, but not with the read-and-write token the page assumes
            $yours = !$held && McpTools::allowed($t, $ctx);
            $props = $t['input']['properties'] ?? [];
            echo '<article class="card mb-3" id="tool-' . h($t['name']) . '" data-tool="' . h($t['name']) . '" data-yours="' . ($yours ? '1' : '0') . '"' . ($held ? ' data-withheld="1"' : '') . '>'
                . '<div class="card-header d-flex flex-wrap gap-2 align-items-center"><h3 class="h6 mb-0"><code>' . h($t['name']) . '</code> · ' . h($t['title']) . '</h3>'
                . ($write ? badge('amber', 'Write') : badge('info', 'Read')) . badge('grey', ($roleWords[$t['role']] ?? $t['role']))
                . ($held ? badge('grey', 'not with a read-and-write token') . badge('green', 'with a read token your role may call this')
                    : ($yours ? badge('green', 'your role may call this') : badge('grey', 'not for your role (' . $u['role'] . ')'))) . '</div><div class="card-body small">';
            echo '<p class="mb-2">' . nl2br(h($t['description'])) . '</p><p class="mb-2"><strong>Answer:</strong> ' . h($t['output']) . '</p>';
            if ($write) echo '<p class="mb-2 text-warning-emphasis">' . h($writeNote) . '</p>';
            if (in_array($t['name'], $outsider, true)) echo '<p class="mb-2 text-warning-emphasis">' . h($outsiderNote) . '</p>';
            if (isset($props['expected'])) {
                $rt = $readFor[$t['group']] ?? null;
                $rl = $rt && isset($tools[$rt]) ? '<a href="#tool-' . h($rt) . '"><code>' . h($rt) . '</code></a>' : ($rt ? '<code>' . h($rt) . '</code>' : 'the matching read tool');
                echo '<p class="mb-2">A change or delete: pass the <code>updated_at</code> from ' . $rl . ' as <code>expected</code>. If the object changed since, nothing is saved.</p>';
            }
            echo '<p class="mb-2">Mirrors: ' . connector_page_link($t['page']) . '</p>';
            $rows = connector_params($t['input']);
            echo '<h4 class="h6 mt-3">Parameters</h4>';
            if ($rows) {
                echo '<div class="table-responsive"><table class="table table-sm table-bordered small mb-2 params"><thead><tr><th>Name</th><th>Type</th><th>Required</th><th>Default</th><th>Allowed</th><th>Description</th></tr></thead><tbody>';
                foreach ($rows as $r) {
                    echo '<tr data-param="' . h($r['path']) . '"><td class="text-nowrap">' . str_repeat('<span class="text-muted">·&nbsp;</span>', $r['depth'])
                        . '<code>' . h($r['depth'] ? $r['path'] : $r['name']) . '</code></td><td>' . h($r['type']) . '</td><td>' . ($r['required'] ? 'yes' : 'no') . '</td>'
                        . '<td>' . ($r['default'] !== '' ? '<code>' . h($r['default']) . '</code>' : '') . '</td><td class="text-break">' . h(implode('; ', $r['allowed'])) . '</td>'
                        . '<td>' . h($r['description']) . '</td></tr>';
                }
                echo '</tbody></table></div>';
            } else {
                echo '<p class="text-muted mb-2">None.</p>';
            }
            $call = ['name' => $t['name'], 'arguments' => $t['example_call'] === [] ? new stdClass() : $t['example_call']];
            echo '<div class="row g-2"><div class="col-lg-6"><h4 class="h6">Example call</h4><pre class="bg-body-tertiary p-2 border rounded mb-0 example-call"><code>'
                . h(json_enc($call, true)) . '</code></pre></div><div class="col-lg-6"><h4 class="h6">Example answer</h4><details><summary>Show</summary>'
                . '<pre class="bg-body-tertiary p-2 border rounded mb-0 example-answer"><code>' . h(json_enc($t['example_answer'], true)) . '</code></pre></details></div></div>';
            if ($t['errors']) {
                echo '<h4 class="h6 mt-3">Errors</h4><table class="table table-sm small mb-0 errors"><tbody>';
                foreach ($t['errors'] as $code => $sentence) echo '<tr><td class="text-nowrap"><code>' . h($code) . '</code></td><td>' . h($sentence) . '</td></tr>';
                echo '</tbody></table>';
            }
            echo '</div></article>';
        }
        echo '</section>';
    }
    echo '<p class="text-muted" data-tool-none hidden>No tool matches.</p>';
}

// ======================================================================== Setup
if ($tab === 'setup') {
    echo '<div class="row g-4"><div class="col-xl-9">';
    echo '<div class="card mb-4"><div class="card-header"><h2 class="h6">This box\'s MCP URL</h2><div class="small text-muted">For the address you use now: ' . h($kindWords) . '</div></div>'
        . '<div class="card-body"><div class="input-group"><input class="form-control font-monospace" readonly value="' . h($mcpUrl) . '" id="mcpurl">'
        . '<button class="btn btn-outline-secondary" type="button" data-copy="#mcpurl">Copy</button></div>'
        . '<div class="form-text">The steps below have it filled in. A token lives ' . McpTokens::LIFETIME_HOURS . ' hours, so the setup is done once and a new token is handed over every day.</div></div></div>';
    echo '<div class="help">';
    foreach ($help as $title => $md) {
        if ($title === '' || $title === 'Tokens') continue;
        echo Markdown::render($md);
        if ($title !== 'By IP address or through the SSH tunnel') continue;
        echo '<div class="card mb-4" id="ip-certificate"><div class="card-header"><h3 class="h6">IP certificate</h3><div class="small text-muted">Self-signed, for access by IP address and through the SSH tunnel.'
            . ($kind === 'admin' ? ' You use the admin host name now, which needs none of this.' : '') . '</div></div><div class="card-body small">';
        if ($ipInfo) {
            echo '<p><a class="btn btn-sm btn-outline-primary" href="/connector?download=ip-cert" download>Download pspm-ip.crt</a></p>'
                . '<p class="mb-1">SHA-256 fingerprint: <code class="text-break" id="ip-fingerprint">' . h($ipInfo['fingerprint']) . '</code></p>'
                . '<p class="mb-1">Names: ' . h(implode(', ', $ipInfo['sans'] ?: [$ipInfo['subject']])) . ' · valid until ' . h(fmt_time($ipInfo['not_after'], 'Y-m-d')) . '</p>'
                . '<p class="mb-1">Compare the fingerprint with the downloaded file: <code>openssl x509 -in pspm-ip.crt -noout -fingerprint -sha256</code></p>'
                . '<p class="mb-0">Claude Code: <code>NODE_EXTRA_CA_CERTS=/path/to/pspm-ip.crt</code> in the environment it starts in. VS Code: the operating system\'s certificate store.</p>';
        } else {
            echo '<p class="mb-0 text-muted">There is no IP certificate yet: <code>install.sh</code> creates it.</p>';
        }
        echo '</div></div>';
    }
    echo '</div></div></div>';
}

// ======================================================================== Calls
if ($tab === 'calls') {
    if ($admin) {
        echo '<ul class="nav nav-pills small mb-3"><li class="nav-item"><a class="nav-link py-1' . (!$all ? ' active' : '') . '" href="/connector?tab=calls">Your calls</a></li>'
            . '<li class="nav-item"><a class="nav-link py-1' . ($all ? ' active' : '') . '" href="/connector?tab=calls&amp;view=all">Everyone\'s calls</a></li></ul>';
    }
    $before = Validate::int(get('before'), 1, PHP_INT_MAX);
    echo '<p class="small text-muted">' . ($all ? 'Every call to /mcp, refused ones too.' : 'The calls made with your tokens.') . ' Kept for ' . McpTokens::PURGE_DAYS . ' days.</p>';
    echo mcp_calls_table(mcp_calls($all ? null : $me, $before), $all, '/connector?tab=calls' . ($all ? '&view=all' : '') . '&before=');
}
page_end();
