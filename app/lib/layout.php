<?php
declare(strict_types=1);

/** HTML frame and form helpers. Strict CSP: no inline scripts or styles anywhere. */

const NAV = [
    ['/', 'Dashboard', 'viewer'],
    ['/sites', 'Sites', 'viewer'],
    ['/backends', 'Backends', 'viewer'],
    ['/access', 'Access', 'viewer'],
    ['/certificates', 'Certificates', 'viewer'],
    ['/signin', 'Sign-in', 'admin'],
    ['/security', 'Security', 'viewer'],
    ['/changes', 'Changes', 'viewer'],
    ['/settings', 'Settings', 'admin'],
    ['/users', 'Users', 'admin'],
    ['/backup', 'Backup', 'admin'],
    ['/activity', 'Activity', 'viewer'],
    ['/help', 'Help', 'viewer'],
];

function page_start(string $title, string $active = ''): void
{
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: no-store');
    $flash = flash_render();   // before any output: it clears its cookie (a long navbar, e.g. with the MCP badge, fills PHP's output buffer)
    $u = Auth::user();
    $full = Auth::full();
    echo '<!doctype html><html lang="en" data-bs-theme="light"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
    echo '<title>' . h($title) . ' · PSPM</title>';
    $v = '?v=' . rawurlencode(Status::codeCommit());   // a new release loads new files (assets are cached for an hour)
    echo '<script src="/assets/theme.js' . $v . '"></script>';   // sets the colour mode before the page paints
    echo '<meta name="color-scheme" content="light dark">';
    echo '<link rel="stylesheet" href="/assets/vendor/bootstrap.min.css"><link rel="stylesheet" href="/assets/pspm.css' . $v . '">';
    echo '<link rel="icon" href="/assets/pspm.svg" type="image/svg+xml"></head><body>';
    echo '<nav class="navbar navbar-expand-lg navbar-dark bg-dark mb-3"><div class="container-fluid">';
    echo '<a class="navbar-brand d-flex align-items-center" href="/"><img src="/assets/pspm.svg" alt="" width="26" height="26" class="me-2">PSPM</a>';
    if ($u && $full) {
        echo '<button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#nav"><span class="navbar-toggler-icon"></span></button>';
        echo '<div class="collapse navbar-collapse" id="nav"><ul class="navbar-nav me-auto">';
        foreach (NAV as [$href, $label, $role]) {
            if (!Auth::can($role)) continue;
            $badge = '';
            if ($href === '/changes' && ($n = changes_badge())) $badge = ' <span class="badge text-bg-warning">' . h($n) . '</span>';
            $cls = $active === $href ? ' active' : '';
            echo '<li class="nav-item"><a class="nav-link' . $cls . '" href="' . h($href) . '">' . h($label) . $badge . '</a></li>';
        }
        echo '</ul><ul class="navbar-nav align-items-lg-center">' . mcp_writing_badge() . theme_switch() . '<li class="nav-item dropdown"><a class="nav-link dropdown-toggle" href="#" data-bs-toggle="dropdown">'
            . h($u['username']) . ' <span class="badge text-bg-secondary">' . h($u['role']) . '</span></a>'
            . '<ul class="dropdown-menu dropdown-menu-end"><li><a class="dropdown-item" href="/account">Account</a></li>'
            . '<li><a class="dropdown-item" href="/connector">MCP connector</a></li>'
            . '<li><a class="dropdown-item" href="/about">About</a></li><li><hr class="dropdown-divider"></li>'
            . '<li><form method="post" action="/logout" class="px-3">' . csrf_field() . '<button class="btn btn-link p-0">Sign out</button></form></li></ul></li></ul></div>';
    } else {
        echo '<ul class="navbar-nav ms-auto flex-row align-items-center">' . theme_switch();
        if ($u) echo '<li class="nav-item ms-2"><form method="post" action="/logout">' . csrf_field() . '<button class="btn btn-sm btn-outline-light">Sign out</button></form></li>';
        echo '</ul>';
    }
    echo '</div></nav><main class="container-fluid pb-5">' . $flash;
}

/** Light / dark / auto switch for the navigation bar (theme.js applies it, pspm.js wires the buttons). */
function theme_switch(): string
{
    $items = '';
    foreach (['auto' => 'Auto (like the system)', 'light' => 'Light', 'dark' => 'Dark'] as $k => $label) {
        $items .= '<li><button class="dropdown-item" type="button" data-theme-set="' . $k . '">' . h($label) . '</button></li>';
    }
    return '<li class="nav-item dropdown me-lg-2"><button class="nav-link dropdown-toggle" type="button" data-bs-toggle="dropdown" aria-expanded="false"'
        . ' title="Colour mode" aria-label="Colour mode"><span aria-hidden="true">◐</span><span class="d-lg-none ms-1">Colour mode</span></button>'
        . '<ul class="dropdown-menu dropdown-menu-end">' . $items . '</ul></li>';
}

/** Extra script files for this page (loaded before pspm.js). */
function page_js(string $src): void
{
    $GLOBALS['pspm_js'][] = $src;
}

function page_end(): void
{
    echo '</main><script src="/assets/vendor/bootstrap.bundle.min.js"></script>';
    foreach ($GLOBALS['pspm_js'] ?? [] as $src) echo '<script src="' . h($src) . '"></script>';
    echo '<script src="/assets/pspm.js?v=' . rawurlencode(Status::codeCommit()) . '"></script></body></html>';
    exit;
}

function page_error(int $code, string $message): never
{
    http_response_code($code);
    page_start("Error $code");
    echo '<div class="alert alert-danger">' . h($message) . '</div><p><a href="/">Back to the dashboard</a></p>';
    page_end();
}

/** Changes not applied yet: newest revision not live, or working copy changed. */
function changes_badge(): string
{
    static $v = null;
    if ($v !== null) return $v;
    try {
        $live = Live::revision();
        $latest = Revisions::latest();
        $n = 0;
        if ($latest && (int)($live['id'] ?? 0) !== (int)$latest['id']) $n++;
        if (Revisions::workingChanged()) $n++;
        return $v = $n ? (string)$n : '';
    } catch (Throwable) { return $v = ''; }
}

// ---- MCP connector: the navbar badge, times left, the calls table (docs/mcp-connector.md §4, §5, §10)

/**
 * "MCP writing · 7 h 12 min" with Revoke, while MCP is switched on and a read-and-write token can write.
 * Admins see everyone's write tokens (they may revoke any token); everyone else sees only their own.
 * The time is the one left on the token that ends last. pspm.js counts it down.
 */
function mcp_writing_badge(): string
{
    try {
        if (!Mcp::enabled()) return '';
        $me = (int)(Auth::user()['id'] ?? 0);
        $tokens = Dashboard::writeTokens();
        if (!Auth::can('admin')) $tokens = array_values(array_filter($tokens, fn($t) => (int)$t['user_id'] === $me));
    } catch (Throwable) { return ''; }
    if (!$tokens) return '';
    $left = max(array_map(fn($t) => (int)$t['expires_in_secs'], $tokens));
    $back = local_path((string)($_SERVER['REQUEST_URI'] ?? '/'));
    $items = '';
    foreach ($tokens as $t) {
        $items .= '<li class="px-3 py-1 small text-nowrap d-flex align-items-center justify-content-between gap-2"><span><strong>' . h($t['username']) . '</strong> · '
            . h($t['label']) . ' · until ' . h(mcp_until($t['expires_at'])) . ' · ' . (int)$t['write_count'] . ' of ' . McpTokens::WRITE_CAP . ' writes</span>'
            . post_button('/connector', 'Revoke', ['action' => 'revoke', 'id' => $t['id'], 'back' => $back], 'btn-outline-danger btn-sm',
                "Revoke the token {$t['label']} of {$t['username']}? Its client stops working at once.") . '</li>';
    }
    return '<li class="nav-item dropdown me-lg-2" id="mcp-writing"><button class="nav-link dropdown-toggle" type="button" data-bs-toggle="dropdown" aria-expanded="false">'
        . '<span class="badge text-bg-warning">MCP writing · <span data-left="' . $left . '">' . h(mcp_left($left)) . '</span></span></button>'
        . '<ul class="dropdown-menu dropdown-menu-end"><li><h6 class="dropdown-header">Read-and-write tokens that can write now</h6></li>' . $items
        . '<li><hr class="dropdown-divider"></li><li><a class="dropdown-item" href="/connector">MCP connector → Tokens</a></li></ul></li>';
}

/** Time left in words: "7 h 12 min", "12 min", "40 s". pspm.js writes the same while it counts down. */
function mcp_left(int $secs): string
{
    if ($secs <= 0) return 'expired';
    $hrs = intdiv($secs, 3600);
    $min = intdiv($secs % 3600, 60);
    if ($hrs > 0) return "$hrs h $min min";
    return $min > 0 ? "$min min" : "$secs s";
}

/** 17:42 today, otherwise with the date. */
function mcp_until(?string $ts): string
{
    if (!$ts) return '—';
    return fmt_time($ts, fmt_time($ts, 'Y-m-d') === date('Y-m-d') ? 'H:i' : 'Y-m-d H:i');
}

/** A path on this UI to send the browser back to; anything else becomes /. */
function local_path(string $p): string
{
    return preg_match('~^/[A-Za-z0-9/_?=&.%-]*$~', $p) && !str_starts_with($p, '//') ? $p : '/';
}

/** MCP calls, newest first: one user's, or everyone's with $userId null; $before pages by id. */
function mcp_calls(?int $userId, ?int $before = null, int $limit = 100): array
{
    return DB::all('SELECT c.id, c.at, c.user_id, u.username, t.label, c.method, c.tool, c.write, c.result, c.error, c.duration_ms, c.client,
            host(c.ip) AS ip, c.redactor_hit
        FROM mcp_calls c LEFT JOIN users u ON u.id = c.user_id LEFT JOIN mcp_tokens t ON t.id = c.token_id
        WHERE (?::bigint IS NULL OR c.user_id = ?::bigint) AND (?::bigint IS NULL OR c.id < ?::bigint)
        ORDER BY c.id DESC LIMIT ' . max(1, min(500, $limit)), [$userId, $userId, $before, $before]);
}

/** The calls as a table (MCP connector → Calls, Activity). $older: the link to the next page, or ''. */
function mcp_calls_table(array $rows, bool $everyone, string $older = ''): string
{
    $lv = ['ok' => 'green', 'error' => 'amber', 'denied' => 'red', 'asked' => 'info', 'declined' => 'grey'];
    $o = '<div class="table-responsive"><table class="table table-sm small align-middle"><thead><tr><th>When</th>' . ($everyone ? '<th>User</th>' : '')
        . '<th>Token</th><th>Tool</th><th>Result</th><th>Duration</th><th>Client</th><th>Address</th></tr></thead><tbody>';
    foreach ($rows as $r) {
        $o .= '<tr><td class="text-nowrap">' . h(fmt_time($r['at'], 'Y-m-d H:i:s')) . '</td>'
            . ($everyone ? '<td>' . ($r['username'] === null ? '<span class="text-muted">—</span>' : h($r['username'])) . '</td>' : '')
            . '<td>' . h($r['label'] ?? '—') . '</td>'
            . '<td>' . ($r['tool'] !== null ? '<code>' . h($r['tool']) . '</code>' : '<span class="text-muted">' . h($r['method']) . '</span>')
            . ($r['write'] ? ' ' . badge('amber', 'write') : '') . '</td>'
            . '<td>' . badge($lv[$r['result']] ?? 'grey', $r['result']) . ($r['redactor_hit'] ? ' ' . badge('red', 'redactor hit', 'A secret-shaped value was removed from the answer: a bug, please report it') : '')
            . ($r['error'] !== null && $r['error'] !== '' ? '<div class="text-muted text-break">' . h(mb_substr($r['error'], 0, 200)) . '</div>' : '') . '</td>'
            . '<td class="text-nowrap">' . ($r['duration_ms'] === null ? '—' : h($r['duration_ms']) . ' ms') . '</td>'
            . '<td>' . h($r['client'] ?? '—') . '</td><td>' . h($r['ip'] ?? '—') . '</td></tr>';
    }
    if (!$rows) $o .= '<tr><td colspan="' . ($everyone ? 8 : 7) . '" class="text-muted">No calls in the last ' . McpTokens::PURGE_DAYS . ' days.</td></tr>';
    $o .= '</tbody></table></div>';
    return $o . ($older !== '' && count($rows) >= 100 ? '<a class="btn btn-sm btn-outline-secondary" href="' . h($older . end($rows)['id']) . '">Older</a>' : '');
}

// ---- one-line result after an action (the only thing ever shown on top of a page)

function flash(string $msg, string $type = 'success'): void
{
    setcookie('__Host-pspm-flash', base64_encode(json_enc([$type, $msg])), ['path' => '/', 'secure' => true,
        'httponly' => true, 'samesite' => 'Strict']);
}

/** The flash as HTML, its cookie cleared. Called before the page sends any output, because it sets a header. */
function flash_render(): string
{
    $c = $_COOKIE['__Host-pspm-flash'] ?? '';
    if ($c === '') return '';
    setcookie('__Host-pspm-flash', '', ['expires' => 1, 'path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Strict']);
    try { [$type, $msg] = json_dec((string)base64_decode($c)); } catch (Throwable) { return ''; }
    $type = in_array($type, ['success', 'danger', 'warning', 'info'], true) ? $type : 'info';
    return '<div class="alert alert-' . $type . ' alert-dismissible py-2" role="status">' . h($msg)
        . '<button type="button" class="btn-close py-2" data-bs-dismiss="alert"></button></div>';
}

// ---- forms

function csrf_field(): string
{
    return '<input type="hidden" name="_csrf" value="' . h(Auth::csrf()) . '">';
}

function nonce_field(string $purpose): string
{
    $n = Crypto::token(18);
    DB::q("INSERT INTO nonces (nonce, user_id, purpose, expires_at) VALUES (?, ?, ?, now() + interval '30 minutes')",
        [$n, Auth::user()['id'], $purpose]);
    return '<input type="hidden" name="_nonce" value="' . h($n) . '">';
}

function nonce_consume(string $purpose): bool
{
    $n = (string)($_POST['_nonce'] ?? '');
    DB::q('DELETE FROM nonces WHERE expires_at < now()');
    return DB::q('DELETE FROM nonces WHERE nonce = ? AND user_id = ? AND purpose = ?', [$n, Auth::user()['id'], $purpose])->rowCount() === 1;
}

function field_err(array $errors, string $key): string
{
    return isset($errors[$key]) ? '<div class="invalid-feedback d-block">' . h($errors[$key]) . '</div>' : '';
}

function f_text(string $name, string $label, mixed $value, array $errors = [], string $help = '', string $type = 'text', string $key = '', array $attr = []): string
{
    $key = $key ?: $name;
    $id = 'f_' . preg_replace('/\W+/', '_', $name);
    $inv = isset($errors[$key]) ? ' is-invalid' : '';
    $extra = '';
    foreach ($attr as $k => $v) $extra .= ' ' . h($k) . '="' . h($v) . '"';
    return '<div class="mb-3"><label class="form-label" for="' . $id . '">' . h($label) . '</label>'
        . '<input class="form-control' . $inv . '" type="' . h($type) . '" id="' . $id . '" name="' . h($name) . '" value="' . h($value) . '"' . $extra . '>'
        . ($help ? '<div class="form-text">' . h($help) . '</div>' : '') . field_err($errors, $key) . '</div>';
}

function f_area(string $name, string $label, string $value, array $errors = [], string $help = '', int $rows = 4, string $key = ''): string
{
    $key = $key ?: $name;
    $id = 'f_' . preg_replace('/\W+/', '_', $name);
    $inv = isset($errors[$key]) ? ' is-invalid' : '';
    return '<div class="mb-3"><label class="form-label" for="' . $id . '">' . h($label) . '</label>'
        . '<textarea class="form-control font-monospace' . $inv . '" id="' . $id . '" name="' . h($name) . '" rows="' . $rows . '">' . h($value) . '</textarea>'
        . ($help ? '<div class="form-text">' . h($help) . '</div>' : '') . field_err($errors, $key) . '</div>';
}

function f_select(string $name, string $label, mixed $value, array $options, array $errors = [], string $help = '', string $key = ''): string
{
    $key = $key ?: $name;
    $id = 'f_' . preg_replace('/\W+/', '_', $name);
    $o = '<div class="mb-3"><label class="form-label" for="' . $id . '">' . h($label) . '</label><select class="form-select'
        . (isset($errors[$key]) ? ' is-invalid' : '') . '" id="' . $id . '" name="' . h($name) . '">';
    foreach ($options as $v => $l) $o .= '<option value="' . h($v) . '"' . ((string)$v === (string)$value ? ' selected' : '') . '>' . h($l) . '</option>';
    return $o . '</select>' . ($help ? '<div class="form-text">' . h($help) . '</div>' : '') . field_err($errors, $key) . '</div>';
}

function f_check(string $name, string $label, bool $checked, string $help = '', string $value = '1'): string
{
    $id = 'f_' . preg_replace('/\W+/', '_', $name . '_' . $value);
    return '<div class="form-check mb-2"><input class="form-check-input" type="checkbox" id="' . $id . '" name="' . h($name) . '" value="' . h($value) . '"'
        . ($checked ? ' checked' : '') . '><label class="form-check-label" for="' . $id . '">' . h($label) . '</label>'
        . ($help ? '<div class="form-text mt-0">' . h($help) . '</div>' : '') . '</div>';
}

function badge(string $level, string $text, string $title = ''): string
{
    $cls = ['green' => 'success', 'amber' => 'warning', 'red' => 'danger', 'grey' => 'secondary', 'info' => 'info'][$level] ?? 'secondary';
    return '<span class="badge text-bg-' . $cls . '"' . ($title ? ' title="' . h($title) . '" data-bs-toggle="tooltip"' : '') . '>' . h($text) . '</span>';
}

function errors_box(array $errors): string
{
    if (!$errors) return '';
    $o = '<div class="alert alert-danger py-2"><ul class="mb-0">';
    foreach ($errors as $k => $e) $o .= '<li>' . h(is_int($k) ? $e : "$k: $e") . '</li>';
    return $o . '</ul></div>';
}

/** Post-only action button with CSRF and optional confirmation (data-confirm, handled by pspm.js). */
function post_button(string $action, string $label, array $fields = [], string $cls = 'btn-outline-secondary btn-sm', string $confirm = ''): string
{
    $o = '<form method="post" action="' . h($action) . '" class="d-inline"' . ($confirm ? ' data-confirm="' . h($confirm) . '"' : '') . '>' . csrf_field();
    foreach ($fields as $k => $v) $o .= '<input type="hidden" name="' . h($k) . '" value="' . h($v) . '">';
    return $o . '<button class="btn ' . h($cls) . '">' . h($label) . '</button></form>';
}

function is_post(): bool { return ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'; }
function post(string $k, mixed $d = ''): mixed { return $_POST[$k] ?? $d; }
function get(string $k, mixed $d = ''): mixed { return $_GET[$k] ?? $d; }
