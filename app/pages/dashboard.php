<?php
// The first page (plan §8.4): a grid of tiles, green / amber / red, each linking to its page.
// The tiles are computed in lib/dashboard.php (MCP's get_status returns the same); this page
// builds their HTML from the facts. A tile without a renderer here shows its lines.
declare(strict_types=1);

$u = Auth::require('viewer');

function tile(string $title, string $level, string $body, string $href = ''): string
{
    $border = ['green' => 'success', 'amber' => 'warning', 'red' => 'danger', 'grey' => 'secondary'][$level] ?? 'secondary';
    $t = $href ? '<a href="' . h($href) . '" class="stretched-link text-reset text-decoration-none">' . h($title) . '</a>' : h($title);
    return '<div class="col"><div class="card h-100 border-' . $border . ' border-2 tile"><div class="card-body position-relative">'
        . '<h2 class="h6 card-title d-flex justify-content-between">' . $t . badge($level, ['green' => 'OK', 'amber' => 'Check', 'red' => 'Problem', 'grey' => '—'][$level] ?? '') . '</h2>'
        . '<div class="small">' . $body . '</div></div></div></div>';
}

$divs = fn(array $lines) => implode('', array_map(fn($l) => '<div>' . h($l) . '</div>', $lines));
$render = [
    'Proxy' => function (array $f) {
        $b = '<div>nginx: ' . ($f['nginx'] === 'running' ? 'running' . ($f['pspm_config'] ? '' : ' <strong>(not PSPM\'s configuration)</strong>') : '<strong>not running</strong>') . '</div>';
        $b .= '<div>Applied: ' . ($f['live_revision'] !== null ? 'revision ' . h($f['live_revision']) . ($f['last_apply'] !== null ? ', ' . h(ago($f['last_apply_at'])) . ' by ' . h($f['last_apply_by'] ?: '?') : '') : 'nothing yet') . '</div>';
        if ($f['last_apply'] !== null) $b .= '<div>Last run: ' . h(str_replace('_', ' ', $f['last_apply'])) . '</div>';
        foreach ($f['drift'] as $d) $b .= '<div class="text-danger">' . h($d) . '</div>';
        return $b . '<div>UI reached ' . ($f['admin_in_effect'] ? 'at <code>' . h($f['admin_host']) . '</code>' : 'by IP from private addresses') . ', and through the SSH tunnel</div>';
    },
    'Changes' => function (array $f, array $t) {
        if ($f['ready_revision'] !== null) {
            return '<div>Revision ' . h($f['ready_revision']) . ' is ready. On the server run</div><div class="input-group input-group-sm mt-1"><input class="form-control font-monospace" readonly value="' . h($f['apply_command']) . '" id="applycmd">'
                . '<button class="btn btn-outline-secondary position-relative z-2" data-copy="#applycmd" type="button">Copy</button></div>'
                . ($f['edits'] ? '<div class="mt-1">More edits are not marked ready yet.</div>' : '');
        }
        if ($f['database_behind']) return '<div>' . h($t['lines'][0]) . '</div>';
        return $f['edits'] ? 'Edits are not marked <em>Ready to apply</em> yet.' : 'Everything is applied.';
    },
    'Certificates' => function (array $f) {
        $b = $f['next_expiry'] ? '<div>' . $f['letsencrypt'] . ' Let\'s Encrypt certificates; next expiry: ' . h($f['next_expiry']['name']) . ' in ' . $f['next_expiry']['days'] . ' days</div>'
            : '<div>No Let\'s Encrypt certificate yet.</div>';
        foreach ($f['problems'] as $p) $b .= '<div class="text-' . ($p['level'] === 'red' ? 'danger' : 'warning-emphasis') . '">' . h($p['name'] . ': ' . $p['state']) . '</div>';
        if ($f['waiting_for_certificate']) $b .= "<div>{$f['waiting_for_certificate']} waiting for a certificate</div>";
        if ($f['client_certs_expiring_30d']) $b .= "<div>{$f['client_certs_expiring_30d']} client certificates expire within 30 days</div>";
        if ($f['issued_7d']) $b .= '<div>Issued in 7 days: ' . h(implode(', ', array_slice($f['issued_7d'], 0, 5))) . (count($f['issued_7d']) > 5 ? ' …' : '') . '</div>';
        if ($f['cas_expiring_1y']) $b .= '<div class="text-danger">CA expiring within a year: ' . h(implode(', ', $f['cas_expiring_1y'])) . '</div>';
        return $b;
    },
    'Blocks' => function (array $f) {
        $b = "<div>{$f['active_in_nginx']} active in nginx</div>";
        $b .= $f['firewall'] ? '<div>' . implode(' + ', array_map(fn($n) => h($n ?? 'not loaded'), $f['firewall'])) . ' in the firewall</div>' : '<div>Firewall state: no report from the agent yet</div>';
        return $b . ($f['firewall_problem'] ? '<div class="text-danger small">' . h($f['firewall_problem']) . '</div>' : '');
    },
    'Security scan' => fn(array $f, array $t) => $divs(array_slice($t['lines'], 0, 3))
        . ($f['breaker_tripped'] ? '<div class="text-danger">Circuit breaker tripped: dry-run until an admin resets it</div>' : ''),
    'Behaviour' => function (array $f, array $t) use ($divs) {
        if (!$f['open_findings']) return 'No open findings.';
        $b = $divs(array_slice($t['lines'], 0, $f['next_block'] ? 2 : 1));
        return $b . ($f['authorised'] ? '<div class="text-danger">' . $f['authorised'] . ' concern authorised actors</div>' : '');
    },
    'System' => function (array $f) {
        $b = '<div>PostgreSQL up, ' . h(human_bytes($f['db_size'])) . '</div>';
        $b .= '<div>Last backup: ' . ($f['last_backup_at'] ? h(human_secs(time() - strtotime($f['last_backup_at']))) . ' ago' : 'none yet') . '</div>';
        if ($f['disk_used_pct'] !== null) $b .= '<div>Disk: ' . h($f['disk_used_pct']) . '% used, ' . h(human_bytes($f['disk_free'])) . ' free</div>';
        $b .= '<div>Agent: ' . ($f['agent_heartbeat_age'] === null ? 'no heartbeat yet' : 'heartbeat ' . h(human_secs($f['agent_heartbeat_age'])) . ' ago') . '</div>';
        $m = $f['mail'];
        $b .= $m['configured'] ? '<div>E-mail: ' . ($m['undelivered'] ? "<strong>{$m['undelivered']} undelivered</strong>" : 'ok') . ', last sent ' . h(ago($m['last_sent_at'])) . '</div>'
            : '<div>E-mail: no SMTP relay set</div>';
        return $b . '<div>Code: ' . h($f['commit']) . ($f['updates_behind'] > 0 ? ', <strong>' . h($f['updates_behind']) . ' updates available</strong>' : '') . '</div>';
    },
    'Packages' => function (array $f, array $t) {
        if (!$f['report']) return '<div>' . h($t['lines'][0]) . '</div>';
        $b = '';
        $n = $f['upgradable'];
        if ($n === null) $b .= '<div>The upgradable packages could not be listed (see the agent log).</div>';
        elseif ($n === 0) $b .= '<div>All packages are up to date.</div>';
        else {
            $b .= '<div><strong>' . h($n) . '</strong> can be upgraded' . ($f['security'] ? ', <strong>' . h($f['security']) . ' security</strong>' : '') . '</div>';
            $list = array_map(fn($p) => '<li>' . h($p['name']) . ' <span class="text-muted">' . h($p['from']) . ' → ' . h($p['to']) . '</span>'
                . ($p['security'] ? ' ' . badge('amber', 'security') : '') . '</li>', $f['packages']);
            $b .= '<details><summary>Packages</summary><ul class="list-unstyled mb-1">' . implode('', $list) . ($f['packages_total'] > 40 ? '<li>…</li>' : '') . '</ul></details>';
            $b .= '<div class="text-muted">Install with <code>sudo apt upgrade</code>; PSPM never upgrades by itself. Security updates install automatically every day.</div>';
        }
        if ($f['security_waiting']) {
            $b .= '<div class="text-warning-emphasis">Security updates have been waiting since ' . h(ago($f['security_since'])) . ': is unattended-upgrades working? (<code>journalctl -u apt-daily-upgrade</code>)</div>';
        }
        if ($f['reboot_required']) $b .= '<div class="text-warning-emphasis">Reboot required' . ($f['reboot_packages'] ? ' (' . h(implode(', ', $f['reboot_packages'])) . ')' : '') . '</div>';
        if ($f['update_error'] !== null) $b .= '<div class="text-warning-emphasis">apt-get update failed: ' . h($f['update_error']) . '</div>';
        return $b . '<div class="text-muted">' . h(end($t['lines'])) . '</div>';
    },
    'Recent activity' => function (array $f) {
        $b = '<ul class="list-unstyled mb-0">';
        foreach ($f['entries'] as $r) $b .= '<li><span class="text-muted">' . h(fmt_time($r['at'], 'H:i')) . '</span> ' . h($r['actor']) . ' · ' . h($r['action']) . ($r['object'] ? ' <span class="text-muted">' . h($r['object']) . '</span>' : '') . '</li>';
        return $b . '</ul>';
    },
];

$tiles = [];
foreach (Dashboard::tiles($u['role']) as $t) {
    $body = isset($render[$t['tile']]) ? $render[$t['tile']]($t['facts'], $t) : $divs($t['lines']);
    $tiles[] = tile($t['tile'], $t['level'], $body, $t['link']);
}

page_start('Dashboard', '/');
echo '<div class="row row-cols-1 row-cols-md-2 row-cols-xl-3 g-3">' . implode('', $tiles) . '</div>';
page_end();
