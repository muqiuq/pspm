<?php
declare(strict_types=1);

/**
 * The dashboard tiles as data (plan §8.4; docs/mcp-connector.md §7.1 "Status"). Each tile:
 * tile, level (green, amber, red, grey), facts (the values its level comes from), lines
 * (its sentences as plain text), link (the UI page), next_tool (the MCP tool with the
 * detail). pages/dashboard.php renders the tiles; MCP's get_status returns them.
 * A tile is one method returning the tile, or null when it is not shown: add it to TILES.
 */
final class Dashboard
{
    private const TILES = ['proxy', 'changes', 'sites', 'certificates', 'access', 'blocks', 'blocklists', 'securityScan', 'behaviour', 'signin',
        'system', 'packages', 'mcp', 'activity'];
    private const RANK = ['grey' => 0, 'green' => 1, 'amber' => 2, 'red' => 3];

    public static function tiles(string $role): array
    {
        return array_map(fn($t) => array_diff_key($t, ['why' => 1]), self::build($role));
    }

    /** The tiles with the worst level, one line per red or amber tile, code version and commit, updates available. */
    public static function status(string $role): array
    {
        $tiles = self::build($role);
        $worst = 'grey';
        $problems = [];
        foreach ($tiles as $t) {
            if (self::RANK[$t['level']] > self::RANK[$worst]) $worst = $t['level'];
            if (in_array($t['level'], ['amber', 'red'], true)) $problems[] = $t['tile'] . ': ' . implode(' ', $t['why'] ?: $t['lines']);
        }
        $proxy = array_column($tiles, 'facts', 'tile')['Proxy'] ?? [];
        return ['worst' => $worst, 'problems' => $problems, 'version' => pspm_version(), 'commit' => Status::codeCommit(),
            'updates_behind' => (int)(Status::read('updates')['behind'] ?? 0), 'live_revision' => $proxy['live_revision'] ?? null,
            'at' => gmdate('Y-m-d\TH:i:s\Z'), 'tiles' => array_map(fn($t) => array_diff_key($t, ['why' => 1]), $tiles)];
    }

    /** Every tile shown, with 'why': the lines behind an amber or red level (status() lists them as problems). */
    private static function build(string $role): array
    {
        // read once, used by several tiles
        $c = ['live' => Live::revision(), 'summary' => Live::summary(), 'fw' => Status::read('firewall')];
        $out = [];
        foreach (self::TILES as $m) if ($t = self::$m($role, $c)) $out[] = $t;
        return $out;
    }

    private static function tile(string $tile, string $level, array $facts, array $lines, string $link = '', ?string $next = null, array $why = []): array
    {
        return ['tile' => $tile, 'level' => $level, 'facts' => $facts, 'lines' => $lines, 'link' => $link, 'next_tool' => $next, 'why' => $why];
    }

    private static function proxy(string $role, array $c): array
    {
        $master = Live::nginxMaster();
        $rel = Live::currentRelease();
        $last = DB::one('SELECT * FROM applies ORDER BY finished_at DESC LIMIT 1');
        $drift = $rel ? Live::drift() : [];
        $red = array_values(array_filter($drift, fn($d) => $d['level'] === 'red'));
        $amber = array_values(array_filter($drift, fn($d) => $d['level'] === 'amber'));
        $badRun = $last && !in_array($last['result'], ['applied', 'warnings', 'dry_run'], true);
        $level = !$master || $red ? 'red' : ($amber || $badRun ? 'amber' : 'green');
        if (!$rel) $level = 'grey';
        $f = ['nginx' => $master ? 'running' : 'not running', 'pspm_config' => $master ? Live::runsPspmConfig($master) : null, 'release' => $rel,
            'live_revision' => isset($c['live']['id']) ? (int)$c['live']['id'] : null, 'last_apply' => $last['result'] ?? null,
            'last_apply_at' => self::iso($last['finished_at'] ?? null), 'last_apply_by' => $last ? (string)$last['ssh_user'] : null,
            'drift' => array_column(array_merge($red, $amber), 'message'),
            'admin_host' => (string)($c['summary']['admin']['host'] ?? ''), 'admin_in_effect' => (bool)($c['summary']['admin']['in_effect'] ?? false)];
        $lines = ['nginx: ' . $f['nginx'] . ($master && !$f['pspm_config'] ? " (not PSPM's configuration)" : ''),
            'Applied: ' . ($f['live_revision'] !== null ? "revision {$f['live_revision']}" . ($last ? ', ' . ago($last['finished_at']) . ' by ' . ($f['last_apply_by'] ?: '?') : '') : 'nothing yet')];
        if ($last) $lines[] = 'Last run: ' . str_replace('_', ' ', $last['result']);
        array_push($lines, ...$f['drift']);
        $lines[] = 'UI reached ' . ($f['admin_in_effect'] ? "at {$f['admin_host']}" : 'by IP from private addresses') . ', and through the SSH tunnel';
        $why = array_merge(!$master || !$f['pspm_config'] ? [$lines[0]] : [], $f['drift'], $badRun ? ['Last run: ' . str_replace('_', ' ', $last['result'])] : []);
        return self::tile('Proxy', $level, $f, $lines, '/changes', null, $why);
    }

    private static function changes(string $role, array $c): array
    {
        $st = Changes::state();
        $f = ['live_revision' => $st['live_revision'], 'ready_revision' => $st['ready'] ? $st['newest_revision'] : null, 'edits' => $st['edits'],
            'database_behind' => $st['database_behind'], 'apply_command' => Changes::APPLY];
        return self::tile('Changes', $st['ready'] || $st['edits'] || $st['database_behind'] ? 'amber' : 'green', $f, $st['lines'], '/changes', 'list_open_changes');
    }

    private static function sites(string $role, array $c): array
    {
        $sites = Model::sites();
        $enabled = array_filter($sites, fn($s) => $s['enabled']);
        $pending = array_values(array_column(array_filter($c['summary']['sites'] ?? [], fn($s) => $s['pending']), 'host'));
        $byPolicy = [];
        foreach ($enabled as $s) { $k = implode(', ', $s['access']['conditions']); $byPolicy[$k] = ($byPolicy[$k] ?? 0) + 1; }
        $lines = [count($enabled) . ' enabled, ' . (count($sites) - count($enabled)) . ' disabled'];
        foreach ($byPolicy as $k => $n) $lines[] = "$n × $k";
        $why = $pending ? ['Waiting for a certificate: ' . implode(', ', $pending)] : [];
        return self::tile('Sites', $pending ? 'amber' : (count($sites) ? 'green' : 'grey'),
            ['enabled' => count($enabled), 'disabled' => count($sites) - count($enabled), 'by_policy' => $byPolicy, 'waiting_for_certificate' => $pending],
            array_merge($lines, $why), '/sites', null, $why);
    }

    private static function certificates(string $role, array $c): array
    {
        // server certificates (Let's Encrypt, IP certificate, trusted CAs): the worst state counts
        $server = Live::serverCertificates();
        $level = 'grey';
        $le = array_values(array_filter($server, fn($x) => $x['kind'] === "Let's Encrypt"));
        $next = $le ? ['name' => $le[0]['name'], 'days' => (int)floor((strtotime($le[0]['not_after']) - time()) / 86400)] : null;   // sorted by end date
        $lines = [$next ? count($le) . " Let's Encrypt certificates; next expiry: {$next['name']} in {$next['days']} days" : "No Let's Encrypt certificate yet."];
        $why = $problems = [];
        foreach ($server as $x) {
            if (str_starts_with($x['kind'], 'Client CA')) continue;   // CAs: the check below (every CA, not only trusted ones)
            if (self::RANK[$x['state'][0]] > self::RANK[$level]) $level = $x['state'][0];
            if (in_array($x['state'][0], ['amber', 'red'], true)) { $problems[] = ['name' => $x['name'], 'level' => $x['state'][0], 'state' => $x['state'][1]]; $why[] = "{$x['name']}: {$x['state'][1]}"; }
        }
        if ($level === 'grey' && $le) $level = 'green';
        $waiting = count(Live::pendingCertificates());
        if ($waiting) { $why[] = "$waiting waiting for a certificate"; if (self::RANK[$level] < 2) $level = 'amber'; }
        $soon = (int)DB::val("SELECT count(*) FROM client_certs WHERE revoked_at IS NULL AND not_after BETWEEN now() AND now() + interval '30 days'");
        $new7 = array_column(DB::all("SELECT subject_cn FROM client_certs WHERE issued_at > now() - interval '7 days' ORDER BY issued_at DESC"), 'subject_cn');
        $caSoon = array_column(DB::all("SELECT name FROM cas WHERE deleted_at IS NULL AND not_after < now() + interval '1 year'"), 'name');
        if ($soon) { $why[] = "$soon client certificates expire within 30 days"; if ($level !== 'red') $level = 'amber'; }
        $issued = $new7 ? ['Issued in 7 days: ' . implode(', ', array_slice($new7, 0, 5)) . (count($new7) > 5 ? ' …' : '')] : [];
        $ca = $caSoon ? ['CA expiring within a year: ' . implode(', ', $caSoon)] : [];
        if ($caSoon) $level = 'red';
        $f = ['letsencrypt' => count($le), 'next_expiry' => $next, 'problems' => $problems, 'waiting_for_certificate' => $waiting,
            'client_certs_expiring_30d' => $soon, 'issued_7d' => $new7, 'cas_expiring_1y' => $caSoon];
        return self::tile('Certificates', $level, $f, array_merge($lines, $why, $issued, $ca), '/certificates#server', 'list_certificates', array_merge($why, $ca));
    }

    private static function access(string $role, array $c): array
    {
        $f = ['cleared' => (int)DB::val('SELECT count(*) FROM cleared_ips WHERE expires_at IS NULL OR expires_at > now()'),
            'link_visits_24h' => (int)DB::val("SELECT count(*) FROM audit_log WHERE action = 'link.use' AND at > now() - interval '24 hours'"),
            'login_bans' => (int)DB::val('SELECT count(*) FROM banned_ips WHERE expires_at > now()')];
        return self::tile('Access', 'green', $f, ["{$f['cleared']} cleared addresses", "{$f['link_visits_24h']} link visits in 24 h", "{$f['login_bans']} login bans"], '/access');
    }

    private static function blocks(string $role, array $c): array
    {
        $fw = $c['fw'];
        $problem = Status::firewallProblem($fw);
        $set = fn(string $s) => ($n = $fw['sets'][$s] ?? 0) === -1 ? null : (int)$n;   // null: not loaded
        $f = ['active_in_nginx' => (int)DB::val('SELECT count(*) FROM blocks WHERE expires_at > now()'),
            'firewall' => $fw ? ['pspm-block4' => $set('pspm-block4'), 'pspm-block6' => $set('pspm-block6')] : null, 'firewall_problem' => $problem];
        $lines = ["{$f['active_in_nginx']} active in nginx", $fw ? implode(' + ', array_map(fn($n) => $n ?? 'not loaded', $f['firewall'])) . ' in the firewall' : 'Firewall state: no report from the agent yet'];
        if ($problem) $lines[] = $problem;
        return self::tile('Blocks', $problem ? 'red' : ($fw ? 'green' : 'grey'), $f, $lines, '', null, $problem ? [$problem] : []);
    }

    private static function blocklists(string $role, array $c): ?array
    {
        $lists = DB::all('SELECT name, mode, enabled, last_status FROM blocklists WHERE enabled');
        if (!$lists) return null;
        $fw = $c['fw'];
        $lv = ['green' => 0, 'amber' => 0, 'red' => 0];
        foreach ($lists as $l) { $st = json_dec($l['last_status']) ?? []; $lv[$st['level'] ?? 'amber'] = ($lv[$st['level'] ?? 'amber'] ?? 0) + 1; }
        $drop = 0;
        foreach (($fw['counters'] ?? []) as $x) if (str_contains($x['rule'], 'pspm-feed')) $drop += $x['packets'];
        $f = ['ok' => $lv['green'], 'warning' => $lv['amber'], 'failed' => $lv['red'],
            'entries_loaded' => $fw ? (int)(($fw['sets']['pspm-feed4'] ?? 0) + ($fw['sets']['pspm-feed6'] ?? 0)) : null, 'packets_dropped' => $fw ? $drop : null];
        $lines = ["{$lv['green']} OK, {$lv['amber']} warning, {$lv['red']} failed"];
        if ($fw) $lines[] = "{$f['entries_loaded']} entries loaded; $drop packets dropped since the rules were set";
        return self::tile('Blocklists', $lv['red'] ? 'red' : ($lv['amber'] ? 'amber' : 'green'), $f, $lines, '/security?tab=blocklists', null, [$lines[0]]);
    }

    private static function securityScan(string $role, array $c): array
    {
        $ai = AI::settings();
        $scan = Settings::get('scan', []);
        // two parts: reading the log (every minute) and the analysis (every 4 minutes, may run long with slow models)
        $run = DB::one("SELECT started_at FROM scan_runs WHERE kind IN ('ingest', 'scan') ORDER BY id DESC LIMIT 1");
        $analysis = DB::one("SELECT started_at, finished_at FROM scan_runs WHERE kind IN ('analyse', 'scan') ORDER BY id DESC LIMIT 1");
        $runAge = $run ? time() - strtotime($run['started_at']) : null;
        $analysisAge = $analysis ? time() - strtotime($analysis['started_at']) : null;
        if ($analysisAge !== null && $analysisAge > 1800) $runAge = max((int)$runAge, 601);   // an analysis stuck for 30 minutes counts as a problem
        // breakers per source (docs/security-hardening.md §3.1): the decisions turn the tile red, the others amber
        $paused = [];
        foreach (Blocks::BREAKER_GROUPS as $g => $label) if ($p = Blocks::paused($g)) $paused[$g] = $p;
        $breaker = isset($paused['decisions']);
        $f = ['mode' => $ai['mode'], 'ai_model' => AI::configured() ? $ai['model'] : null, 'log_read_at' => self::iso($run['started_at'] ?? null),
            'analysis_at' => self::iso($analysis['started_at'] ?? null), 'analysis_running' => $analysis && $analysis['finished_at'] === null,
            'blocks_24h' => (int)DB::val("SELECT count(*) FROM block_history WHERE created_by = 'system' AND created_at > now() - interval '24 hours'"),
            'breaker_tripped' => $breaker, 'breakers' => array_map(fn($p) => ['at' => $p['at'] ?? null, 'until' => $p['until'] ?? null, 'trips' => (int)($p['trips'] ?? 1)], $paused)];
        $lines = ["Mode: {$f['mode']} · AI: " . ($f['ai_model'] ?? 'off'),
            'Log read: ' . ($run ? ago($run['started_at']) : 'never') . ' · analysis: '
            . ($analysis ? ($f['analysis_running'] ? 'running since ' . ago($analysis['started_at']) : ago($analysis['started_at'])) : 'never'),
            "Blocks in 24 h: {$f['blocks_24h']}"];
        $pauseLines = [];
        foreach ($paused as $g => $p) {
            $pauseLines[] = 'Circuit breaker: ' . Blocks::BREAKER_GROUPS[$g] . ' paused until ' . (empty($p['until']) ? 'an admin resets it' : fmt_time($p['until'], 'H:i'));
        }
        // AI blocks on one model: warned, never switched off (docs/security-hardening.md §7.1)
        $oneModel = $ai['mode'] === 'enforce' && AI::configured('main') && !AI::configured('verify');
        if ($oneModel) $pauseLines[] = 'AI blocks rest on one model: set a verification model (Settings → Models)';
        $f['one_model'] = $oneModel;
        array_push($lines, ...$pauseLines);
        $stale = $runAge === null || $runAge > 600;
        return self::tile('Security scan', $breaker ? 'red' : ($stale || $paused || $oneModel ? 'amber' : 'green'), $f, $lines, '/security', 'get_security',
            $pauseLines ?: ($stale ? [$lines[1]] : []));
    }

    private static function behaviour(string $role, array $c): array
    {
        $open = DB::all("SELECT actor_type, actor, pattern, risk, authorised, deadline FROM risk_findings WHERE status = 'open' ORDER BY risk DESC");
        if (!$open) return self::tile('Behaviour', 'green', ['open_findings' => 0, 'highest_risk' => null, 'next_block' => null, 'authorised' => 0],
            ['No open findings.'], '/security?tab=behaviour');
        $auth = array_filter($open, fn($x) => $x['authorised']);
        $next = array_values(array_filter($open, fn($x) => $x['deadline']));
        usort($next, fn($a, $b) => strcmp($a['deadline'], $b['deadline']));
        $f = ['open_findings' => count($open), 'highest_risk' => (int)$open[0]['risk'],
            'next_block' => $next ? ['actor' => Behaviour::describe($next[0]['actor_type'], $next[0]['actor']), 'at' => self::iso($next[0]['deadline'])] : null,
            'authorised' => count($auth)];
        $lines = ["{$f['open_findings']} open findings, highest risk {$f['highest_risk']}"];
        if ($next) $lines[] = 'Next block if nobody reacts: ' . $f['next_block']['actor'] . ' ' . ago($next[0]['deadline']);
        if ($auth) $lines[] = count($auth) . ' concern authorised actors';
        return self::tile('Behaviour', $auth ? 'red' : 'amber', $f, $lines, '/security?tab=behaviour');
    }

    private static function signin(string $role, array $c): ?array
    {
        $provs = Signin::providers();
        if (!$provs) return null;
        $down = 0; $list = []; $why = [];
        foreach ($provs as $p) {
            $r = Signin::ready((int)$p['port']);
            $list[] = ['name' => $p['name'], 'running' => (bool)$r];
            if ($r === false && Signin::users($p['id'])) { $down++; $why[] = "{$p['name']}: not running"; }
        }
        $f = ['providers' => $list, 'signed_in_users_24h' => (int)DB::val("SELECT count(*) FROM behaviour_hours WHERE actor_type = 'user' AND hour > now() - interval '24 hours'")];
        $lines = array_map(fn($p) => $p['name'] . ': ' . ($p['running'] ? 'running' : 'not running'), $list);
        $lines[] = "Active signed-in users in 24 h: {$f['signed_in_users_24h']}";
        return self::tile('Sign-in', $down ? 'red' : 'green', $f, $lines, Auth::ROLES[$role] >= Auth::ROLES['admin'] ? '/signin' : '', null, $why);
    }

    private static function system(string $role, array $c): array
    {
        $disk = Status::diskFree('/');
        $agentAge = Status::age('firewall');
        $backups = glob(PSPM_VAR . '/backups/*', GLOB_ONLYDIR) ?: [];
        rsort($backups);
        $lastBackup = $backups ? (int)filemtime($backups[0]) : null;
        $level = 'green'; $why = [];
        $f = ['db_size' => (int)DB::val('SELECT pg_database_size(current_database())'), 'last_backup_at' => $lastBackup ? gmdate('Y-m-d\TH:i:s\Z', $lastBackup) : null,
            'disk_used_pct' => $disk ? (int)$disk['pct_used'] : null, 'disk_free' => $disk ? (int)$disk['free'] : null, 'agent_heartbeat_age' => $agentAge,
            'mail' => null, 'commit' => Status::codeCommit(), 'updates_behind' => (int)(Status::read('updates')['behind'] ?? 0)];
        $lines = ['PostgreSQL up, ' . human_bytes($f['db_size']), 'Last backup: ' . ($lastBackup ? human_secs(time() - $lastBackup) . ' ago' : 'none yet')];
        if ($disk) $lines[] = "Disk: {$f['disk_used_pct']}% used, " . human_bytes($disk['free']) . ' free';
        $lines[] = 'Agent: ' . ($agentAge === null ? 'no heartbeat yet' : 'heartbeat ' . human_secs($agentAge) . ' ago');
        if ($disk && $disk['pct_used'] > 90) { $level = 'red'; $why[] = $lines[2]; }
        elseif (($disk && $disk['pct_used'] > 80) || $agentAge === null || $agentAge > 300) {
            $level = 'amber';
            $why = array_merge($disk && $disk['pct_used'] > 80 ? [$lines[2]] : [], $agentAge === null || $agentAge > 300 ? [end($lines)] : []);
        }
        if (Notify::configured()) {
            $fail = (int)DB::val("SELECT count(*) FROM notification_outbox WHERE status IN ('pending', 'failed') AND attempts > 2");
            $sent = DB::val("SELECT max(sent_at) FROM notification_outbox WHERE status IN ('sent', 'digested')");
            $f['mail'] = ['configured' => true, 'undelivered' => $fail, 'last_sent_at' => self::iso($sent)];
            $lines[] = 'E-mail: ' . ($fail ? "$fail undelivered" : 'ok') . ', last sent ' . ago($sent);
            if ($fail) { $level = 'red'; $why[] = end($lines); }
        } else {
            $f['mail'] = ['configured' => false, 'undelivered' => 0, 'last_sent_at' => null];
            $lines[] = 'E-mail: no SMTP relay set';
        }
        $lines[] = "Code: {$f['commit']}" . ($f['updates_behind'] > 0 ? ", {$f['updates_behind']} updates available" : '');
        return self::tile('System', $level, $f, $lines, '', null, $why);
    }

    /** Debian packages: the agent counts every hour; apt-get update runs at most once a day (pspm-apt.timer). */
    private static function packages(string $role, array $c): array
    {
        $apt = Status::read('apt');
        if (!$apt) return self::tile('Packages', 'grey', ['report' => false], ['No report yet: the agent counts the upgradable packages every hour.']);
        $level = 'green'; $lines = []; $why = [];
        $n = $apt['upgradable'] ?? null;
        $sec = (int)($apt['security'] ?? 0);
        $f = ['report' => true, 'upgradable' => $n, 'security' => $sec,
            'packages' => array_map(fn($p) => ['name' => $p['name'], 'from' => $p['from'], 'to' => $p['to'], 'security' => (bool)$p['security']], array_slice($apt['packages'] ?? [], 0, 40)),
            'packages_total' => count($apt['packages'] ?? []), 'security_waiting' => false, 'security_since' => $apt['security_since'] ?? null,
            'reboot_required' => !empty($apt['reboot_required']), 'reboot_packages' => array_slice($apt['reboot_packages'] ?? [], 0, 4),
            'update_error' => !empty($apt['update_error']) ? mb_substr($apt['update_error'], 0, 160) : null,
            'last_update' => $apt['last_update'] ?? null, 'checked' => $apt['checked'] ?? null];
        if ($n === null) { $level = 'amber'; $why[] = $lines[] = 'The upgradable packages could not be listed (see the agent log).'; }
        elseif ($n === 0) $lines[] = 'All packages are up to date.';
        else {
            $lines[] = "$n can be upgraded" . ($sec ? ", $sec security" : '');
            $lines[] = 'Install with sudo apt upgrade; PSPM never upgrades by itself. Security updates install automatically every day.';
        }
        // security updates should be gone within a day (unattended-upgrades)
        if ($sec && !empty($apt['security_since']) && time() - strtotime($apt['security_since']) > 2 * 86400) {
            $level = 'amber'; $f['security_waiting'] = true;
            $why[] = $lines[] = 'Security updates have been waiting since ' . ago($apt['security_since']) . ': is unattended-upgrades working? (journalctl -u apt-daily-upgrade)';
        }
        if ($f['reboot_required']) { $level = 'amber'; $why[] = $lines[] = 'Reboot required' . ($f['reboot_packages'] ? ' (' . implode(', ', $f['reboot_packages']) . ')' : ''); }
        if ($f['update_error'] !== null) { $level = 'amber'; $why[] = $lines[] = 'apt-get update failed: ' . $f['update_error']; }
        $listsAge = !empty($apt['last_update']) ? time() - strtotime($apt['last_update']) : null;
        $lines[] = 'Package lists ' . ($listsAge === null ? 'never refreshed' : 'from ' . ago($apt['last_update'])) . ', counted ' . ago($apt['checked'] ?? null);
        if ($listsAge === null || $listsAge > 3 * 86400) { $level = 'amber'; $why[] = end($lines); }
        return self::tile('Packages', $level, $f, $lines, '', null, $why);
    }

    /**
     * MCP (docs/mcp-connector.md §10): on or off, valid tokens, the read-and-write tokens (who, until when), redactor hits.
     * Red: a redactor hit within 30 days (a secret-shaped value was removed from an answer, which is a bug), also while
     * switched off. Otherwise grey while switched off, amber while a read-and-write token can write, else green.
     */
    private static function mcp(string $role, array $c): array
    {
        $on = Mcp::enabled();
        $writers = self::writeTokens();
        $hits = DB::one("SELECT count(*)::int AS n, max(at) AS last FROM mcp_calls WHERE redactor_hit AND at > now() - interval '30 days'");
        $f = ['enabled' => $on, 'valid_tokens' => (int)DB::val('SELECT count(*) FROM mcp_tokens WHERE revoked_at IS NULL AND expires_at > now()'),
            'write_tokens' => array_map(fn($t) => ['user' => $t['username'], 'label' => $t['label'], 'until' => self::iso($t['expires_at']),
                'writes' => (int)$t['write_count']], $writers),
            'calls_24h' => (int)DB::val("SELECT count(*) FROM mcp_calls WHERE at > now() - interval '24 hours'"),
            'redactor_hits_30d' => (int)$hits['n'], 'last_redactor_hit_at' => self::iso($hits['last'])];
        $lines = [$on ? 'Switched on' : 'Switched off (Settings → MCP connector)', "{$f['valid_tokens']} valid tokens · {$f['calls_24h']} calls in 24 h"];
        $writing = array_map(fn($t) => ($on ? 'Writing: ' : 'Read and write, once switched on: ') . "{$t['username']} ({$t['label']}) until " . mcp_until($t['expires_at']), $writers);
        array_push($lines, ...($writing ?: ['No read-and-write token']));
        $hit = $f['redactor_hits_30d'] ? ["Redactor hits in 30 days: {$f['redactor_hits_30d']}, the last " . ago($hits['last'])
            . '. A secret-shaped value was removed from an answer: a bug, please report it'] : [];
        $lines[] = $hit[0] ?? 'Redactor hits in 30 days: 0';
        $level = $hit ? 'red' : (!$on ? 'grey' : ($writers ? 'amber' : 'green'));
        return self::tile('MCP', $level, $f, $lines, '/connector', null, $hit ?: ($level === 'amber' ? $writing : []));
    }

    /** The read-and-write tokens that can write now: valid, and their user is an enabled admin (the MCP tile, the navbar badge). */
    public static function writeTokens(): array
    {
        $admins = array_flip(array_map('intval', array_column(DB::all("SELECT id FROM users WHERE role = 'admin' AND NOT disabled"), 'id')));
        return array_values(array_filter(McpTokens::validWriteTokens(), fn($t) => isset($admins[(int)$t['user_id']])));
    }

    private static function activity(string $role, array $c): array
    {
        $rows = array_map(fn($r) => ['at' => self::iso($r['at']), 'actor' => $r['actor'], 'action' => $r['action'], 'object' => $r['object']],
            DB::all('SELECT at, actor, action, object FROM audit_log ORDER BY at DESC LIMIT 10'));
        return self::tile('Recent activity', 'grey', ['entries' => $rows],
            array_map(fn($r) => fmt_time($r['at'], 'H:i') . " {$r['actor']} · {$r['action']}" . ($r['object'] ? " {$r['object']}" : ''), $rows), '/activity');
    }

    /** A database time as ISO 8601 in UTC. */
    private static function iso(?string $t): ?string
    {
        return $t === null ? null : (new DateTimeImmutable($t))->setTimezone(new DateTimeZone('UTC'))->format('Y-m-d\TH:i:s\Z');
    }
}
