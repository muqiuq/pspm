<?php
declare(strict_types=1);

/**
 * The security scan (plan §15.1): every minute it reads the new lines of the security log
 * (blocks from traps and the unknown-host rule follow within a minute); every 4 minutes it
 * analyses: trust registry, candidates, AI verdicts, behaviour, traps.
 */
final class SecScan
{
    public const MAX_LINES = 200000;
    /** Seconds between two analysis rounds: 4 minutes, less 10 s so the one-minute timer lands on the 4th minute, not the 5th. */
    public const ANALYSE_SECS = 230;
    public const TAGS = [
        'env' => '#/\.env(\.|$)#', 'git' => '#/\.(git|svn|hg)/#', 'wordpress' => '#/(wp-login\.php|wp-admin|xmlrpc\.php|wp-content/plugins)#',
        'phpmyadmin' => '#/(phpmyadmin|pma|myadmin)#', 'cgi' => '#/cgi-bin/#', 'traversal' => '#\.\./|%2e%2e#', 'passwd' => '#/etc/(passwd|shadow)#',
        'phpunit' => '#/vendor/phpunit|eval-stdin\.php#', 'actuator' => '#/actuator(/|$)#', 'secrets' => '#/\.(aws|ssh|docker)/|/id_rsa#',
        'router' => '#/(boaform|hnap1|goform|setup\.cgi)#', 'shell' => '#(shell|cmd|exec)\.php|/bin/sh#', 'config' => '#/(config\.json|web\.config|\.htpasswd|server-status)#',
    ];

    public static function logPath(): string { return getenv('PSPM_SECLOG') ?: '/var/log/nginx/pspm-security.log'; }

    public static function state(string $key): mixed
    {
        $v = DB::val('SELECT value FROM scan_state WHERE key = ?', [$key]);
        return $v === null ? null : json_dec($v);
    }

    public static function setState(string $key, mixed $value): void
    {
        DB::q('INSERT INTO scan_state (key, value, updated_at) VALUES (?, ?::jsonb, now()) ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now()',
            [$key, json_enc($value)]);
    }

    /**
     * One scan round, in two parts with their own locks, so a slow AI model never holds up
     * reading the log:
     *   "ingest"  (pspm-secscan, every minute): read the security log, fast blocks, aggregates
     *   "analyse" (pspm-analyse, every minute, works when due: every 4 min or on "Run now"):
     *             AI verdicts, behaviour, honeypots
     *   "all"     (tests, --full): both; $forceFull forces the analysis
     */
    public static function run(bool $forceFull = false, string $part = 'all'): array
    {
        $out = [];
        if ($part !== 'analyse') $out = self::locked(424242, 'ingest', fn() => self::ingest());
        if ($part !== 'ingest') {
            $last = self::state('last_full');
            $now = self::state('run_now');
            if ($forceFull || $now || !$last || time() - strtotime($last['at']) >= self::ANALYSE_SECS) {
                $out['full'] = self::locked(424243, 'analyse', function () use ($now, $forceFull) {
                    if ($now) DB::q("DELETE FROM scan_state WHERE key = 'run_now'");
                    $r = self::analyse((bool)$now || $forceFull);
                    self::setState('last_full', ['at' => gmdate('c')]);
                    return $r;
                });
            }
        }
        return $out;
    }

    /** Run one part under its advisory lock, recorded in scan_runs. */
    private static function locked(int $lock, string $kind, callable $fn): array
    {
        if (!DB::val('SELECT pg_try_advisory_lock(?)', [$lock])) return ['skipped' => "another $kind is running"];
        $run = (int)DB::val('INSERT INTO scan_runs (kind) VALUES (?) RETURNING id', [$kind]);
        try {
            $stats = $fn();
            DB::q('UPDATE scan_runs SET finished_at = now(), stats = ?::jsonb WHERE id = ?', [json_enc($stats), $run]);
            return $stats;
        } catch (Throwable $e) {
            DB::q('UPDATE scan_runs SET finished_at = now(), stats = ?::jsonb WHERE id = ?', [json_enc(['error' => $e->getMessage()]), $run]);
            throw $e;
        } finally {
            DB::val('SELECT pg_advisory_unlock(?)', [$lock]);
        }
    }

    /** Only a completed, successful run proves progress. Keep raw errors out of status exports. */
    public static function health(): array
    {
        $health = ['problem' => null];
        foreach (['ingest' => 600, 'analyse' => 1800] as $kind => $maxAge) {
            $run = DB::one("SELECT finished_at, stats FROM scan_runs WHERE kind IN (?, 'scan') AND finished_at IS NOT NULL ORDER BY id DESC LIMIT 1", [$kind]);
            $stats = json_dec($run['stats'] ?? null) ?? [];
            $health[$kind] = $run['finished_at'] ?? null;
            $health['problem'] ??= match (true) {
                !$run => "No completed $kind run yet.",
                isset($stats['error']) => "The last $kind run failed. Check its service log.",
                time() - strtotime($run['finished_at']) > $maxAge => "No recent completed $kind run.",
                !empty($stats['sync_error']) => "The last $kind run could not publish to nginx.",
                !empty($stats['gap']) => 'Security log truncated or rotated beyond the saved cursor.',
                !empty($stats['invalid_lines']) => 'Security log contains unreadable records.',
                !empty($stats['backlog_bytes']) => "Security log backlog of {$stats['backlog_bytes']} bytes.",
                default => null,
            };
        }
        return $health;
    }

    // ---------------------------------------------------------------- reading the log

    /** Keep the cursor on the rotated file until its last complete record is processed. */
    private static function lines(int $limit, array &$stats): Generator
    {
        $file = self::logPath();
        $cur = self::state('cursor') ?? ['inode' => 0, 'offset' => 0];
        clearstatcache();
        $live = @stat($file);
        if (!$live) throw new RuntimeException('Security log missing or inaccessible');
        $files = [];
        if ($cur['inode'] && $cur['inode'] !== $live['ino']) {
            $old = @stat("$file.1");
            if ($old && $old['ino'] === $cur['inode']) $files["$file.1"] = $old;
            else $stats['gap'] = true;
        }
        $files[$file] = $live;
        foreach ($files as $path => $st) {
            $h = @fopen($path, 'rb');
            if (!$h) throw new RuntimeException('Cannot read security log');
            try {
                $actual = fstat($h);
                if (!$actual || $actual['ino'] !== $st['ino']) throw new RuntimeException('Security log rotated during open, retry required');
                $off = $cur['inode'] === $st['ino'] ? $cur['offset'] : 0;
                if ($actual['size'] < $off) { $stats['gap'] = true; $off = 0; }
                if (fseek($h, $off) !== 0) throw new RuntimeException('Cannot seek in security log');
                while ($limit > 0) {
                    $line = fgets($h);
                    if ($line === false) {
                        if (!feof($h)) throw new RuntimeException('Security log read failed');
                        break;
                    }
                    if (!str_ends_with($line, "\n")) {
                        if ($path === $file || $actual['mtime'] > time() - 60) break;
                        // An abandoned partial record at the end of a rotated
                        // file must not prevent ingestion of the live file.
                        $stats['invalid_lines']++;
                        $off = ftell($h);
                        if ($off === false) throw new RuntimeException('Cannot locate security log cursor');
                        break;
                    }
                    $limit--;
                    $d = json_decode($line, true);
                    if (is_array($d) && isset($d['ip'], $d['t'])) yield $d;
                    else $stats['invalid_lines']++;
                    $off = ftell($h);
                    if ($off === false) throw new RuntimeException('Cannot locate security log cursor');
                }
                self::setState('cursor', ['inode' => $st['ino'], 'offset' => $off]);
                $end = fstat($h);
                if (!$end || $end['size'] < $off) throw new RuntimeException('Security log changed during read');
                $stats['backlog_bytes'] = $end['size'] - $off;
                if ($stats['backlog_bytes'] || !$limit) {
                    if ($path !== $file) $stats['backlog_bytes'] += $live['size'];
                    return;
                }
            } finally { fclose($h); }
        }
    }

    /** Defence in depth for records written before the nginx log format changed. */
    private static function logPathOnly(string $uri): string
    {
        $path = strtolower(rawurldecode(explode('?', $uri, 2)[0]));
        if (preg_match('~/(?:\.pspm/)+access(?:/|$)~', $path)) return '/.pspm/access/redacted';
        return mb_strcut(mb_scrub(str_replace(["\0", '|'], ['', '%7c'], $path)), 0, 200);
    }

    public static function tags(string $path): array
    {
        $t = [];
        foreach (self::TAGS as $k => $re) if (preg_match($re, $path)) $t[] = $k;
        return $t;
    }

    /** Ingest: fast blocks, activity, trust, behaviour features, attack paths. */
    public static function ingest(int $limit = self::MAX_LINES): array
    {
        // Commit the cursor, aggregates and decisions together. Retry publication
        // independently, even if there are no new events on the next invocation.
        $stats = DB::tx(fn() => self::ingestBatch($limit));
        if (self::state('publish_pending')) {
            $result = State::publish('blocked', 'trusted', 'traps');
            if ($result['ok']) DB::q("DELETE FROM scan_state WHERE key = 'publish_pending'");
            else $stats['sync_error'] = true;
        }
        return $stats;
    }

    private static function ingestBatch(int $limit): array
    {
        $act = $beh = $paths = $trust = [];
        $fastBlocks = $trapHits = $shadowHits = $nginxHits = [];
        $lines = 0;
        $clearedLinks = [];
        $stats = ['backlog_bytes' => 0, 'invalid_lines' => 0, 'gap' => false];
        foreach (self::lines($limit, $stats) as $d) {
            $lines++;
            $ip = (string)$d['ip'];
            if (!IP::valid($ip)) continue;
            $key = IP::clientCidr($ip);
            $ts = strtotime((string)$d['t']) ?: time();
            $hour = gmdate('Y-m-d\TH:00:00\Z', $ts);
            $out = (string)($d['out'] ?? '');
            // a shadow or paused trap hit that was let through carries the gate's decision after a comma
            // ("trap-shadow:7,public"); the decision decides, the trap part feeds the traps
            $decision = ($c = strrpos($out, ',')) !== false ? substr($out, $c + 1) : $out;
            $st = (int)($d['st'] ?? 0);
            $ust = (int)($d['ust'] ?? 0);
            $path = self::logPathOnly((string)($d['nuri'] ?? $d['uri'] ?? '/'));
            $site = (string)($d['site'] ?? '');
            $host = strtolower((string)($d['host'] ?? ''));
            // a tampered or replayed browser challenge counts as denied; its page (403) and an expired one do not (docs/browser-challenge.md §4.8)
            $denied = in_array($decision, ['denied', 'banned', 'blocked', 'signin-denied', 'challenge-invalid', 'locked'], true) || (bool)preg_match('/^trap(-lock)?:/', $decision);
            $challenged = $decision === 'challenge-needed' || $decision === 'challenge-expired';
            $unknown = str_starts_with($decision, 'unknown');
            // a browser following another site's page: any page can cause such a request, so it is counted
            // apart and is never evidence against the address (docs/security-hardening.md §1.5)
            $xs = IP::shape((string)($d['sfm'] ?? ''), (string)($d['sfs'] ?? '')) === 'xs';
            $tags = self::tags($path);
            $at = (float)($d['at'] ?? $ts);
            // fast pass: blocks nginx already placed (a trap-lock is a lock, not a block)
            if (!$xs && preg_match('/^trap:(\d+)$/', $out, $m)) { $fastBlocks[$key] = ['trap', "honeypot hit: $host$path (trap {$m[1]})", $at]; $trapHits[(int)$m[1]] = ($trapHits[(int)$m[1]] ?? 0) + 1; }
            elseif (preg_match('/^trap-(?:shadow|lock|paused):(\d+)/', $out, $m)) {
                if (!$xs) {
                    $trapHits[(int)$m[1]] = ($trapHits[(int)$m[1]] ?? 0) + 1;
                    // who asked while the trap was not blocking: the ordinary-visitor veto reads it (docs/security-hardening.md §4.2)
                    if (!str_starts_with($out, 'trap-lock')) { $sk = "{$m[1]}|$key|" . gmdate('Y-m-d', $ts); $shadowHits[$sk] = ($shadowHits[$sk] ?? 0) + 1; }
                }
            }
            elseif (!$xs && $out === 'unknown-block') $fastBlocks[$key] = ['unknown-host', 'requests for host names that no site serves', $at];
            // activity per client and hour
            $a = &$act["$key|$hour"];
            $a ??= ['req' => 0, 'denied' => 0, 's404' => 0, 's5xx' => 0, 'unknown' => 0, 'exploits' => 0, 'ust401' => 0, 'bytes' => 0, 'posts' => 0, 'tags' => [], 'paths' => [], 'uas' => [], 'sites' => [], 'out' => [],
                'xs_req' => 0, 'xs_denied' => 0, 'xs_404' => 0, 'xs_unknown' => 0, 'xs_exploits' => 0, 'xs_trap' => 0];
            $a['req']++;
            if ($xs) {
                $a['xs_req']++;
                if ($denied) $a['xs_denied']++;
                if ($st === 404) $a['xs_404']++;
                if ($unknown) $a['xs_unknown']++;
                if ($tags && !$unknown) $a['xs_exploits']++;
                if (str_starts_with($out, 'trap-lock')) $a['xs_trap']++;
            } else {
                $a['bytes'] += (int)($d['bs'] ?? 0);
                if ($st >= 500) $a['s5xx']++;
                if ($ust === 401 || $ust === 403) $a['ust401']++;
                if (($d['m'] ?? '') === 'POST') $a['posts']++;
                if ($denied) $a['denied']++;
                if ($st === 404) $a['s404']++;
                if ($unknown) $a['unknown']++;
                foreach ($tags as $t) $a['tags'][$t] = ($a['tags'][$t] ?? 0) + 1;
                if ($tags && !$unknown) $a['exploits']++;   // at a site; by IP or for an unknown host name it is a probe ("unknown")
                if (count($a['paths']) < 40 || isset($a['paths'][$path])) $a['paths'][$path] = ($a['paths'][$path] ?? 0) + 1;
            }
            $ua = substr((string)($d['ua'] ?? ''), 0, 150);
            if (!$xs && (count($a['uas']) < 5 || isset($a['uas'][$ua]))) $a['uas'][$ua] = ($a['uas'][$ua] ?? 0) + 1;
            if (!$xs && $site !== '') $a['sites'][$site] = true;
            if (!$xs) $a['out'][$decision ?: '-'] = ($a['out'][$decision ?: '-'] ?? 0) + 1;
            if (!$xs && $decision !== $out) { $tp = explode(':', $out, 2)[0]; $a['out'][$tp] = ($a['out'][$tp] ?? 0) + 1; }   // e.g. trap-shadow, next to the decision
            unset($a);
            // trust registry: authorised by certificate or sign-in, on every site it happened on in this batch (plan §15.2, docs/security-hardening.md §5)
            if ($decision === 'cert' && !empty($d['fp'])) { $trust[$key]['source'] = 'cert:' . $d['fp']; $trust[$key]['scopes'][$site !== '' ? $site : '*'] = true; }
            if ($decision === 'signin' && !empty($d['user'])) { $trust[$key]['source'] = 'signin:' . $d['user']; $trust[$key]['scopes'][$site !== '' ? $site : '*'] = true; }
            if ($decision === 'cleared' && !isset($trust[$key])) $trust[$key] = ['source' => 'cleared', 'scopes' => []];
            // a blocked address that still sends: the block's nginx phase (docs/security-hardening.md §11.1); never a cross-site request
            if ($decision === 'blocked' && !$xs) { $nginxHits[$key]['n'] = ($nginxHits[$key]['n'] ?? 0) + 1; if ($tags) $nginxHits[$key]['attack'] = ($nginxHits[$key]['attack'] ?? 0) + 1; }
            // behaviour features: per address, certificate, user, link grant
            $actors = [['ip', $key]];
            if ($out === 'cert' && !empty($d['fp'])) $actors[] = ['cert', (string)$d['fp']];
            if (!empty($d['user'])) $actors[] = ['user', strtolower((string)$d['user'])];
            if ($out === 'cleared' && $site !== '') {
                $ck = "$site|$key";
                $clearedLinks[$ck] ??= (string)(DB::val('SELECT min(link_id::text) FROM cleared_ips WHERE scope = ? AND ip = ?::cidr AND (expires_at IS NULL OR expires_at > now()) HAVING count(*) = 1', [$site, $key]) ?? '');
                if ($clearedLinks[$ck] !== '') $actors[] = ['link', $clearedLinks[$ck]];
            }
            foreach ($actors as [$type, $actor]) {
                $b = &$beh["$type|$actor|$hour"];
                $b ??= ['req' => 0, 'bytes' => 0, 'denied' => 0, 's404' => 0, 'ust401' => 0, 'posts' => 0, 'paths' => [], 'p404' => [], 'sites' => [], 'dsites' => [], 'ips' => [], 'uas' => [],
                    'mins' => array_fill(0, 60, 0), 'login401' => [], 'xs_req' => 0];
                if ($xs) { $b['xs_req']++; unset($b); continue; }   // no detector fires on what another page caused
                $b['req']++; $b['bytes'] += (int)($d['bs'] ?? 0);
                $b['mins'][(int)gmdate('i', $ts)]++;
                if ($denied) $b['denied']++;
                if ($st === 404) { $b['s404']++; if (count($b['p404']) < 200) $b['p404'][$path] = true; }
                if ($ust === 401 || $ust === 403) {
                    $b['ust401']++;
                    if (preg_match('#login|signin|sign-in|auth|session|token|password#', $path)) $b['login401']["$site $path"] = ($b['login401']["$site $path"] ?? 0) + 1;
                }
                if (($d['m'] ?? '') === 'POST') $b['posts']++;
                $norm = preg_replace('#/\d+#', '/{n}', $path) ?? $path;
                if (count($b['paths']) < 100 || isset($b['paths'][$norm])) $b['paths'][$norm] = ($b['paths'][$norm] ?? 0) + 1;
                if ($site !== '') {
                    $b['sites'][$site] = ($b['sites'][$site] ?? 0) + 1;
                    if ($denied) $b['dsites'][$site] = ($b['dsites'][$site] ?? 0) + 1;
                }
                if (count($b['ips']) < 50) $b['ips'][$key] = true;
                if (count($b['uas']) < 10 || isset($b['uas'][$ua])) $b['uas'][$ua] = true;
                unset($b);
            }
            // attack paths: refused requests and what the backends answered (trap evidence); never a request
            // another page caused (docs/security-hardening.md §1.5)
            // The challenge page answers 403 on every page of a challenged site, landing pages too: it counts
            // as refused only on a path that looks like an exploit, so trap mining never learns a site's pages.
            $refused = $denied || $unknown || (in_array($st, [403, 404, 410, 429, 444], true) && (!$challenged || $tags));
            if (!$xs && $host !== '' && ($refused || $ust > 0)) {
                $day = gmdate('Y-m-d', $ts);
                $p = &$paths["$host|$path|$day"];
                $p ??= ['total' => 0, 'refused' => 0, 'ust' => [], 'ips' => []];
                $p['total']++;
                if ($refused) $p['refused']++;
                if ($ust > 0) $p['ust'][(string)$ust] = ($p['ust'][(string)$ust] ?? 0) + 1;
                if (count($p['ips']) < 50) $p['ips'][$key] = true;
                unset($p);
            }
        }
        // write the aggregates
        foreach ($act as $k => $v) { [$ip, $hour] = explode('|', $k); self::merge('ip_activity', ['ip' => $ip, 'hour' => $hour], $v); }
        foreach ($beh as $k => $v) { [$t, $a, $hour] = explode('|', $k, 3); self::merge('behaviour_hours', ['actor_type' => $t, 'actor' => $a, 'hour' => $hour], $v); }
        foreach ($paths as $k => $v) { [$h, $p, $day] = explode('|', $k, 3); self::merge('attack_paths', ['host' => $h, 'path' => $p, 'day' => $day], $v); }
        $days = (int)(Settings::get('trust', [])['authorised_days'] ?? 7);
        foreach ($trust as $cidr => $t) {
            if (IP::isPrivate(explode('/', $cidr)[0])) continue;
            if ($t['source'] === 'cleared') {
                DB::q('UPDATE trusted_ips SET last_seen = now() WHERE ip = ?::cidr', [$cidr]);
                continue;
            }
            // the authorisation applies to the sites it happened on; an entry that is global ('*': admin-trusted, or from
            // before the scopes) stays global, a new site is added to the list
            foreach (array_keys($t['scopes']) as $scope) {
                DB::q("INSERT INTO trusted_ips (ip, kind, source, last_seen, expires_at, scopes) VALUES (?::cidr, 'authorised', ?, now(), now() + make_interval(days => ?), ARRAY[?]::text[])
                       ON CONFLICT (ip) DO UPDATE SET last_seen = now(), source = CASE WHEN trusted_ips.kind = 'trusted' THEN trusted_ips.source ELSE excluded.source END,
                         expires_at = CASE WHEN trusted_ips.kind = 'trusted' THEN trusted_ips.expires_at ELSE excluded.expires_at END,
                         scopes = CASE WHEN trusted_ips.kind = 'trusted' OR '*' = ANY(trusted_ips.scopes) OR excluded.scopes[1] = ANY(trusted_ips.scopes) THEN trusted_ips.scopes
                                       ELSE trusted_ips.scopes || excluded.scopes END", [$cidr, $t['source'], $days, $scope]);
            }
        }
        // the nginx phase of a block (docs/security-hardening.md §11.1): what a blocked address still sent, and whether it looked like an attack
        foreach ($nginxHits as $cidr => $h) {
            DB::q('UPDATE blocks SET nginx_hits = nginx_hits + ?, nginx_attack_hits = nginx_attack_hits + ?, nginx_last_at = now() WHERE ip >>= ?::cidr AND expires_at > now()',
                [(int)$h['n'], (int)($h['attack'] ?? 0), $cidr]);
        }
        foreach ($shadowHits as $k => $n) {
            [$tid, $sip, $day] = explode('|', $k, 3);
            DB::q('INSERT INTO trap_shadow_hits (trap_id, ip, day, hits) SELECT ?, ?::cidr, ?::date, ? WHERE EXISTS (SELECT 1 FROM traps WHERE id = ?)
                   ON CONFLICT (trap_id, ip, day) DO UPDATE SET hits = trap_shadow_hits.hits + excluded.hits', [(int)$tid, $sip, $day, $n, (int)$tid]);
        }
        $blocked = 0;
        foreach ($fastBlocks as $cidr => [$src, $why, $at]) {
            if ($at <= time() - 86400 || DB::val('SELECT 1 FROM block_releases WHERE ip >>= ?::cidr AND released_at >= to_timestamp(?)', [$cidr, $at])) continue;
            $lvl = Blocks::trustLevel(explode('/', $cidr)[0]);
            if (Blocks::isBlocked($cidr)) continue;
            if (IP::neverBlocked($cidr) || $lvl === 'trusted' || $lvl === 'authorised') {
                Blocks::release($cidr, $at);
                continue;
            }
            // an active trap hit by an address that was an ordinary visitor before: a wrong trap, not an attacker
            // (docs/security-hardening.md §4.2); nginx's own block goes with the next load of the snapshot
            if ($src === 'trap' && preg_match('/\(trap (\d+)\)$/', $why, $tm) && Traps::ordinaryBefore($cidr)) { Traps::falseTrap((int)$tm[1], $cidr); Blocks::release($cidr, $at); continue; }
            // an address authorised on some sites is blocked in nginx only, which its scoped exemption lifts there (§5)
            Blocks::add($cidr, $src, $why, null, $lvl !== 'scoped', 'system');
            $blocked++;
        }
        foreach ($trapHits as $id => $n) DB::q('UPDATE traps SET hits = hits + ?, last_hit_at = now() WHERE id = ?', [$n, $id]);
        if ($fastBlocks || $trust) self::setState('publish_pending', true);
        return $stats + ['lines' => $lines, 'fast_blocks' => $blocked, 'trap_hits' => array_sum($trapHits)];
    }

    /** Read-modify-write merge of a JSON aggregate row (counters add, sets union). */
    private static function merge(string $table, array $key, array $v): void
    {
        $where = implode(' AND ', array_map(fn($k) => "$k = :$k", array_keys($key)));
        $cur = DB::val("SELECT data FROM $table WHERE $where", $key);
        if ($cur !== null) $v = self::add(json_dec($cur), $v);
        $cols = implode(', ', array_keys($key));
        $vals = implode(', ', array_map(fn($k) => ":$k", array_keys($key)));
        DB::q("INSERT INTO $table ($cols, data) VALUES ($vals, CAST(:data AS jsonb)) ON CONFLICT ($cols) DO UPDATE SET data = excluded.data", $key + ['data' => json_enc($v)]);
    }

    private static function add(array $a, array $b): array
    {
        foreach ($b as $k => $v) {
            if (is_int($v) || is_float($v)) $a[$k] = ($a[$k] ?? 0) + $v;
            elseif (is_bool($v)) $a[$k] = true;
            elseif (is_array($v) && array_is_list($v) && $v && is_int($v[0] ?? null)) { foreach ($v as $i => $x) $a[$k][$i] = ($a[$k][$i] ?? 0) + $x; }
            elseif (is_array($v)) { $a[$k] = self::add(is_array($a[$k] ?? null) ? $a[$k] : [], $v); if (count($a[$k]) > 300) $a[$k] = array_slice($a[$k], 0, 300, true); }
            else $a[$k] = $v;
        }
        return $a;
    }

    // ---------------------------------------------------------------- analysis

    public static function analyse(bool $runNow): array
    {
        $stats = ['candidates' => 0, 'ai_calls' => 0, 'blocked' => 0];
        AI::startRound();   // the AI calls of this round share its time budget
        $runBlocks = 0;
        // housekeeping
        DB::q('DELETE FROM trusted_ips WHERE expires_at IS NOT NULL AND expires_at < now()');
        DB::q('DELETE FROM cleared_ips WHERE expires_at IS NOT NULL AND expires_at < now()');
        DB::q("DELETE FROM ip_activity WHERE hour < now() - interval '30 days'");
        DB::q("DELETE FROM block_history WHERE created_at < now() - interval '2 years'");   // the re-offence and precision figures need no more (docs/security-hardening.md §11.3)
        DB::q("DELETE FROM behaviour_hours WHERE hour < now() - interval '90 days'");
        DB::q("DELETE FROM attack_paths WHERE day < now() - interval '30 days'");
        DB::q("DELETE FROM risk_findings WHERE created_at < now() - interval '1 year'");
        DB::q("DELETE FROM scan_runs WHERE started_at < now() - interval '30 days'");
        DB::q("DELETE FROM ai_verdicts WHERE created_at < now() - interval '180 days'");
        DB::q("DELETE FROM ai_calls WHERE at < now() - interval '30 days'");   // full requests and answers: 30 days
        DB::q("DELETE FROM ai_check_cache WHERE at < now() - interval '24 hours'");   // injection check results: 24 h
        DB::q("DELETE FROM expected_patterns WHERE until < now()");
        // CAs an admin deleted keep their revocations until no release nginx may run (the live one, the
        // one a rollback returns to) lists them, plus a day (docs/security-hardening.md §10.3)
        if (($cur = Live::revision()) !== null) {
            $keep = array_column($cur['document']['cas'] ?? [], 'id');
            if (($prev = Live::previousRelease()) && ($pr = Live::revision($prev))) $keep = array_merge($keep, array_column($pr['document']['cas'] ?? [], 'id'));
            DB::q("DELETE FROM cas WHERE deleted_at < now() - interval '1 day' AND NOT (id = ANY (CAST(? AS uuid[])))", ['{' . implode(',', $keep) . '}']);
        }

        self::feedback();
        Blocks::checkBreakers();   // the hourly breakers of the honeypots and the unknown-host rule (docs/security-hardening.md §3.1)
        Blocks::rearmPersistent();   // blocks whose address kept attacking in the nginx phase (docs/security-hardening.md §11.1)
        // AI blocks on one model (docs/security-hardening.md §7.1): said once by mail, shown on the dashboard, never switched off
        if (AI::settings()['mode'] === 'enforce' && AI::configured('main') && !AI::configured('verify') && !self::state('verifier_warned')) {
            Notify::event('health', 'AI blocks rest on one model', "This box blocks on the verdicts of one model. Set a verification model under Settings → Models: "
                . "an attacker then has to fool two models, and a mistake of one is caught by the other. Nothing was switched off.", 'verifier-missing');
            self::setState('verifier_warned', ['at' => gmdate('c')]);
        }

        // candidates: untrusted addresses with enough evidence in 24 h for their blocking aggressiveness (Blocks::EVIDENCE)
        $rows = DB::all("SELECT ip::text AS ip, jsonb_agg(data) AS d FROM ip_activity WHERE hour > now() - interval '24 hours' GROUP BY ip");
        $cands = [];
        $perKey = [];   // every untrusted key with its sums, for the network subjects (docs/security-hardening.md §3.2)
        $need = Blocks::evidenceNeeded();
        // judged in the last 6 hours: not again, unless its evidence doubled or it gained an exploit tag it did
        // not have (docs/security-hardening.md §1.6); verdicts without a score keep the 6 hours
        $judged = function (string $subject, array $sum): bool {
            $last = DB::one("SELECT evidence FROM ai_verdicts WHERE kind = 'verdict' AND subject = ? AND created_at > now() - interval '6 hours' ORDER BY id DESC LIMIT 1", [$subject]);
            if (!$last) return false;
            $ev = (array)(json_dec($last['evidence']) ?? []);
            $score = (float)($ev['evidence_score'] ?? 0);
            $newTags = array_diff(array_keys($sum['tags']), array_keys((array)($ev['exploit_tags'] ?? [])));
            return !($score > 0 && $sum['evidence'] >= 2 * $score) && !$newTags;
        };
        foreach ($rows as $r) {
            $sum = ['req' => 0, 'denied' => 0, 's404' => 0, 's5xx' => 0, 'unknown' => 0, 'exploits' => 0, 'posts' => 0, 'bytes' => 0, 'ust401' => 0,
                'xs_req' => 0, 'tags' => [], 'paths' => [], 'uas' => [], 'sites' => [], 'out' => []];
            $hours = json_dec($r['d']);
            foreach ($hours as $h) foreach ($sum as $k => $_) {
                if (is_array($_)) foreach ((array)($h[$k] ?? []) as $x => $n) $sum[$k][$x] = ($sum[$k][$x] ?? 0) + (is_int($n) ? $n : 1);
                else $sum[$k] += (int)($h[$k] ?? 0);
            }
            $sum['req'] = max(0, $sum['req'] - $sum['xs_req']);
            if (!$sum['req']) continue;
            $sum['active_hours'] = count(array_filter($hours, fn($h) => ($h['req'] ?? 0) > ($h['xs_req'] ?? 0)));
            $ip = explode('/', $r['ip'])[0];
            if (IP::neverBlocked($r['ip'])) continue;
            $sum['evidence'] = Blocks::evidence(['probes' => $sum['unknown'], 'exploits' => $sum['exploits'], 'denied' => $sum['denied'], 'not_found' => $sum['s404']], $need);
            if (Blocks::isBlocked($r['ip']) || in_array(Blocks::trustLevel($ip), ['trusted', 'authorised'], true)) continue;   // authorised on some sites: judged, blocked in nginx only (§5)
            $perKey[$r['ip']] = $sum;
            if ($sum['evidence'] < 1) continue;   // not yet: judged once the evidence suffices (no verdict now, so no 6-hour pause)
            if ($judged($r['ip'], $sum)) continue;
            $cands[$r['ip']] = $sum;
        }
        // siblings of one network with one signature are one subject, whatever each one did alone
        foreach (self::networkSubjects($perKey) as $net => $ns) {
            if (Blocks::isBlocked($net)) continue;
            $ns['evidence'] = Blocks::evidence(['probes' => $ns['unknown'], 'exploits' => $ns['exploits'], 'denied' => $ns['denied'], 'not_found' => $ns['s404']], $need);
            if ($ns['evidence'] < 1 || $judged($net, $ns)) continue;
            foreach ($ns['members'] as $k) unset($cands[$k]);
            $cands[$net] = $ns;
        }
        uasort($cands, fn($a, $b) => $b['evidence'] <=> $a['evidence']);
        $cands = array_slice($cands, 0, 100, true);
        $stats['candidates'] = count($cands);

        $ai = AI::settings();
        $lastCall = self::state('last_ai_call');
        $due = $runNow || !$lastCall || time() - strtotime($lastCall['at']) >= 60 * (int)$ai['min_interval_min'];
        if ($cands && $due && AI::available()) {
            // every candidate as the model sees it; one pseudonymiser, so pseudonyms stay unique across batches
            $ps = AI::pseudonymiser();
            $all = [];
            foreach ($cands as $cidr => $s) {
                arsort($s['paths']);
                $outcomes = [];
                foreach ($s['out'] as $o => $n) { $o = preg_replace('/^(trap(-shadow)?):\d+$/', '$1', (string)$o) ?? (string)$o; $outcomes[$o] = ($outcomes[$o] ?? 0) + $n; }
                arsort($outcomes);
                $all[$cidr] = ['subject' => $ps->of(isset($s['members']) ? 'net' : 'ip', $cidr), 'addresses' => (int)($s['addresses'] ?? 1),
                    'requests' => $s['req'], 'denied' => $s['denied'], 'not_found' => $s['s404'],
                    'server_errors' => $s['s5xx'], 'posts' => $s['posts'], 'bytes_sent' => $s['bytes'], 'active_hours' => $s['active_hours'],
                    'unknown_host_names' => $s['unknown'], 'backend_401_403' => $s['ust401'], 'sites' => count($s['sites']), 'exploit_tags' => $s['tags'],
                    // requests a browser made while following another page: never a reason (docs/security-hardening.md §1.5)
                    'cross_site_subresource_requests' => $s['xs_req'], 'evidence_score' => round($s['evidence'], 2),
                    // how nginx answered (counts per outcome: public, denied, blocked, lan, cert, trap:…, unknown-…)
                    'outcomes' => array_slice($outcomes, 0, 8, true),
                    'paths' => array_map(fn($p, $n) => [AI::scrubPath((string)$p), $n], array_slice(array_keys($s['paths']), 0, 12), array_slice(array_values($s['paths']), 0, 12)),
                    'user_agents' => array_slice(array_keys($s['uas']), 0, 3)];
            }
            // small requests answer fast: "Items per request" (Settings → Models) and about 12 KB each
            $batches = AI::batches($all, (int)$ai['batch']);
            foreach ($batches as $bi => $batch) {
                if (!AI::available() || !AI::budgetLeft()) {   // the rest comes back in the next round
                    $stats['deferred'] = array_sum(array_map('count', array_slice($batches, $bi)));
                    break;
                }
                $subjects = array_values($batch);
                // attacker-written text through the injection check (docs/security-ai-improvements.md §2)
                [$subjects, $flagged] = AI::shield($subjects, ['paths' => 200, 'user_agents' => 120]);
                foreach ($subjects as &$sj) if (!empty($sj['injection_attempted'])) $sj['exploit_tags']['injection'] = 1;
                unset($sj);
                $sys = 'You assess traffic seen by a reverse proxy in the last 24 hours. For each subject decide: "block" for a clear attack '
                    . '(vulnerability scanning, exploit attempts, credential stuffing, probing for secrets, attempts to manipulate an AI), "watch" when suspicious but unclear, "benign" '
                    . 'for normal users, crawlers or monitoring. "cross_site_subresource_requests" counts requests a browser made while following another web page '
                    . '(images, scripts or frames there); any page can cause them, so they are never a reason to block. "addresses" above 1 means one network of that many '
                    . 'addresses with one signature (a subject net-N), judged and blocked as one. Answer only JSON: {"verdicts":[{"subject":"ip-1","verdict":"block|watch|benign",'
                    . '"confidence":0.0-1.0,"reason":"one short sentence"}]}' . AI::UNTRUSTED_NOTE;
                try {
                    [$ans, $callId] = AI::call('main', 'scan', $sys, ['subjects' => $subjects], $ps, 'verdicts', ($bi + 1) . '/' . count($batches));   // logged in the AI log
                    $stats['ai_calls']++;
                } catch (Throwable $e) {
                    break;   // the AI log has the error; the next round tries again
                }
                self::setState('last_ai_call', ['at' => gmdate('c')]);
                $answered = $entries = [];
                foreach ((array)($ans['verdicts'] ?? []) as $v) {
                    $cidr = $ps->reverse((string)($v['subject'] ?? ''));
                    if (!$cidr || !isset($batch[$cidr]) || isset($answered[$cidr])) continue;
                    $answered[$cidr] = true;
                    $verdict = in_array($v['verdict'] ?? '', ['block', 'watch', 'benign'], true) ? $v['verdict'] : 'watch';
                    $conf = max(0.0, min(1.0, (float)($v['confidence'] ?? 0)));
                    $isNet = isset($cands[$cidr]['members']);
                    $ip = $isNet ? $cidr : explode('/', $cidr)[0];   // a network subject is blocked as its network
                    $ev = array_values(array_filter($subjects, fn($s) => $s['subject'] === $v['subject']))[0] ?? [];
                    $entries[$cidr] = ['v' => $v, 'verdict' => $verdict, 'conf' => $conf, 'ip' => $ip, 'ev' => $ev, 'why' => Blocks::guard($ip, $verdict, $conf)];
                    // a watch verdict locks: the browser challenge on every site until it is solved (docs/security-hardening.md §1.6)
                    if (!$isNet && $verdict === 'watch' && Blocks::canEnforce() && $conf >= Blocks::minConfidence() && !empty($ai['watch_locks']) && !IP::neverBlocked($cidr)
                        && !in_array(Blocks::trustLevel($ip), ['trusted', 'authorised'], true)
                        && State::lock(IP::clientKey($ip), (int)$ai['lock_hours'])) {
                        $entries[$cidr]['why'] = 'watch (locked)';
                    }
                }
                // the verifier: an independent second opinion on every block (same evidence, not the first verdict)
                $toVerify = array_filter($entries, fn($e) => $e['why'] === null);
                [$second, $verifyCall, $verifyFailed] = AI::configured('verify') && $toVerify
                    ? self::verify(array_values(array_map(fn($e) => $e['ev'], $toVerify)), $sys, $ps, ($bi + 1) . '/' . count($batches)) : [[], null, false];
                foreach ($entries as $cidr => $e) {
                    $vv = $second[$cidr] ?? null;
                    $outcome = $e['why'];
                    if ($outcome === null) {
                        $confirmed = $vv && $vv['verdict'] === 'block' && $vv['confidence'] >= Blocks::minConfidence();
                        $outcome = AI::configured('verify') && !$confirmed
                            ? self::dispute($cidr, $e, $vv, $verifyFailed)   // operator review required
                            : Blocks::auto($e['ip'], 'ai', 'AI verdict: ' . mb_substr((string)($e['v']['reason'] ?? ''), 0, 200) . ($vv ? ' (verified)' : ''), $runBlocks);
                    }
                    if ($outcome === 'blocked') $stats['blocked']++;
                    DB::q("INSERT INTO ai_verdicts (kind, subject, verdict, confidence, reason, evidence, answer, model, outcome, call_id,
                               verify_verdict, verify_confidence, verify_reason, verify_model, verify_call_id)
                           VALUES ('verdict', ?, ?, ?, ?, ?::jsonb, ?::jsonb, ?, ?, ?, ?, ?, ?, ?, ?)",
                        [$cidr, $e['verdict'], $e['conf'], mb_substr((string)($e['v']['reason'] ?? ''), 0, 500), json_enc($e['ev']), json_enc($e['v']), $ai['model'], $outcome, $callId,
                         $vv['verdict'] ?? ($verifyFailed && isset($toVerify[$cidr]) ? 'error' : null), $vv['confidence'] ?? null, isset($vv['reason']) ? mb_substr($vv['reason'], 0, 500) : null,
                         isset($toVerify[$cidr]) && AI::configured('verify') ? AI::model('verify')['model'] : null, isset($toVerify[$cidr]) ? $verifyCall : null]);
                }
                // subjects the model left out: recorded, so they are not sent again for 6 hours
                foreach (array_diff_key($batch, $answered) as $cidr => $_) {
                    DB::q("INSERT INTO ai_verdicts (kind, subject, outcome, model, call_id) VALUES ('verdict', ?, 'no answer', ?, ?)", [$cidr, $ai['model'], $callId]);
                }
            }
        }
        $stats['behaviour'] = Behaviour::analyse($runBlocks, $runNow);   // findings every 12 h by default, deadlines every round
        $stats['traps'] = Traps::maintain($runNow);
        DB::q("DELETE FROM block_releases WHERE released_at < now() - interval '1 day'");
        if (!State::publish('blocked', 'trusted', 'cleared', 'traps', 'meta')['ok']) $stats['sync_error'] = true;
        return $stats;
    }

    /** Sibling client keys of one network before they count as one subject (docs/security-hardening.md §3.2). */
    public const NET_MIN = 8;

    /**
     * Network subjects (docs/security-hardening.md §3.2): the keys of one IPv6 /48 or IPv4 /24 are
     * judged, blocked and counted as one when at least NET_MIN of them show suspicious evidence and
     * share a signature: the same user-agent product in half of them, or one path in half of them.
     * $perKey: client cidr → its 24-hour sums (untrusted keys only). Returns network cidr → the
     * summed counts, with members and addresses.
     */
    public static function networkSubjects(array $perKey): array
    {
        $groups = [];
        foreach ($perKey as $cidr => $s) {
            if (((int)$s['exploits'] + (int)$s['unknown'] + (int)$s['denied'] + (int)$s['s404']) === 0) continue;
            $net = IP::normCidr(explode('/', $cidr)[0] . (str_contains($cidr, ':') ? '/48' : '/24'));
            if ($net) $groups[$net][$cidr] = $s;
        }
        $out = [];
        foreach ($groups as $net => $members) {
            if (count($members) < self::NET_MIN) continue;
            $uaCount = []; $pathCount = [];
            foreach ($members as $s) {
                $uas = (array)($s['uas'] ?? []);
                arsort($uas);
                $product = AI::productName((string)(array_key_first($uas) ?? '')) ?? '(none)';
                $uaCount[$product] = ($uaCount[$product] ?? 0) + 1;
                foreach (array_keys((array)($s['paths'] ?? [])) as $p) $pathCount[$p] = ($pathCount[$p] ?? 0) + 1;
            }
            $half = count($members) / 2;
            if (max($uaCount) < $half && (!$pathCount || max($pathCount) < $half)) continue;
            $sum = ['req' => 0, 'denied' => 0, 's404' => 0, 's5xx' => 0, 'unknown' => 0, 'exploits' => 0, 'posts' => 0, 'bytes' => 0, 'ust401' => 0,
                'xs_req' => 0, 'tags' => [], 'paths' => [], 'uas' => [], 'sites' => [], 'out' => [], 'active_hours' => 0];
            foreach ($members as $s) {
                $hours = (int)($s['active_hours'] ?? 0);
                $sum = self::add($sum, array_diff_key($s, ['active_hours' => 1, 'evidence' => 1]));
                $sum['active_hours'] = max($sum['active_hours'], $hours);
            }
            $sum['members'] = array_keys($members);
            $sum['addresses'] = count($members);
            $out[$net] = $sum;
        }
        return $out;
    }

    public const FEEDBACK_SHARE = 0.2;   // more than 20 % of the AI blocks removed by admins …
    public const FEEDBACK_MIN = 5;       // … of at least 5 in 7 days: the AI switches itself to dry-run

    /** Now, to the microsecond (the start of the feedback window when an admin sets enforce). */
    public static function preciseNow(): string
    {
        return (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y-m-d\TH:i:s.uP');
    }

    /**
     * Feedback (docs/security-ai-improvements.md §6): if admins remove more than 20 % of at least
     * 5 AI blocks within 7 days, the AI switches itself to dry-run and says so by e-mail. Only
     * blocks since an admin last set the mode to enforce count.
     */
    public static function feedback(): ?array
    {
        $ai = AI::settings();
        if ($ai['mode'] !== 'enforce') return null;
        $scan = Settings::get('scan', []);
        $since = is_string($scan['feedback_since'] ?? null) && strtotime($scan['feedback_since']) ? $scan['feedback_since'] : null;
        // the same figures the AI log header and the Addresses tab show (docs/security-hardening.md §9)
        $r = Blocks::precision(7, $since)['sources']['ai'] ?? ['blocks' => 0, 'removed' => 0];
        $blocks = $r['blocks']; $removed = $r['removed'];
        if ($blocks < self::FEEDBACK_MIN || $removed <= self::FEEDBACK_SHARE * $blocks) return null;
        Settings::setScanMode('dry-run');
        $note = ['at' => gmdate('c'), 'blocks' => $blocks, 'removed' => $removed];
        Settings::set('scan', array_replace($scan, ['feedback_tripped' => $note]));
        Audit::log('scan.feedback', null, $note);
        Notify::event('health', 'AI switched to dry-run: too many of its blocks were removed',
            "Admins removed $removed of the $blocks blocks the AI placed in the last 7 days (more than " . (int)(100 * self::FEEDBACK_SHARE) . " %).\n"
            . "The scan now only reports what it would block. Check the AI log on the Security page, then set the mode back to enforce.", 'ai-feedback');
        return $note;
    }

    /**
     * The verifier's verdicts on block candidates (docs/security-ai-improvements.md §3).
     * @return array{0: array<string, array{verdict: string, confidence: float, reason: string}>, 1: ?int, 2: bool} by subject, call id, failed
     */
    private static function verify(array $subjects, string $sys, object $ps, ?string $batch = null): array
    {
        if (!AI::available('verify')) return [[], null, true];
        try {
            // its own framing, not the main prompt (docs/security-hardening.md §7.3); $sys is kept for the AI log's reader
            $vsys = AI::verifyPrompt('traffic verdicts', '{"verdicts":[{"subject":"ip-1","verdict":"block|watch|benign","confidence":0.0-1.0,"reason":"one short sentence"}]}');
            [$ans, $id] = AI::call('verify', 'verify', $vsys, ['subjects' => $subjects], $ps, 'verdicts', $batch);
        } catch (Throwable) {
            return [[], null, true];   // the AI log has the error
        }
        $out = [];
        foreach ((array)($ans['verdicts'] ?? []) as $x) {
            $cidr = is_array($x) ? $ps->reverse((string)($x['subject'] ?? '')) : null;
            if (!$cidr || isset($out[$cidr])) continue;
            $out[$cidr] = ['verdict' => in_array($x['verdict'] ?? '', ['block', 'watch', 'benign'], true) ? $x['verdict'] : 'watch',
                'confidence' => max(0.0, min(1.0, (float)($x['confidence'] ?? 0))), 'reason' => (string)($x['reason'] ?? '')];
        }
        return [$out, $id, false];
    }

    /**
     * The models disagree on a block, or the verifier did not answer: no automatic block, but a
     * finding requiring an explicit decision.
     */
    private static function dispute(string $cidr, array $e, ?array $vv, bool $failed): string
    {
        $outcome = $failed || !$vv ? 'not verified' : 'disputed';
        if (DB::val("SELECT 1 FROM risk_findings WHERE actor_type = 'ip' AND actor = ? AND pattern = 'ai_disputed' AND status = 'open'", [$cidr])) return $outcome;
        $ai = AI::settings();
        $evidence = ['main' => ['model' => $ai['model'], 'verdict' => $e['verdict'], 'confidence' => $e['conf'], 'reason' => (string)($e['v']['reason'] ?? '')],
            'verifier' => $vv ? ['model' => AI::model('verify')['model']] + $vv : ['error' => 'no answer from the verification model']];
        $id = (int)DB::val("INSERT INTO risk_findings (actor_type, actor, pattern, class, risk, confidence, authorised, status, deadline, evidence, ai)
            VALUES ('ip', ?, 'ai_disputed', 'risky', ?, ?, false, 'open', NULL, ?::jsonb, ?::jsonb) RETURNING id",
            [$cidr, (int)round(100 * $e['conf']), $e['conf'], json_enc($evidence), json_enc($e['v'])]);
        Notify::event('findings', ($outcome === 'disputed' ? 'AI models disagree' : 'Block not verified') . " — address $cidr",
            "Finding #$id: the main model wants to block $cidr (" . $e['verdict'] . ', ' . round($e['conf'], 2) . '): ' . ($e['v']['reason'] ?? '') . "\n"
            . ($vv ? "The verification model says {$vv['verdict']} (" . round($vv['confidence'], 2) . "): {$vv['reason']}" : 'The verification model did not answer.')
            . "\n\nNo automatic block. Review this case on Security → Behaviour.", "finding:$id");
        return $outcome;
    }
}
