<?php
declare(strict_types=1);

/**
 * Snapshot files: PHP publishes runtime state, nginx (Lua) and the agent read it
 * (plan §11.3). Format, one entry per line:  key <TAB> expires-epoch (0 = never) <TAB> value
 * Header lines start with '#'. Lua builds the same keys (lua/pspm.lua).
 */
final class State
{
    public const NAMES = ['cleared', 'banned', 'blocked', 'trusted', 'certs', 'traps', 'meta'];

    /** Rebuild the named snapshots (all when none given), write them atomically, tell nginx. */
    public static function publish(string ...$names): array
    {
        $names = $names ?: self::NAMES;
        if (!is_dir(PSPM_STATE)) @mkdir(PSPM_STATE, 0750, true);
        foreach ($names as $n) DB::tx(function () use ($n) {
            // Serialize the build and rename, so an earlier grant cannot overwrite a later revocation.
            $serial = (int)DB::val('INSERT INTO snapshot_serials (name, serial) VALUES (?, 1)
                ON CONFLICT (name) DO UPDATE SET serial = snapshot_serials.serial + 1 RETURNING serial', [$n]);
            [$lines, $meta] = self::build($n);
            $head = "# pspm snapshot $n\n# serial $serial\n# generated " . gmdate('c') . "\n";
            foreach ($meta as $k => $v) $head .= "# $k $v\n";
            if ($n === 'blocked') {
                foreach (DB::all("SELECT ip::text AS ip, extract(epoch FROM released_at) AS stamp FROM block_releases
                                  WHERE released_at > now() - interval '1 day'") as $r) {
                    $key = self::cidrKey($r['ip'])[0];
                    $head .= "# release $key {$r['stamp']}\n";
                }
            }
            write_atomic(PSPM_STATE . "/$n.tsv", $head . implode('', $lines), 0640);
        });
        return self::sync();
    }

    /** @return array{0: string[], 1: array<string,string>} */
    public static function build(string $name): array
    {
        $lines = [];
        $lens = [4 => [], 6 => []];
        $add = function (string $key, ?string $expires, string $value) use (&$lines) {
            $exp = $expires ? (new DateTimeImmutable($expires))->getTimestamp() : 0;
            $lines[] = "$key\t$exp\t$value\n";
        };
        switch ($name) {
            case 'cleared':
                // key "<scope>|<client key>": scope is the site id, or "admin" ($pspm_site of the admin UI)
                foreach (DB::all('SELECT scope, host(ip) AS addr,
                                         CASE WHEN count(*) = count(expires_at) THEN max(expires_at) END AS expires_at
                                    FROM cleared_ips WHERE expires_at IS NULL OR expires_at > now() GROUP BY scope, ip') as $r) {
                    $add($r['scope'] . '|' . IP::clientKey($r['addr']), $r['expires_at'], '1');
                }
                break;
            case 'banned':
            case 'blocked':
                $sql = $name === 'banned'
                    ? 'SELECT ip::text AS cidr, expires_at, \'login\' AS v, NULL AS firewall_until FROM banned_ips WHERE expires_at > now()'
                    : 'SELECT ip::text AS cidr, expires_at, (CASE WHEN firewall THEN \'fw\' ELSE \'nginx\' END) AS v,
                       (CASE WHEN firewall AND firewall_until IS NOT NULL AND firewall_until < expires_at THEN firewall_until END) AS firewall_until FROM blocks WHERE expires_at > now()';
                foreach (DB::all($sql) as $r) {
                    if (IP::neverBlocked($r['cidr'])) continue;   // defence in depth
                    [$key, $fam, $len] = self::cidrKey($r['cidr']);
                    $lens[$fam][$len] = true;
                    if ($r['firewall_until'] !== null) {
                        // a shorter firewall phase (docs/security-hardening.md §11.1): two lines. The agent takes the fw line (its
                        // expiry is the firewall phase) and ignores the other; nginx keeps the longer expiry.
                        if (strtotime($r['firewall_until']) > time()) $add($key, $r['firewall_until'], 'fw');
                        $add($key, $r['expires_at'], 'nginx');
                        continue;
                    }
                    $add($key, $r['expires_at'], $r['v']);
                }
                break;
            case 'trusted':
                // the value: trusted (every site, every port), authorised (every site), or authorised:<site>|<site>
                // for the sites the authorisation happened on (docs/security-hardening.md §5)
                foreach (DB::all('SELECT ip::text AS cidr, kind, expires_at, scopes FROM trusted_ips WHERE expires_at IS NULL OR expires_at > now()') as $r) {
                    $scopes = array_values(array_filter(explode(',', trim((string)$r['scopes'], '{}'))));
                    $r['kind'] = $r['kind'] === 'trusted' ? 'trusted' : (!$scopes || in_array('*', $scopes, true) ? 'authorised' : 'authorised:' . implode('|', $scopes));
                    [$key, $fam, $len] = self::cidrKey($r['cidr']);
                    $lens[$fam][$len] = true;
                    $add($key, $r['expires_at'], $r['kind']);
                }
                break;
            case 'certs':
                foreach (DB::all('SELECT fingerprint_sha1, revoked_at, scope, not_after FROM client_certs') as $r) {
                    $add($r['fingerprint_sha1'], $r['revoked_at'] ? null : $r['not_after'], $r['revoked_at'] ? 'revoked' : ($r['scope'] ?: 'none'));
                }
                break;
            case 'traps':
                if (Traps::enabled()) foreach (DB::all("SELECT id, host, kind, path, state FROM traps WHERE state IN ('active', 'shadow')") as $r) {
                    $add("{$r['kind']}|{$r['host']}|{$r['path']}", null, "{$r['state']}:{$r['id']}");
                }
                break;
            case 'meta':
                // runtime settings the Lua code needs (plan §15.5, §15.6)
                $u = Settings::get('unknown_hosts', []);
                $add('unknown_threshold', null, (string)(int)($u['threshold'] ?? 5));
                $add('unknown_window', null, (string)(int)($u['window'] ?? 3600));
                $add('traps_enabled', null, Traps::enabled() ? '1' : '0');
                // the browser challenge (docs/browser-challenge.md §4.7); lua/pow.lua clamps them again
                $ch = Settings::challenge();
                $add('challenge_difficulty', null, (string)$ch['difficulty']);
                $add('challenge_count_min', null, (string)$ch['count_min']);
                $add('challenge_count_max', null, (string)$ch['count_max']);
                $add('challenge_ttl', null, (string)$ch['ttl']);
                $add('challenge_pass', null, (string)($ch['pass_hours'] * 3600));
                // the challenge lock's length (docs/security-hardening.md §1.3)
                $add('lock_hours', null, (string)max(1, min(168, (int)(AI::settings()['lock_hours'] ?? 24))));
                // breakers that pause the honeypots and the unknown-host rule (docs/security-hardening.md §3.1): until when (epoch), or 0
                $until = fn(string $g) => (string)(($p = Blocks::paused($g)) && !empty($p['until']) ? (int)strtotime((string)$p['until']) : 0);
                $add('traps_pause_until', null, $until('trap'));
                $add('unknown_pause_until', null, $until('unknown-host'));
                // firewall enforcement for the agent (plan §14.7)
                write_atomic(PSPM_STATE . '/firewall.conf', 'enforce=' . (Settings::get('firewall_enforcement') ? '1' : '0') . "\n", 0644);
                break;
            default:
                throw new InvalidArgumentException("unknown snapshot $name");
        }
        sort($lines);
        $meta = ['entries' => (string)count($lines)];
        if ($name === 'traps') {
            // pinned traps keep blocking while the trap breaker pauses the rest (docs/security-hardening.md §3.1)
            $meta['pinned'] = implode(',', array_column(DB::all("SELECT id FROM traps WHERE pinned AND state = 'active' ORDER BY id"), 'id'));
        }
        if ($name === 'certs') {
            // Strict mode (plan §13.3): a certificate from a CA PSPM can issue with counts only if PSPM issued it.
            $meta['strict'] = (Settings::get('pki', [])['strict'] ?? true) ? '1' : '0';
            $meta['managed'] = implode('|', array_column(DB::all('SELECT subject_cn FROM cas WHERE key_wrapped IS NOT NULL AND deleted_at IS NULL ORDER BY 1'), 'subject_cn'));
            // CAs an admin deleted or stopped trusting: refused by their name until the next apply drops them
            // from the bundle, whatever PSPM knows about the certificate (docs/security-hardening.md §10.3)
            $meta['refused_issuers'] = implode('|', array_column(DB::all('SELECT subject_cn FROM cas WHERE deleted_at IS NOT NULL OR NOT trusted ORDER BY 1'), 'subject_cn'));
        }
        if (in_array($name, ['banned', 'blocked', 'trusted'], true)) {
            foreach ([4, 6] as $f) { $l = array_keys($lens[$f]); rsort($l); $meta["lens$f"] = implode(',', $l); }
        }
        return [$lines, $meta];
    }

    /**
     * Canonical key for a network: IPv4 "a.b.c.d/len"; IPv6 (at most /64) "a:b:c:d::/len".
     * @return array{0: string, 1: int, 2: int}
     */
    public static function cidrKey(string $cidr): array
    {
        [$bin, $len] = IP::parseCidr($cidr) ?? [inet_pton('0.0.0.0'), 32];
        if (strlen($bin) === 4) return [inet_ntop($bin) . "/$len", 4, $len];
        $len = min($len, 64);
        $g = unpack('n4', substr(IP::mask($bin, $len), 0, 8));
        return [sprintf('%x:%x:%x:%x::/%d', $g[1], $g[2], $g[3], $g[4], $len), 6, $len];
    }

    /**
     * The challenge lock of a client key in nginx (docs/security-hardening.md §1.3): a watch
     * verdict locks, an admin unlocks. Nothing is stored here; a key that is not a client key
     * (IP::clientKey) is refused by nginx.
     */
    public static function lock(string $key, ?int $hours = null): bool
    {
        [$code] = http_get_local('http://127.0.0.1:9080/pspm-sync?lock=' . rawurlencode($key) . ($hours ? "&hours=$hours" : ''), 2.0);
        return $code === 200;
    }

    public static function unlock(string $key): bool
    {
        [$code] = http_get_local('http://127.0.0.1:9080/pspm-sync?unlock=' . rawurlencode($key), 2.0);
        return $code === 200;
    }

    /** Ask nginx to reload its dicts from the files. Failure is not fatal: nginx loads them at the next reload. */
    public static function sync(): array
    {
        [$code, $body, $err] = http_get_local('http://127.0.0.1:9080/pspm-sync', 3.0);
        if ($code !== 200) return ['ok' => false, 'error' => $err ?: "HTTP $code"];
        try { $result = (array)json_dec($body); } catch (Throwable) { return ['ok' => false, 'error' => 'bad answer']; }
        if (!isset($result['synced'])) return ['ok' => false, 'error' => $result['error'] ?? 'bad answer'];
        foreach ($result['synced'] as $name => $status) {
            if (isset($status['error'])) return ['ok' => false, 'error' => "$name: " . $status['error']] + $result;
        }
        return ['ok' => true] + $result;
    }

    public static function problem(?array $status): ?string
    {
        if (empty($status['loaded'])) return 'No snapshot report from nginx.';
        $published = array_column(DB::all('SELECT name, serial FROM snapshot_serials'), 'serial', 'name');
        foreach (self::NAMES as $name) {
            $loaded = $status['loaded'][$name] ?? [];
            if (!empty($loaded['error'])) return "nginx failed to load the $name snapshot.";
            if (!isset($published[$name], $loaded['serial']) || (string)$published[$name] !== (string)$loaded['serial']) {
                return "nginx has not confirmed the current $name snapshot.";
            }
        }
        return null;
    }

    public static function nginxStatus(): ?array
    {
        [$code, $body] = http_get_local('http://127.0.0.1:9080/pspm-sync?status=1', 1.5);
        if ($code !== 200) return null;
        try { return (array)json_dec($body); } catch (Throwable) { return null; }
    }
}
