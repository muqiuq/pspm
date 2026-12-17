<?php
declare(strict_types=1);

/**
 * Blocks with escalation and the guards no automatic decision can override (plan §15.4).
 */
final class Blocks
{
    /** Escalation (plan §15.4): 1 day, 7 days, 90 days (docs/security-hardening.md §11.2). */
    public const DURATIONS = [86400, 7 * 86400, 90 * 86400];

    /** The share of a block the firewall drops for (docs/security-hardening.md §11.1): Settings → Blocking and trust; 1 is the whole block. */
    public static function firewallShare(): float
    {
        $s = Settings::get('blocking', [])['firewall_share'] ?? 0.5;
        return max(0.0, min(1.0, is_numeric($s) ? (float)$s : 0.5));
    }

    /**
     * The evidence an address needs in 24 h before the AI may judge it for a block, at
     * aggressiveness 0.5. Any one is enough; a mix counts in proportion. Probes are requests
     * by IP address or for host names no site serves (exploit paths included): scanners of
     * the whole internet send a few, so it takes several. Exploits are requests for exploit
     * paths at a site this proxy serves. Honeypots block on the first hit regardless.
     */
    public const EVIDENCE = ['probes' => 10, 'exploits' => 3, 'denied' => 20, 'not_found' => 40];

    /** Blocking aggressiveness (Settings → AI decisions): 0 cautious, 0.5 default, 1 eager. */
    public static function aggressiveness(): float
    {
        return max(0.0, min(1.0, (float)AI::settings()['aggressiveness']));
    }

    /** The confidence an AI block needs (both models): 0.95 at aggressiveness 0, 0.85 at 0.5, 0.75 at 1. */
    public static function minConfidence(?float $a = null): float
    {
        return round(0.95 - 0.2 * max(0.0, min(1.0, $a ?? self::aggressiveness())), 3);
    }

    /** The evidence minimums in effect: EVIDENCE × 4 at aggressiveness 0, × 1 at 0.5, × ¼ at 1 (rounded up). */
    public static function evidenceNeeded(?float $a = null): array
    {
        $f = 4 ** (1 - 2 * max(0.0, min(1.0, $a ?? self::aggressiveness())));
        return array_map(fn(int $n) => max(1, (int)ceil($n * $f - 1e-9)), self::EVIDENCE);
    }

    /** How much of the needed evidence an address has, 1 = enough. $counts has the keys of EVIDENCE. */
    public static function evidence(array $counts, ?array $needed = null): float
    {
        $s = 0.0;
        foreach ($needed ?? self::evidenceNeeded() as $k => $n) $s += max(0, (int)($counts[$k] ?? 0)) / $n;
        return round($s, 6);
    }

    /**
     * The precision figures (docs/security-hardening.md §9): per source, blocks placed in $days (or since
     * $since, whichever is later), how many an admin removed, the removed share; and the same per AI
     * model for the verdicts that became blocks. The feedback rule, the AI log header and the
     * Addresses tab read these.
     * @return array{sources: array<string, array{blocks: int, removed: int, share: ?float}>, models: array<string, array{blocks: int, removed: int, share: ?float}>}
     */
    public static function precision(int $days = 30, ?string $since = null): array
    {
        $row = fn(array $r) => ['blocks' => (int)$r['blocks'], 'removed' => (int)$r['removed'], 'share' => (int)$r['blocks'] ? round((int)$r['removed'] / (int)$r['blocks'], 3) : null];
        $out = ['sources' => [], 'models' => []];
        foreach (DB::all("SELECT source, count(*) AS blocks, count(*) FILTER (WHERE removed_by IS NOT NULL AND removed_by NOT LIKE 'system%') AS removed FROM block_history
                WHERE created_at > greatest(now() - make_interval(days => ?), coalesce(CAST(? AS timestamptz), '-infinity')) GROUP BY source ORDER BY source", [$days, $since]) as $r) {
            $out['sources'][$r['source']] = $row($r);
        }
        foreach (DB::all("SELECT v.model, count(*) AS blocks, count(*) FILTER (WHERE h.removed_by IS NOT NULL AND h.removed_by NOT LIKE 'system%') AS removed
                FROM ai_verdicts v JOIN block_history h ON h.source = 'ai' AND h.ip = (CASE WHEN v.kind = 'verdict' AND v.subject ~ '^[0-9a-fA-F.:]+(/[0-9]+)?$' THEN v.subject::cidr END)
                  AND h.created_at BETWEEN v.created_at - interval '1 minute' AND v.created_at + interval '10 minutes'
                WHERE v.kind = 'verdict' AND v.outcome = 'blocked' AND v.model IS NOT NULL
                  AND v.created_at > greatest(now() - make_interval(days => ?), coalesce(CAST(? AS timestamptz), '-infinity')) GROUP BY v.model ORDER BY v.model", [$days, $since]) as $r) {
            $out['models'][$r['model']] = $row($r);
        }
        return $out;
    }

    /** Is the address trusted, authorised or cleared anywhere (any level of trustLevel())? */
    public static function trusted(string $ip): bool
    {
        return self::trustLevel($ip) !== null;
    }

    /**
     * How far the address is trusted (plan §15.2, docs/security-hardening.md §5): 'trusted' (an admin:
     * never blocked, every port), 'authorised' on every site ('*': from before the scopes, or no site
     * known), 'scoped' (authorised or cleared on some sites: judged like anyone else, but blocked in
     * nginx only, where its exemption holds on those sites), or null.
     */
    public static function trustLevel(string $ip): ?string
    {
        $rows = DB::all("SELECT kind, scopes FROM trusted_ips WHERE ip >>= ?::inet AND (expires_at IS NULL OR expires_at > now())", [$ip]);
        $level = null;
        foreach ($rows as $r) {
            if ($r['kind'] === 'trusted') return 'trusted';
            $scopes = array_filter(explode(',', trim((string)$r['scopes'], '{}')));
            if (!$scopes || in_array('*', $scopes, true)) $level = 'authorised'; elseif ($level === null) $level = 'scoped';
        }
        if ($level === null && DB::val("SELECT 1 FROM cleared_ips WHERE ip >>= ?::inet AND (expires_at IS NULL OR expires_at > now()) LIMIT 1", [$ip])) $level = 'scoped';
        return $level;
    }

    public static function isBlocked(string $cidr): bool
    {
        return (bool)DB::val('SELECT 1 FROM blocks WHERE ip >>= ?::cidr AND expires_at > now() LIMIT 1', [$cidr]);
    }

    /** Escalation: 1 day, 7 days, 30 days, counted over 180 days of automatic blocks. */
    public static function escalated(string $cidr): int
    {
        $n = (int)DB::val("SELECT count(*) FROM block_history WHERE ip = ?::cidr AND source <> 'manual' AND created_at > now() - interval '180 days'", [$cidr]);
        return self::DURATIONS[min($n, 2)];
    }

    /**
     * The guards (plan §15.4). Returns null when the address may be blocked, else the reason
     * it is not. $checkConfidence is false for "no reaction means a block" (plan §15.7).
     */
    public static function guard(string $ip, string $verdict, float $confidence, bool $checkConfidence = true): ?string
    {
        $cidr = str_contains($ip, '/') ? (IP::normCidr($ip) ?? $ip) : IP::clientCidr($ip);   // a network subject passes its cidr
        if (IP::neverBlocked($cidr)) return 'never-blocked range';
        if (in_array(self::trustLevel(explode('/', $ip)[0]), ['trusted', 'authorised'], true)) return 'trusted or authorised';   // scoped: blocked in nginx only (auto)
        if (DB::val("SELECT 1 FROM block_history WHERE ip = ?::cidr AND removed_by IS NOT NULL AND removed_by NOT LIKE 'system%' AND removed_at > now() - interval '30 days'", [$cidr])) {
            return 'an admin removed a block on it in the last 30 days';
        }
        if (self::isBlocked($cidr)) return 'already blocked';
        if ($verdict !== 'block') return $verdict === 'watch' ? 'watch' : 'benign';
        if (DB::val("SELECT 1 FROM ip_activity WHERE ip <<= ?::cidr AND hour > now() - interval '24 hours'
                     HAVING sum((data->>'xs_req')::int) > 0 AND sum((data->>'req')::int) = sum((data->>'xs_req')::int)", [$cidr])) {
            return 'only cross-site requests';
        }
        if ($checkConfidence && $confidence < self::minConfidence()) return 'below threshold';
        return null;
    }

    // ---------------------------------------------------------------- breakers (docs/security-hardening.md §3.1)

    /** The breaker groups: the decisions (AI verdicts, behaviour), the honeypots, the unknown-host rule. */
    public const BREAKER_GROUPS = ['decisions' => 'AI and behaviour blocks', 'trap' => 'honeypot blocks (pinned traps keep blocking)', 'unknown-host' => 'unknown-host blocks'];
    public const BREAKER_RUN = 50;            // decisions in one run …
    public const BREAKER_DAY = 300;           // … or in 24 hours (networks counted once) trip the decisions breaker
    public const BREAKER_HOURLY = 200;        // trap or unknown-host blocks in an hour (networks counted once)
    public const BREAKER_PAUSE = 6 * 3600;    // a trip pauses its group for 6 hours …
    public const BREAKER_REPEAT = 24 * 3600;  // … or 24 hours when it tripped within the last day as well

    /** One network per IPv6 /48 or IPv4 /24, so one block of sibling addresses counts once (SQL fragment). */
    private const NET_SQL = 'CASE WHEN family(ip) = 6 THEN set_masklen(ip, 48) ELSE set_masklen(ip, 24) END';

    /** The breakers as stored: group → {at, until, trips, details}. A legacy breaker_tripped counts as the decisions paused until an admin resets. */
    public static function breakers(): array
    {
        $scan = Settings::get('scan', []);
        $b = is_array($scan['breakers'] ?? null) ? $scan['breakers'] : [];
        if (!empty($scan['breaker_tripped']) && !isset($b['decisions'])) {
            $b['decisions'] = ['at' => (string)($scan['breaker_at'] ?? gmdate('c')), 'until' => null, 'trips' => 1, 'details' => [], 'legacy' => true];
        }
        return $b;
    }

    /** The breaker of a group while it pauses it, else null. Without until (legacy), the pause lasts until an admin resets. */
    public static function paused(string $group): ?array
    {
        $b = self::breakers()[$group] ?? null;
        if (!$b) return null;
        if (($b['until'] ?? null) !== null && strtotime((string)$b['until']) <= time()) return null;
        return $b;
    }

    public static function decisionsPaused(): bool
    {
        return self::paused('decisions') !== null;
    }

    /** Trip a breaker: pause its group (6 hours; 24 after a trip within a day), say so once, audit. The other groups go on. */
    public static function trip(string $group, array $details): void
    {
        $b = self::breakers();
        $prev = $b[$group] ?? null;
        $secs = $prev && strtotime((string)($prev['at'] ?? '')) > time() - 86400 ? self::BREAKER_REPEAT : self::BREAKER_PAUSE;
        $b[$group] = ['at' => gmdate('c'), 'until' => gmdate('c', time() + $secs), 'trips' => (int)($prev['trips'] ?? 0) + 1, 'details' => $details];
        $scan = Settings::get('scan', []);
        Settings::set('scan', array_replace($scan, ['breakers' => $b, 'breaker_tripped' => isset($b['decisions']), 'breaker_at' => $group === 'decisions' ? gmdate('c') : ($scan['breaker_at'] ?? null)]));
        Audit::log('scan.breaker', null, ['group' => $group, 'until' => $b[$group]['until']] + $details);
        $hours = (int)($secs / 3600);
        Notify::event('health', 'Circuit breaker: ' . self::BREAKER_GROUPS[$group] . " paused for $hours hours",
            self::BREAKER_GROUPS[$group] . " are paused for $hours hours (" . json_enc($details) . "). The other protections go on; " . ($group === 'decisions'
                ? 'the scan only reports what it would block.' : ($group === 'trap' ? 'traps are matched and scored, pinned ones keep blocking.' : 'requests for unknown host names are refused as before.'))
            . "\nIt resumes by itself; an admin can reset it earlier on the Security page.", "breaker:$group:" . gmdate('YmdHi'));
        if ($group !== 'decisions') State::publish('meta');
    }

    /** Clear every breaker (Security → Reset the breaker). */
    public static function resetBreakers(): void
    {
        $scan = Settings::get('scan', []);
        unset($scan['breakers']);
        Settings::set('scan', array_replace($scan, ['breaker_tripped' => false]));
        State::publish('meta');
    }

    /** The hourly breakers of the honeypots and the unknown-host rule, networks counted once (every analysis round). */
    public static function checkBreakers(): void
    {
        foreach (['trap' => 'trap', 'unknown-host' => 'unknown-host'] as $group => $source) {
            if (self::paused($group)) continue;
            $n = (int)DB::val('SELECT count(DISTINCT ' . self::NET_SQL . ") FROM block_history WHERE source = ? AND created_at > now() - interval '1 hour'", [$source]);
            if ($n >= self::BREAKER_HOURLY) self::trip($group, ['blocks_last_hour' => $n]);
        }
    }

    public static function canEnforce(): bool
    {
        // A model call may outlast an operator switching the scanner to dry-run.
        return AI::settings()['mode'] === 'enforce' && !self::decisionsPaused()
            && (DB::val("SELECT value->>'mode' FROM settings WHERE key = 'ai'") ?? AI::DEFAULTS['mode']) === 'enforce';
    }

    /**
     * Place an automatic block, honouring dry-run and the decisions breaker. Returns the outcome.
     * $firewall false keeps it in nginx (docs/security-hardening.md §6); an address authorised on
     * some sites is kept in nginx anyway (§5).
     */
    public static function auto(string $ip, string $source, string $reason, ?int &$runCount = null, ?bool $firewall = null): string
    {
        if (!self::canEnforce()) return 'would block (dry-run)';
        $today = (int)DB::val('SELECT count(DISTINCT ' . self::NET_SQL . ") FROM block_history WHERE source IN ('ai', 'behaviour') AND created_by = 'system' AND created_at > now() - interval '24 hours'");
        if (($runCount ?? 0) >= self::BREAKER_RUN || $today >= self::BREAKER_DAY) {
            self::trip('decisions', ['run' => (int)($runCount ?? 0), 'day' => $today]);
            return 'capped (circuit breaker)';
        }
        // an address authorised on some sites is blocked in nginx only: its scoped exemption lifts the block there (§5)
        self::add($ip, $source, $reason, null, ($firewall ?? true) && self::trustLevel(explode('/', $ip)[0]) !== 'scoped', 'system');
        if ($runCount !== null) $runCount++;
        return 'blocked';
    }

    /**
     * Add or extend a block (CIDR-aware); records the history. The firewall drops for $share of the
     * block (the setting by default, 1 for the whole block), nginx refuses for all of it: what the
     * address still sends in the nginx phase is seen and counted (docs/security-hardening.md §11.1).
     */
    public static function add(string $ipOrCidr, string $source, string $reason, ?int $secs, bool $firewall, string $by, ?float $share = null): void
    {
        $cidr = str_contains($ipOrCidr, '/') ? (IP::normCidr($ipOrCidr) ?? $ipOrCidr) : IP::clientCidr($ipOrCidr);
        if (IP::neverBlocked($cidr)) return;
        $secs ??= self::escalated($cidr);
        $share = max(0.0, min(1.0, $share ?? self::firewallShare()));
        $fwSecs = $firewall && $share < 1 ? (int)ceil($secs * $share) : null;   // null: the firewall for the whole block
        DB::tx(function () use ($cidr, $source, $reason, $secs, $firewall, $by, $fwSecs) {
            DB::q("INSERT INTO blocks (ip, source, reason, firewall, expires_at, created_by, firewall_until)
                   VALUES (?::cidr, ?, ?, ?, now() + make_interval(secs => ?), ?, CASE WHEN ?::int IS NULL THEN NULL ELSE now() + make_interval(secs => ?::int) END)
                   ON CONFLICT (ip) DO UPDATE SET source = excluded.source, reason = excluded.reason, firewall = excluded.firewall,
                     expires_at = greatest(blocks.expires_at, excluded.expires_at),
                     firewall_until = CASE WHEN excluded.firewall_until IS NULL OR (blocks.firewall AND blocks.firewall_until IS NULL) THEN NULL
                                           ELSE greatest(blocks.firewall_until, excluded.firewall_until) END",
                [$cidr, $source, mb_substr($reason, 0, 300), $firewall, $secs, $by, $fwSecs, $fwSecs]);
            DB::q('INSERT INTO block_history (ip, source, reason, duration_secs, created_by) VALUES (?::cidr, ?, ?, ?, ?)', [$cidr, $source, mb_substr($reason, 0, 300), $secs, $by]);
        });
    }

    /**
     * Blocks whose address kept sending attack-shaped requests (exploit paths) in the nginx phase
     * (docs/security-hardening.md §11.1): the firewall returns for the rest of the block, the block
     * steps up to the next length, a history row says why. Plain volume never re-arms: a NAT with
     * many users retries too. Every analysis round.
     */
    public static function rearmPersistent(): int
    {
        $n = 0;
        foreach (DB::all("SELECT ip::text AS ip, source, nginx_attack_hits, nginx_hits FROM blocks
                WHERE firewall AND firewall_until IS NOT NULL AND firewall_until < now() AND expires_at > now() AND nginx_attack_hits > 0") as $b) {
            $cidr = $b['ip'];
            $secs = self::escalated($cidr);   // the next step: the history holds this block already
            $reason = "kept attacking while blocked in nginx ({$b['nginx_attack_hits']} exploit requests of {$b['nginx_hits']}); firewall again, {$b['source']} block extended";
            DB::tx(function () use ($cidr, $secs, $reason) {
                DB::q('UPDATE blocks SET expires_at = greatest(expires_at, now() + make_interval(secs => ?)), firewall_until = greatest(expires_at, now() + make_interval(secs => ?)),
                         firewall = true, nginx_hits = 0, nginx_attack_hits = 0, reason = ? WHERE ip = ?::cidr', [$secs, $secs, mb_substr($reason, 0, 300), $cidr]);
                DB::q("INSERT INTO block_history (ip, source, reason, duration_secs, created_by) VALUES (?::cidr, 'persist', ?, ?, 'system')", [$cidr, mb_substr($reason, 0, 300), $secs]);
            });
            Audit::log('block.persist', "ip:$cidr", ['secs' => $secs, 'attack_hits' => (int)$b['nginx_attack_hits']]);
            Notify::event('findings', "Blocked address kept attacking: $cidr", "$cidr kept sending exploit requests while its firewall block had ended and nginx still refused it. "
                . "The firewall is back for the rest of the block, which is extended to " . human_secs($secs) . '.', "persist:$cidr");
            $n++;
        }
        if ($n) State::publish('blocked');
        return $n;
    }

    /** An explicit release also cancels older pending nginx decisions for this range. */
    public static function release(string $cidr, ?float $at = null): void
    {
        DB::q('INSERT INTO block_releases (ip, released_at) VALUES (?::cidr, coalesce(to_timestamp(?::double precision), clock_timestamp()))
               ON CONFLICT (ip) DO UPDATE SET released_at = greatest(block_releases.released_at, excluded.released_at)', [$cidr, $at]);
    }

    /** Remove blocks (admin): keeps the history and makes the guard skip it for 30 days. */
    public static function remove(string $cidr, string $reason, bool $trust): int
    {
        $n = Access::unblock($cidr);
        DB::q("UPDATE block_history SET removed_at = now(), removed_by = ?, removed_reason = ? WHERE (ip <<= ?::cidr OR ip >>= ?::cidr) AND removed_at IS NULL",
            [Audit::actor(), $reason ?: null, $cidr, $cidr]);
        if ($trust && !IP::neverBlocked($cidr)) {
            DB::q("INSERT INTO trusted_ips (ip, kind, source, note) VALUES (?::cidr, 'trusted', 'admin', ?) ON CONFLICT (ip) DO UPDATE SET kind = 'trusted', source = 'admin', expires_at = NULL",
                [$cidr, $reason ?: 'trusted when unblocked']);
        }
        Audit::log('unblock', "ip:$cidr", ['reason' => $reason, 'trust' => $trust]);
        State::publish('blocked', 'trusted');
        return $n;
    }
}
