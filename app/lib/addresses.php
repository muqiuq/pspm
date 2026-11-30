<?php
declare(strict_types=1);

/**
 * Address statistics (docs/security-hardening.md §11.3): figures about blocks, re-offence,
 * persistence and trust from the tables the box already keeps; the record of one address or
 * network; the lists of the Security → Addresses tab. Everything here is read-only; the
 * actions next to a record are the existing ones (block, unblock, trust, clear).
 */
final class Addresses
{
    /** Sources of automatic blocks (manual and login are an admin's or the login ban's). */
    public const AUTO = ['ai', 'trap', 'behaviour', 'unknown-host', 'persist'];

    /** The escalation step of a block length: 1 (a day), 2 (a week), 3 (90 days; 30 before 0.6.0). */
    public static function step(int $secs): int
    {
        return $secs <= 86400 ? 1 : ($secs <= 7 * 86400 ? 2 : 3);
    }

    /** An address (as its client key: IPv4 /32, IPv6 /64) or a network as a normalised cidr; null when it is neither. */
    public static function normalise(string $q): ?string
    {
        $q = trim($q);
        if ($q === '') return null;
        if (str_contains($q, '/')) return IP::normCidr($q);
        return IP::valid($q) ? IP::clientCidr($q) : null;
    }

    /** The figures of the tab (30 days unless said otherwise). */
    public static function figures(int $days = 30): array
    {
        $now = DB::one("SELECT count(*) AS total,
                count(*) FILTER (WHERE firewall AND (firewall_until IS NULL OR firewall_until > now())) AS firewall,
                count(*) FILTER (WHERE firewall AND firewall_until IS NOT NULL AND firewall_until <= now()) AS nginx_phase,
                count(*) FILTER (WHERE NOT firewall) AS nginx_only,
                count(*) FILTER (WHERE nginx_hits > 0) AS persistent,
                count(*) FILTER (WHERE nginx_attack_hits > 0) AS attacking
            FROM blocks WHERE expires_at > now()");
        $perDay = [];
        for ($i = $days - 1; $i >= 0; $i--) $perDay[gmdate('Y-m-d', time() - $i * 86400)] = [];
        foreach (DB::all("SELECT (created_at AT TIME ZONE 'UTC')::date::text AS day, source, count(*) AS n FROM block_history
                WHERE created_at > now() - make_interval(days => ?) GROUP BY 1, 2", [$days]) as $r) {
            if (isset($perDay[$r['day']])) $perDay[$r['day']][$r['source']] = (int)$r['n'];
        }
        // re-offence: automatic blocks that ended at least 30 days ago (so the window is complete), and whether the
        // address was blocked again within 30 days of the end; by escalation step
        $reoffence = [1 => ['expired' => 0, 'again' => 0], 2 => ['expired' => 0, 'again' => 0], 3 => ['expired' => 0, 'again' => 0]];
        foreach (DB::all("WITH ended AS (
                    SELECT ip, duration_secs, created_at + make_interval(secs => duration_secs) AS ended_at FROM block_history
                    WHERE created_by = 'system' AND (removed_by IS NULL OR removed_by LIKE 'system%')
                      AND created_at + make_interval(secs => duration_secs) BETWEEN now() - interval '180 days' AND now() - interval '30 days')
                SELECT CASE WHEN duration_secs <= 86400 THEN 1 WHEN duration_secs <= 604800 THEN 2 ELSE 3 END AS step, count(*) AS expired,
                       count(*) FILTER (WHERE EXISTS (SELECT 1 FROM block_history h2 WHERE h2.ip = e.ip AND h2.created_at > e.ended_at
                                                      AND h2.created_at <= e.ended_at + interval '30 days')) AS again
                FROM ended e GROUP BY 1") as $r) {
            $reoffence[(int)$r['step']] = ['expired' => (int)$r['expired'], 'again' => (int)$r['again']];
        }
        foreach ($reoffence as &$s) $s['rate'] = $s['expired'] ? round($s['again'] / $s['expired'], 3) : null;
        unset($s);
        $net = 'CASE WHEN family(ip) = 6 THEN set_masklen(ip, 48) ELSE set_masklen(ip, 24) END';
        return [
            'days' => $days,
            'blocked_now' => array_map('intval', $now),
            'per_day' => $perDay,
            'reoffence' => $reoffence,
            'rearmed' => (int)DB::val("SELECT count(*) FROM block_history WHERE source = 'persist' AND created_at > now() - make_interval(days => ?)", [$days]),
            'repeat_offenders' => (int)DB::val("SELECT count(*) FROM (SELECT ip FROM block_history WHERE created_by = 'system' AND created_at > now() - interval '180 days'
                GROUP BY ip HAVING count(*) >= 2) x"),
            'networks' => array_map(fn($r) => ['net' => $r['net'], 'addresses' => (int)$r['addresses']],
                DB::all("SELECT ($net)::text AS net, count(DISTINCT ip) AS addresses FROM block_history
                    WHERE created_at > now() - make_interval(days => ?) AND masklen(ip) >= CASE WHEN family(ip) = 6 THEN 48 ELSE 24 END
                    GROUP BY 1 HAVING count(DISTINCT ip) >= 2 ORDER BY 2 DESC, 1 LIMIT 10", [$days])),
            'trust' => array_map('intval', DB::one("SELECT count(*) FILTER (WHERE kind = 'trusted') AS trusted,
                    count(*) FILTER (WHERE kind = 'authorised' AND (scopes = '{}' OR '*' = ANY(scopes))) AS authorised,
                    count(*) FILTER (WHERE kind = 'authorised' AND scopes <> '{}' AND NOT ('*' = ANY(scopes))) AS scoped
                FROM trusted_ips WHERE expires_at IS NULL OR expires_at > now()")),
            'cleared' => (int)DB::val('SELECT count(*) FROM cleared_ips WHERE expires_at IS NULL OR expires_at > now()'),
            'banned' => (int)DB::val('SELECT count(*) FROM banned_ips WHERE expires_at > now()'),
            'precision' => Blocks::precision($days),
        ];
    }

    /** The lists of the tab: the blocks now (sorted as asked), repeat offenders, persistent addresses, the last removals. */
    public static function lists(string $sort = 'hits'): array
    {
        $order = match ($sort) { 'until' => 'expires_at DESC', 'newest' => 'created_at DESC', default => 'nginx_attack_hits DESC, nginx_hits DESC, created_at DESC' };
        return [
            'blocked' => DB::all("SELECT ip::text AS ip, source, reason, firewall, expires_at, firewall_until, nginx_hits, nginx_attack_hits, nginx_last_at, created_at, created_by
                FROM blocks WHERE expires_at > now() ORDER BY $order LIMIT 100"),
            'repeat' => DB::all("SELECT ip::text AS ip, count(*) AS n, max(created_at) AS last_at, max(duration_secs) AS longest,
                    string_agg(DISTINCT source, ', ' ORDER BY source) AS sources
                FROM block_history WHERE created_by = 'system' AND created_at > now() - interval '180 days' GROUP BY ip HAVING count(*) >= 2 ORDER BY 2 DESC, 3 DESC LIMIT 50"),
            'persistent' => DB::all("SELECT ip::text AS ip, source, nginx_hits, nginx_attack_hits, nginx_last_at, firewall_until, expires_at FROM blocks
                WHERE expires_at > now() AND nginx_hits > 0 ORDER BY nginx_attack_hits DESC, nginx_hits DESC LIMIT 50"),
            'removals' => DB::all("SELECT ip::text AS ip, source, reason, duration_secs, created_at, removed_at, removed_by, removed_reason FROM block_history
                WHERE removed_at IS NOT NULL ORDER BY removed_at DESC LIMIT 30"),
        ];
    }

    /**
     * The record of one address or network: trust, cleared and ban state, its blocks and history,
     * AI verdicts, behaviour findings, activity per hour (30 days), refused paths and trap hits,
     * login failures, first and last seen. $cidr as normalise() gives it.
     */
    public static function record(string $cidr): array
    {
        $o = ['cidr' => $cidr, 'is_network' => (int)explode('/', $cidr)[1] < (IP::family($cidr) === 6 ? 64 : 32), 'never_blocked' => IP::neverBlocked($cidr)];
        $both = [$cidr, $cidr];
        $o['trust'] = DB::all('SELECT ip::text AS ip, kind, source, note, scopes::text AS scopes, last_seen, expires_at, created_at FROM trusted_ips
            WHERE (ip >>= ?::cidr OR ip <<= ?::cidr) AND (expires_at IS NULL OR expires_at > now()) ORDER BY masklen(ip) DESC', $both);
        $o['trust_level'] = $o['is_network'] ? null : Blocks::trustLevel(explode('/', $cidr)[0]);
        $o['cleared'] = DB::all('SELECT c.ip::text AS ip, c.scope, s.name AS site, l.label AS link, c.expires_at, c.created_at FROM cleared_ips c
            LEFT JOIN sites s ON s.id = c.site_id LEFT JOIN access_links l ON l.id = c.link_id
            WHERE (c.ip >>= ?::cidr OR c.ip <<= ?::cidr) AND (c.expires_at IS NULL OR c.expires_at > now()) ORDER BY c.created_at DESC', $both);
        $o['banned'] = DB::all('SELECT ip::text AS ip, reason, expires_at, created_at FROM banned_ips WHERE (ip >>= ?::cidr OR ip <<= ?::cidr) AND expires_at > now()', $both);
        $o['blocks'] = DB::all('SELECT ip::text AS ip, source, reason, firewall, expires_at, firewall_until, nginx_hits, nginx_attack_hits, nginx_last_at, created_at, created_by
            FROM blocks WHERE (ip >>= ?::cidr OR ip <<= ?::cidr) AND expires_at > now() ORDER BY created_at DESC', $both);
        $o['history'] = array_map(fn($h) => $h + ['step' => self::step((int)$h['duration_secs'])],
            DB::all('SELECT id, ip::text AS ip, source, reason, duration_secs, created_by, created_at, removed_at, removed_by, removed_reason FROM block_history
                WHERE ip >>= ?::cidr OR ip <<= ?::cidr ORDER BY created_at DESC LIMIT 50', $both));
        $o['rearms'] = count(array_filter($o['history'], fn($h) => $h['source'] === 'persist'));
        // the subject of a scan verdict is a cidr (an address's client key or a network); a behaviour verdict's is "ip:<cidr>"
        $o['verdicts'] = DB::all("SELECT id, kind, subject, verdict, confidence, reason, outcome, model, created_at, verify_verdict, verify_confidence, verify_reason, verify_model
            FROM ai_verdicts WHERE (kind = 'verdict' AND subject ~ '^[0-9a-fA-F.:]+(/[0-9]+)?$' AND (CASE WHEN subject ~ '^[0-9a-fA-F.:]+(/[0-9]+)?$' THEN subject::cidr END) && ?::cidr)
               OR (kind = 'behaviour' AND subject = ?) ORDER BY created_at DESC LIMIT 30", [$cidr, "ip:$cidr"]);
        $o['findings'] = DB::all("SELECT id, actor, pattern, class, risk, confidence, authorised, status, deadline, acted_by, acted_at, note, created_at FROM risk_findings
            WHERE actor_type = 'ip' AND actor ~ '^[0-9a-fA-F.:]+(/[0-9]+)?$' AND (CASE WHEN actor ~ '^[0-9a-fA-F.:]+(/[0-9]+)?$' THEN actor::cidr END) && ?::cidr
            ORDER BY created_at DESC LIMIT 30", [$cidr]);
        // activity per hour, merged over the addresses of a network
        $hours = []; $tot = ['req' => 0, 'denied' => 0, 's404' => 0, 'exploits' => 0, 'unknown' => 0, 'xs_req' => 0, 'posts' => 0, 'bytes' => 0];
        $tags = $outs = $paths = $uas = $sites = []; $first = $last = null; $addresses = [];
        foreach (DB::all('SELECT ip::text AS ip, hour, data FROM ip_activity WHERE ip >>= ?::cidr OR ip <<= ?::cidr ORDER BY hour LIMIT 5000', $both) as $r) {
            $d = json_dec($r['data']) ?: [];
            $addresses[$r['ip']] = true;
            $h = &$hours[substr($r['hour'], 0, 13)];
            $h ??= ['hour' => $r['hour'], 'req' => 0, 'denied' => 0, 's404' => 0, 'exploits' => 0, 'xs_req' => 0];
            foreach (['req', 'denied', 's404', 'exploits', 'xs_req'] as $k) $h[$k] += (int)($d[$k] ?? 0);
            unset($h);
            foreach (array_keys($tot) as $k) $tot[$k] += (int)($d[$k] ?? 0);
            foreach ((array)($d['tags'] ?? []) as $k => $n) $tags[$k] = ($tags[$k] ?? 0) + (int)$n;
            foreach ((array)($d['out'] ?? []) as $k => $n) $outs[$k] = ($outs[$k] ?? 0) + (int)$n;
            foreach ((array)($d['paths'] ?? []) as $k => $n) $paths[$k] = ($paths[$k] ?? 0) + (int)$n;
            foreach ((array)($d['uas'] ?? []) as $k => $n) $uas[$k] = ($uas[$k] ?? 0) + (int)$n;
            foreach ((array)($d['sites'] ?? []) as $k => $_) $sites[$k] = true;
            $first ??= $r['hour']; $last = $r['hour'];
        }
        arsort($tags); arsort($outs); arsort($paths); arsort($uas);
        $o['activity'] = ['hours' => array_values($hours), 'totals' => $tot, 'tags' => $tags, 'outcomes' => $outs, 'paths' => array_slice($paths, 0, 20, true),
            'user_agents' => array_slice($uas, 0, 5, true), 'sites' => array_keys($sites), 'addresses' => count($addresses), 'first_at' => $first, 'last_at' => $last];
        // refused paths with this address among the askers (attack_paths keeps up to 50 askers per path and day); trap hits among them
        $o['refused_paths'] = $o['is_network'] ? [] : DB::all("SELECT a.host, a.path, max(a.day)::text AS day, sum((a.data->>'refused')::int) AS refused,
                bool_or(EXISTS (SELECT 1 FROM traps t WHERE t.state IN ('active', 'shadow') AND (t.host = '*' OR t.host = a.host)
                    AND ((t.kind = 'exact' AND t.path = a.path) OR (t.kind = 'prefix' AND a.path LIKE t.path || '%')))) AS trap
            FROM attack_paths a WHERE jsonb_exists(a.data->'ips', ?) AND a.day > now() - interval '30 days' GROUP BY a.host, a.path ORDER BY 4 DESC LIMIT 20", [$cidr]);
        $o['trap_hits'] = (int)DB::val('SELECT coalesce(sum(hits), 0) FROM trap_shadow_hits WHERE ip >>= ?::cidr OR ip <<= ?::cidr', $both)
            + count(array_filter($o['history'], fn($h) => $h['source'] === 'trap'));
        $lf = DB::one('SELECT count(*) AS n, max(at) AS last_at, min(at) AS first_at FROM login_failures WHERE ip <<= ?::cidr', [$cidr]);
        $o['login_failures'] = ['count' => (int)$lf['n'], 'last_at' => $lf['last_at'], 'first_at' => $lf['first_at']];
        $firsts = array_filter([$first, $lf['first_at'], $o['history'] ? end($o['history'])['created_at'] : null]);
        $lasts = array_filter([$last, $lf['last_at'], $o['history'][0]['created_at'] ?? null, $o['blocks'][0]['nginx_last_at'] ?? null]);
        $o['first_seen'] = $firsts ? min($firsts) : null;
        $o['last_seen'] = $lasts ? max($lasts) : null;
        return $o;
    }
}
