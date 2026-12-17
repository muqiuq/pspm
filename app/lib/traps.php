<?php
declare(strict_types=1);

/**
 * Honeypots (plan §15.5): request paths only attackers ask for. The first request to an
 * active trap from an untrusted address blocks it at once (block.lua); the fast pass makes
 * the block permanent-ish and puts it into the firewall.
 */
final class Traps
{
    public const MAX_ACTIVE = 300;         // only the 300 best are active (docs/security-ai-improvements.md §1)
    public const SWAP_MARGIN = 1.2;        // a waiting trap replaces an active one only with a 20 % higher score
    public const MIN_PREFIX = 5;
    /** Promotion (docs/security-hardening.md §4.3): votes, known-bad attackers, time in shadow. */
    public const TRACKS = ['fast' => ['votes' => 1, 'attackers' => 3, 'shadow_secs' => 2 * 3600],
                           'standard' => ['votes' => 3, 'attackers' => 5, 'shadow_secs' => 12 * 3600]];
    public const VETOES_REJECT = 3;   // ordinary-visitor vetoes before a trap is rejected (§4.2)

    /**
     * Paths browsers and crawlers request on their own, or that belong to the server: never traps
     * (docs/security-hardening.md §4.1). A prefix that covers one of them is refused as well.
     */
    public const NEVER_EXACT = ['/', '/index.html', '/favicon.ico', '/robots.txt', '/ads.txt', '/app-ads.txt', '/humans.txt', '/security.txt',
        '/browserconfig.xml', '/manifest.json', '/site.webmanifest', '/manifest.webmanifest', '/sw.js', '/service-worker.js', '/opensearch.xml',
        '/crossdomain.xml', '/apple-app-site-association'];
    public const NEVER_PREFIX = ['/.pspm/', '/.well-known/', '/apple-touch-icon', '/favicon', '/sitemap'];

    public static function enabled(): bool { return (bool)(Settings::get('traps', [])['enabled'] ?? true); }

    /** Is this path, or what a prefix would cover, one browsers and crawlers request on their own? */
    public static function neverTrap(string $kind, string $path): bool
    {
        $path = strtolower($path);
        if (in_array($path, self::NEVER_EXACT, true) || $path === '/.pspm') return true;
        foreach (self::NEVER_PREFIX as $p) if (str_starts_with($path, $p) || ($kind === 'prefix' && str_starts_with($p, $path))) return true;
        if ($kind === 'prefix') foreach (self::NEVER_EXACT as $p) if (str_starts_with($p, $path)) return true;
        return false;
    }

    public static function validPath(string $kind, string $path): ?string
    {
        $path = strtolower(trim($path));
        if (!preg_match('#^/[a-z0-9._~!*\'()@:+,=&%/-]*$#', $path)) return null;
        if ($kind === 'prefix' && strlen($path) < self::MIN_PREFIX) return null;
        if (self::neverTrap($kind, $path)) return null;
        return $path;
    }

    /**
     * What the backends answered for requests matching the trap (plan §15.5):
     * 'rejected' (a backend served it), 'fast' (only 404/410 everywhere), 'standard' (never asked).
     */
    public static function evidence(string $host, string $kind, string $path): string
    {
        $where = $kind === 'exact' ? 'path = ?' : 'path LIKE ?';
        $arg = $kind === 'exact' ? $path : str_replace(['%', '_'], ['\%', '\_'], $path) . '%';
        $sql = "SELECT data FROM attack_paths WHERE $where" . ($host === '*' ? '' : ' AND host = ?') . " AND day > now() - interval '30 days'";
        $asked = false;
        foreach (DB::all($sql, $host === '*' ? [$arg] : [$arg, $host]) as $r) {
            foreach ((json_dec($r['data'])['ust'] ?? []) as $code => $n) {
                $asked = true;
                if (!in_array((int)$code, [404, 410], true)) return 'rejected';
            }
        }
        return $asked ? 'fast' : 'standard';
    }

    public static function add(string $host, string $kind, string $path, string $state, string $by, string $note = ''): ?int
    {
        $p = self::validPath($kind, $path);
        if (!$p) return null;
        $track = self::evidence($host, $kind, $p);
        if ($track === 'rejected') $state = 'rejected';
        // without a verifier a model's proposal is a proposal, not evidence: the standard track (docs/security-hardening.md §4.3)
        if ($track === 'fast' && $by === 'ai' && !AI::configured('verify')) $track = 'standard';
        $id = DB::val("INSERT INTO traps (host, kind, path, state, track, note, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)
                       ON CONFLICT (host, kind, path) DO UPDATE SET updated_at = now() RETURNING id",
            [$host, $kind, $p, $state, $track === 'rejected' ? 'standard' : $track, $note, $by]);
        return (int)$id;
    }

    /**
     * An admin's decision. Activating makes the trap eligible (the daily ranking can still let a
     * better one take its place unless it is pinned); moving it to shadow makes it earn its
     * shadow period again, so the ranking does not bring it straight back.
     */
    public static function setState(int $id, string $state): void
    {
        if ($state === 'active') {
            $t = DB::one('SELECT * FROM traps WHERE id = ?', [$id]);
            if (!$t || $t['state'] === 'rejected') throw new InvalidArgumentException('A rejected trap cannot be activated: a backend serves this path.');
            if ((int)DB::val("SELECT count(*) FROM traps WHERE state = 'active'") >= self::MAX_ACTIVE) {
                throw new InvalidArgumentException(self::MAX_ACTIVE . ' traps are active already (the best by score). Disable one first, or wait for the daily ranking.');
            }
        }
        DB::q("UPDATE traps SET state = ?, shadow_since = CASE WHEN ? = 'shadow' THEN now() ELSE shadow_since END,
                 eligible_at = CASE WHEN ? = 'active' THEN coalesce(eligible_at, now()) WHEN ? = 'shadow' THEN NULL ELSE eligible_at END,
                 updated_at = now() WHERE id = ?", [$state, $state, $state, $state, $id]);
        Audit::log('trap.' . $state, "trap:$id");
        self::rank(false);
        State::publish('traps');
    }

    /** Pin or unpin: pinned traps are always active and count towards the 300. */
    public static function pin(int $id): bool
    {
        $pinned = (bool)DB::val('SELECT pinned FROM traps WHERE id = ?', [$id]);
        if (!$pinned && (int)DB::val('SELECT count(*) FROM traps WHERE pinned') >= self::MAX_ACTIVE) {
            throw new InvalidArgumentException('At most ' . self::MAX_ACTIVE . ' pinned traps.');
        }
        DB::q("UPDATE traps SET pinned = NOT pinned, eligible_at = coalesce(eligible_at, now()), updated_at = now() WHERE id = ? AND state NOT IN ('rejected', 'disabled', 'retired')", [$id]);
        Audit::log($pinned ? 'trap.unpin' : 'trap.pin', "trap:$id");
        self::rank(false);
        State::publish('traps');
        return !$pinned;
    }

    /** Score over 30 days: distinct attackers × 1.5 on the fast track × 1.2 for scope "*" × recency. */
    public static function score(string $track, string $host, int $attackers, int $lastSeen): float
    {
        $age = time() - $lastSeen;
        $recency = $lastSeen <= 0 ? 0.2 : ($age <= 7 * 86400 ? 1.0 : ($age <= 30 * 86400 ? 0.5 : 0.2));
        return round($attackers * ($track === 'fast' ? 1.5 : 1.0) * ($host === '*' ? 1.2 : 1.0) * $recency, 3);
    }

    /**
     * Only the 300 best are active. Pinned traps always are and count towards the 300. Free
     * places are filled every round with the best eligible traps; with $swap (once a day and
     * after mining) a waiting trap takes the place of the worst active one when its score is
     * at least 20 % higher, so traps do not flap. Writes each trap's rank.
     * @return array{activated: int, deactivated: int}
     */
    public static function rank(bool $swap, bool $activate = true): array
    {
        $r = ['activated' => 0, 'deactivated' => 0];
        $pinned = $active = $waiting = [];
        foreach (DB::all("SELECT id, state, pinned, score, eligible_at FROM traps WHERE state IN ('active', 'shadow')") as $t) {
            $t['score'] = (float)$t['score'];
            if ($t['pinned']) $pinned[] = $t;
            elseif ($t['state'] === 'active') $active[] = $t;
            elseif ($t['eligible_at'] !== null) $waiting[] = $t;
        }
        $desc = fn($a, $b) => [$b['score'], $a['id']] <=> [$a['score'], $b['id']];
        usort($active, $desc);
        usort($waiting, $desc);
        $set = function (array $t, string $state) use (&$r) {
            DB::q('UPDATE traps SET state = ?, updated_at = now() WHERE id = ?', [$state, $t['id']]);
            $r[$state === 'active' ? 'activated' : 'deactivated']++;
        };
        foreach ($pinned as $t) if ($t['state'] !== 'active') $set($t, 'active');   // pinned: always active
        $slots = max(0, self::MAX_ACTIVE - count($pinned));
        while (count($active) > $slots) { $t = array_pop($active); $set($t, 'shadow'); $waiting[] = $t; }   // fewer places than active traps
        usort($waiting, $desc);
        if ($activate) {
            while (count($active) < $slots && $waiting) { $t = array_shift($waiting); $set($t, 'active'); $active[] = $t; }
            while ($swap && $active && $waiting) {
                $worst = $active[count($active) - 1];
                $best = $waiting[0];
                if (!($best['score'] > $worst['score'] && $best['score'] >= self::SWAP_MARGIN * $worst['score'])) break;
                array_pop($active); array_shift($waiting);
                $set($worst, 'shadow'); $set($best, 'active');
                $active[] = $best; $waiting[] = $worst;
                usort($active, $desc); usort($waiting, $desc);
            }
        }
        // ranks: pinned first, then every active and waiting trap by score
        usort($pinned, $desc);
        $all = array_merge($pinned, (function () use ($active, $waiting, $desc) { $x = array_merge($active, $waiting); usort($x, $desc); return $x; })());
        $ids = array_map(fn($t) => (int)$t['id'], $all);
        DB::q('UPDATE traps SET rank = NULL WHERE rank IS NOT NULL AND NOT (id = ANY (CAST(? AS bigint[])))', ['{' . implode(',', $ids) . '}']);
        if ($ids) DB::q('UPDATE traps t SET rank = v.r FROM unnest(CAST(? AS bigint[]), CAST(? AS int[])) AS v(id, r) WHERE t.id = v.id AND t.rank IS DISTINCT FROM v.r',
            ['{' . implode(',', $ids) . '}', '{' . implode(',', range(1, count($ids))) . '}']);
        return $r;
    }

    /** Lifecycle, safety and mining; run by the full scan round. */
    public static function maintain(bool $runNow = false): array
    {
        $st = ['activated' => 0, 'deactivated' => 0, 'disabled' => 0, 'retired' => 0, 'mined' => 0, 'vetoed' => 0];
        if (!self::enabled()) return $st + ['enabled' => false];
        // The trap breaker (docs/security-hardening.md §3.1) is Blocks::checkBreakers(): 200 networks blocked by
        // traps within an hour pause trap blocking for a while (nginx reads traps_pause_until from the meta
        // snapshot; pinned traps keep blocking). Traps stay active and keep scoring meanwhile.
        $st['swept'] = self::sweep();
        $verifier = AI::configured('verify');
        foreach (DB::all("SELECT * FROM traps WHERE state IN ('proposed', 'shadow', 'active')") as $t) {
            $ev = self::evidence($t['host'], $t['kind'], $t['path']);
            if ($ev === 'rejected') {   // a backend serves this path: never a trap
                DB::q("UPDATE traps SET state = CASE WHEN state = 'active' THEN 'disabled' ELSE 'rejected' END, updated_at = now() WHERE id = ?", [$t['id']]);
                $st['disabled']++;
                continue;
            }
            // the ordinary-visitor veto (docs/security-hardening.md §4.2): somebody who looks like a visitor asked for it in shadow
            if ($t['state'] === 'shadow' && ($veto = self::vetoedBy($t)) !== null) {
                DB::q("UPDATE traps SET state = CASE WHEN vetoes + 1 >= ? THEN 'rejected' ELSE 'proposed' END, votes = 0, eligible_at = NULL, shadow_since = NULL,
                         vetoes = vetoes + 1, note = ?, updated_at = now() WHERE id = ?", [self::VETOES_REJECT, "requested by an ordinary visitor ($veto)", $t['id']]);
                DB::q('DELETE FROM trap_shadow_hits WHERE trap_id = ?', [$t['id']]);
                Audit::log('trap.veto', 'trap:' . $t['id'], ['by' => $veto, 'path' => $t['host'] . ' ' . $t['path']]);
                $st['vetoed']++;
                continue;
            }
            // without a verifier a model's proposal takes the standard track whatever the backends answered (§4.3)
            $track = $ev === 'fast' && $t['created_by'] === 'ai' && !$verifier ? 'standard' : $ev;
            $tr = self::TRACKS[$track];
            [$attackers, $lastDay] = self::attackers($t['host'], $t['kind'], $t['path']);
            $lastSeen = max((int)strtotime((string)($t['last_hit_at'] ?? '')), $lastDay ? (int)strtotime("$lastDay 23:59:59 UTC") : 0);
            DB::q('UPDATE traps SET track = ?, attackers = ?, score = ? WHERE id = ?', [$track, $attackers, self::score($track, $t['host'], $attackers, $lastSeen), $t['id']]);
            if ($t['state'] === 'proposed' && (int)$t['votes'] >= $tr['votes'] && $attackers >= $tr['attackers']) {
                DB::q("UPDATE traps SET state = 'shadow', shadow_since = now(), updated_at = now() WHERE id = ?", [$t['id']]);
            } elseif ($t['state'] === 'shadow' && $t['eligible_at'] === null && $t['shadow_since'] && time() - strtotime($t['shadow_since']) >= $tr['shadow_secs']) {
                DB::q('UPDATE traps SET eligible_at = now() WHERE id = ?', [$t['id']]);   // the ranking decides whether it is active
            } elseif ($t['state'] === 'active' && !$t['pinned'] && strtotime($t['last_hit_at'] ?? $t['updated_at']) < time() - 90 * 86400) {
                DB::q("UPDATE traps SET state = 'retired', updated_at = now() WHERE id = ?", [$t['id']]);
                $st['retired']++;
            }
        }
        if (!Blocks::canEnforce()) return $st;
        // scope: a pattern seen on at least 3 hosts applies to every host
        foreach (DB::all("SELECT kind, path, count(DISTINCT host) AS n FROM traps WHERE host <> '*' AND state IN ('shadow', 'active') GROUP BY kind, path HAVING count(DISTINCT host) >= 3") as $r) {
            self::add('*', $r['kind'], $r['path'], 'shadow', 'system', 'seen on ' . $r['n'] . ' hosts');
        }
        $last = SecScan::state('last_mining');
        $refused = (int)DB::val("SELECT count(*) FROM attack_paths WHERE day >= current_date - 1");
        $mined = false;
        if (($runNow || !$last || time() - strtotime($last['at']) >= 3 * 3600) && $refused > 0 && AI::available()) {
            $st['mined'] = self::mine();
            SecScan::setState('last_mining', ['at' => gmdate('c')]);
            $mined = true;
        }
        // the 300 best: free places every round; swaps once a day and after mining
        $lastRank = SecScan::state('last_trap_ranking');
        $daily = $runNow || $mined || !$lastRank || time() - strtotime($lastRank['at']) >= 86400;
        $r = self::rank($daily, true);
        if ($daily) SecScan::setState('last_trap_ranking', ['at' => gmdate('c')]);
        $st['activated'] += $r['activated'];
        $st['deactivated'] += $r['deactivated'];
        return $st;
    }

    /** The mining items a proposal is about (the verifier needs these, not all 300). */
    private static function evidenceFor(array $props, array $items): array
    {
        return array_values(array_filter($items, function ($it) use ($props) {
            $p = (string)($it['untrusted']['path'][0] ?? '');
            foreach ($props as $x) if ($x['kind'] === 'exact' ? $p === $x['path'] : str_starts_with($p, $x['path'])) return true;
            return false;
        }));
    }

    /** Distinct known-bad attacking addresses over 30 days (trap hits included), and the last day one was seen. */
    private static function attackers(string $host, string $kind, string $path): array
    {
        $where = $kind === 'exact' ? 'path = ?' : 'path LIKE ?';
        $arg = $kind === 'exact' ? $path : str_replace(['%', '_'], ['\%', '\_'], $path) . '%';
        $ips = [];
        $last = null;
        foreach (DB::all("SELECT day::text AS day, data FROM attack_paths WHERE $where" . ($host === '*' ? '' : ' AND host = ?') . " AND day > now() - interval '30 days'",
            $host === '*' ? [$arg] : [$arg, $host]) as $r) {
            foreach (array_keys(json_dec($r['data'])['ips'] ?? []) as $ip) $ips[$ip] = true;
            if ($last === null || $r['day'] > $last) $last = $r['day'];
        }
        return [count(self::knownBad(array_keys($ips))), $last];
    }

    private static array $badCache = [];

    /**
     * Of these client keys, the ones that count as attackers (docs/security-hardening.md §4.3): they
     * carried an exploit tag or were refused in the last 30 days, or were blocked. A key that merely
     * got a 404 does not make a trap.
     */
    public static function knownBad(array $keys): array
    {
        $keys = array_values(array_filter($keys, fn($k) => (bool)IP::parseCidr((string)$k)));
        $todo = array_values(array_filter($keys, fn($k) => !array_key_exists($k, self::$badCache)));
        if ($todo) {
            $arr = '{' . implode(',', $todo) . '}';
            $bad = array_column(DB::all("SELECT DISTINCT ip::text AS ip FROM ip_activity WHERE ip = ANY(CAST(? AS cidr[])) AND hour > now() - interval '30 days'
                    AND (jsonb_typeof(data->'tags') = 'object' OR coalesce((data->>'denied')::int, 0) > 0)
                UNION SELECT DISTINCT ip::text FROM block_history WHERE ip = ANY(CAST(? AS cidr[])) AND created_at > now() - interval '30 days'", [$arr, $arr]), 'ip');
            foreach ($todo as $k) self::$badCache[$k] = in_array($k, $bad, true);
        }
        return array_values(array_filter($keys, fn($k) => self::$badCache[$k]));
    }

    /**
     * Was this address an ordinary visitor in the given hours (docs/security-hardening.md §4.2)? It was served
     * at least 5 answers that were neither refused nor 404, fewer than a fifth of its requests were 404, it
     * was never refused, and it carried no exploit tag beyond $ownTags (the trap's own path). Requests a
     * browser made while following another page do not count as served.
     */
    private static function ordinary(string $cidr, string $hours, array $params, array $ownTags): bool
    {
        $req = $s404 = $denied = $s5xx = $xs = 0;
        $tags = [];
        foreach (DB::all("SELECT data FROM ip_activity WHERE ip = ?::cidr AND $hours", [$cidr, ...$params]) as $r) {
            $d = json_dec($r['data']);
            $req += (int)($d['req'] ?? 0); $s404 += (int)($d['s404'] ?? 0); $denied += (int)($d['denied'] ?? 0);
            $s5xx += (int)($d['s5xx'] ?? 0); $xs += (int)($d['xs_req'] ?? 0);
            foreach ((array)($d['tags'] ?? []) as $t => $_) $tags[$t] = true;
        }
        $served = $req - $s404 - $denied - $s5xx - $xs;
        return $served >= 5 && $denied === 0 && $s404 < 0.2 * $req && !array_diff(array_keys($tags), $ownTags);
    }

    /** An ordinary visitor in the 24 hours before this hour (the hits of this hour are not yet in, or are the trap hit itself). */
    public static function ordinaryBefore(string $cidr): bool
    {
        return self::ordinary($cidr, "hour >= date_trunc('hour', now()) - interval '24 hours' AND hour < date_trunc('hour', now())", [], []);
    }

    /** Who vetoes a shadow trap: an ordinary visitor that requested it on that day, or null. */
    private static function vetoedBy(array $t): ?string
    {
        $own = SecScan::tags($t['path']);
        foreach (DB::all("SELECT ip::text AS ip, day::text AS day FROM trap_shadow_hits WHERE trap_id = ? AND day > current_date - 30 ORDER BY day DESC, hits DESC LIMIT 50", [$t['id']]) as $h) {
            if (self::ordinary($h['ip'], 'hour >= ?::date AND hour < ?::date + 1', [$h['day'], $h['day']], $own)) return "{$h['ip']} on {$h['day']}";
        }
        return null;
    }

    /**
     * An active trap hit by an address that was an ordinary visitor before (docs/security-hardening.md
     * §4.2): the trap is wrong, not the visitor. Disabled unless pinned (the admin's word), said so;
     * the caller leaves the address unblocked.
     */
    public static function falseTrap(int $id, string $cidr): void
    {
        $t = DB::one('SELECT * FROM traps WHERE id = ?', [$id]);
        if (!$t) return;
        if (!$t['pinned']) DB::q("UPDATE traps SET state = 'disabled', note = ?, updated_at = now() WHERE id = ? AND state = 'active'", ["hit by an ordinary visitor ($cidr): disabled", $id]);
        Audit::log('trap.false', "trap:$id", ['ip' => $cidr, 'pinned' => (bool)$t['pinned'], 'path' => $t['host'] . ' ' . $t['path']]);
        Notify::event('findings', "Honeypot {$t['path']} hit by an ordinary visitor",
            "Address $cidr, an ordinary visitor in the last 24 hours, requested the active honeypot {$t['host']} {$t['path']}. "
            . ($t['pinned'] ? 'The trap is pinned and stays active.' : 'The trap is disabled.') . " The address is not blocked.\nCheck the trap on Security → Honeypots.", "trap-false:$id");
        // The ingest job publishes the changed traps after its transaction commits.
    }

    /** Once after the update: traps on the paths browsers and crawlers request on their own are rejected (docs/security-hardening.md §4.1). */
    private static function sweep(): int
    {
        if (SecScan::state('trap_sweep_v1')) return 0;
        $swept = [];
        foreach (DB::all("SELECT id, host, kind, path FROM traps WHERE state IN ('proposed', 'shadow', 'active', 'disabled')") as $t) {
            if (!self::neverTrap($t['kind'], $t['path'])) continue;
            DB::q("UPDATE traps SET state = 'rejected', note = 'browser or crawler path', updated_at = now() WHERE id = ?", [$t['id']]);
            $swept[] = $t['host'] . ' ' . $t['path'];
        }
        if ($swept) {
            Audit::log('trap.sweep', null, ['rejected' => $swept]);
            Notify::event('health', count($swept) . ' honeypots rejected: paths browsers and crawlers request on their own',
                "These traps could block ordinary visitors and are rejected:\n" . implode("\n", $swept), 'trap-sweep');
            State::publish('traps');
        }
        SecScan::setState('trap_sweep_v1', ['at' => gmdate('c'), 'rejected' => count($swept)]);
        return count($swept);
    }

    /** Ask the AI for trap patterns in the refused paths of the last 24 h; one vote per pattern and 3-hour window. */
    private static function mine(): int
    {
        $rows = DB::all("SELECT host, path, data FROM attack_paths WHERE day >= current_date - 1 ORDER BY (data->>'refused')::int DESC NULLS LAST LIMIT 2000");
        if (!$rows) return 0;
        // paths that already match a trap (any state, rejected included) are not new material
        $known = DB::all("SELECT host, kind, path FROM traps WHERE state IN ('proposed', 'shadow', 'active', 'rejected', 'disabled')");
        $isKnown = function (string $host, string $path) use ($known): bool {
            foreach ($known as $t) {
                if ($t['host'] !== '*' && $t['host'] !== $host) continue;
                if ($t['kind'] === 'exact' ? $path === $t['path'] : str_starts_with($path, $t['path'])) return true;
            }
            return false;
        };
        // one item per host and path over today and yesterday
        $agg = [];
        foreach ($rows as $r) {
            if ($isKnown($r['host'], $r['path'])) continue;
            $d = json_dec($r['data']);
            $a = &$agg[$r['host'] . "\0" . $r['path']];
            $a ??= ['host' => $r['host'], 'path' => $r['path'], 'total' => 0, 'refused' => 0, 'ust' => [], 'ips' => []];
            $a['total'] += (int)($d['total'] ?? 0); $a['refused'] += (int)($d['refused'] ?? 0);
            foreach ((array)($d['ust'] ?? []) as $code => $n) $a['ust'][(string)$code] = ($a['ust'][(string)$code] ?? 0) + (int)$n;
            foreach (array_keys((array)($d['ips'] ?? [])) as $ip) $a['ips'][$ip] = true;
            unset($a);
        }
        if (!$agg) return 0;
        uasort($agg, fn($x, $y) => $y['refused'] <=> $x['refused']);
        $ps = AI::pseudonymiser();
        $items = [];
        foreach (array_slice($agg, 0, 300) as $a) {
            $items[] = ['host' => $ps->of('host', $a['host']), 'path' => [AI::scrubPath($a['path'])], 'requests' => $a['total'],
                'refused' => $a['refused'], 'backend_answers' => $a['ust'] ?: new stdClass(), 'clients' => count($a['ips'])];
        }
        [$items, , $checked] = AI::shield($items, ['path' => 200]);   // the injection check
        if (!$checked) {
            // mining needs the paths themselves, and no attacker-written text leaves the box without a working check
            // (docs/security-hardening.md §7.2): said once per mining, where the verdicts are read
            DB::q("INSERT INTO ai_verdicts (kind, subject, verdict, answer, model, outcome) VALUES ('mining', 'traps', 'patterns', '{}', ?, ?)",
                [AI::settings()['model'], 'no injection check configured or reachable: no paths are sent, the mining waits (Settings → Models, injection check)']);
            return 0;
        }
        $items = array_values(array_filter($items, fn($x) => ($x['untrusted']['path'] ?? []) !== [] && $x['untrusted']['path'][0] !== AI::REMOVED));
        if (!$items) return 0;
        $sys = 'You design honeypot rules for a reverse proxy. From refused request paths, propose patterns that only attackers request '
            . '(e.g. /.env, /.git/config, /wp-login.php on sites without WordPress). Never propose paths a real application may serve, '
            . 'or anything a backend answered with something other than 404/410. Propose at most 10 patterns. Answer only JSON: {"patterns":[{"host":"host-1 or *",'
            . '"kind":"exact|prefix","path":"/...","reason":"short"}]}' . AI::UNTRUSTED_NOTE;
        $vsys = 'You review honeypot rules proposed for a reverse proxy: request paths that only attackers ask for. For each proposal decide "confirm" or '
            . '"reject"; reject anything a real application, user, crawler or monitoring system might request. Answer only JSON: '
            . '{"decisions":[{"p":"p-1","decision":"confirm|reject","reason":"short"}]}' . AI::UNTRUSTED_NOTE . AI::VERIFY_NOTE;
        $window = gmdate('Y-m-d\TH:00:00\Z', intdiv(time(), 10800) * 10800);
        $n = 0;
        // small requests: 6 × "Items per request" paths each (60 by default), about 12 KB, at most 10 patterns back
        $batches = AI::batches($items, 6 * (int)AI::settings()['batch']);
        foreach ($batches as $bi => $batch) {
            if (!AI::available() || !AI::budgetLeft()) break;   // the rest waits for the next mining
            $label = ($bi + 1) . '/' . count($batches);
            $batch = array_values($batch);
            try { [$ans, $callId] = AI::call('main', 'honeypots', $sys, ['paths' => $batch], $ps, 'patterns', $label); }   // logged in the AI log
            catch (Throwable $e) { break; }
            $props = [];
            foreach (array_slice((array)($ans['patterns'] ?? []), 0, 10) as $p) {
                if (!is_array($p)) continue;
                $kind = in_array($p['kind'] ?? '', ['exact', 'prefix'], true) ? $p['kind'] : 'exact';
                if (!self::validPath($kind, (string)($p['path'] ?? ''))) continue;
                // scope * comes only from the three-hosts rule (§4.3): a proposal for every host stands per host of its evidence
                $hosts = [];
                if (($p['host'] ?? '*') === '*') {
                    foreach (self::evidenceFor([['kind' => $kind, 'path' => (string)$p['path']]], $batch) as $it) if ($h = $ps->reverse((string)$it['host'])) $hosts[$h] = true;
                } elseif ($h = $ps->reverse((string)$p['host'])) $hosts[$h] = true;
                foreach (array_keys($hosts) as $host) {
                    $props['p-' . (count($props) + 1)] = ['host' => $host, 'kind' => $kind, 'path' => (string)$p['path'], 'reason' => (string)($p['reason'] ?? '')];
                }
            }
            // the verifier: a proposal counts as a vote only when it agrees (docs/security-ai-improvements.md §3)
            $rejected = 0;
            $verifyCall = null;
            $verifyFailed = false;
            $proposed = count($props);
            if ($props && AI::configured('verify')) {
                $ok = [];
                try {
                    if (!AI::available('verify')) throw new RuntimeException('verification model not available');
                    [$vans, $verifyCall] = AI::call('verify', 'verify', $vsys, ['proposals' => array_map(fn($k, $x) => ['p' => $k, 'host' => $x['host'] === '*' ? '*' : $ps->of('host', $x['host']),
                        'kind' => $x['kind'], 'path' => $x['path'], 'reason' => AI::untrusted($x['reason'], 200)], array_keys($props), $props),
                        'evidence' => self::evidenceFor($props, $batch)], $ps, 'decisions', $label);
                    foreach ((array)($vans['decisions'] ?? []) as $d) if (is_array($d) && ($d['decision'] ?? '') === 'confirm' && isset($props[$d['p'] ?? ''])) $ok[$d['p']] = true;
                } catch (Throwable) {
                    $verifyFailed = true;   // no answer from the verifier: no votes from this batch (the AI log has the error)
                }
                $rejected = count($props) - count($ok);
                $props = array_intersect_key($props, $ok);
            }
            $votes = 0;
            foreach ($props as $p) {
                $id = self::add($p['host'], $p['kind'], $p['path'], 'proposed', 'ai', mb_substr($p['reason'], 0, 200));
                if (!$id) continue;
                if (DB::q('INSERT INTO trap_votes (trap_id, window_start) VALUES (?, ?) ON CONFLICT DO NOTHING', [$id, $window])->rowCount()) {
                    DB::q('UPDATE traps SET votes = votes + 1 WHERE id = ?', [$id]);
                    $votes++;
                }
            }
            $n += $votes;
            DB::q("INSERT INTO ai_verdicts (kind, subject, verdict, answer, model, outcome, call_id, verify_model, verify_call_id) VALUES ('mining', 'traps', 'patterns', ?::jsonb, ?, ?, ?, ?, ?)",
                [json_enc($ans), AI::settings()['model'], "batch $label: $votes votes" . ($verifyFailed ? ', the verifier did not answer (' . $proposed . ' proposals wait for the next mining)'
                    : ($rejected ? ", $rejected rejected by the verifier" : '')), $callId,
                 $verifyCall ? AI::model('verify')['model'] : null, $verifyCall]);
        }
        return $n;
    }
}
