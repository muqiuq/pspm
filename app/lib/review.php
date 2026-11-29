<?php
declare(strict_types=1);

/**
 * What one revision document changes against another, per object (plan §6.3 step 3).
 * Each item: op (add, change, remove), kind (site, backend, setting, trusted_ca,
 * signin_provider), id, name, what (the words install.sh prints), opens (changes that
 * widen access, shown in red by install.sh) and attention (changes that widen no access
 * but send traffic or data elsewhere; docs/mcp-connector.md §7.3, not printed by
 * install.sh). bin/review.php prints it for install.sh; Changes and MCP list the items.
 */
final class Review
{
    private const NO_SIGNIN = ['mode' => 'none', 'provider' => '', 'groups' => [], 'emails' => [], 'domains' => []];
    private const KINDS = ['site' => 'site', 'backend' => 'backend', 'trusted_ca' => 'trusted CA', 'signin_provider' => 'sign-in provider', 'setting' => 'setting'];

    /** The document before anything was applied (install.sh compares against /dev/null). */
    public static function empty(): array
    {
        return ['sites' => [], 'backends' => [], 'global' => Settings::GLOBAL_DEFAULTS];
    }

    /** The document of a revision as stored (revision.json, Revisions::export()), or a bare document; null: nothing yet. */
    public static function document(?array $revision): array
    {
        return $revision === null ? self::empty() : ($revision['document'] ?? $revision);
    }

    /** The items, in the order install.sh prints them. */
    public static function compare(array $old, array $new): array
    {
        return self::run($old, $new)[0];
    }

    /** What install.sh prints (bin/review.php): the changes, then every OPENS line. */
    public static function text(array $old, array $new): string
    {
        [$items, $silent, $opens] = self::run($old, $new);
        $lines = [];
        foreach ($items as $i => $it) if (!isset($silent[$i])) $lines[] = self::line($it);
        $out = $lines ? "Changes:\n" . implode("\n", array_map(fn($l) => "  $l", $lines)) . "\n" : "No configuration changes (only facts such as certificates).\n";
        foreach ($opens as $o) $out .= "OPENS: $o\n";
        return $out;
    }

    /** An item in install.sh's words: "+ site … (reach)", "~ backend …: servers", "- trusted CA …". */
    public static function line(array $item): string
    {
        $head = ['add' => '+', 'change' => '~', 'remove' => '-'][$item['op']] . ' ' . self::KINDS[$item['kind']] . ' ' . $item['name'];
        $what = implode(', ', $item['what']);
        if ($item['op'] === 'add') return $item['kind'] === 'trusted_ca' ? $head : "$head ($what)";
        if ($item['op'] === 'change' && ($item['kind'] === 'site' || $what !== '')) return "$head: $what";
        return $head;
    }

    /** The access of a site in words, sign-in included (plan §12.3: alternative = OR, required = AND). */
    public static function reach(array $site, array $doc): string
    {
        $si = ($site['access']['signin'] ?? []) + self::NO_SIGNIN;
        $c = self::conditions($site['access']['conditions'] ?? []);
        $providers = array_column($doc['providers'] ?? [], null, 'id');
        if ($si['mode'] === 'alternative') return "$c, or Microsoft sign-in (" . self::who($si, $providers) . ')';
        if ($si['mode'] === 'required') return "$c, and only after Microsoft sign-in (" . self::who($si, $providers) . ')';
        return $c;
    }

    /** Access conditions in words: as stored, challenge as "browser challenge" (docs/browser-challenge.md §4.9). */
    public static function conditions(array $c): string
    {
        return implode(', ', array_map(fn($x) => $x === 'challenge' ? 'browser challenge' : (string)$x, $c));
    }

    /** Who may sign in on a site: its own limits, or else everyone the provider accepts. */
    private static function who(array $si, array $providers): string
    {
        $p = $providers[$si['provider'] ?? ''] ?? null;
        $who = [];
        foreach (['groups' => 'groups', 'emails' => 'e-mails', 'domains' => 'e-mail domains'] as $k => $label) {
            if (!empty($si[$k])) $who[] = "$label " . implode(' ', $si[$k]);
        }
        if (!$who) $who[] = !$p ? 'any account' : (in_array('*', $p['email_domains'], true) ? 'any account of the tenant' : 'any account from ' . implode(' ', $p['email_domains']));
        return ($p ? $p['name'] . ': ' : '') . implode('; ', $who);
    }

    /**
     * The comparison. Returns [items, silent (indexes of items install.sh prints no line
     * for), the OPENS lines in install.sh's order]. Each OPENS line is in exactly one item.
     */
    private static function run(array $old, array $new): array
    {
        $items = []; $silent = []; $opens = [];
        $add = function (string $op, string $kind, ?string $id, string $name, array $what = []) use (&$items): int {
            $items[] = ['op' => $op, 'kind' => $kind, 'id' => $id, 'name' => $name, 'what' => $what, 'opens' => [], 'attention' => []];
            return array_key_last($items);
        };
        $open = function (int $i, string $line) use (&$items, &$opens): void { $items[$i]['opens'][] = $line; $opens[] = $line; };
        $byId = fn(array $l) => array_column($l, null, 'id');
        $os = $byId($old['sites'] ?? []); $ns = $byId($new['sites'] ?? []);
        $conds = fn(array $s) => $s['access']['conditions'] ?? [];
        $op = $byId($old['providers'] ?? []); $np = $byId($new['providers'] ?? []);
        $routeOpens = function (int $i, string $name, array $s, ?array $o) use ($open): void {
            $orout = array_column($o['routes'] ?? [], null, 'id');
            foreach ($s['routes'] ?? [] as $r) {
                $or = $o === null ? null : ($orout[$r['id']] ?? null);
                $paths = implode(' ', $r['paths']);
                $pub = in_array('public', $r['overrides']['access']['conditions'] ?? [], true);
                if ($pub && (!$or || !in_array('public', $or['overrides']['access']['conditions'] ?? [], true))) $open($i, "site $name: route $paths is public");
                // the browser challenge on a route that let in neither it nor everyone before (a new route: the site's)
                $rc = $r['overrides']['access']['conditions'] ?? null;
                if ($rc !== null && in_array('challenge', $rc, true)) {
                    $was = $or !== null ? ($or['overrides']['access']['conditions'] ?? $o['access']['conditions'] ?? []) : ($s['access']['conditions'] ?? []);
                    if (!array_intersect(['challenge', 'public'], $was)) $open($i, "site $name: route $paths is open to anyone who solves the browser challenge");
                }
                $rs = $r['overrides']['access']['signin'] ?? null;
                if ($rs === 'alternative' && ($or['overrides']['access']['signin'] ?? null) !== 'alternative' && ($s['access']['signin']['mode'] ?? 'none') !== 'alternative') {
                    $open($i, "site $name: route $paths accepts Microsoft sign-in as an alternative");
                }
                // "none" only widens a site that requires sign-in (with "alternative" it narrows)
                if ($rs === 'none' && ($or['overrides']['access']['signin'] ?? null) !== 'none' && ($s['access']['signin']['mode'] ?? 'none') === 'required') $open($i, "site $name: route $paths without the required sign-in");
            }
        };
        $siteItem = [];
        foreach ($ns as $id => $s) {
            $name = $s['hosts'][0];
            if (!isset($os[$id])) {
                if (!empty($s['enabled'])) {
                    $siteItem[$id] = $i = $add('add', 'site', (string)$id, $name, [self::reach($s, $new)]);
                    $open($i, "new site $name, reachable by: " . self::reach($s, $new));
                    $routeOpens($i, $name, $s, null);
                } else $siteItem[$id] = $add('add', 'site', (string)$id, $name, ['disabled']);
                continue;
            }
            $o = $os[$id];
            if ($o === $s) continue;
            $siteItem[$id] = $i = $add('change', 'site', (string)$id, $name);
            $what = [];
            if (($o['enabled'] ?? false) !== ($s['enabled'] ?? false)) {
                $what[] = $s['enabled'] ? 'enabled' : 'disabled';
                if ($s['enabled']) $open($i, "site $name enabled");
            }
            if ($o['hosts'] !== $s['hosts']) {
                $what[] = 'host names';
                if ($added = array_diff($s['hosts'], $o['hosts'])) $open($i, "site $name answers new host names: " . implode(', ', $added));
            }
            if ($conds($o) !== $conds($s)) {
                $what[] = 'access ' . implode(',', $conds($o)) . ' → ' . implode(',', $conds($s));
                if ($more = array_diff($conds($s), $conds($o))) {
                    $open($i, "site $name accepts more: " . self::conditions($conds($s))
                        . (in_array('challenge', $more, true) && !in_array('public', $conds($o), true) ? ' (browser challenge: anyone who solves it)' : ''));
                }
            }
            if (($o['access']['signin'] ?? self::NO_SIGNIN) !== ($s['access']['signin'] ?? self::NO_SIGNIN)) $what[] = 'sign-in';
            elseif (($o['access'] ?? null) !== ($s['access'] ?? null) && $conds($o) === $conds($s)) $what[] = 'access';
            $routeOpens($i, $name, $s, $o);
            $newPorts = array_diff(array_column($s['listeners'] ?? [], 'port'), array_column($o['listeners'] ?? [], 'port'));
            if ($newPorts) $open($i, "site $name listens on new ports: " . implode(', ', $newPorts));
            foreach (['tls', 'port80', 'client_certs', 'limits', 'proxy', 'headers', 'routes', 'listeners', 'description'] as $k) {
                if (($o[$k] ?? null) !== ($s[$k] ?? null)) $what[] = $k;
            }
            $items[$i]['what'] = array_values(array_unique($what));
        }
        foreach ($os as $id => $s) if (!isset($ns[$id])) $add('remove', 'site', (string)$id, $s['hosts'][0]);
        $ob = $byId($old['backends'] ?? []); $nb = $byId($new['backends'] ?? []);
        foreach ($nb as $id => $b) {
            if (!isset($ob[$id])) $add('add', 'backend', (string)$id, $b['name'], array_column($b['servers'], 'addr'));
            elseif ($ob[$id] !== $b) {
                $hb = fn(array $x) => (int)($x['header_buffer'] ?? Validate::HEADER_BUFFER_DEFAULT);
                $what = array_keys(array_filter(['servers' => 1, 'protocol' => 1, 'tls_verify' => 1, 'tls_name' => 1, 'custom_ca' => 1, 'keepalive' => 1, 'name' => 1],
                    fn($_, $k) => ($ob[$id][$k] ?? null) !== ($b[$k] ?? null), ARRAY_FILTER_USE_BOTH));
                if ($hb($ob[$id]) !== $hb($b)) $what[] = 'response header buffer ' . $hb($ob[$id]) . 'k → ' . $hb($b) . 'k';
                $add('change', 'backend', (string)$id, $b['name'], $what);
            }
        }
        foreach ($ob as $id => $b) if (!isset($nb[$id])) $add('remove', 'backend', (string)$id, $b['name']);
        $oc = $byId($old['cas'] ?? []); $nc = $byId($new['cas'] ?? []);
        foreach ($nc as $id => $c) if (!isset($oc[$id])) {
            $open($add('add', 'trusted_ca', (string)$id, $c['name']), "nginx trusts a new CA for client certificates: {$c['name']} (SHA-256 " . substr($c['fingerprint_sha256'], 0, 16) . '…)');
        }
        foreach ($oc as $id => $c) if (!isset($nc[$id])) $add('remove', 'trusted_ca', (string)$id, $c['name']);
        foreach ($np as $id => $p) {
            if (!isset($op[$id])) {
                $open($add('add', 'signin_provider', (string)$id, $p['name'], [$p['signin_host']]), "new sign-in provider {$p['name']}: tenant {$p['tenant_id']}, client {$p['client_id']}");
                continue;
            }
            $o = $op[$id];
            if ($o === $p) continue;
            $i = $add('change', 'signin_provider', (string)$id, $p['name']);
            if ($o['tenant_id'] !== $p['tenant_id'] || $o['client_id'] !== $p['client_id']) $open($i, "sign-in provider {$p['name']} now uses tenant {$p['tenant_id']}, client {$p['client_id']}");
            if (in_array('*', $p['email_domains'], true) && !in_array('*', $o['email_domains'], true) || array_diff($p['email_domains'], $o['email_domains'])) {
                $open($i, "sign-in provider {$p['name']} accepts more e-mail domains: " . implode(', ', $p['email_domains']));
            }
        }
        foreach ($op as $id => $p) if (!isset($np[$id])) $add('remove', 'signin_provider', (string)$id, $p['name']);
        foreach ($ns as $id => $s) {
            if (!isset($os[$id])) continue;
            $o = ($os[$id]['access']['signin'] ?? []) + self::NO_SIGNIN;
            $n = ($s['access']['signin'] ?? []) + self::NO_SIGNIN;
            $name = $s['hosts'][0];
            // an unchanged site has no item, and opens nothing here either
            $at = function () use (&$siteItem, &$silent, $add, $id, $name): int {
                if (!isset($siteItem[$id])) $silent[$siteItem[$id] = $add('change', 'site', (string)$id, $name)] = true;
                return $siteItem[$id];
            };
            if ($o['mode'] !== 'none' && $n['mode'] === 'none') $open($at(), "site $name: sign-in removed");
            if ($o['mode'] === 'none' && $n['mode'] === 'alternative') $open($at(), "site $name: Microsoft sign-in added as an alternative (" . self::who($n, $np) . ')');
            if ($o['mode'] === 'required' && $n['mode'] === 'alternative') $open($at(), "site $name: sign-in is now an alternative instead of required (" . self::who($n, $np) . ')');
            if ($o['mode'] !== 'none' && $n['mode'] !== 'none' && $o['provider'] !== $n['provider']) $open($at(), "site $name: signs in with another provider (" . self::who($n, $np) . ')');
            if ($o['mode'] !== 'none' && $n['mode'] !== 'none') {
                foreach (['groups', 'emails', 'domains'] as $k) {
                    if ($o[$k] && (!$n[$k] || array_diff($n[$k], $o[$k]))) $open($at(), "site $name: more users may sign in ($k: " . ($n[$k] ? implode(' ', $n[$k]) : 'no limit') . ')');
                }
            }
        }
        $og = $old['global'] ?? []; $ng = $new['global'] ?? [];
        $setting = [];
        foreach ($ng as $k => $v) if (($og[$k] ?? null) !== $v) $setting[$k] = $add('change', 'setting', null, (string)$k);
        // the global OPENS lines go to their setting's item (install.sh prints no "~ setting" line for a key the new document lacks)
        $set = function (string $k) use (&$setting, &$silent, $add): int {
            if (!isset($setting[$k])) $silent[$setting[$k] = $add('change', 'setting', null, $k)] = true;
            return $setting[$k];
        };
        if (($og['admin_host'] ?? '') !== ($ng['admin_host'] ?? '')) {
            $sharedWith = array_values(array_filter($np, fn($p) => ($ng['admin_host'] ?? '') !== '' && $p['signin_host'] === $ng['admin_host']));
            $open($set('admin_host'), 'admin host name: ' . (($ng['admin_host'] ?? '') ?: '(none: the UI answers by IP to private addresses)')
                . ($sharedWith ? " (also the sign-in host of {$sharedWith[0]['name']}: /oauth2/ there stays public, the UI keeps the admin access)" : ''));
        }
        if (array_diff($ng['admin_access'] ?? [], $og['admin_access'] ?? [])) $open($set('admin_access'), 'admin UI reachable by: ' . implode(', ', $ng['admin_access']));
        if (array_diff($ng['lan_ranges'] ?? [], $og['lan_ranges'] ?? [])) $open($set('lan_ranges'), 'LAN ranges now include: ' . implode(', ', array_diff($ng['lan_ranges'], $og['lan_ranges'] ?? [])));

        foreach ($items as $i => $it) $items[$i]['attention'] = self::attention($it, $old, $new);
        return [$items, $silent, $opens];
    }

    /**
     * Changes that widen no access but send traffic or data to another place, or take
     * something away (docs/mcp-connector.md §7.3). OPENS does not cover these.
     */
    private static function attention(array $it, array $old, array $new): array
    {
        $find = fn(array $doc, string $k, ?string $id) => $id === null ? null : (array_column($doc[$k] ?? [], null, 'id')[$id] ?? null);
        $name = $it['name'];
        if ($it['op'] === 'remove') return [match ($it['kind']) {
            'site' => "Site $name is deleted and no longer answers",
            'backend' => "Backend $name is deleted",
            'signin_provider' => "Sign-in provider $name is deleted",
            'trusted_ca' => "nginx no longer trusts CA $name: its client certificates no longer count as cert",
            default => "Setting $name is removed",
        }];
        $out = [];
        if ($it['kind'] === 'backend' && $it['op'] === 'change') {
            $o = $find($old, 'backends', $it['id']); $b = $find($new, 'backends', $it['id']);
            $addrs = fn(array $x) => array_column($x['servers'] ?? [], 'addr');
            $sorted = function (array $l) { sort($l); return $l; };
            if ($sorted($addrs($o)) !== $sorted($addrs($b))) {
                $users = [];
                foreach ($new['sites'] ?? [] as $s) {
                    if (empty($s['enabled'])) continue;
                    $uses = ($s['proxy']['backend'] ?? '') === $it['id'];
                    foreach ($s['routes'] ?? [] as $r) $uses = $uses || ($r['overrides']['backend'] ?? '') === $it['id'];
                    if ($uses) $users[] = $s['hosts'][0];
                }
                $out[] = 'Traffic of ' . ($users ? self::names($users) : "backend $name") . ' goes to ' . implode(', ', $addrs($b)) . ' instead of ' . implode(', ', $addrs($o))
                    . ($users ? '' : ' (no enabled site uses it)');
            }
            $verified = fn(array $x) => ($x['protocol'] ?? 'http') === 'https' && ($x['tls_verify'] ?? 'off') !== 'off';
            $ca = fn(array $x) => ($x['tls_verify'] ?? '') === 'custom' ? 'a custom CA' : 'the system CAs';
            if (($o['protocol'] ?? 'http') === 'https' && ($b['protocol'] ?? 'http') === 'http') $out[] = "Backend $name talks to its servers in plain http instead of https";
            elseif ($verified($o) && !$verified($b)) $out[] = "Backend $name no longer verifies the certificates of its servers";
            elseif ($verified($o) && $verified($b) && (($o['tls_verify'] ?? '') !== ($b['tls_verify'] ?? '') || ($o['custom_ca'] ?? '') !== ($b['custom_ca'] ?? ''))) {
                $out[] = "Backend $name verifies its servers against " . ($ca($o) === $ca($b) ? 'another custom CA' : $ca($b) . ' instead of ' . $ca($o));
            }
            if (($b['protocol'] ?? 'http') === 'https' && ($o['tls_name'] ?? '') !== ($b['tls_name'] ?? '')) {
                $out[] = "Backend $name expects the TLS name " . (($b['tls_name'] ?? '') ?: '(none)') . ' instead of ' . (($o['tls_name'] ?? '') ?: '(none)');
            }
            return $out;
        }
        if ($it['kind'] !== 'site') return $out;
        $o = $find($old, 'sites', $it['id']); $s = $find($new, 'sites', $it['id']);
        if (!$s) return $out;
        $backend = function (array $doc, string $id): string {
            $b = array_column($doc['backends'] ?? [], null, 'id')[$id] ?? null;
            return $b ? "backend {$b['name']} (" . implode(', ', array_column($b['servers'] ?? [], 'addr')) . ')' : "backend $id";
        };
        if ($o) {
            if (!empty($o['enabled']) && empty($s['enabled'])) $out[] = "Site $name is disabled and no longer answers";
            if ($gone = array_diff($o['hosts'] ?? [], $s['hosts'] ?? [])) $out[] = "Site $name no longer answers " . self::names($gone);
            $ob = $o['proxy']['backend'] ?? ''; $nb = $s['proxy']['backend'] ?? '';
            if ($nb !== '' && $ob !== $nb) $out[] = "Traffic of $name goes to " . $backend($new, $nb) . ($ob !== '' ? ' instead of ' . $backend($old, $ob) : '');
            $orout = array_column($o['routes'] ?? [], null, 'id');
            foreach ($s['routes'] ?? [] as $r) {
                if (!in_array($r['action'] ?? 'proxy', ['proxy', 'acme_proxy'], true)) continue;
                $rb = $r['overrides']['backend'] ?? '';
                $or = $orout[$r['id']] ?? null;
                $paths = implode(' ', $r['paths']);
                if ($or === null) {
                    if ($rb !== '' && $rb !== $nb) $out[] = "Traffic of $name, new route $paths, goes to " . $backend($new, $rb);
                    continue;
                }
                $orb = $or['overrides']['backend'] ?? '';
                $was = in_array($or['action'] ?? 'proxy', ['proxy', 'acme_proxy'], true) ? ($orb ?: $ob) : '';
                if ($rb !== $orb && ($rb ?: $nb) !== $was && ($rb ?: $nb) !== '') {
                    $out[] = "Traffic of $name, route $paths, goes to " . $backend($new, $rb ?: $nb) . ($was !== '' ? ' instead of ' . $backend($old, $was) : '');
                }
            }
            $kept = array_column($s['routes'] ?? [], null, 'id');
            foreach ($o['routes'] ?? [] as $r) if (!isset($kept[$r['id']])) $out[] = "Site $name: route " . implode(' ', $r['paths']) . ' is removed';
        }
        // a redirect to a host that is none of this proxy's sites
        $hosts = [];
        foreach ($new['sites'] ?? [] as $x) foreach ($x['hosts'] ?? [] as $h) $hosts[strtolower($h)] = true;
        $foreign = fn(string $url) => $url !== '' && !isset($hosts[strtolower((string)parse_url($url, PHP_URL_HOST))]);
        $orout = array_column($o['routes'] ?? [], null, 'id');
        foreach ($s['routes'] ?? [] as $r) {
            $url = ($r['action'] ?? '') === 'redirect' ? (string)($r['redirect_url'] ?? '') : '';
            $or = $orout[$r['id']] ?? null;
            $was = ($or['action'] ?? '') === 'redirect' ? (string)($or['redirect_url'] ?? '') : '';
            if ($url !== $was && $foreign($url)) $out[] = "Site $name: route " . implode(' ', $r['paths']) . " redirects to $url, which is not a site of this proxy";
        }
        $deniedUrl = fn(?array $x) => ($x['access']['denied'] ?? '') === 'redirect' ? (string)($x['access']['denied_url'] ?? '') : '';
        if ($deniedUrl($s) !== $deniedUrl($o) && $foreign($deniedUrl($s))) $out[] = "Site $name redirects refused requests to " . $deniedUrl($s) . ', which is not a site of this proxy';
        // what the backend receives: the sign-in token and headers (only sent when the site or a route signs in), fixed values
        $si = $s['access']['signin'] ?? [];
        $osi = $o ? ($o['access']['signin'] ?? []) : Validate::defaultSite()['access']['signin'];
        $signsIn = ($si['mode'] ?? 'none') !== 'none';
        foreach ($s['routes'] ?? [] as $r) $signsIn = $signsIn || ($r['overrides']['access']['signin'] ?? 'none') !== 'none';
        if ($signsIn) {
            $token = !empty($si['pass_token']) && empty($osi['pass_token']);
            if ($token) $out[] = "Site $name passes the sign-in access token to the backend";
            $more = array_diff($si['headers'] ?? [], $osi['headers'] ?? [], $token ? ['X-Forwarded-Access-Token'] : []);
            if ($more) $out[] = "Site $name passes more sign-in headers to the backend: " . implode(', ', $more);
        }
        $fixed = fn(?array $x) => array_map(fn($h) => "{$h['name']}: {$h['value']}", array_filter($x['headers']['request'] ?? [], fn($h) => ($h['type'] ?? 'text') === 'text'));
        foreach (array_diff($fixed($s), $fixed($o)) as $h) $out[] = "Site $name sends the header $h to the backend";
        $host = fn(?array $x) => ($x['proxy']['host_header'] ?? 'client') === 'fixed' ? (string)($x['proxy']['host_fixed'] ?? '') : '';
        if ($host($s) !== '' && $host($s) !== $host($o)) $out[] = "Site $name sends Host: " . $host($s) . ' to the backend';
        return $out;
    }

    /** "a", "a and b", "a, b and c" */
    private static function names(array $l): string
    {
        $l = array_values($l);
        return count($l) < 2 ? implode('', $l) : implode(', ', array_slice($l, 0, -1)) . ' and ' . end($l);
    }
}
