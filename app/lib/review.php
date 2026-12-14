<?php
declare(strict_types=1);

/**
 * What one revision document changes against another, per object (plan §6.3 step 3).
 * Each item: op (add, change, remove), kind (site, backend, setting, trusted_ca,
 * signin_provider), id, name, what (the words install.sh prints), opens (changes that
 * widen access, shown in red by install.sh; per path of a site: the policy nginx's choice
 * of route gives it, old against new, docs/security-hardening.md §10.4) and attention
 * (changes that widen no access but send traffic or data elsewhere, or take something
 * away; docs/mcp-connector.md §7.3; install.sh prints them as ALSO lines).
 * bin/review.php prints it for install.sh; Changes and MCP list the items.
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

    /** What install.sh prints (bin/review.php): the changes, every OPENS line, then every attention line as ALSO. */
    public static function text(array $old, array $new): string
    {
        [$items, $silent, $opens] = self::run($old, $new);
        $lines = [];
        foreach ($items as $i => $it) if (!isset($silent[$i])) $lines[] = self::line($it);
        $out = $lines ? "Changes:\n" . implode("\n", array_map(fn($l) => "  $l", $lines)) . "\n" : "No configuration changes (only facts such as certificates).\n";
        foreach ($opens as $o) $out .= "OPENS: $o\n";
        foreach ($items as $it) foreach ($it['attention'] as $a) $out .= "ALSO: $a\n";
        return $out;
    }

    /** The order of width of the sign-in modes: required (conditions and sign-in) < none < alternative (conditions or sign-in). */
    private const SIGNIN_RANK = ['required' => 0, 'none' => 1, 'alternative' => 2];

    /**
     * The policy a path gets in a site, as nginx chooses the location: an exact route, else the
     * longest prefix route; null when no route matches. served: a backend answers (proxy or
     * acme_proxy; a status or redirect route answers in nginx's rewrite phase, before the gate).
     * own: the route has access of its own (not the site's).
     */
    public static function policyAt(array $site, string $path): ?array
    {
        $best = null; $len = -1;
        foreach ($site['routes'] ?? [] as $r) {
            foreach ((array)($r['paths'] ?? []) as $p) {
                if (($r['match'] ?? 'prefix') === 'exact') { if ($p === $path) return self::policyOf($site, $r); continue; }
                if (str_starts_with($path, $p) && strlen($p) > $len) { $best = $r; $len = strlen($p); }
            }
        }
        return $best === null ? null : self::policyOf($site, $best);
    }

    private static function policyOf(array $s, array $r): array
    {
        $action = $r['action'] ?? 'proxy';
        $acme = $action === 'acme_proxy';
        return ['route' => (string)($r['id'] ?? ''), 'paths' => array_values((array)($r['paths'] ?? [])), 'served' => in_array($action, ['proxy', 'acme_proxy'], true),
            'own' => $acme || isset($r['overrides']['access']),
            'conditions' => $acme ? ['public'] : array_values((array)($r['overrides']['access']['conditions'] ?? $s['access']['conditions'] ?? [])),
            'signin' => $acme ? 'none' : (string)($r['overrides']['access']['signin'] ?? ($s['access']['signin']['mode'] ?? 'none'))];
    }

    /** How $new lets in more than $old, as reason keys (none: nothing wider). */
    private static function wider(?array $old, array $new): array
    {
        if ($old === null || !$old['served']) return ['served'];
        $r = [];
        $oc = $old['conditions']; $nc = $new['conditions'];
        if (!in_array('public', $oc, true)) {
            if (in_array('public', $nc, true)) $r[] = 'public';
            else {
                if (in_array('challenge', $nc, true) && !in_array('challenge', $oc, true)) $r[] = 'challenge';
                if (array_diff($nc, $oc, ['challenge'])) $r[] = 'more';
            }
        }
        // sign-in as an alternative adds a way in, unless everyone is in already (public); dropping a
        // required sign-in always takes a check away
        if ((self::SIGNIN_RANK[$new['signin']] ?? 1) > (self::SIGNIN_RANK[$old['signin']] ?? 1) && !(in_array('public', $nc, true) && $old['signin'] === 'none')) {
            $r[] = $new['signin'] === 'alternative' ? 'alternative' : 'nosignin';
        }
        return $r;
    }

    /** A policy in words: the conditions, and the sign-in when it adds or takes a way in. */
    private static function words(array $p): string
    {
        $c = self::conditions($p['conditions']);
        if ($p['signin'] === 'alternative') return "$c, or Microsoft sign-in";
        if ($p['signin'] === 'required') return "$c, and only after Microsoft sign-in";
        return $c;
    }

    /**
     * OPENS lines for the paths of a site whose effective policy got wider (docs/security-hardening.md
     * §10.4): nginx's choice of route per path, old against new, for every path either document
     * names. A new site is compared against its own site policy, so only routes wider than it are
     * named. A path whose old and new policy both come from routes without access of their own
     * changed with the site, which has its own line.
     */
    private static function pathOpens(int $i, string $name, array $s, ?array $o, callable $open): void
    {
        $paths = [];
        foreach ([$s, $o ?? []] as $x) foreach ($x['routes'] ?? [] as $r) foreach ((array)($r['paths'] ?? []) as $p) $paths[$p] = true;
        $siteOld = ['route' => '', 'paths' => [], 'served' => true, 'own' => false, 'conditions' => array_values((array)($s['access']['conditions'] ?? [])),
            'signin' => (string)($s['access']['signin']['mode'] ?? 'none')];
        $byRoute = [];   // new route id → ['policy', reason → paths]
        $fallback = [];  // path → [reasons, new policy]: the path lost its own route
        foreach (array_keys($paths) as $p) {
            $new = self::policyAt($s, $p);
            if ($new === null || !$new['served']) continue;
            $old = $o === null ? $siteOld : self::policyAt($o, $p);
            if ($old !== null && !$old['own'] && !$new['own']) continue;
            $reasons = self::wider($old, $new);
            if (!$reasons) continue;
            if (in_array($p, $new['paths'], true)) {
                $byRoute[$new['route']] ??= ['policy' => $new];
                foreach ($reasons as $k) $byRoute[$new['route']][$k][] = $p;
            } else {
                $fallback[$p] = [$reasons, $new];
            }
        }
        $sentence = fn(string $k, array $p) => match ($k) {
            'served' => 'now reaches a backend, reachable by: ' . self::words($p),
            'public' => 'is public',
            'challenge' => 'is open to anyone who solves the browser challenge',
            'more' => 'accepts more: ' . self::conditions($p['conditions']),
            'alternative' => 'accepts Microsoft sign-in as an alternative',
            default => 'without the required sign-in',
        };
        foreach ($s['routes'] ?? [] as $r) {
            $rid = (string)($r['id'] ?? '');
            if (!isset($byRoute[$rid])) continue;
            $policy = $byRoute[$rid]['policy'];
            foreach (['served', 'public', 'challenge', 'more', 'alternative', 'nosignin'] as $k) {
                if (empty($byRoute[$rid][$k])) continue;
                $hit = $byRoute[$rid][$k];
                $where = count($hit) === count($policy['paths']) ? 'route ' . implode(' ', $policy['paths'])
                    : 'path ' . implode(' ', $hit) . ' of route ' . implode(' ', $policy['paths']);
                $open($i, "site $name: $where " . $sentence($k, $policy));
            }
        }
        foreach ($fallback as $p => [$reasons, $policy]) {
            $open($i, "site $name: $p lost its own route and is reachable by: " . self::words($policy));
        }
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
        $routeOpens = fn(int $i, string $name, array $s, ?array $o) => self::pathOpens($i, $name, $s, $o, $open);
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
        $fp16 = fn(array $c) => substr((string)($c['fingerprint_sha256'] ?? ''), 0, 16) . '…';
        foreach ($nc as $id => $c) {
            if (!isset($oc[$id])) {
                $open($add('add', 'trusted_ca', (string)$id, $c['name']), "nginx trusts a new CA for client certificates: {$c['name']} (SHA-256 " . $fp16($c) . ')');
                continue;
            }
            $o = $oc[$id];
            if ($o === $c) continue;
            // the certificate behind a known id is another CA: as much a widening as a new one (docs/security-hardening.md §10.4)
            $what = array_keys(array_filter(['name' => 1, 'cert_pem' => 1, 'fingerprint_sha256' => 1], fn($_, $k) => ($o[$k] ?? null) !== ($c[$k] ?? null), ARRAY_FILTER_USE_BOTH));
            $i = $add('change', 'trusted_ca', (string)$id, $c['name'], $what);
            if (($o['cert_pem'] ?? null) !== ($c['cert_pem'] ?? null) || ($o['fingerprint_sha256'] ?? null) !== ($c['fingerprint_sha256'] ?? null)) {
                $open($i, "CA {$c['name']} changed: nginx trusts another certificate for client certificates (SHA-256 " . $fp16($o) . ' → ' . $fp16($c) . ')');
            }
        }
        foreach ($oc as $id => $c) if (!isset($nc[$id])) $add('remove', 'trusted_ca', (string)$id, $c['name']);
        foreach ($np as $id => $p) {
            if (!isset($op[$id])) {
                $i = $add('add', 'signin_provider', (string)$id, $p['name'], Signin::signinHosts($p));
                $open($i, "new sign-in provider {$p['name']}: tenant {$p['tenant_id']}, client {$p['client_id']}");
                if (!empty($p['extra_domains'])) $open($i, "sign-in provider {$p['name']} signs in for more domains: " . implode(', ', array_column($p['extra_domains'], 'cookie_domain')));
                continue;
            }
            $o = $op[$id];
            if ($o === $p) continue;
            $i = $add('change', 'signin_provider', (string)$id, $p['name']);
            if ($o['tenant_id'] !== $p['tenant_id'] || $o['client_id'] !== $p['client_id']) $open($i, "sign-in provider {$p['name']} now uses tenant {$p['tenant_id']}, client {$p['client_id']}");
            if (($o['signin_host'] ?? '') !== ($p['signin_host'] ?? '')) $open($i, "sign-in provider {$p['name']} answers on {$p['signin_host']} instead of {$o['signin_host']}");
            // more domains: a new cookie domain or another sign-in host for one (old revisions have no extra_domains)
            $oldExtra = array_column($o['extra_domains'] ?? [], 'signin_host', 'cookie_domain');
            foreach ($p['extra_domains'] ?? [] as $d) {
                if (!isset($oldExtra[$d['cookie_domain']])) $open($i, "sign-in provider {$p['name']} signs in for one more domain: {$d['cookie_domain']} (sign-in host {$d['signin_host']})");
                elseif ($oldExtra[$d['cookie_domain']] !== $d['signin_host']) $open($i, "sign-in provider {$p['name']} answers for {$d['cookie_domain']} on {$d['signin_host']} instead of {$oldExtra[$d['cookie_domain']]}");
            }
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
