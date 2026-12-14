<?php
declare(strict_types=1);

/** A write refused after its transaction began: Model::locked() rolls back and returns the answer. */
final class ModelAbort extends RuntimeException
{
    public function __construct(public readonly array $result) { parent::__construct((string)($result['error'] ?? 'refused')); }
}

/** The configuration working copy: global settings, sites (with routes), backends. */
final class Model
{
    /** For the MCP write tools: the updated_at passed as expected is no longer the stored one. */
    public const STALE = [
        'site' => 'Someone else changed this site meanwhile. Read it again with get_site.',
        'backend' => 'Someone else changed this backend meanwhile. Read it again with get_backend.',
        'signin_provider' => 'Someone else changed this provider meanwhile. Read it again with list_signin_providers.',
        'setting' => 'Someone else changed the settings meanwhile. Read them again with get_settings.',
    ];

    public static function backends(): array
    {
        $out = [];
        foreach (DB::all('SELECT id, name, config, updated_at FROM backends ORDER BY name') as $r) {
            $out[$r['id']] = ['id' => $r['id'], 'updated_at' => $r['updated_at']] + json_dec($r['config']);
        }
        return $out;
    }

    public static function backend(string $id): ?array
    {
        $r = DB::one('SELECT id, config, updated_at FROM backends WHERE id = ?', [$id]);
        return $r ? ['id' => $r['id'], 'updated_at' => $r['updated_at']] + json_dec($r['config']) : null;
    }

    public static function sites(): array
    {
        $out = [];
        foreach (DB::all('SELECT id, config, updated_at FROM sites ORDER BY name') as $r) {
            $out[$r['id']] = ['id' => $r['id'], 'updated_at' => $r['updated_at']] + json_dec($r['config']);
        }
        return $out;
    }

    public static function site(string $id): ?array
    {
        $r = DB::one('SELECT id, config, updated_at FROM sites WHERE id = ?', [$id]);
        return $r ? ['id' => $r['id'], 'updated_at' => $r['updated_at']] + json_dec($r['config']) : null;
    }

    /** A site by its id or its primary host name (hosts[0]). */
    public static function resolveSite(string $ref): ?array
    {
        $ref = strtolower(trim($ref));
        if (Validate::uuid($ref)) return self::site($ref);
        $id = DB::val('SELECT id FROM sites WHERE name = ?', [Validate::host($ref) ?? $ref]);
        return $id ? self::site($id) : null;
    }

    /** A backend by its id or its name. */
    public static function resolveBackend(string $ref): ?array
    {
        $ref = trim($ref);
        if (Validate::uuid(strtolower($ref))) return self::backend(strtolower($ref));
        $id = DB::val('SELECT id FROM backends WHERE name = ?', [$ref]);
        return $id ? self::backend($id) : null;
    }

    /**
     * Validate a site for saving: what the editor and the MCP write tools both run. On top
     * of Validate::site(): route ids unique within the site; the sign-in checks when the
     * site or any route signs in (the provider exists, the cookie domain covers every host);
     * host names not used by another site, as the admin host name or as a sign-in host.
     * $backendIds replaces the stored backends (a backend created in the same write).
     * @return array{0: array, 1: array<string,string>}
     */
    public static function prepareSite(array $in, ?string $id, ?array $backendIds = null): array
    {
        if (is_array($in['routes'] ?? null)) $in['routes'] = self::routeIds($in['routes']);
        [$s, $e] = Validate::site($in, $backendIds ?? array_keys(self::backends()));
        $prov = Signin::providers();
        $si = $s['access']['signin'];
        $routeSignsIn = (bool)array_filter($s['routes'], fn($r) => ($r['overrides']['access']['signin'] ?? 'none') !== 'none');
        if ($si['mode'] !== 'none' || $routeSignsIn) {
            $p = $prov[$si['provider']] ?? null;
            // a route that signs in without any provider chosen is refused at the route already
            if (!$p && ($si['mode'] !== 'none' || $si['provider'] !== '')) $e['access.signin.provider'] = 'Choose a sign-in provider (Sign-in page).';
            elseif ($p && ($x = Signin::outside($p, $s['hosts']))) $e['access.signin.provider'] = $x;
        }
        if ($taken = self::hostConflicts($s['hosts'], $id)) $e['hosts'] ??= 'Host name already used by another site: ' . implode(', ', $taken);
        $admin = Settings::global()['admin_host'];
        if ($admin !== '' && in_array($admin, $s['hosts'], true)) $e['hosts'] ??= "$admin is the admin host name.";
        foreach ($prov as $p) {
            foreach (array_intersect(Signin::signinHosts($p), $s['hosts']) as $h) $e['hosts'] ??= "$h is the sign-in host of provider {$p['name']}.";
        }
        return [$s, $e];
    }

    /** Every route gets an id unique within its site: a missing, invalid or repeated one gets the next free id. */
    private static function routeIds(array $routes): array
    {
        $valid = fn($v) => is_string($v) && preg_match('/^[a-z0-9]{1,16}$/', $v);
        $taken = [];
        foreach ($routes as $r) if (is_array($r) && $valid($r['id'] ?? null)) $taken[$r['id']] = true;
        $seen = [];
        foreach ($routes as $i => $r) {
            if (!is_array($r)) continue;
            $rid = $r['id'] ?? null;
            if (!$valid($rid) || isset($seen[$rid])) { $rid = self::nextRouteId(array_keys($taken)); $taken[$rid] = true; }
            $seen[$rid] = true;
            $routes[$i]['id'] = $rid;
        }
        return $routes;
    }

    /** The next free route id: one more than the highest rN in use (r1 for none). */
    public static function nextRouteId(array $ids): string
    {
        $ids = array_map('strval', $ids);
        $n = 0;
        foreach ($ids as $x) if (preg_match('/^r(\d{1,6})$/', $x, $m)) $n = max($n, (int)$m[1]);
        do $rid = 'r' . ++$n; while (in_array($rid, $ids, true));
        return $rid;
    }

    /**
     * Save a validated site. $expected is the updated_at the editor loaded (optimistic
     * locking between admins). $audit goes into the audit entry. Returns [id, error].
     */
    public static function saveSite(?string $id, array $site, ?string $expected, array $audit = []): array
    {
        $taken = self::hostConflicts($site['hosts'], $id);
        if ($taken) return [null, 'Host name already used by another site: ' . implode(', ', $taken)];
        $admin = Settings::global()['admin_host'];
        if ($admin !== '' && in_array($admin, $site['hosts'], true)) return [null, "$admin is the admin host name."];
        return DB::tx(function () use ($id, $site, $expected, $audit) {
            if ($id) {
                $cur = DB::one('SELECT updated_at FROM sites WHERE id = ? FOR UPDATE', [$id]);
                if (!$cur) return [null, 'The site no longer exists.'];
                if ($expected && $cur['updated_at'] !== $expected) return [null, 'Someone else changed this site meanwhile. Reload and edit again.'];
                DB::q('UPDATE sites SET name = ?, config = ?::jsonb, updated_at = now(), updated_by = ? WHERE id = ?',
                    [$site['hosts'][0], json_enc($site), Audit::actor(), $id]);
                Audit::log('site.update', 'site:' . $site['hosts'][0], $audit);
            } else {
                $id = Crypto::uuid();
                DB::q('INSERT INTO sites (id, name, config, updated_by) VALUES (?, ?, ?::jsonb, ?)',
                    [$id, $site['hosts'][0], json_enc($site), Audit::actor()]);
                Audit::log('site.create', 'site:' . $site['hosts'][0], $audit);
            }
            DB::q('DELETE FROM site_hosts WHERE site_id = ?', [$id]);
            foreach ($site['hosts'] as $h) DB::q('INSERT INTO site_hosts (host, site_id) VALUES (?, ?)', [$h, $id]);
            return [$id, null];
        });
    }

    public static function hostConflicts(array $hosts, ?string $exceptSite): array
    {
        if (!$hosts) return [];
        $in = implode(',', array_fill(0, count($hosts), '?'));
        $rows = DB::all("SELECT host FROM site_hosts WHERE host IN ($in)" . ($exceptSite ? ' AND site_id <> ?' : ''),
            $exceptSite ? [...$hosts, $exceptSite] : $hosts);
        return array_column($rows, 'host');
    }

    /** Delete a site; the audit entry keeps its configuration. Returns null, or why not. */
    public static function deleteSite(string $id, ?string $expected = null, array $audit = []): ?string
    {
        return DB::tx(function () use ($id, $expected, $audit) {
            $r = DB::one('SELECT config, updated_at FROM sites WHERE id = ? FOR UPDATE', [$id]);
            if (!$r) return 'The site no longer exists.';
            if ($expected !== null && $r['updated_at'] !== $expected) return 'Someone else changed this site meanwhile. Reload and try again.';
            $cfg = json_dec($r['config']);
            DB::q('DELETE FROM sites WHERE id = ?', [$id]);
            Audit::log('site.delete', 'site:' . ($cfg['hosts'][0] ?? $id), array_replace($audit, ['config' => ['id' => $id] + $cfg]));
            return null;
        });
    }

    public static function saveBackend(?string $id, array $b, ?string $expected, array $audit = []): array
    {
        $dupe = DB::val('SELECT id FROM backends WHERE name = ?' . ($id ? ' AND id <> ?' : ''), $id ? [$b['name'], $id] : [$b['name']]);
        if ($dupe) return [null, 'A backend with this name exists.'];
        return DB::tx(function () use ($id, $b, $expected, $audit) {
            if ($id) {
                $cur = DB::one('SELECT updated_at FROM backends WHERE id = ? FOR UPDATE', [$id]);
                if (!$cur) return [null, 'The backend no longer exists.'];
                if ($expected && $cur['updated_at'] !== $expected) return [null, 'Someone else changed this backend meanwhile. Reload and edit again.'];
                DB::q('UPDATE backends SET name = ?, config = ?::jsonb, updated_at = now(), updated_by = ? WHERE id = ?',
                    [$b['name'], json_enc($b), Audit::actor(), $id]);
                Audit::log('backend.update', 'backend:' . $b['name'], $audit);
            } else {
                $id = Crypto::uuid();
                DB::q('INSERT INTO backends (id, name, config, updated_by) VALUES (?, ?, ?::jsonb, ?)',
                    [$id, $b['name'], json_enc($b), Audit::actor()]);
                Audit::log('backend.create', 'backend:' . $b['name'], $audit);
            }
            return [$id, null];
        });
    }

    /** Sites that use the backend (site default or route override). */
    public static function backendUsers(string $id): array
    {
        $users = [];
        foreach (self::sites() as $s) {
            $uses = ($s['proxy']['backend'] ?? '') === $id;
            foreach ($s['routes'] as $r) $uses = $uses || (($r['overrides']['backend'] ?? '') === $id);
            if ($uses) $users[] = $s['hosts'][0];
        }
        return $users;
    }

    /** Delete a backend no site uses; the audit entry keeps its configuration. Returns null, or why not. */
    public static function deleteBackend(string $id, ?string $expected = null, array $audit = []): ?string
    {
        if ($u = self::backendUsers($id)) return 'Still used by: ' . implode(', ', $u);
        return DB::tx(function () use ($id, $expected, $audit) {
            $r = DB::one('SELECT config, updated_at FROM backends WHERE id = ? FOR UPDATE', [$id]);
            if (!$r) return 'The backend no longer exists.';
            if ($expected !== null && $r['updated_at'] !== $expected) return 'Someone else changed this backend meanwhile. Reload and try again.';
            $cfg = json_dec($r['config']);
            DB::q('DELETE FROM backends WHERE id = ?', [$id]);
            Audit::log('backend.delete', 'backend:' . ($cfg['name'] ?? $id), array_replace($audit, ['config' => ['id' => $id] + $cfg]));
            return null;
        });
    }

    /** The working copy as one document: what "Ready to apply" freezes into a revision. */
    public static function document(): array
    {
        $sites = [];
        foreach (self::sites() as $id => $s) { unset($s['updated_at']); $sites[] = $s; }
        $backends = [];
        foreach (self::backends() as $id => $b) { unset($b['updated_at']); $backends[] = $b; }
        usort($sites, fn($a, $b) => strcmp($a['id'], $b['id']));
        usort($backends, fn($a, $b) => strcmp($a['id'], $b['id']));
        return ['format' => 1, 'global' => Settings::global(), 'sites' => $sites, 'backends' => $backends,
            'cas' => PKI::trustedForRevision(), 'providers' => Signin::forRevision()];
    }

    /**
     * Model::document() with one object replaced, added or removed ($after null), to compare
     * a change before it is saved. $kind: site, backend, signin_provider or setting (the
     * global settings; $id is ignored). A new object without an id gets a fresh one. $doc
     * starts from that document instead of the working copy, so two changes can be chained.
     */
    public static function documentWith(string $kind, ?string $id, ?array $after, ?array $doc = null): array
    {
        $doc ??= self::document();
        if ($kind === 'setting') {
            if ($after !== null) $doc['global'] = array_replace(Settings::GLOBAL_DEFAULTS, array_intersect_key($after, Settings::GLOBAL_DEFAULTS));
            return $doc;
        }
        $key = ['site' => 'sites', 'backend' => 'backends', 'signin_provider' => 'providers'][$kind] ?? throw new InvalidArgumentException("unknown kind $kind");
        $id ??= $after['id'] ?? null;
        $list = array_values(array_filter((array)$doc[$key], fn($o) => $id === null || ($o['id'] ?? null) !== $id));
        if ($after !== null) {
            unset($after['updated_at'], $after['has_secret']);
            $list[] = ['id' => $id ?? Crypto::uuid()] + $after;
            usort($list, fn($a, $b) => strcmp($a['id'], $b['id']));
        }
        $doc[$key] = $list;
        return $doc;
    }

    /**
     * Fields that decide who gets in (docs/security-hardening.md §10.1): a stored value that
     * differs from its checked form in one of them refuses a commit, an import and an apply.
     * Prefixes of dotted paths per object kind; '*' is every field.
     */
    public const ACCESS_FIELDS = [
        'global' => ['admin_host', 'admin_access', 'lan_ranges'],
        'site' => ['hosts', 'enabled', 'access', 'routes', 'client_certs', 'listeners', 'port80'],
        'backend' => [],
        'provider' => ['signin_host', 'tenant_id', 'client_id', 'port', 'cookie_domain', 'extra_domains', 'email_domains', 'groups_claim', 'email_claim'],
        'ca' => ['*'],
    ];

    /** Validate a whole document: the messages of normalizeDocument(). */
    public static function checkDocument(array $doc): array
    {
        return self::normalizeDocument($doc)[1];
    }

    /**
     * Validate a whole document and return its checked form (plan §7.6, docs/security-hardening.md
     * §10.1): every object as the validators return it, with its id kept; the errors (every
     * object again, plus the cross-object rules); and the differences, i.e. the keys present in
     * the stored document whose value the validators changed. A key that is absent takes its
     * default silently (older revisions lack newer fields). The renderer renders the checked
     * form, so no stored value reaches a file unchecked, whatever the database holds. Used at
     * commit, by the renderer, and by the import.
     * @return array{0: array, 1: list<string>, 2: list<array{object: string, kind: string, field: string, stored: mixed, checked: mixed, access: bool}>}
     */
    public static function normalizeDocument(array $doc): array
    {
        $errors = [];
        $diffs = [];
        if (($doc['format'] ?? null) !== 1) return [$doc, ['Unknown document format.'], []];
        $note = function (string $kind, string $object, array $stored, array $checked) use (&$diffs): void {
            foreach (self::storedDifferences($stored, $checked) as $d) {
                $diffs[] = ['object' => $object, 'kind' => $kind] + $d + ['access' => self::accessField($kind, $d['field'])];
            }
        };
        $out = ['format' => 1];
        [$g, $ge] = Validate::global((array)($doc['global'] ?? []));
        foreach ($ge as $k => $v) $errors[] = "Settings → $k: $v";
        $note('global', 'settings', (array)($doc['global'] ?? []), $g);
        $out['global'] = $g;
        $backendIds = [];
        $out['backends'] = [];
        foreach ((array)($doc['backends'] ?? []) as $b) {
            if (!is_array($b) || !Validate::uuid($b['id'] ?? null)) { $errors[] = 'A backend has no valid id.'; continue; }
            [$nb, $be] = Validate::backend($b);
            foreach ($be as $k => $v) $errors[] = "Backend {$nb['name']} → $k: $v";
            $nb = ['id' => $b['id']] + $nb;
            $note('backend', "backend {$nb['name']}", $b, $nb);
            $backendIds[] = $b['id'];
            $out['backends'][] = $nb;
        }
        $out['cas'] = [];
        foreach ((array)($doc['cas'] ?? []) as $ca) {
            $pem = is_array($ca) && is_string($ca['cert_pem'] ?? null) ? $ca['cert_pem'] : '';
            $info = $pem !== '' ? PKI::info($pem) : null;
            if (!is_array($ca) || !Validate::uuid($ca['id'] ?? null) || !$info) { $errors[] = 'A trusted CA is not a valid certificate.'; continue; }
            $name = trim((string)($ca['name'] ?? ''));
            // one certificate per CA: nginx would trust every certificate in the file, the checks look at the first
            if (preg_match_all('/-----BEGIN CERTIFICATE-----/', $pem) !== 1) { $errors[] = "CA $name: exactly one certificate per CA."; continue; }
            if (!$info['is_ca'] || !$info['self_signed']) $errors[] = "CA $name is not a self-signed CA certificate.";
            $canon = PKI::canonicalPem($pem) ?? $pem;
            $nca = ['id' => $ca['id'], 'name' => $name, 'cert_pem' => $canon, 'fingerprint_sha256' => PKI::fingerprint($canon)];
            if ($nca['fingerprint_sha256'] !== ($ca['fingerprint_sha256'] ?? '')) $errors[] = "CA $name: the fingerprint does not match.";
            $note('ca', "CA $name", $ca, $nca);
            $out['cas'][] = $nca;
        }
        $providers = [];
        $hostSeen = [];
        $out['providers'] = [];
        foreach ((array)($doc['providers'] ?? []) as $p) {
            if (!is_array($p)) { $errors[] = 'A sign-in provider has no valid id or port.'; continue; }
            [$np, $pe] = Signin::validate($p);
            foreach ($pe as $k => $v) $errors[] = "Sign-in provider {$np['name']} → $k: $v";
            if (!Validate::uuid($p['id'] ?? null) || $np['port'] < 1) { $errors[] = 'A sign-in provider has no valid id or port.'; continue; }
            $np = ['id' => $p['id']] + $np;
            $note('provider', "sign-in provider {$np['name']}", $p, $np);
            $providers[$np['id']] = $np;
            // the admin host name may equal one first sign-in host (rendered as one server); two providers may not share one
            foreach (Signin::signinHosts($np) as $i => $h) {
                if (isset($hostSeen[$h])) $errors[] = "Sign-in host $h is used by two providers.";
                if ($i > 0 && $h === $g['admin_host']) $errors[] = "Sign-in provider {$np['name']}: $h is the admin host name; only the first sign-in host may be.";
                $hostSeen[$h] = true;
            }
            $out['providers'][] = $np;
        }
        $hostSeen = array_filter($hostSeen, fn($k) => $k !== '', ARRAY_FILTER_USE_KEY);
        $portTls = [];
        $admin = $g['admin_host'];
        $out['sites'] = [];
        foreach ((array)($doc['sites'] ?? []) as $s) {
            if (!is_array($s) || !Validate::uuid($s['id'] ?? null)) { $errors[] = 'Site ' . (is_array($s) ? ($s['hosts'][0] ?? '?') : '?') . ' has no valid id.'; continue; }
            [$ns, $se] = Validate::site($s, $backendIds);
            $name = $ns['hosts'][0] ?? ($s['hosts'][0] ?? '?');
            foreach ($se as $k => $v) $errors[] = "Site $name → $k: $v";
            $ns = ['id' => $s['id']] + $ns;
            $note('site', "site $name", $s, $ns);
            $si = $ns['access']['signin'];
            $usesSignin = $si['mode'] !== 'none';
            foreach ($ns['routes'] as $r) $usesSignin = $usesSignin || ($r['overrides']['access']['signin'] ?? 'none') !== 'none';
            if ($usesSignin) {
                $p = $providers[$si['provider']] ?? null;
                if (!$p) $errors[] = "Site $name: its sign-in provider does not exist.";
                elseif ($x = Signin::outside($p, $ns['hosts'])) $errors[] = "Site $name: $x";
            }
            foreach ($ns['hosts'] as $h) {
                if (isset($hostSeen[$h])) $errors[] = "Host $h is in two sites (or is a sign-in host).";
                if ($h === $admin) $errors[] = "Host $h is the admin host name.";
                $hostSeen[$h] = true;
            }
            if ($ns['enabled']) {
                foreach ($ns['listeners'] as $li) {
                    $p = (int)$li['port'];
                    if (isset($portTls[$p]) && $portTls[$p] !== (bool)$li['tls']) $errors[] = "Port $p is used with and without TLS.";
                    $portTls[$p] = (bool)$li['tls'];
                }
            }
            $out['sites'][] = $ns;
        }
        return [$out, $errors, $diffs];
    }

    /** Does a difference in this field of this kind of object decide access (ACCESS_FIELDS)? */
    public static function accessField(string $kind, string $field): bool
    {
        foreach (self::ACCESS_FIELDS[$kind] ?? [] as $prefix) {
            if ($prefix === '*' || $field === $prefix || str_starts_with($field, "$prefix.")) return true;
        }
        return false;
    }

    /** The differences that decide access, as sentences for the admin (a commit, an import, the Changes page). */
    public static function differenceProblems(array $diffs): array
    {
        $out = [];
        foreach ($diffs as $d) {
            if (!empty($d['access'])) $out[] = ucfirst($d['object']) . ": the stored value of {$d['field']} differs from its checked form; open it and save it again.";
        }
        return $out;
    }

    /**
     * Keys present in $stored whose value differs in $checked, as dotted paths with both values.
     * Objects are compared key by key, lists of objects element by element when the lengths
     * agree, lists of values as sets (the validators order some of them, e.g. a route's
     * listeners, and an order is never a widening), anything else as one value. A key the
     * validators drop is not rendered and not listed.
     * @return list<array{field: string, stored: mixed, checked: mixed}>
     */
    private static function storedDifferences(array $stored, array $checked, string $path = ''): array
    {
        $out = [];
        $same = function (mixed $a, mixed $b): bool {
            if (is_array($a) && is_array($b) && array_is_list($a) && array_is_list($b) && !array_filter($a, 'is_array') && !array_filter($b, 'is_array')) {
                $a = array_map(fn($v) => json_canonical($v, false), $a); $b = array_map(fn($v) => json_canonical($v, false), $b);
                sort($a); sort($b);
                return $a === $b;
            }
            return json_canonical($a, false) === json_canonical($b, false);
        };
        foreach ($stored as $k => $x) {
            if (!array_key_exists($k, $checked)) continue;
            $y = $checked[$k];
            $p = $path === '' ? (string)$k : "$path.$k";
            if (is_array($x) && is_array($y) && $x && $y && !array_is_list($x) && !array_is_list($y)) {
                array_push($out, ...self::storedDifferences($x, $y, $p));
            } elseif (is_array($x) && is_array($y) && $x && array_is_list($x) && array_is_list($y) && count($x) === count($y)
                && is_array($x[0]) && !array_is_list($x[0])) {
                foreach ($x as $i => $el) {
                    if (is_array($el) && is_array($y[$i])) array_push($out, ...self::storedDifferences($el, $y[$i], "$p.$i"));
                    elseif (!$same($el, $y[$i])) $out[] = ['field' => "$p.$i", 'stored' => $el, 'checked' => $y[$i]];
                }
            } elseif (!$same($x, $y)) {
                $out[] = ['field' => $p, 'stored' => $x, 'checked' => $y];
            }
        }
        return $out;
    }

    // ---------------------------------------------------------------- the model's shape

    private static array $shapes = [];

    /**
     * The keys a write may set, per kind: site, route, backend, signin_provider (without
     * type and port, which PSPM sets) or proxy_settings (Settings::MCP_WRITABLE). Derived
     * from what the validators return, so a new field is in the shape without being listed
     * here. An object is [key => shape], a list [element shape], a single value its type:
     * 'string', 'integer' or 'boolean'.
     */
    public static function shape(string $kind): array
    {
        if (isset(self::$shapes[$kind])) return self::$shapes[$kind];
        $shape = [];
        foreach (self::samples($kind) as $v) $shape = self::union($shape, self::typeOf($v));
        if ($kind === 'route') $shape = $shape['routes'][0];
        return self::$shapes[$kind] = $shape;
    }

    /** Validated objects with every optional part set once: one header row, a listener, a route with every override. */
    private static function samples(string $kind): array
    {
        $id = '00000000-0000-4000-8000-000000000000';
        switch ($kind) {
            case 'site':
            case 'route':
                $in = Validate::defaultSite();
                $in['hosts'] = ['shape.pspm.test'];
                $in['proxy']['backend'] = $id;
                $in['access']['signin'] = ['provider' => $id, 'groups' => ['staff'], 'emails' => ['a@shape.pspm.test'], 'domains' => ['shape.pspm.test']] + $in['access']['signin'];
                $in['headers'] = ['request' => [['name' => 'X-Shape', 'type' => 'text', 'value' => 'x']], 'response' => [['name' => 'X-Shape', 'value' => 'x']],
                    'hide' => ['Server']] + $in['headers'];
                $in['listeners'] = [['port' => 8443, 'tls' => true]];
                $in['routes'][] = ['id' => 'r2', 'match' => 'prefix', 'paths' => ['/shape/'], 'strip_prefix' => true, 'action' => 'proxy',
                    'overrides' => ['access' => ['conditions' => ['lan'], 'signin' => 'none'], 'max_body' => '1m', 'read_timeout' => 30, 'backend' => $id]];
                return [Validate::defaultSite(), Validate::site($in, [$id])[0]];
            case 'backend':
                return [Validate::backend(['name' => 'shape', 'servers' => [['addr' => '203.0.113.5:80']]])[0]];
            case 'signin_provider':
                [$p] = Signin::validate(['name' => 'Shape', 'tenant_id' => $id, 'client_id' => $id, 'signin_host' => 'auth.shape.pspm.test',
                    'email_domains' => ['shape.pspm.test'], 'extra_domains' => [['signin_host' => 'auth.shape2.pspm.test', 'cookie_domain' => 'shape2.pspm.test']]]);
                return [array_diff_key($p, ['type' => 1, 'port' => 1])];
            case 'proxy_settings':
                return [array_intersect_key(Validate::global(Settings::GLOBAL_DEFAULTS)[0], array_flip(Settings::MCP_WRITABLE))];
        }
        throw new InvalidArgumentException("unknown kind $kind");
    }

    private static function typeOf(mixed $v): mixed
    {
        if (!is_array($v)) return is_bool($v) ? 'boolean' : (is_int($v) ? 'integer' : 'string');
        if ($v === []) return [];   // a list or an object: another sample tells
        if (array_is_list($v)) {
            $el = [];
            foreach ($v as $x) $el = self::union($el, self::typeOf($x));
            return [$el];
        }
        return array_map(fn($x) => self::typeOf($x), $v);
    }

    private static function union(mixed $a, mixed $b): mixed
    {
        if ($a === []) return $b;
        if ($b === [] || !is_array($a) || !is_array($b)) return $a;
        if (array_is_list($a)) return [self::union($a[0], $b[0] ?? [])];
        foreach ($b as $k => $x) $a[$k] = isset($a[$k]) ? self::union($a[$k], $x) : $x;
        return $a;
    }

    /** Dotted paths of the keys in $patch that are not in the shape of $kind (list elements by index: routes.2.foo). */
    public static function unknownKeys(array $patch, string $kind): array
    {
        $unknown = $wrong = [];
        self::walk($patch, self::shape($kind), '', $unknown, $wrong);
        return $unknown;
    }

    /** Why a patch does not fit the shape of $kind (unknown keys, an object where a list belongs, …), or null. */
    public static function patchProblem(array $patch, string $kind): ?string
    {
        $unknown = $wrong = [];
        self::walk($patch, self::shape($kind), '', $unknown, $wrong);
        $s = [];
        if ($unknown) $s[] = 'Unknown field' . (count($unknown) > 1 ? 's' : '') . ': ' . implode(', ', $unknown) . '.';
        if ($wrong) $s[] = 'Wrong type: ' . implode(', ', array_map(fn($p, $t) => "$p must be $t", array_keys($wrong), $wrong)) . '.';
        return $s ? implode(' ', $s) : null;
    }

    private static function walk(mixed $v, mixed $shape, string $path, array &$unknown, array &$wrong): void
    {
        if ($v === null) return;   // null removes the key (merge patch)
        $at = fn(int|string $k) => $path === '' ? (string)$k : "$path.$k";
        if (!is_array($shape)) { if (is_array($v)) $wrong[$path] = 'a single value'; return; }
        if ($shape === []) return;   // no sample shows what belongs here
        $list = array_is_list($shape);
        if (!is_array($v) || ($list && !array_is_list($v))) { $wrong[$path] = $list ? 'a list' : 'an object'; return; }
        foreach ($v as $k => $x) {
            if ($list) {
                if (is_array($shape[0]) && !array_is_list($shape[0]) && !is_array($x)) $wrong[$at($k)] = 'an object';
                else self::walk($x, $shape[0], $at($k), $unknown, $wrong);
            } elseif (!array_key_exists($k, $shape)) {
                $unknown[] = $at($k);
            } else {
                self::walk($x, $shape[$k], $at($k), $unknown, $wrong);
            }
        }
    }

    /** Dotted paths of what differs between two objects, in the order of $b; a list counts as one value (routes, hosts). */
    public static function changedFields(array $a, array $b, string $path = ''): array
    {
        $out = [];
        foreach (array_unique([...array_keys($b), ...array_keys($a)]) as $k) {
            $x = $a[$k] ?? null; $y = $b[$k] ?? null;
            $p = $path === '' ? (string)$k : "$path.$k";
            if (is_array($x) && is_array($y) && $x && $y && !array_is_list($x) && !array_is_list($y)) array_push($out, ...self::changedFields($x, $y, $p));
            elseif (json_canonical($x, false) !== json_canonical($y, false)) $out[] = $p;
        }
        return $out;
    }

    // ---------------------------------------------------------------- writes (MCP write tools)
    //
    // Every write takes bool $dryRun and array $audit (merged into the audit details) last,
    // and answers with outcome(): ok; errors (field → sentence, from validation); error (one
    // sentence: stale expected, exists, in use, already gone, unknown fields); id; kind;
    // before and after (the normalised object; before null for a create, after null for a
    // delete); updated_at (the new one, which the next change passes as expected); notes. A
    // dry run computes and checks everything and writes nothing. Otherwise one transaction:
    // the row locked, expected checked, validated again, saved.

    /** The answer of a write (above). */
    public static function outcome(string $kind, array $set = []): array
    {
        return array_replace(['ok' => false, 'errors' => [], 'error' => null, 'id' => null, 'kind' => $kind,
            'before' => null, 'after' => null, 'updated_at' => null, 'notes' => []], $set);
    }

    /**
     * Run a write. A dry run calls $fn('') without a transaction; otherwise $fn(' FOR UPDATE')
     * runs in one, and an answer that is not ok rolls it back. A unique key that another
     * writer took meanwhile (a name, a host name) is answered, not thrown.
     */
    public static function locked(string $kind, bool $dryRun, callable $fn): array
    {
        if ($dryRun) return $fn('');
        try {
            return DB::tx(function () use ($fn) {
                $r = $fn(' FOR UPDATE');
                if (!$r['ok']) throw new ModelAbort($r);
                return $r;
            });
        } catch (ModelAbort $a) {
            return $a->result;
        } catch (PDOException $e) {
            if ($e->getCode() !== '23505') throw $e;
            return self::outcome($kind, ['error' => 'Someone else saved the same name or host name meanwhile. Read again, then retry.']);
        }
    }

    /**
     * Create a site: $patch merged over Validate::defaultSite(). The backend is $backendRef
     * (id or name of an existing one) or $newBackend, created in the same transaction (the
     * answer then also holds new_backend, with its id). A site with the same primary host
     * name exists: error, with its id.
     */
    public static function createSite(array $patch, ?string $backendRef = null, ?array $newBackend = null, bool $dryRun = false, array $audit = []): array
    {
        $res = fn(array $set) => self::outcome('site', $set);
        if ($p = self::patchProblem($patch, 'site')) return $res(['error' => $p]);
        if ($newBackend !== null && ($p = self::patchProblem($newBackend, 'backend'))) return $res(['error' => "New backend: $p"]);
        if ($backendRef !== null && $newBackend !== null) return $res(['error' => 'Name an existing backend or a new one, not both.']);
        $in = json_merge_patch(Validate::defaultSite(), $patch);
        return self::locked('site', $dryRun, function () use ($in, $backendRef, $newBackend, $dryRun, $audit, $res) {
            $errors = [];
            $bids = array_keys(self::backends());
            $nb = null;
            if ($backendRef !== null) {
                $b = self::resolveBackend($backendRef);
                if (!$b) return $res(['errors' => ['backend' => "There is no backend $backendRef."]]);
                $in['proxy']['backend'] = $b['id'];
            }
            if ($newBackend !== null) {
                [$nb, $be] = Validate::backend($newBackend);
                foreach ($be as $k => $v) $errors["new_backend.$k"] = $v;
                if (DB::val('SELECT 1 FROM backends WHERE name = ?', [$nb['name']])) $errors['new_backend.name'] ??= 'A backend with this name exists.';
                $nb = ['id' => Crypto::uuid()] + $nb;   // provisional in a dry run
                $in['proxy']['backend'] = $nb['id'];
                $bids[] = $nb['id'];
            }
            [$s, $se] = self::prepareSite($in, null, $bids);
            $primary = $s['hosts'][0] ?? null;
            if ($primary !== null && ($id = DB::val('SELECT id FROM sites WHERE name = ?', [$primary]))) {
                return $res(['error' => "Site $primary exists already.", 'id' => $id]);
            }
            $set = ['after' => $s] + ($nb ? ['new_backend' => $nb] : []);
            $errors += $se;
            if ($errors) return $res(['errors' => $errors] + $set);
            if (!$dryRun) {
                if ($nb) {
                    $nbAudit = array_replace($audit, ['for_site' => $primary]);
                    [$bid, $err] = self::saveBackend(null, array_diff_key($nb, ['id' => 1]), null, $nbAudit);
                    if ($err) return $res(['errors' => ['new_backend.name' => $err]] + $set);
                    $in['proxy']['backend'] = $bid;
                    [$s, $se] = self::prepareSite($in, null);
                    if ($se) return $res(['errors' => $se] + $set);
                    $set = ['after' => $s, 'new_backend' => ['id' => $bid] + array_diff_key($nb, ['id' => 1])];
                }
                [$id, $err] = self::saveSite(null, $s, null, $audit);
                if ($err) return $res(['error' => $err] + $set);
                $set += ['id' => $id, 'updated_at' => DB::val('SELECT updated_at FROM sites WHERE id = ?', [$id])];
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Change a site: $patch is a merge patch on it (any field, routes as a whole list). */
    public static function updateSite(string $ref, string $expected, array $patch, bool $dryRun = false, array $audit = []): array
    {
        if ($p = self::patchProblem($patch, 'site')) return self::outcome('site', ['error' => $p]);
        return self::siteChange($ref, $expected, $dryRun, $audit, fn(array $cur) => [json_merge_patch($cur, $patch), [], []]);
    }

    /** Append host names; names the site already has go to notes, hosts[0] stays. */
    public static function addSiteHosts(string $ref, string $expected, array $hosts, bool $dryRun = false, array $audit = []): array
    {
        return self::siteChange($ref, $expected, $dryRun, $audit, function (array $cur) use ($hosts) {
            $have = (array)($cur['hosts'] ?? []);
            $added = $notes = [];
            foreach ($hosts as $h) {
                $h = trim(is_scalar($h) ? (string)$h : '');
                if ($h === '') continue;
                $n = Validate::host($h) ?? $h;   // an invalid name stays as given: validation names it
                if (in_array($n, $have, true)) { $notes[] = "$n is already a host name of this site."; continue; }
                $have[] = $n; $added[] = $n;
            }
            if (!$added && !$notes) return self::outcome('site', ['errors' => ['hosts' => 'Name at least one host name to add.']]);
            return [array_replace($cur, ['hosts' => $have]), $notes, ['hosts_added' => $added]];
        });
    }

    /** Set one whole route: with the id of an existing route it replaces it, without an id it is appended with the next free id. */
    public static function setRoute(string $ref, string $expected, array $route, bool $dryRun = false, array $audit = []): array
    {
        if ($p = self::patchProblem($route, 'route')) return self::outcome('site', ['error' => $p]);
        return self::siteChange($ref, $expected, $dryRun, $audit, function (array $cur) use ($route) {
            $routes = array_values((array)($cur['routes'] ?? []));
            $ids = array_map(fn($r) => $r['id'] ?? null, $routes);
            $rid = trim((string)($route['id'] ?? ''));
            if ($rid === '') {
                $rid = self::nextRouteId(array_filter($ids));
                $routes[] = ['id' => $rid] + $route;
                $note = "Route $rid added at the end.";
            } else {
                $i = array_search($rid, $ids, true);
                if ($i === false) return self::outcome('site', ['error' => "Site {$cur['hosts'][0]} has no route $rid. Leave out the id to add a route."]);
                $routes[$i] = $route;
                $note = "Route $rid replaced.";
            }
            return [array_replace($cur, ['routes' => $routes]), [$note], ['route' => $rid]];
        });
    }

    /** Remove one route (the last route of an enabled site is refused by the validation). */
    public static function removeRoute(string $ref, string $expected, string $routeId, bool $dryRun = false, array $audit = []): array
    {
        return self::siteChange($ref, $expected, $dryRun, $audit, function (array $cur) use ($routeId) {
            $routes = array_values((array)($cur['routes'] ?? []));
            $i = array_search($routeId, array_map(fn($r) => $r['id'] ?? null, $routes), true);
            if ($i === false) return self::outcome('site', ['error' => "Route $routeId of site {$cur['hosts'][0]} is already gone."]);
            $gone = array_splice($routes, $i, 1)[0];
            return [array_replace($cur, ['routes' => $routes]), ["Route $routeId removed."], ['route' => $gone]];
        });
    }

    /**
     * One change of a stored site: $build gets its configuration and returns [the new input,
     * notes, audit details], or a refusal (an outcome). Then the site is validated whole.
     */
    private static function siteChange(string $ref, string $expected, bool $dryRun, array $audit, callable $build): array
    {
        $site = self::resolveSite($ref);
        if (!$site) return self::outcome('site', ['error' => "There is no site $ref."]);
        $id = $site['id'];
        $res = fn(array $set) => self::outcome('site', ['id' => $id] + $set);
        return self::locked('site', $dryRun, function (string $lock) use ($id, $ref, $expected, $dryRun, $audit, $build, $res) {
            $r = DB::one("SELECT config, updated_at FROM sites WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "There is no site $ref."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => self::STALE['site']]);
            $before = json_dec($r['config']);
            $b = $build($before);
            if (isset($b['ok'])) return array_replace($b, ['id' => $id]);
            [$in, $notes, $details] = $b;
            [$after, $errors] = self::prepareSite($in, $id);
            $set = ['before' => $before, 'after' => $after, 'notes' => $notes, 'updated_at' => $r['updated_at']];
            if ($errors) return $res(['errors' => $errors] + $set);
            $fields = self::changedFields($before, $after);
            if (!$fields) return $res(['ok' => true, 'notes' => [...$notes, 'Nothing changed.']] + $set);
            if (!$dryRun) {
                [, $err] = self::saveSite($id, $after, $expected, array_replace($audit, ['fields' => $fields], $details));
                if ($err) return $res(['error' => $err] + $set);
                $set['updated_at'] = DB::val('SELECT updated_at FROM sites WHERE id = ?', [$id]);
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Delete a site with its routes; the audit entry keeps its configuration. */
    public static function removeSite(string $ref, string $expected, bool $dryRun = false, array $audit = []): array
    {
        $site = self::resolveSite($ref);
        if (!$site) return self::outcome('site', ['error' => "Site $ref is already gone."]);
        $id = $site['id'];
        $res = fn(array $set) => self::outcome('site', ['id' => $id] + $set);
        return self::locked('site', $dryRun, function (string $lock) use ($id, $ref, $expected, $dryRun, $audit, $res) {
            $r = DB::one("SELECT config, updated_at FROM sites WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "Site $ref is already gone."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => self::STALE['site']]);
            $before = json_dec($r['config']);
            if (!$dryRun && ($err = self::deleteSite($id, null, $audit))) return $res(['error' => $err]);
            return $res(['ok' => true, 'before' => $before]);
        });
    }

    /** Create a backend; one with the same name exists: error, with its id. */
    public static function createBackend(array $b, bool $dryRun = false, array $audit = []): array
    {
        $res = fn(array $set) => self::outcome('backend', $set);
        if ($p = self::patchProblem($b, 'backend')) return $res(['error' => $p]);
        return self::locked('backend', $dryRun, function () use ($b, $dryRun, $audit, $res) {
            [$after, $errors] = Validate::backend($b);
            if ($id = DB::val('SELECT id FROM backends WHERE name = ?', [$after['name']])) return $res(['error' => "Backend {$after['name']} exists already.", 'id' => $id]);
            if ($errors) return $res(['errors' => $errors, 'after' => $after]);
            $set = ['after' => $after];
            if (!$dryRun) {
                [$id, $err] = self::saveBackend(null, $after, null, $audit);
                if ($err) return $res(['error' => $err] + $set);
                $set += ['id' => $id, 'updated_at' => DB::val('SELECT updated_at FROM backends WHERE id = ?', [$id])];
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Change a backend: $patch is a merge patch on it (servers as a whole list). */
    public static function updateBackend(string $ref, string $expected, array $patch, bool $dryRun = false, array $audit = []): array
    {
        if ($p = self::patchProblem($patch, 'backend')) return self::outcome('backend', ['error' => $p]);
        $b = self::resolveBackend($ref);
        if (!$b) return self::outcome('backend', ['error' => "There is no backend $ref."]);
        $id = $b['id'];
        $res = fn(array $set) => self::outcome('backend', ['id' => $id] + $set);
        return self::locked('backend', $dryRun, function (string $lock) use ($id, $ref, $expected, $patch, $dryRun, $audit, $res) {
            $r = DB::one("SELECT config, updated_at FROM backends WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "There is no backend $ref."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => self::STALE['backend']]);
            $before = json_dec($r['config']);
            [$after, $errors] = Validate::backend(json_merge_patch($before, $patch));
            if (DB::val('SELECT 1 FROM backends WHERE name = ? AND id <> ?', [$after['name'], $id])) $errors['name'] ??= 'A backend with this name exists.';
            $set = ['before' => $before, 'after' => $after, 'updated_at' => $r['updated_at']];
            if ($errors) return $res(['errors' => $errors] + $set);
            $fields = self::changedFields($before, $after);
            if (!$fields) return $res(['ok' => true, 'notes' => ['Nothing changed.']] + $set);
            if (!$dryRun) {
                [, $err] = self::saveBackend($id, $after, $expected, array_replace($audit, ['fields' => $fields]));
                if ($err) return $res(['error' => $err] + $set);
                $set['updated_at'] = DB::val('SELECT updated_at FROM backends WHERE id = ?', [$id]);
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Delete a backend; refused while a site or route uses it. The audit entry keeps its configuration. */
    public static function removeBackend(string $ref, string $expected, bool $dryRun = false, array $audit = []): array
    {
        $b = self::resolveBackend($ref);
        if (!$b) return self::outcome('backend', ['error' => "Backend $ref is already gone."]);
        $id = $b['id'];
        $res = fn(array $set) => self::outcome('backend', ['id' => $id] + $set);
        return self::locked('backend', $dryRun, function (string $lock) use ($id, $ref, $expected, $dryRun, $audit, $res) {
            $r = DB::one("SELECT config, updated_at FROM backends WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "Backend $ref is already gone."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => self::STALE['backend']]);
            if ($u = self::backendUsers($id)) return $res(['error' => 'Still used by: ' . implode(', ', $u)]);
            if (!$dryRun && ($err = self::deleteBackend($id, null, $audit))) return $res(['error' => $err]);
            return $res(['ok' => true, 'before' => json_dec($r['config'])]);
        });
    }
}
