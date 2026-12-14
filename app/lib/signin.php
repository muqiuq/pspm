<?php
declare(strict_types=1);

/**
 * Microsoft sign-in through oauth2-proxy (plan §12). Providers are static configuration
 * (part of every revision, without secrets); install.sh renders their containers.
 */
final class Signin
{
    public const IMAGE = 'quay.io/oauth2-proxy/oauth2-proxy:v7.15.2';
    public const REDIS_IMAGE = 'redis:8.2';
    public const FIRST_PORT = 4181;
    public const HEADERS = ['X-Forwarded-User' => 'user', 'X-Forwarded-Email' => 'email', 'X-Forwarded-Groups' => 'groups',
        'X-Forwarded-Preferred-Username' => 'preferred user name', 'X-Remote-User' => 'e-mail as remote user',
        'X-Forwarded-Access-Token' => 'access token'];

    public static function slug(string $id): string { return 'p' . substr(str_replace('-', '', $id), 0, 8); }

    public static function providers(): array
    {
        $out = [];
        // named columns: the secrets themselves are never selected here (MCP plan §8), only whether one is set
        foreach (DB::all('SELECT id, name, config, updated_at, client_secret_enc IS NOT NULL AND client_secret_enc <> \'\' AS has_secret
                          FROM oauth_providers ORDER BY name') as $r) {
            $out[$r['id']] = ['id' => $r['id'], 'name' => $r['name'], 'has_secret' => (bool)$r['has_secret'], 'updated_at' => $r['updated_at']]
                + json_dec($r['config']) + ['extra_domains' => []];
        }
        return $out;
    }

    /**
     * A provider as stored and in revisions: without extra_domains while there are none, so
     * a provider with one domain is stored exactly as before more domains existed (no
     * difference in the review, the stored-form check or an older release reading it).
     */
    public static function stored(array $p): array
    {
        if (empty($p['extra_domains'])) unset($p['extra_domains']);
        return $p;
    }

    public static function provider(string $id): ?array { return self::providers()[$id] ?? null; }

    /** For the revision: everything but the secrets. */
    public static function forRevision(): array
    {
        $out = [];
        foreach (self::providers() as $p) { unset($p['has_secret'], $p['updated_at']); $out[] = self::stored($p); }
        usort($out, fn($a, $b) => strcmp($a['id'], $b['id']));
        return $out;
    }

    /** @return array{0: array, 1: array<string,string>} */
    public static function validate(array $in): array
    {
        $e = [];
        $guid = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/';
        $p = ['name' => trim((string)($in['name'] ?? ''))];
        if (!preg_match('/^[A-Za-z0-9][A-Za-z0-9 ._-]{1,47}$/', $p['name'])) $e['name'] = '2–48 letters, digits, space . _ -';
        $p['type'] = 'entra';
        foreach (['tenant_id' => 'Tenant ID', 'client_id' => 'Client (application) ID'] as $k => $l) {
            $p[$k] = strtolower(trim((string)($in[$k] ?? '')));
            if (!preg_match($guid, $p[$k])) $e[$k] = "$l: a GUID like 0000aaaa-11bb-22cc-33dd-444444eeeeee";
        }
        $p['signin_host'] = Validate::host((string)($in['signin_host'] ?? '')) ?? '';
        if ($p['signin_host'] === '') $e['signin_host'] = 'A host name, e.g. auth.example.ch';
        $cd = trim((string)($in['cookie_domain'] ?? ''), " .");
        if ($cd === '' && $p['signin_host'] !== '') $cd = substr($p['signin_host'], strpos($p['signin_host'], '.') + 1);
        $p['cookie_domain'] = Validate::host($cd) ?? '';
        if ($p['cookie_domain'] === '' || ($p['signin_host'] !== '' && !self::under($p['signin_host'], $p['cookie_domain']))) {
            $e['cookie_domain'] = 'The parent domain of the sign-in host and of every site that uses it, e.g. example.ch. Sites in another domain: add it under More domains.';
        }
        [$p['extra_domains'], $xe] = self::validateExtra($in['extra_domains'] ?? [], $p);
        if ($xe !== null) $e['extra_domains'] = $xe;
        $doms = [];
        foreach ((array)($in['email_domains'] ?? []) as $d) {
            $d = strtolower(trim((string)$d));
            if ($d === '') continue;
            if ($d === '*') { $doms = ['*']; break; }
            if ($n = Validate::host($d)) $doms[] = $n; else $e['email_domains'] = "Not a domain: $d";
        }
        if (!$doms) $e['email_domains'] ??= 'At least one e-mail domain (or * for any account of the tenant).';
        $p['email_domains'] = array_values(array_unique($doms));
        $p['groups_claim'] = Validate::enum($in['groups_claim'] ?? 'groups', ['groups', 'roles']) ?? 'groups';
        $p['email_claim'] = Validate::enum($in['email_claim'] ?? 'email', ['email', 'preferred_username', 'upn']) ?? 'email';
        $p['session_hours'] = Validate::int($in['session_hours'] ?? 24, 1, 168) ?? 24;
        $p['recheck_minutes'] = Validate::int($in['recheck_minutes'] ?? 60, 5, 1440) ?? 60;
        $p['start_url'] = '';
        if (trim((string)($in['start_url'] ?? '')) !== '') {
            $p['start_url'] = Validate::url((string)$in['start_url']) ?? '';
            if ($p['start_url'] === '') $e['start_url'] = 'A full http(s) URL, or empty for 404.';
        }
        $p['port'] = Validate::int($in['port'] ?? 0, 1024, 65535) ?? 0;
        return [$p, $e];
    }

    public const MAX_EXTRA_DOMAINS = 20;

    /**
     * More domains of one provider: each a sign-in host and the cookie domain it serves
     * (empty: the sign-in host's parent), for sites outside the first cookie domain. A
     * browser sends a cookie only within its domain, so every domain needs a sign-in host
     * of its own. No cookie domain may lie inside another one of the same provider.
     * @return array{0: list<array{signin_host: string, cookie_domain: string}>, 1: ?string}
     */
    private static function validateExtra(mixed $in, array $p): array
    {
        if (!is_array($in)) return [[], 'A list of {signin_host, cookie_domain}.'];
        $out = []; $err = null;
        $hosts = $p['signin_host'] !== '' ? [$p['signin_host'] => true] : [];
        $doms = $p['cookie_domain'] !== '' ? [$p['cookie_domain']] : [];
        foreach (array_values($in) as $i => $x) {
            if (!is_array($x)) { $err ??= 'Entry ' . ($i + 1) . ': a sign-in host and a cookie domain.'; continue; }
            $h = Validate::host((string)($x['signin_host'] ?? '')) ?? '';
            $cd = trim((string)($x['cookie_domain'] ?? ''), ' .');
            if ($cd === '' && $h !== '') $cd = substr($h, strpos($h, '.') + 1);
            $cd = Validate::host($cd) ?? '';
            $n = 'Entry ' . ($i + 1) . ($h !== '' ? " ($h)" : '');
            if ($h === '') $err ??= "$n: a sign-in host name, e.g. auth.example.org.";
            elseif ($cd === '' || !self::under($h, $cd)) $err ??= "$n: the cookie domain must be the sign-in host or a parent of it, e.g. example.org.";
            elseif (isset($hosts[$h])) $err ??= "$n: this sign-in host is listed twice.";
            else {
                foreach ($doms as $d) if (self::under($cd, $d) || self::under($d, $cd)) { $err ??= "$n: the cookie domain $cd overlaps $d."; continue 2; }
                $out[] = ['signin_host' => $h, 'cookie_domain' => $cd];
                $hosts[$h] = true; $doms[] = $cd;
            }
        }
        if (count($out) > self::MAX_EXTRA_DOMAINS) $err ??= 'At most ' . self::MAX_EXTRA_DOMAINS . ' more domains.';
        return [$out, $err];
    }

    /** The More domains field of the Sign-in page: one per line, the sign-in host and optionally the cookie domain. */
    public static function parseExtra(string $text): array
    {
        $out = [];
        foreach (preg_split('/\r?\n/', $text) as $line) {
            $w = preg_split('/[\s,;]+/', trim($line), -1, PREG_SPLIT_NO_EMPTY);
            if ($w) $out[] = ['signin_host' => $w[0], 'cookie_domain' => $w[1] ?? ''];
        }
        return $out;
    }

    public static function formatExtra(array $extra): string
    {
        return implode("\n", array_map(fn($d) => trim(($d['signin_host'] ?? '') . ' ' . ($d['cookie_domain'] ?? '')), $extra));
    }

    public static function under(string $host, string $domain): bool
    {
        return $host === $domain || str_ends_with($host, '.' . $domain);
    }

    /** Every domain of a provider, the first one first: [signin_host, cookie_domain] pairs. */
    public static function domains(array $p): array
    {
        return array_merge([['signin_host' => $p['signin_host'], 'cookie_domain' => $p['cookie_domain']]], $p['extra_domains'] ?? []);
    }

    /** Every sign-in host of a provider, the first one first. */
    public static function signinHosts(array $p): array
    {
        return array_column(self::domains($p), 'signin_host');
    }

    /** The cookie domains of a provider, the first one first. */
    public static function cookieDomains(array $p): array
    {
        return array_column(self::domains($p), 'cookie_domain');
    }

    /** The sign-in host for a site's host name, or null when the host lies outside every cookie domain. */
    public static function signinHostFor(array $p, string $host): ?string
    {
        foreach (self::domains($p) as $d) if (self::under($host, $d['cookie_domain'])) return $d['signin_host'];
        return null;
    }

    /** Why a site's host names cannot sign in with this provider, or null. */
    public static function outside(array $p, array $hosts): ?string
    {
        $out = array_values(array_filter($hosts, fn($h) => self::signinHostFor($p, $h) === null));
        if (!$out) return null;
        return implode(', ', $out) . (count($out) > 1 ? ' are' : ' is') . " outside the cookie domain of provider {$p['name']} ("
            . implode(', ', self::cookieDomains($p)) . '): add that domain to the provider under More domains (Sign-in).';
    }

    /** A provider by its id or its name. */
    public static function resolve(string $ref): ?array
    {
        $ref = trim($ref);
        $id = Validate::uuid(strtolower($ref))
            ?? DB::val('SELECT id FROM oauth_providers WHERE name = ? OR lower(name) = lower(?) ORDER BY name = ? DESC LIMIT 1', [$ref, $ref, $ref]);
        return $id ? self::provider($id) : null;
    }

    /** What another provider or a site already takes: the name, the sign-in host. Field → sentence. */
    public static function conflicts(?string $id, array $p): array
    {
        if (DB::val('SELECT 1 FROM oauth_providers WHERE name = ?' . ($id ? ' AND id <> ?' : ''), $id ? [$p['name'], $id] : [$p['name']])) {
            return ['name' => 'A provider with this name exists.'];
        }
        // the admin host name may also be the sign-in host (one server serves both); a site's may not
        if (Model::hostConflicts([$p['signin_host']], null)) return ['signin_host' => 'The sign-in host name is used by a site.'];
        $extra = array_column($p['extra_domains'] ?? [], 'signin_host');
        if ($taken = Model::hostConflicts($extra, null)) return ['extra_domains' => 'Used by a site: ' . implode(', ', $taken) . '.'];
        // only the first sign-in host may share its server with the admin UI
        $admin = Settings::global()['admin_host'];
        if ($admin !== '' && in_array($admin, $extra, true)) return ['extra_domains' => "$admin is the admin host name; only the first sign-in host may be."];
        foreach (self::providers() as $o) {
            if ($o['id'] === $id) continue;
            if ($both = array_intersect(self::signinHosts($p), self::signinHosts($o))) {
                $h = reset($both);
                return [$h === $p['signin_host'] ? 'signin_host' : 'extra_domains' => "Provider {$o['name']} already uses the sign-in host $h."];
            }
        }
        return [];
    }

    /** The first free port for a new provider's container. */
    public static function nextPort(): int
    {
        $used = array_map(fn($r) => (int)(json_dec($r['config'])['port'] ?? 0), DB::all('SELECT config FROM oauth_providers'));
        $port = self::FIRST_PORT;
        while (in_array($port, $used, true)) $port++;
        return $port;
    }

    /**
     * Save a validated provider. A new one gets its port and a cookie secret; a changed one
     * keeps its port, and its client secret unless a new one is given. $expected: the
     * updated_at the editor loaded. $audit goes into the audit entry. Returns [id, error].
     */
    public static function save(?string $id, array $p, ?string $clientSecret, ?string $expected = null, array $audit = []): array
    {
        if ($e = self::conflicts($id, $p)) return [null, reset($e)];
        return DB::tx(function () use ($id, $p, $clientSecret, $expected, $audit) {
            if ($id) {
                $cur = DB::one('SELECT config, updated_at FROM oauth_providers WHERE id = ? FOR UPDATE', [$id]);
                if (!$cur) return [null, 'The provider no longer exists.'];
                if ($expected && $cur['updated_at'] !== $expected) return [null, 'Someone else changed this provider meanwhile. Reload and edit again.'];
                $p['port'] = (int)(json_dec($cur['config'])['port'] ?? 0);
                $name = $p['name']; unset($p['name']);
                DB::q('UPDATE oauth_providers SET name = ?, config = ?::jsonb, updated_at = now(), updated_by = ? WHERE id = ?', [$name, json_enc(self::stored($p)), Audit::actor(), $id]);
                if ($clientSecret !== null && $clientSecret !== '') DB::q('UPDATE oauth_providers SET client_secret_enc = ? WHERE id = ?', [Crypto::seal($clientSecret), $id]);
                Audit::log('signin.update', "provider:$name", array_replace($audit, ['secret_changed' => $clientSecret !== null && $clientSecret !== '']));
            } else {
                $id = Crypto::uuid();
                $p['port'] = self::nextPort();
                $name = $p['name']; unset($p['name']);
                DB::q('INSERT INTO oauth_providers (id, name, config, client_secret_enc, cookie_secret_enc, updated_by) VALUES (?, ?, ?::jsonb, ?, ?, ?)',
                    [$id, $name, json_enc(self::stored($p)), $clientSecret ? Crypto::seal($clientSecret) : null, Crypto::seal(bin2hex(random_bytes(16))), Audit::actor()]);
                Audit::log('signin.create', "provider:$name", $audit);
            }
            return [$id, null];
        });
    }

    /** Delete a provider no site uses; the audit entry keeps its configuration (no secret). Returns null, or why not. */
    public static function delete(string $id, ?string $expected = null, array $audit = []): ?string
    {
        if ($u = self::users($id)) return 'Still used by: ' . implode(', ', $u);
        return DB::tx(function () use ($id, $expected, $audit) {
            $r = DB::one('SELECT name, config, updated_at FROM oauth_providers WHERE id = ? FOR UPDATE', [$id]);
            if (!$r) return 'The provider no longer exists.';
            if ($expected !== null && $r['updated_at'] !== $expected) return 'Someone else changed this provider meanwhile. Reload and try again.';
            DB::q('DELETE FROM oauth_providers WHERE id = ?', [$id]);
            Audit::log('signin.delete', "provider:{$r['name']}", array_replace($audit, ['config' => ['id' => $id, 'name' => $r['name']] + json_dec($r['config'])]));
            return null;
        });
    }

    /** Providers without a client secret (created through MCP): Ready to apply waits for it. */
    public static function secretsMissing(): array
    {
        $out = [];
        foreach (self::providers() as $p) if (!$p['has_secret']) $out[] = "Provider {$p['name']} has no client secret yet: enter it on Sign-in.";
        return $out;
    }

    // ---------------------------------------------------------------- writes (MCP write tools, see Model::outcome())

    public const NO_SECRET_INPUT = 'Enter the client secret on Sign-in in PSPM. It never goes through MCP.';
    public const ADMIN_HOST_MCP = 'The admin host name cannot become a sign-in host through MCP: set that up on Sign-in in PSPM.';

    /**
     * Create a provider without a client secret (none is accepted): Ready to apply waits until
     * one is entered on Sign-in. The port is assigned, the cookie secret generated.
     */
    public static function createProvider(array $p, bool $dryRun = false, array $audit = []): array
    {
        $res = fn(array $set) => Model::outcome('signin_provider', $set);
        if (array_intersect_key($p, ['client_secret' => 1, 'cookie_secret' => 1])) return $res(['error' => self::NO_SECRET_INPUT]);
        if ($x = Model::patchProblem($p, 'signin_provider')) return $res(['error' => $x]);
        return Model::locked('signin_provider', $dryRun, function () use ($p, $dryRun, $audit, $res) {
            [$after, $errors] = self::validate($p);
            if ($id = DB::val('SELECT id FROM oauth_providers WHERE name = ?', [$after['name']])) return $res(['error' => "Provider {$after['name']} exists already.", 'id' => $id]);
            $admin = Settings::global()['admin_host'];
            if ($admin !== '' && $after['signin_host'] === $admin) $errors['signin_host'] = self::ADMIN_HOST_MCP;
            if ($after['signin_host'] !== '') $errors += self::conflicts(null, $after);
            $after['port'] = self::nextPort();
            $set = ['after' => $after, 'notes' => ['The provider has no client secret yet: enter it on Sign-in in PSPM. Ready to apply waits until then.']];
            if ($errors) return $res(['errors' => $errors] + $set);
            if (!$dryRun) {
                [$id, $err] = self::save(null, $after, null, null, $audit);
                if ($err) return $res(['error' => $err] + $set);
                $r = DB::one('SELECT name, config, updated_at FROM oauth_providers WHERE id = ?', [$id]);
                $set = ['id' => $id, 'after' => ['name' => $r['name']] + json_dec($r['config']), 'updated_at' => $r['updated_at']] + $set;
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Change a provider: $patch is a merge patch on its fields. The port and both secrets stay. */
    public static function updateProvider(string $ref, string $expected, array $patch, bool $dryRun = false, array $audit = []): array
    {
        if (array_intersect_key($patch, ['client_secret' => 1, 'cookie_secret' => 1])) return Model::outcome('signin_provider', ['error' => self::NO_SECRET_INPUT]);
        if ($x = Model::patchProblem($patch, 'signin_provider')) return Model::outcome('signin_provider', ['error' => $x]);
        $cur = self::resolve($ref);
        if (!$cur) return Model::outcome('signin_provider', ['error' => "There is no provider $ref."]);
        $id = $cur['id'];
        $res = fn(array $set) => Model::outcome('signin_provider', ['id' => $id] + $set);
        return Model::locked('signin_provider', $dryRun, function (string $lock) use ($id, $ref, $expected, $patch, $dryRun, $audit, $res) {
            $r = DB::one("SELECT name, config, updated_at FROM oauth_providers WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "There is no provider $ref."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => Model::STALE['signin_provider']]);
            $before = ['name' => $r['name']] + json_dec($r['config']) + ['extra_domains' => []];
            [$after, $errors] = self::validate(json_merge_patch($before, $patch));
            $after['port'] = $before['port'];
            $admin = Settings::global()['admin_host'];
            if ($admin !== '' && $after['signin_host'] === $admin && $before['signin_host'] !== $admin) $errors['signin_host'] = self::ADMIN_HOST_MCP;
            if ($after['signin_host'] !== '') $errors += self::conflicts($id, $after);
            $set = ['before' => $before, 'after' => $after, 'updated_at' => $r['updated_at']];
            if ($errors) return $res(['errors' => $errors] + $set);
            $fields = Model::changedFields($before, $after);
            if (!$fields) return $res(['ok' => true, 'notes' => ['Nothing changed.']] + $set);
            if (!$dryRun) {
                [, $err] = self::save($id, $after, null, $expected, array_replace($audit, ['fields' => $fields]));
                if ($err) return $res(['error' => $err] + $set);
                $set['updated_at'] = DB::val('SELECT updated_at FROM oauth_providers WHERE id = ?', [$id]);
            }
            return $res(['ok' => true] + $set);
        });
    }

    /** Delete a provider; refused while a site (or its routes) signs in with it. */
    public static function removeProvider(string $ref, string $expected, bool $dryRun = false, array $audit = []): array
    {
        $cur = self::resolve($ref);
        if (!$cur) return Model::outcome('signin_provider', ['error' => "Provider $ref is already gone."]);
        $id = $cur['id'];
        $res = fn(array $set) => Model::outcome('signin_provider', ['id' => $id] + $set);
        return Model::locked('signin_provider', $dryRun, function (string $lock) use ($id, $ref, $expected, $dryRun, $audit, $res) {
            $r = DB::one("SELECT name, config, updated_at FROM oauth_providers WHERE id = ?$lock", [$id]);
            if (!$r) return $res(['error' => "Provider $ref is already gone."]);
            if ($r['updated_at'] !== $expected) return $res(['error' => Model::STALE['signin_provider']]);
            if ($u = self::users($id)) return $res(['error' => 'Still used by: ' . implode(', ', $u)]);
            if (!$dryRun && ($err = self::delete($id, null, $audit))) return $res(['error' => $err]);
            return $res(['ok' => true, 'before' => ['name' => $r['name']] + json_dec($r['config'])]);
        });
    }

    /** A new cookie secret ends every session of this provider (after the next apply). */
    public static function rotateCookieSecret(string $id): void
    {
        DB::q('UPDATE oauth_providers SET cookie_secret_enc = ?, updated_at = now() WHERE id = ?', [Crypto::seal(bin2hex(random_bytes(16))), $id]);
        Audit::log('signin.rotate_cookie_secret', "provider:$id");
    }

    public static function users(string $id): array
    {
        $out = [];
        foreach (Model::sites() as $s) if (($s['access']['signin']['provider'] ?? '') === $id) $out[] = $s['hosts'][0];
        return $out;
    }

    /** Environment for the container (install.sh writes it root-only). */
    public static function env(string $id): string
    {
        $r = DB::one('SELECT * FROM oauth_providers WHERE id = ?', [$id]);
        if (!$r) throw new RuntimeException("no provider $id");
        $client = $r['client_secret_enc'] ? Crypto::open($r['client_secret_enc']) : '';
        $cookie = Crypto::open($r['cookie_secret_enc']);
        foreach ([$client, $cookie] as $v) if (preg_match('/[\r\n]/', $v)) throw new RuntimeException('a secret contains a line break');
        return "OAUTH2_PROXY_CLIENT_SECRET=$client\nOAUTH2_PROXY_COOKIE_SECRET=$cookie\n";
    }

    /** Is the provider's container answering? */
    public static function ready(int $port): ?bool
    {
        if ($port <= 0) return null;
        [$code] = http_get_local("http://127.0.0.1:$port/ready", 1.0);
        return $code === 200;
    }

    // ---------------------------------------------------------------- rendering helpers (pure)

    /** oauth2-proxy configuration (TOML) without secrets. */
    public static function config(array $p, array $hosts, bool $passToken): string
    {
        $q = fn(string $s) => '"' . addcslashes($s, "\"\\") . '"';
        $list = fn(array $l) => '[' . implode(', ', array_map($q, $l)) . ']';
        $slug = self::slug($p['id']);
        $hosts = array_values(array_unique(array_merge(self::signinHosts($p), $hosts)));
        sort($hosts);
        // several domains: Microsoft returns to the sign-in host the sign-in started on (a relative
        // redirect_url takes the request's host), and the cookie gets the domain of that host
        $several = !empty($p['extra_domains']);
        $lines = [
            '# oauth2-proxy for "' . $p['name'] . '" — rendered by PSPM (plan §12.2). Secrets come from the environment.',
            'http_address = "127.0.0.1:' . $p['port'] . '"',
            'reverse_proxy = true',
            'trusted_proxy_ips = ["127.0.0.1/32"]',
            'upstreams = ["static://202"]',
            'provider = "oidc"',
            'provider_display_name = "Microsoft"',
            'oidc_issuer_url = ' . $q('https://login.microsoftonline.com/' . $p['tenant_id'] . '/v2.0'),
            'client_id = ' . $q($p['client_id']),
            'scope = "openid email profile offline_access"',
            'code_challenge_method = "S256"',
            'redirect_url = ' . $q($several ? '/oauth2/callback' : 'https://' . $p['signin_host'] . '/oauth2/callback'),
            'email_domains = ' . $list($p['email_domains']),
            'whitelist_domains = ' . $list($hosts),
            'oidc_groups_claim = ' . $q($p['groups_claim']),
            'oidc_email_claim = ' . $q($p['email_claim']),
            'insecure_oidc_allow_unverified_email = false',
            'cookie_name = ' . $q('_pspm_' . $slug),
            'cookie_domains = ' . $list(array_map(fn($d) => ".$d", self::cookieDomains($p))),
            'cookie_secure = true',
            'cookie_httponly = true',
            'cookie_samesite = "lax"',
            'cookie_expire = "' . $p['session_hours'] . 'h"',
            'cookie_refresh = "' . $p['recheck_minutes'] . 'm"',
            'cookie_csrf_per_request = true',
            'cookie_csrf_expire = "15m"',
            'session_store_type = "redis"',
            'redis_connection_url = "redis://127.0.0.1:6379"',
            'set_xauthrequest = true',
            'pass_access_token = ' . ($passToken ? 'true' : 'false'),
            'skip_provider_button = true',
            'footer = "-"',
            'request_logging = false',
            'auth_logging = true',
            'standard_logging = true',
        ];
        return implode("\n", $lines) . "\n";
    }

    public static function compose(array $providers): string
    {
        $o = "# Sign-in containers — rendered by PSPM (plan §12.2). install.sh installs this as\n"
           . "# /etc/pspm/oauth2-proxy/compose.yml; the secrets are in the .env files next to it.\n"
           . "name: pspm-signin\nservices:\n"
           . "  redis:\n    image: " . self::REDIS_IMAGE . "\n    container_name: pspm-redis\n    network_mode: host\n    restart: unless-stopped\n"
           . "    env_file: /etc/pspm/oauth2-proxy/redis.env\n    command: [\"redis-server\", \"/usr/local/etc/redis/redis.conf\"]\n"
           . "    volumes:\n      - /etc/pspm/oauth2-proxy/redis.conf:/usr/local/etc/redis/redis.conf:ro\n      - /var/lib/pspm/redis:/data\n"
           . "    healthcheck:\n      test: [\"CMD\", \"redis-cli\", \"-h\", \"127.0.0.1\", \"ping\"]\n      interval: 10s\n      timeout: 3s\n      retries: 5\n";
        foreach ($providers as $p) {
            $s = self::slug($p['id']);
            $o .= "  oauth-$s:\n    # {$p['name']}\n    image: " . self::IMAGE . "\n    container_name: pspm-oauth-$s\n    network_mode: host\n"
                . "    user: \"65532:65532\"\n    read_only: true\n    restart: unless-stopped\n    env_file: /etc/pspm/oauth2-proxy/$s.env\n"
                . "    command: [\"--config=/etc/oauth2-proxy/oauth2-proxy.cfg\"]\n    volumes:\n      - /etc/pspm/oauth2-proxy/$s:/etc/oauth2-proxy:ro\n"
                . "    depends_on:\n      - redis\n";
        }
        return $o;
    }
}
