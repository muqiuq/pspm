<?php
declare(strict_types=1);

/**
 * Settings. The key 'global' holds the static global configuration that becomes part of
 * every revision (plan §7.1). All other keys are runtime settings and take effect at once.
 */
final class Settings
{
    public const GLOBAL_DEFAULTS = [
        'admin_host'       => '',
        'admin_access'     => ['lan', 'cert'],
        'acme_email'       => '',
        'lan_ranges'       => ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
        'tls_profile'      => 'intermediate',
        'security_headers' => true,
        'hsts'             => ['enabled' => true, 'max_age' => 31536000, 'include_subdomains' => true],
        'rate_standard'    => ['rate' => 100, 'burst' => 200],
        'rate_strict'      => ['rate' => 10, 'burst' => 20],
        'error_pages'      => true,
    ];

    public const RUNTIME_DEFAULTS = [
        'login' => ['max_failures' => 30, 'window_secs' => 3600, 'ban_secs' => 86400],
        'firewall_enforcement' => true,
        // the browser challenge (docs/browser-challenge.md §4.7): PBC's defaults; bounds in Validate::CHALLENGE
        'challenge' => ['difficulty' => 4, 'count_min' => 1, 'count_max' => 5, 'ttl' => 300, 'pass_hours' => 24],
    ];

    /** The browser challenge settings, within their bounds. */
    public static function challenge(): array
    {
        return Validate::challenge((array)self::get('challenge'))[0];
    }

    private static array $cache = [];

    public static function global(): array
    {
        $g = self::get('global', []);
        return array_replace(self::GLOBAL_DEFAULTS, is_array($g) ? $g : []);
    }

    /**
     * The global settings MCP may write. The others decide who reaches the UI and /mcp: the
     * admin host name, the admin access policy and the LAN ranges behind its condition lan.
     */
    public const MCP_WRITABLE = ['acme_email', 'tls_profile', 'security_headers', 'error_pages', 'hsts', 'rate_standard', 'rate_strict'];

    /** The updated_at of the global settings (null: never saved), as a change passes it as expected. */
    public static function globalUpdatedAt(): ?string
    {
        $v = DB::val("SELECT updated_at FROM settings WHERE key = 'global'");
        return $v === null ? null : (string)$v;
    }

    /**
     * Save the global settings. $expected: the updated_at the form loaded ('' when there was
     * none yet); null skips the check. Returns null, or why it was not saved.
     */
    public static function saveGlobal(array $g, ?string $expected = null): ?string
    {
        return DB::tx(function () use ($g, $expected) {
            if ($expected !== null && (string)DB::val("SELECT updated_at FROM settings WHERE key = 'global' FOR UPDATE") !== $expected) {
                return 'Someone else changed the settings meanwhile. Reload and edit again.';
            }
            self::set('global', array_intersect_key($g, self::GLOBAL_DEFAULTS));
            return null;
        });
    }

    /**
     * MCP: change the global settings of MCP_WRITABLE with a merge patch; any other key is
     * refused and keeps its stored value. Answer: see Model::outcome().
     */
    public static function updateProxySettings(string $expected, array $patch, bool $dryRun = false, array $audit = []): array
    {
        $res = fn(array $set) => Model::outcome('setting', ['id' => 'global'] + $set);
        $fixed = array_values(array_intersect(array_keys($patch), array_diff(array_keys(self::GLOBAL_DEFAULTS), self::MCP_WRITABLE)));
        if ($fixed) return $res(['error' => 'Not writable through MCP: ' . implode(', ', $fixed) . '. These decide who reaches the UI; change them on Settings in PSPM.']);
        if ($x = Model::patchProblem($patch, 'proxy_settings')) return $res(['error' => $x]);
        return Model::locked('setting', $dryRun, function (string $lock) use ($expected, $patch, $dryRun, $audit, $res) {
            $r = DB::one("SELECT value, updated_at FROM settings WHERE key = 'global'$lock");
            if ((string)($r['updated_at'] ?? '') !== $expected) return $res(['error' => Model::STALE['setting']]);
            $stored = $r ? json_dec($r['value']) : [];
            $before = array_replace(self::GLOBAL_DEFAULTS, array_intersect_key(is_array($stored) ? $stored : [], self::GLOBAL_DEFAULTS));
            [$after, $errors] = Validate::global(json_merge_patch($before, $patch));
            foreach (array_diff(array_keys(self::GLOBAL_DEFAULTS), self::MCP_WRITABLE) as $k) $after[$k] = $before[$k];
            $errors = array_intersect_key($errors, array_flip(self::MCP_WRITABLE));   // the others are not this write's
            $set = ['before' => $before, 'after' => $after, 'updated_at' => $r['updated_at'] ?? null];
            if ($errors) return $res(['errors' => $errors] + $set);
            $fields = Model::changedFields($before, $after);
            if (!$fields) return $res(['ok' => true, 'notes' => ['Nothing changed.']] + $set);
            if (!$dryRun) {
                self::saveGlobal($after);
                Audit::log('settings.update', 'settings:global', array_replace($audit, ['fields' => $fields]));
                $set['updated_at'] = self::globalUpdatedAt();
            }
            return $res(['ok' => true] + $set);
        });
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        if (!array_key_exists($key, self::$cache)) {
            if (in_array($key, ['ai', 'ai_check', 'ai_verify'], true)) {
                // Read the shared credential and each role's destination from one committed version.
                $models = ['ai' => null, 'ai_check' => null, 'ai_verify' => null];
                foreach (DB::all("SELECT key, value FROM settings WHERE key IN ('ai', 'ai_check', 'ai_verify')") as $row) {
                    $models[$row['key']] = json_dec($row['value']);
                }
                self::$cache = array_replace(self::$cache, $models);
            } else {
                self::$cache[$key] = json_dec(DB::val('SELECT value FROM settings WHERE key = ?', [$key]));
            }
        }
        $v = self::$cache[$key];
        if ($v === null) return $default ?? (self::RUNTIME_DEFAULTS[$key] ?? null);
        if (is_array($v) && is_array(self::RUNTIME_DEFAULTS[$key] ?? null)) {
            return array_replace(self::RUNTIME_DEFAULTS[$key], $v);
        }
        return $v;
    }

    public static function set(string $key, mixed $value): void
    {
        DB::q('INSERT INTO settings (key, value, updated_at, updated_by) VALUES (?, ?::jsonb, now(), ?)
               ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = now(), updated_by = excluded.updated_by',
            [$key, json_enc($value), Audit::actor()]);
        self::$cache[$key] = $value;
    }

    /** A mode switch may race a settings save. Update only the mode in the current provider configuration. */
    public static function setScanMode(string $mode): void
    {
        DB::q("INSERT INTO settings (key, value, updated_at, updated_by) VALUES ('ai', ?::jsonb, now(), ?)
               ON CONFLICT (key) DO UPDATE SET value = settings.value || excluded.value, updated_at = now(), updated_by = excluded.updated_by",
            [json_enc(['mode' => $mode]), Audit::actor()]);
        unset(self::$cache['ai'], self::$cache['ai_check'], self::$cache['ai_verify']);
    }
}
