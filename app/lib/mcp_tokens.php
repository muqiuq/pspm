<?php
declare(strict_types=1);

/**
 * MCP tokens (docs/mcp-connector.md §4.1): created on the MCP connector page only, by their own
 * user, after password and code (Auth::requireReauth()). Valid for 8 hours from creation; the
 * database enforces it (CHECK and trigger, db/migrations/0008_mcp.sql). Only the SHA-256 and
 * the 8 characters after the prefix are stored.
 */
final class McpTokens
{
    public const PREFIX = 'pspm_mcp_';
    public const LIFETIME_HOURS = 8;
    public const MAX_PER_USER = 5;
    public const WRITE_CAP = 25;
    public const KEEP_DAYS = 7;      // expired and revoked tokens stay in the list, greyed
    public const PURGE_DAYS = 30;    // rows are deleted this long after expiry

    public const NEW_TOKEN = 'Create a new one in PSPM: MCP connector → Tokens.';

    /** Never token_hash. */
    private const COLUMNS = "t.id, t.user_id, u.username, t.label, t.prefix, t.scope, t.created_at, t.expires_at, t.revoked_at,
        t.write_count, t.last_used_at, host(t.last_used_ip) AS last_used_ip, t.last_client,
        (t.revoked_at IS NULL AND t.expires_at > now()) AS valid,
        greatest(0, floor(extract(epoch FROM t.expires_at - now())))::int AS expires_in_secs,
        (SELECT count(*) FROM mcp_calls c WHERE c.token_id = t.id)::int AS calls";

    /**
     * A new token for $userId. The caller has called Auth::requireReauth(). Returns
     * ['token' => the token, shown once, 'row' => the stored row]. Throws
     * InvalidArgumentException with the sentence to show.
     */
    public static function create(int $userId, string $label, string $scope): array
    {
        $label = trim(preg_replace('/[\x00-\x1f\x7f]/u', ' ', $label) ?? '');
        if ($label === '') throw new InvalidArgumentException('Give the token a label, e.g. laptop.');
        if (mb_strlen($label) > 60) throw new InvalidArgumentException('The label is longer than 60 characters.');
        if (!in_array($scope, ['read', 'write'], true)) throw new InvalidArgumentException('The scope is Read only or Read and write.');
        $token = self::PREFIX . Crypto::token(32);
        $id = Crypto::uuid();
        $u = DB::tx(function () use ($userId, $label, $scope, $token, $id) {
            $u = DB::one('SELECT id, username, role, disabled FROM users WHERE id = ? FOR UPDATE', [$userId]);
            if (!$u || $u['disabled']) throw new InvalidArgumentException('This user cannot create tokens.');
            if ($scope === 'write' && $u['role'] !== 'admin') throw new InvalidArgumentException('Your role cannot change the configuration.');
            $n = (int)DB::val('SELECT count(*) FROM mcp_tokens WHERE user_id = ? AND revoked_at IS NULL AND expires_at > now()', [$userId]);
            if ($n >= self::MAX_PER_USER) {
                throw new InvalidArgumentException('You have ' . self::MAX_PER_USER . ' valid tokens, the most there can be. Revoke one first.');
            }
            // one now() for both: the CHECK holds exactly
            DB::q("INSERT INTO mcp_tokens (id, user_id, label, token_hash, prefix, scope, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, now(), now() + make_interval(hours => ?))",
                [$id, $userId, $label, hash('sha256', $token), substr($token, strlen(self::PREFIX), 8), $scope, self::LIFETIME_HOURS]);
            return $u;
        });
        $row = self::row($id);
        Audit::log('mcp.token_create', "mcp_token:$id", ['scope' => $scope, 'label' => $label, 'user' => $u['username'],
            'expires_at' => $row['expires_at']]);
        return ['token' => $token, 'row' => $row];
    }

    public static function row(string $id): ?array
    {
        if (!self::isId($id)) return null;
        return DB::one('SELECT ' . self::COLUMNS . ' FROM mcp_tokens t JOIN users u ON u.id = t.user_id WHERE t.id = ?', [$id]);
    }

    /** The user's tokens: the valid ones, and those that ended within the last 7 days. Newest first. */
    public static function forUser(int $userId): array
    {
        return DB::all('SELECT ' . self::COLUMNS . ' FROM mcp_tokens t JOIN users u ON u.id = t.user_id
            WHERE t.user_id = ? AND least(t.expires_at, coalesce(t.revoked_at, t.expires_at)) > now() - make_interval(days => ?)
            ORDER BY t.created_at DESC', [$userId, self::KEEP_DAYS]);
    }

    /** Everyone's tokens (admins: All tokens), with the same 7 days. */
    public static function all(): array
    {
        return DB::all('SELECT ' . self::COLUMNS . ' FROM mcp_tokens t JOIN users u ON u.id = t.user_id
            WHERE least(t.expires_at, coalesce(t.revoked_at, t.expires_at)) > now() - make_interval(days => ?)
            ORDER BY t.created_at DESC', [self::KEEP_DAYS]);
    }

    /** The valid write tokens (dashboard tile, navbar badge). */
    public static function validWriteTokens(): array
    {
        return DB::all('SELECT ' . self::COLUMNS . " FROM mcp_tokens t JOIN users u ON u.id = t.user_id
            WHERE t.scope = 'write' AND t.revoked_at IS NULL AND t.expires_at > now() ORDER BY t.expires_at");
    }

    /** Revoke one token; with $onlyUserId only if it belongs to that user. False if there was nothing to revoke. */
    public static function revoke(string $id, ?int $onlyUserId = null): bool
    {
        if (!self::isId($id)) return false;
        $r = DB::one('UPDATE mcp_tokens t SET revoked_at = now() FROM users u
                      WHERE t.id = ? AND u.id = t.user_id AND t.revoked_at IS NULL AND t.expires_at > now()
                        AND (?::bigint IS NULL OR t.user_id = ?::bigint)
                      RETURNING t.label, t.scope, u.username', [$id, $onlyUserId, $onlyUserId]);
        if (!$r) return false;
        Audit::log('mcp.token_revoke', "mcp_token:$id", ['label' => $r['label'], 'scope' => $r['scope'], 'user' => $r['username']]);
        return true;
    }

    /** Revoke every valid token of a user (password change or reset, OTP reset, disabled, script). Returns how many. */
    public static function revokeUser(int $userId, string $reason): int
    {
        $rows = DB::all('UPDATE mcp_tokens SET revoked_at = now() WHERE user_id = ? AND revoked_at IS NULL AND expires_at > now()
                         RETURNING id, label, scope', [$userId]);
        if ($rows) {
            $name = (string)DB::val('SELECT username FROM users WHERE id = ?', [$userId]);
            Audit::log('mcp.token_revoke', "user:$name", ['reason' => $reason, 'count' => count($rows),
                'labels' => array_column($rows, 'label'), 'write' => in_array('write', array_column($rows, 'scope'), true)]);
        }
        return count($rows);
    }

    /** Revoke every valid token (scripts/revoke-mcp.sh --all). Returns how many. */
    public static function revokeAll(string $reason): int
    {
        $n = 0;
        foreach (DB::all('SELECT DISTINCT user_id FROM mcp_tokens WHERE revoked_at IS NULL AND expires_at > now()') as $r) {
            $n += self::revokeUser((int)$r['user_id'], $reason);
        }
        return $n;
    }

    /**
     * Check a bearer token (with or without "Bearer "). Returns [row, null] with the user's
     * current role, or [null, the sentence for the 401]. Every check runs on the database clock.
     * An unknown token counts like a failed sign-in (login_failures, then a ban); an expired
     * one does not, because every client hits that daily.
     */
    public static function verify(string $bearer): array
    {
        $t = trim($bearer);
        if (stripos($t, 'bearer ') === 0) $t = trim(substr($t, 7));
        if ($t === '') return [null, 'This request has no token. Send it as Authorization: Bearer <token>. ' . self::NEW_TOKEN];
        $row = strlen($t) > 200 ? null : DB::one("SELECT t.id, t.user_id, t.label, t.prefix, t.scope, t.created_at, t.expires_at, t.revoked_at,
                t.write_count, (t.expires_at > now()) AS live, u.username, u.role, u.disabled, u.totp_confirmed, u.must_change_password
            FROM mcp_tokens t JOIN users u ON u.id = t.user_id WHERE t.token_hash = ?", [hash('sha256', $t)]);
        if (!$row) {
            Auth::countFailure(IP::remote(), 'mcp token');
            return [null, 'This token is not known. ' . self::NEW_TOKEN];
        }
        if ($row['revoked_at']) return [null, 'This token was revoked at ' . self::when($row['revoked_at']) . '. ' . self::NEW_TOKEN];
        if (!$row['live']) return [null, 'This token expired at ' . self::when($row['expires_at']) . '. ' . self::NEW_TOKEN];
        if ($row['disabled']) return [null, 'The user of this token is disabled.'];
        if ($row['must_change_password'] || !$row['totp_confirmed']) {
            return [null, 'The user of this token has to sign in to PSPM first and finish the password change or the authenticator enrolment.'];
        }
        return [$row, null];
    }

    /** Record the last use (time, address, client name). */
    public static function touch(string $id, string $ip, ?string $client): void
    {
        DB::q('UPDATE mcp_tokens SET last_used_at = now(), last_used_ip = ?::inet, last_client = ? WHERE id = ?',
            [IP::valid($ip) ? $ip : null, $client === null ? null : mb_substr($client, 0, 100), $id]);
    }

    /**
     * Notify timer: "mcp.token_expired" for every write token that ran out (not revoked) within
     * the last day and has no such entry yet; delete rows 30 days after expiry, and calls after 30 days.
     */
    public static function expireAndPurge(): void
    {
        $gone = DB::all("SELECT t.id, t.label, t.write_count, t.expires_at, u.username FROM mcp_tokens t JOIN users u ON u.id = t.user_id
            WHERE t.scope = 'write' AND t.revoked_at IS NULL AND t.expires_at <= now() AND t.expires_at > now() - interval '1 day'
              AND NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.at >= t.expires_at AND a.action = 'mcp.token_expired'
                              AND a.object = 'mcp_token:' || t.id::text)");
        foreach ($gone as $t) {
            Audit::log('mcp.token_expired', 'mcp_token:' . $t['id'], ['label' => $t['label'], 'user' => $t['username'],
                'writes' => (int)$t['write_count'], 'expired_at' => $t['expires_at']]);
        }
        DB::q('DELETE FROM mcp_tokens WHERE expires_at < now() - make_interval(days => ?)', [self::PURGE_DAYS]);
        DB::q('DELETE FROM mcp_calls WHERE at < now() - make_interval(days => ?)', [self::PURGE_DAYS]);
    }

    public static function isId(string $id): bool
    {
        return (bool)preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $id);
    }

    /** 17:42 today, otherwise with the date. */
    private static function when(string $ts): string
    {
        $t = (new DateTimeImmutable($ts))->setTimezone(new DateTimeZone(date_default_timezone_get()));
        return $t->format($t->format('Y-m-d') === date('Y-m-d') ? 'H:i' : 'Y-m-d H:i');
    }
}
