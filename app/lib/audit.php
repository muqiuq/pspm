<?php
declare(strict_types=1);

final class Audit
{
    /** Set by Audit::as() for the length of one call (an MCP write); never through the environment. */
    private static ?string $as = null;
    private static array $extra = [];

    /** Who is acting: Audit::as(), the signed-in user, or root through a script (PSPM_ACTOR). */
    public static function actor(): string
    {
        if (self::$as !== null) return self::$as;
        if ($a = getenv('PSPM_ACTOR')) return $a;
        return Auth::user()['username'] ?? 'system';
    }

    /**
     * Run $fn as $actor: every Audit::log inside names that actor and carries $details as well
     * (e.g. {via: "mcp", token: "laptop", tool: "set_route"}). Request-scoped: under php-fpm a
     * putenv() would stay in the worker and mark the next request with the wrong user.
     */
    public static function as(string $actor, array $details, callable $fn): mixed
    {
        $prev = [self::$as, self::$extra];
        self::$as = $actor;
        self::$extra = array_replace(self::$extra, $details);
        try { return $fn(); }
        finally { [self::$as, self::$extra] = $prev; }
    }

    public static function log(string $action, ?string $object = null, array $details = []): void
    {
        $ip = PHP_SAPI === 'cli' ? null : IP::remote();
        $details = array_replace($details, self::$extra);
        DB::q('INSERT INTO audit_log (actor, ip, action, object, details) VALUES (?, ?, ?, ?, ?)',
            [self::actor(), $ip, $action, $object, $details]);
        if (class_exists('Notify', false)) Notify::fromAudit($action, $object, $details, self::actor());
    }
}
