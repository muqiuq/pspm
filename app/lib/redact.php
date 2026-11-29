<?php
declare(strict_types=1);

/**
 * Layer 2 of docs/mcp-connector.md §8: the last check on every MCP answer, failing closed.
 * Layer 1 (named columns, secrets as booleans) should never let a secret through, so a hit
 * here is a bug: it is recorded on the call (mcp_calls.redactor_hit). The value patterns are
 * also the input check on write arguments (Redact::secretLike()).
 */
final class Redact
{
    public const REMOVED = '[removed]';

    /** Values that look like a secret. */
    private const VALUE_PATTERNS = [
        '/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/',                       // PEM private keys (RSA, EC, OPENSSH, ENCRYPTED, …)
        '#\bv1:[A-Za-z0-9+/]{40,}#',                                      // values sealed with app.key (Crypto::seal)
        '/\$argon2(?:id|i|d)\$/',                                         // Argon2 hashes
        '#\$2[abxy]?\$\d{2}\$[./A-Za-z0-9]{53}#',                         // bcrypt hashes
        '#\bBearer\s+[A-Za-z0-9._~+/=-]{16,}#i',                          // Authorization header values
        '/\bsk-[A-Za-z0-9_-]{16,}/',                                      // sk-…-style API keys (OpenAI, Anthropic, …)
        '/\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})/',
        '/pspm_mcp_[A-Za-z0-9_-]{8,}/',                                   // PSPM's own MCP tokens
        '/\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/', // JWTs (access and ID tokens)
    ];

    /** Keys whose string or list value is removed: …_enc, …_hash, …_wrapped, and names like password or token. */
    private const KEY_PATTERN = '/(?:_enc|_hash|_wrapped)$|(?:^|_)(?:password|passphrase|secret|csrf|token|api_?key|private_?key)$/i';

    /** Does the string contain something shaped like a secret? */
    public static function secretLike(string $s): bool
    {
        foreach (self::VALUE_PATTERNS as $p) if (preg_match($p, $s)) return true;
        return false;
    }

    /** Is a key one whose value never leaves (a flag such as client_secret_set or pass_token stays)? */
    public static function secretKey(string $key): bool
    {
        return (bool)preg_match(self::KEY_PATTERN, $key);
    }

    /**
     * The answer with secret keys removed and secret-shaped values replaced by [removed].
     * $hit says whether anything was found. Fails closed: data that cannot be checked is withheld.
     */
    public static function answer(mixed $data, bool &$hit): mixed
    {
        $hit = false;
        try {
            return self::walk($data, $hit, 0);
        } catch (Throwable $e) {
            $hit = true;
            error_log('PSPM MCP redactor: ' . $e->getMessage());
            return ['error' => self::WITHHELD];
        }
    }

    public const WITHHELD = 'The answer could not be checked for secrets, so it was withheld.';

    /** Arrays stay arrays and stdClass stays stdClass (an empty {} must stay {}); anything else that is not JSON fails. */
    private static function walk(mixed $v, bool &$hit, int $depth): mixed
    {
        if ($depth > 64) throw new RuntimeException('nested too deeply');
        if (is_string($v)) {
            if (self::secretLike($v)) { $hit = true; return self::REMOVED; }
            return $v;
        }
        if ($v === null || is_bool($v) || is_int($v)) return $v;
        if (is_float($v)) { if (!is_finite($v)) throw new RuntimeException('not a JSON number'); return $v; }
        if ($v instanceof JsonSerializable) return self::walk($v->jsonSerialize(), $hit, $depth + 1);
        $obj = $v instanceof stdClass;
        if (!is_array($v) && !$obj) throw new RuntimeException('not JSON data: ' . get_debug_type($v));
        $list = !$obj && array_is_list($v);
        $out = [];
        foreach ((array)$v as $k => $x) {
            if (is_string($k) && (self::secretKey($k) && (is_string($x) || is_array($x) || is_object($x)) || self::secretLike($k))) { $hit = true; continue; }
            $out[$k] = self::walk($x, $hit, $depth + 1);
        }
        if ($obj) return (object)$out;
        return $list ? array_values($out) : $out;
    }

    /**
     * URLs without credentials: no user:password@, the query as "?…", no fragment. Works on a bare
     * URL and on text that contains URLs (fetch errors).
     */
    public static function url(string $u): string
    {
        return (string)preg_replace_callback('#\b[a-z][a-z0-9+.-]*://[^\s"\'<>]+#i', function ($m) {
            $url = $m[0];
            $p = parse_url($url);
            if ($p === false || !isset($p['scheme'], $p['host'])) {
                // unparsable: keep only what is before any userinfo, query or fragment
                return (string)preg_replace(['#//[^/@]*@#', '#[?#].*$#'], ['//', '?…'], $url);
            }
            $host = str_contains($p['host'], ':') && $p['host'][0] !== '[' ? '[' . $p['host'] . ']' : $p['host'];
            return strtolower($p['scheme']) . '://' . $host . (isset($p['port']) ? ':' . $p['port'] : '') . ($p['path'] ?? '')
                . (isset($p['query']) ? '?…' : '');
        }, $u);
    }
}
