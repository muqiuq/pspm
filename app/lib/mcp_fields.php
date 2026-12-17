<?php
declare(strict_types=1);

/**
 * The model's fields, documented once (docs/mcp-connector.md §4.2): one description per field
 * of a site, a route, a backend, a sign-in provider and the proxy settings, with what the
 * validator allows. The input schemas of the write and check tools are generated from
 * Model::shape() and these entries (schema()), so the Tools tab and tools/list show the same
 * words. A model field without an entry, or an entry without a model field, throws
 * LogicException when the registry loads (M12).
 *
 * An entry: dotted path (list elements as *) => description, or [description, schema keywords].
 * The keywords go on the field's schema; 'items' on a list goes on its elements; 'null' => false
 * keeps a field from being removed with null in a merge patch (where the value a form leaves
 * empty is not the default). Types come from the shape (integers are strict: no numeric strings),
 * defaults from the model's defaults.
 */
final class McpFields
{
    private const UUID = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
    private const UUID_OR_EMPTY = '^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})?$';
    private const GUID = '^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$';
    private const SIZE = '^[0-9]{1,6}[kmgKMG]?$';
    private const HEADER = '^[A-Za-z0-9][A-Za-z0-9-]{0,63}$';
    private const HOST = ['maxLength' => 253];

    public const ROUTE = [
        'id' => ['The route id, unique within the site: 1–16 lower-case letters and digits (r1, r2, …). A missing or repeated id gets the next free one. Keep a route\'s id to keep the route.',
            ['pattern' => '^[a-z0-9]{1,16}$']],
        'match' => ['How the paths match: prefix (the path and everything below it) or exact.', ['enum' => ['prefix', 'exact']]],
        'paths' => ['The paths, each starting with /: no spaces, quotes, braces, ; $ ? or #. /.pspm/ is reserved; the ACME path is handled by the action acme_proxy.',
            ['minItems' => 1, 'maxItems' => 50, 'items' => ['maxLength' => 512]]],
        'listeners' => ['Where the route answers: all, https, http, or port:N for a listener of the site.', ['items' => ['pattern' => '^(all|https|http|port:[0-9]{1,5})$']]],
        'action' => ['What the route does: proxy (to the backend), status (answers status), redirect (to redirect_url) or acme_proxy (hands the Let\'s Encrypt challenge to the backend).',
            ['enum' => ['proxy', 'status', 'redirect', 'acme_proxy']]],
        'status' => ['The status code answered when action is status.', ['minimum' => 200, 'maximum' => 599]],
        'redirect_url' => ['The full http(s) URL redirected to when action is redirect.', ['maxLength' => 1024]],
        'redirect_code' => ['The redirect status when action is redirect.', ['enum' => [301, 302, 303, 307, 308]]],
        'strip_prefix' => ['Pass the path to the backend without its prefix (/site1/x arrives as /x). Only for a prefix route that proxies, and not for /.', ['default' => false]],
        'overrides' => 'What this route sets differently from the site. A key left out takes the site\'s value.',
        'overrides.access' => 'The route\'s own access: its conditions, its sign-in, or both.',
        'overrides.access.conditions' => ['The conditions of this route instead of the site\'s: lan, cleared, cert, challenge, public (public replaces the others). '
            . 'challenge does not go with the sign-in alternative.',
            ['items' => ['enum' => Validate::CONDITIONS]]],
        'overrides.access.signin' => ['The sign-in of this route instead of the site\'s, at the site\'s provider: none, alternative or required.',
            ['enum' => ['none', 'alternative', 'required']]],
        'overrides.max_body' => ['The largest request body on this route: 0 (unlimited) or a size like 512k, 10m, 2g.', ['pattern' => self::SIZE]],
        'overrides.read_timeout' => ['Seconds to wait for the backend\'s answer on this route.', ['minimum' => 1, 'maximum' => 86400]],
        'overrides.backend' => ['The id of another backend for this route (list_backends).', ['pattern' => self::UUID]],
    ];

    public const SITE = [
        'enabled' => ['Whether nginx serves the site. A disabled site keeps its configuration but answers nothing.', ['null' => false]],
        'description' => ['A note for admins, shown in the site list. Free text: the summary of a write shows only that it changed.', ['maxLength' => 200]],
        'hosts' => ['The host names the site answers, the primary one first: hosts[0] names the site. 1–50 names; none may be another site\'s, the admin host name or a sign-in host.',
            ['maxItems' => 50, 'items' => self::HOST]],
        'tls' => 'TLS of the site.',
        'tls.mode' => ['letsencrypt: a Let\'s Encrypt certificate for every host name. none: plain http only (port 80 then serves the site).', ['enum' => ['letsencrypt', 'none']]],
        'tls.profile' => ['The TLS protocols and ciphers: default follows the proxy setting tls_profile.', ['enum' => ['default', 'intermediate', 'modern']]],
        'tls.http2' => 'HTTP/2 on the TLS listeners.',
        'tls.hsts' => 'Strict-Transport-Security of this site.',
        'tls.hsts.mode' => ['default follows the proxy setting hsts; on and off override it.', ['enum' => ['default', 'off', 'on']]],
        'tls.hsts.max_age' => ['max-age in seconds, when mode is on.', ['minimum' => 0, 'maximum' => 63072000]],
        'tls.hsts.include_subdomains' => 'includeSubDomains, when mode is on.',
        'tls.hsts.preload' => 'preload, when mode is on.',
        'port80' => ['What plain http on port 80 does: redirect (to https), serve (the site) or acme_only (only the Let\'s Encrypt challenge). A site without TLS always serves.',
            ['enum' => ['redirect', 'serve', 'acme_only']]],
        'client_certs' => ['Whether nginx asks browsers for a client certificate: optional or off. The condition cert needs optional.', ['enum' => ['optional', 'off']]],
        'access' => 'Who may reach the site.',
        'access.conditions' => ['A request gets in when any of these holds: lan (an address from the LAN ranges), cleared (an address cleared by an access link), '
            . 'cert (a client certificate from a trusted CA), challenge (the browser solved the browser challenge, a proof of work: anyone whose browser runs JavaScript; '
            . 'not together with the sign-in alternative), public (everyone; replaces the others).', ['minItems' => 1, 'items' => ['enum' => Validate::CONDITIONS]]],
        'access.denied' => ['What a refused request gets: 403, 404, redirect (to denied_url) or close (the connection is closed).', ['enum' => ['403', '404', 'redirect', 'close']]],
        'access.denied_url' => ['The full http(s) URL refused requests are redirected to, when denied is redirect.', ['maxLength' => 1024]],
        'access.signin' => ['Microsoft sign-in (Entra ID) through a sign-in provider.', ['null' => false]],
        'access.signin.mode' => ['none; alternative: a signed-in user gets in as well as those the conditions let in (not with the condition challenge); required: the conditions and then the sign-in.',
            ['enum' => ['none', 'alternative', 'required']]],
        'access.signin.provider' => ['The id of the sign-in provider (list_signin_providers), or empty. Needed when the site or one of its routes signs in; every host name must lie inside one of the provider\'s cookie domains (cookie_domain, extra_domains).',
            ['pattern' => self::UUID_OR_EMPTY]],
        'access.signin.groups' => ['Only members of these Entra groups (object ids) or app roles may sign in. Empty: no limit by group.',
            ['items' => ['pattern' => '^[A-Za-z0-9._@-][A-Za-z0-9 ._@-]{0,127}$']]],
        'access.signin.emails' => ['Only these e-mail addresses may sign in. Empty: no limit by address.', ['items' => ['maxLength' => 254]]],
        'access.signin.domains' => ['Only e-mail addresses of these domains may sign in. Empty: no limit by domain.', ['items' => self::HOST]],
        'access.signin.headers' => ['The sign-in headers the backend receives. X-Forwarded-Access-Token only together with pass_token.',
            ['null' => false]],   // the names: Signin::HEADERS (entries())
        'access.signin.pass_token' => ['Pass the signed-in user\'s access token to the backend (X-Forwarded-Access-Token).', ['null' => false]],   // a key named like a secret takes a flag only
        'access.signin.nonbrowser_401' => 'Requests that do not come from a browser get 401 instead of a redirect to the sign-in.',
        'limits' => 'Limits per request and per address.',
        'limits.max_body' => ['The largest request body: 0 (unlimited) or a size like 512k, 10m, 2g; at most 100g.', ['pattern' => self::SIZE]],
        'limits.rate' => ['The request rate per address: standard or strict (the proxy settings rate_standard, rate_strict), or off.', ['enum' => ['off', 'standard', 'strict']]],
        'limits.limit_conn' => ['Connections per address at once. 0: no limit.', ['minimum' => 0, 'maximum' => 100000]],
        'proxy' => 'How requests go to the backend.',
        'proxy.backend' => ['The id of the site\'s backend (list_backends), or empty when every route has its own. create_site also takes the backend by name (backend) or a new one (new_backend).',
            ['pattern' => self::UUID_OR_EMPTY]],
        'proxy.host_header' => ['The Host header sent upstream: client (the one the client sent) or fixed (host_fixed).', ['enum' => ['client', 'fixed']]],
        'proxy.host_fixed' => ['The host name sent as Host, when host_header is fixed.', self::HOST],
        'proxy.connect_timeout' => ['Seconds to wait for a connection to the backend.', ['minimum' => 1, 'maximum' => 300]],
        'proxy.read_timeout' => ['Seconds to wait for the backend\'s answer.', ['minimum' => 1, 'maximum' => 86400]],
        'proxy.send_timeout' => ['Seconds to wait while sending the request to the backend.', ['minimum' => 1, 'maximum' => 86400]],
        'proxy.websocket' => 'Pass WebSocket upgrades through.',
        'proxy.request_buffering' => 'Buffer the request body before it goes to the backend (off: stream uploads).',
        'proxy.response_buffering' => 'Buffer the backend\'s answer (off: stream it, e.g. for server-sent events).',
        'headers' => 'Headers to and from the backend.',
        'headers.request' => ['Headers added to every request to the backend, in this order.', ['maxItems' => 50]],
        'headers.request.*.name' => ['The header name: letters, digits and -. Host, Connection, Upgrade and the sign-in headers are set by PSPM.', ['pattern' => self::HEADER]],
        'headers.request.*.type' => ['text (the fixed value), or a value from the request: client_addr, scheme, host, request_id, client_cert_fp.',
            ['enum' => Validate::HEADER_VALUE_TYPES, 'default' => 'text']],
        'headers.request.*.value' => ['The value, when type is text: printable ASCII without " \\ $.', ['maxLength' => 1024, 'default' => '']],
        'headers.response' => ['Headers added to every answer, in this order.', ['maxItems' => 50]],
        'headers.response.*.name' => ['The header name: letters, digits and -.', ['pattern' => self::HEADER]],
        'headers.response.*.value' => ['The value: printable ASCII without " \\ $, not empty.', ['minLength' => 1, 'maxLength' => 1024]],
        'headers.hide' => ['Headers of the backend\'s answer removed before they reach the client, e.g. Server or X-Powered-By.', ['items' => ['pattern' => self::HEADER]]],
        'headers.security' => ['default: the security headers of the proxy settings; off: none on this site.', ['enum' => ['default', 'off']]],
        'listeners' => ['Extra ports the site listens on, besides 80 and 443. Each port once.', ['maxItems' => 20]],
        'listeners.*.port' => ['The port: 1–65535, not 80, 443, 9080 or 9443.', ['minimum' => 1, 'maximum' => 65535]],
        'listeners.*.tls' => ['TLS on this port (not on a site without TLS).', ['default' => false]],
        'routes' => ['The routes in their order: each matches paths and proxies, answers a status or redirects. An enabled site needs at least one. '
            . 'The list replaces the old one as a whole; set_route changes one route.', ['maxItems' => 100]],
    ];

    public const BACKEND = [
        'name' => ['The backend\'s name: 1–48 lower-case letters, digits, - and _, unique.', ['pattern' => '^[a-z0-9][a-z0-9_-]{0,47}$']],
        'protocol' => ['How nginx talks to the servers: http or https.', ['enum' => ['http', 'https']]],
        'tls_verify' => ['With https, whether the servers\' certificates are checked: off, system (default, the system CAs) or custom (custom_ca).', ['enum' => ['off', 'system', 'custom']]],
        'tls_name' => ['The host name expected in the servers\' certificates and sent as SNI. Empty: from the first server\'s address.', self::HOST],
        'custom_ca' => ['One or more PEM certificates (public, never a key) to verify the servers against, when tls_verify is custom.', ['maxLength' => 65536]],
        'keepalive' => ['Idle connections to the servers kept open per worker. 0: none.', ['minimum' => 0, 'maximum' => 1024]],
        'header_buffer' => ['Room for the answer headers of the application, in KB. Larger headers make nginx answer 502.', ['enum' => Validate::HEADER_BUFFERS]],
        'servers' => ['The servers; requests are balanced across them. At least one.', ['minItems' => 1, 'maxItems' => 50]],
        'servers.*.addr' => ['host:port: an IPv4 address, [IPv6] or a host name, e.g. 203.0.113.5:8080 or [2001:db8::5]:443.', ['maxLength' => 300]],
        'servers.*.weight' => ['Its share of the requests.', ['minimum' => 1, 'maximum' => 100]],
        'servers.*.backup' => 'Used only while the other servers fail.',
        'servers.*.max_fails' => ['Failed attempts within fail_timeout before the server counts as down. 0: never.', ['minimum' => 0, 'maximum' => 100]],
        'servers.*.fail_timeout' => ['Seconds a failed server is left out, and the window for max_fails.', ['minimum' => 1, 'maximum' => 3600]],
    ];

    public const SIGNIN_PROVIDER = [
        'name' => ['The provider\'s name: 2–48 letters, digits, space . _ -, unique.', ['pattern' => '^[A-Za-z0-9][A-Za-z0-9 ._-]{1,47}$']],
        'tenant_id' => ['The Entra tenant (directory) id, a GUID.', ['pattern' => self::GUID]],
        'client_id' => ['The client (application) id of the app registration, a GUID. Its client secret is entered on Sign-in in PSPM, never through MCP.', ['pattern' => self::GUID]],
        'signin_host' => ['The host name the sign-in runs on (oauth2-proxy). No site may use it, and through MCP it may not be the admin host name.', self::HOST],
        'cookie_domain' => ['The parent domain of the sign-in host and of every site that signs in with it. Empty: the sign-in host\'s parent domain. '
            . 'Sites in another domain: extra_domains.', self::HOST],
        'extra_domains' => ['More domains whose sites sign in with this provider, e.g. a second company domain of the same tenant. A browser sends the sign-in '
            . 'cookie only within its domain, so each domain has a sign-in host of its own; add https://<signin_host>/oauth2/callback of each as a redirect URI '
            . 'of the same app registration in Entra. No cookie domain may lie inside another one of the provider. Users sign in once per domain.',
            ['maxItems' => Signin::MAX_EXTRA_DOMAINS, 'default' => []]],
        'extra_domains.*.signin_host' => ['The sign-in host for this domain, e.g. auth.example.org. No site may use it, and it may not be the admin host name.', self::HOST],
        'extra_domains.*.cookie_domain' => ['The domain: the sign-in host or a parent of it, e.g. example.org. Empty: the sign-in host\'s parent domain.', self::HOST],
        'email_domains' => ['E-mail domains whose accounts may sign in, or * for any account of the tenant. At least one.', ['minItems' => 1, 'items' => self::HOST]],
        'groups_claim' => ['The token claim with the user\'s groups: groups or roles.', ['enum' => ['groups', 'roles']]],
        'email_claim' => ['The token claim with the user\'s e-mail address.', ['enum' => ['email', 'preferred_username', 'upn']]],
        'session_hours' => ['How long a sign-in lasts, in hours.', ['minimum' => 1, 'maximum' => 168]],
        'recheck_minutes' => ['How often the session is checked again at Entra, in minutes.', ['minimum' => 5, 'maximum' => 1440]],
        'start_url' => ['Where / on the sign-in host sends a visitor: a full http(s) URL, or empty for 404.', ['maxLength' => 1024]],
    ];

    public const PROXY_SETTINGS = [
        'acme_email' => ['The address Let\'s Encrypt sends expiry notices to. Empty: none.', ['maxLength' => 254]],
        'tls_profile' => ['The TLS protocols and ciphers of every site whose tls.profile is default: intermediate (Mozilla intermediate) or modern (TLS 1.3 only).',
            ['enum' => ['intermediate', 'modern']]],
        'security_headers' => 'The security headers (X-Content-Type-Options, Referrer-Policy, X-Frame-Options …) on every site whose headers.security is default.',
        'error_pages' => 'PSPM\'s own pages for errors from nginx (502, 504, …).',
        'hsts' => 'Strict-Transport-Security of every site whose tls.hsts.mode is default.',
        'hsts.enabled' => 'Send Strict-Transport-Security.',
        'hsts.max_age' => ['max-age in seconds.', ['minimum' => 0, 'maximum' => 63072000]],
        'hsts.include_subdomains' => 'includeSubDomains.',
        'rate_standard' => 'The rate limit standard of the sites\' limits.rate.',
        'rate_standard.rate' => ['Requests per second per address.', ['minimum' => 1, 'maximum' => 100000]],
        'rate_standard.burst' => ['Requests over the rate that are still served at once.', ['minimum' => 0, 'maximum' => 100000]],
        'rate_strict' => 'The rate limit strict of the sites\' limits.rate.',
        'rate_strict.rate' => ['Requests per second per address.', ['minimum' => 1, 'maximum' => 100000]],
        'rate_strict.burst' => ['Requests over the rate that are still served at once.', ['minimum' => 0, 'maximum' => 100000]],
    ];

    private static array $cache = [];

    /** The entries of a kind: site (with its routes as routes.*.…), route, backend, signin_provider, proxy_settings. */
    public static function entries(string $kind): array
    {
        $prefixed = fn(string $p) => array_combine(array_map(fn($k) => "$p.$k", array_keys(self::ROUTE)), self::ROUTE);
        $site = self::SITE;
        $site['access.signin.headers'][1]['items'] = ['enum' => array_keys(Signin::HEADERS)];
        return match ($kind) {
            'site' => $site + $prefixed('routes.*'),
            'route' => self::ROUTE,
            'backend' => self::BACKEND,
            'signin_provider' => self::SIGNIN_PROVIDER,
            'proxy_settings' => self::PROXY_SETTINGS,
            default => throw new InvalidArgumentException("unknown kind $kind"),
        };
    }

    /** What a field is when it is left out: the model's defaults (names and other required fields have none). */
    public static function defaults(string $kind): array
    {
        $route = array_diff_key(Validate::defaultSite()['routes'][0], ['id' => 1, 'paths' => 1, 'overrides' => 1]) + ['strip_prefix' => false];
        switch ($kind) {
            case 'site':
                $d = array_diff_key(Validate::defaultSite(), ['hosts' => 1]);
                $d['routes'] = [$route];
                return $d;
            case 'route':
                return $route;
            case 'backend':
                $b = Validate::backend(['servers' => [['addr' => '203.0.113.1:80']]])[0];
                $b['servers'][0] = array_diff_key($b['servers'][0], ['addr' => 1]);
                return array_diff_key($b, ['name' => 1]);
            case 'signin_provider':
                return array_diff_key(Signin::validate([])[0], array_flip(['name', 'tenant_id', 'client_id', 'signin_host', 'cookie_domain', 'email_domains', 'type', 'port']));
            case 'proxy_settings':
                return array_intersect_key(Settings::GLOBAL_DEFAULTS, array_flip(Settings::MCP_WRITABLE));
        }
        throw new InvalidArgumentException("unknown kind $kind");
    }

    /**
     * The JSON Schema of a kind: an object with every field of Model::shape($kind). $patch: a
     * merge patch (RFC 7396), where null removes a key from an object (list elements are whole
     * values, so not there).
     */
    public static function schema(string $kind, bool $patch = false): array
    {
        return self::$cache["$kind/" . (int)$patch] ??= self::generate(Model::shape($kind), self::entries($kind), self::defaults($kind), $patch, $kind);
    }

    /** schema() from its parts (the unit tests give it a shape with a field nobody described). */
    public static function generate(array $shape, array $entries, array $defaults, bool $patch, string $kind): array
    {
        $used = [];
        $s = self::node($shape, '', $entries, $defaults, $patch, $kind, $used);
        if ($stale = array_diff(array_keys($entries), array_keys($used))) {
            throw new LogicException("MCP fields of $kind describe what the model does not have: " . implode(', ', $stale));
        }
        return $s;
    }

    private static function node(mixed $shape, string $path, array $entries, array $defaults, bool $nullable, string $kind, array &$used): array
    {
        if (is_string($shape)) return ['type' => $shape];
        if ($shape === []) throw new LogicException("MCP fields of $kind: no sample of the model shows what $path holds");
        if (array_is_list($shape)) return ['type' => 'array', 'items' => self::node($shape[0], "$path.*", $entries, $defaults, false, $kind, $used)];
        $props = [];
        foreach ($shape as $k => $sub) {
            $p = $path === '' ? (string)$k : "$path.$k";
            $e = $entries[$p] ?? throw new LogicException("MCP fields: the model field $kind.$p has no description (app/lib/mcp_fields.php)");
            $used[$p] = true;
            [$desc, $kw] = is_array($e) ? $e + [1 => []] : [$e, []];
            $s = self::node($sub, $p, $entries, $defaults, $nullable, $kind, $used);
            if (isset($kw['items'])) { $s['items'] = array_replace($s['items'], $kw['items']); unset($kw['items']); }
            $null = $nullable && ($kw['null'] ?? true);
            unset($kw['null']);
            $s = array_replace($s, $kw);
            $s = ['type' => $s['type'], 'description' => $desc] + $s;
            if (!array_key_exists('default', $s) && ($d = self::defaultAt($defaults, $p)) !== null) $s['default'] = $d;
            if ($null) {
                $s['type'] = [$s['type'], 'null'];
                if (isset($s['enum'])) $s['enum'][] = null;
            }
            $props[$k] = $s;
        }
        return ['type' => 'object', 'properties' => $props, 'additionalProperties' => false];
    }

    /** The default of a scalar field or a list of scalars (null: none); list elements at their first. */
    private static function defaultAt(array $defaults, string $path): mixed
    {
        $v = $defaults;
        foreach (explode('.', $path) as $k) {
            if (!is_array($v)) return null;
            $k = $k === '*' ? 0 : $k;
            if (!array_key_exists($k, $v)) return null;
            $v = $v[$k];
        }
        if (!is_array($v)) return $v;
        return array_is_list($v) && !array_filter($v, 'is_array') ? $v : null;
    }

    /**
     * The fields of a kind as a flat list for a reference: path => {type, description, default?,
     * enum?, minimum?, maximum?}, list elements as path.*.
     */
    public static function reference(string $kind): array
    {
        $out = [];
        $walk = function (array $s, string $path) use (&$walk, &$out) {
            foreach ($s['properties'] ?? [] as $k => $p) {
                $at = $path === '' ? $k : "$path.$k";
                $type = (array)$p['type'];
                $p += isset($p['items']['enum']) ? ['enum' => $p['items']['enum']] : [];
                $out[$at] = ['type' => $type[0] === 'array' ? 'list of ' . ((array)($p['items']['type'] ?? 'value'))[0] . 's' : $type[0], 'description' => $p['description']]
                    + array_filter(['default' => $p['default'] ?? null, 'enum' => $p['enum'] ?? null, 'minimum' => $p['minimum'] ?? null, 'maximum' => $p['maximum'] ?? null],
                        fn($v) => $v !== null);
                if (isset($p['properties'])) $walk($p, $at);
                if (isset($p['items']['properties'])) $walk($p['items'], "$at.*");
            }
        };
        $walk(self::schema($kind), '');
        return $out;
    }
}
