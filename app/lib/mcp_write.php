<?php
declare(strict_types=1);

/**
 * The write tools of the MCP connector (docs/mcp-connector.md §7.2) and the check tools of
 * §7.1, which validate the same way without saving. Each needs what McpTools says of its kind;
 * each write saves to the working copy straight away, and only there. A write tool runs one model
 * function (Model, Signin, Settings: the code behind the UI's editors) twice, both inside the
 * transaction Mcp::write() opens: prepare as a dry run, which gives the errors (nothing is saved)
 * or the summary of what the write saves; handler for real. A write that is not ok then (the
 * object changed meanwhile) throws McpToolError, so the transaction rolls back and no write is
 * counted. The summary goes into the answer, so the person sees afterwards what was saved; Changes
 * marks it, and Ready to apply and install.sh stay the human steps. The input schemas come from
 * McpFields, the model's fields documented once.
 */
final class McpWrite
{
    public const SAVED = 'Saved in the working copy. Nothing changes on the proxy until an admin marks it ready on Changes and runs install.sh.';
    public const NOTHING = 'Nothing to save: the stored configuration already is what this change asks for.';
    public const INVALID = 'Not saved: the change is not valid.';
    /** The summary in the answers' words (output of every write tool). */
    private const SUMMARY = 'summary (what was saved, line by line: the OPENS lines first, then the attention lines, the item in install.sh\'s words, the detail indented)';

    /** Ids of an object in the summary before it has one (the save draws the real id). */
    private const NEW_ID = ['site' => 'ffffffff-ffff-4fff-bfff-fffffffffff1', 'backend' => 'ffffffff-ffff-4fff-bfff-fffffffffff2',
        'signin_provider' => 'ffffffff-ffff-4fff-bfff-fffffffffff3'];
    private const KEY = ['site' => 'site', 'backend' => 'backend', 'signin_provider' => 'provider', 'setting' => 'settings'];
    private const WHAT = ['site' => 'site', 'backend' => 'backend', 'signin_provider' => 'sign-in provider', 'setting' => 'settings'];

    // made-up data for the examples (§4.2): .test names, documentation addresses
    private const EX_ID = '5d0c9a1e-3b7f-4c2d-9e8a-1f2b3c4d5e6f';
    private const EX_BACKEND_ID = '0c6e2f4a-8b1d-4e3f-a5c7-9d0e1f2a3b4c';
    private const EX_PROVIDER_ID = '7a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d';
    private const EX_AT = '2026-11-29 09:12:00.123456+00';
    private const EX_AT2 = '2026-11-29 09:14:31.402117+00';

    public static function tools(): array
    {
        return [
            self::createSite(), self::updateSite(), self::addSiteHosts(), self::setRoute(), self::removeRoute(), self::deleteSite(),
            self::createBackend(), self::updateBackend(), self::deleteBackend(),
            self::createProvider(), self::updateProvider(), self::deleteProvider(),
            self::updateProxySettings(),
            self::checkSite(), self::checkBackend(), self::checkProvider(),
        ];
    }

    // ---------------------------------------------------------------- sites and routes

    private static function createSite(): array
    {
        return self::write([
            'name' => 'create_site', 'title' => 'Create a site', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Create a site in the working copy: site is a partial site in the model\'s shape (as get_site returns it), merged over the defaults (RFC 7396: '
                . 'objects merge, lists replace). Name its backend with backend (an existing one, by id or name), or create one in the same write with new_backend. '
                . 'PSPM validates the whole site as the site editor does. A site with the same primary host name exists already: refused, with its id.',
            'input' => ['type' => 'object', 'required' => ['site'], 'properties' => [
                'site' => ['description' => 'The new site: any of its fields; what is left out takes the default. hosts is needed, hosts[0] names the site.']
                    + McpFields::schema('site', true),
                'backend' => self::ref('backend', 'The site\'s backend: id or name of an existing backend. Sets proxy.backend.'),
                'new_backend' => ['description' => 'A backend created in the same write, as create_backend takes it. Not together with backend.']
                    + self::whole('backend', ['name', 'servers']),
            ]],
            'output' => 'id, site (the normalised site, defaults and adjusted values included), updated_at (pass it as expected to change it), link (the site editor), '
                . 'new_backend (id, backend, updated_at, link) when one was created, open_changes (the items list_open_changes now lists for it, with OPENS and attention lines), notes, message.',
            'example_call' => ['site' => ['hosts' => ['app.example.test'], 'access' => ['conditions' => ['lan', 'cert']]], 'backend' => 'app'],
            'example_answer' => ['id' => self::EX_ID, 'site' => ['enabled' => true, 'hosts' => ['app.example.test'], 'tls' => ['mode' => 'letsencrypt', '…' => '…'],
                'access' => ['conditions' => ['lan', 'cert'], '…' => '…'], 'proxy' => ['backend' => self::EX_BACKEND_ID, '…' => '…'], 'routes' => [['id' => 'r1', 'match' => 'prefix', 'paths' => ['/'], '…' => '…']]],
                'updated_at' => self::EX_AT, 'link' => '/sites/edit?id=' . self::EX_ID,
                'open_changes' => [['op' => 'add', 'kind' => 'site', 'id' => self::EX_ID, 'name' => 'app.example.test', 'what' => ['lan, cert'],
                    'opens' => ['new site app.example.test, reachable by: lan, cert'], 'attention' => [], 'changed_by' => 'alice (MCP)', 'changed_at' => '2026-11-29T09:12:00Z', 'via_mcp' => true]],
                'notes' => [], 'message' => self::SAVED],
            'example_detail' => ['hosts: app.example.test', 'backend: app (203.0.113.10:8080)', 'TLS: letsencrypt, port 80: redirect', 'access: lan, cert', 'route r1: prefix / → proxy'],
            'errors' => self::errors(['exists' => 'Not saved: Site app.example.test exists already. Its id: ….', 'backend' => 'backend: There is no backend ….']),
            'annotations' => ['destructiveHint' => false, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::createSite($a['site'], $a['backend'] ?? null, $a['new_backend'] ?? null, $dry, $audit),
            fn(array $a, array $r) => 'New site ' . $r['after']['hosts'][0],
            fn(array $a, array $r) => self::saved($r, isset($r['new_backend']) ? ['new_backend' => self::newBackend($r['new_backend'])] : []));
    }

    private static function updateSite(): array
    {
        return self::write([
            'name' => 'update_site', 'title' => 'Change a site', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Change any field of a site with a merge patch (RFC 7396) in changes: objects merge key by key, lists (hosts, routes, conditions, …) replace the old list '
                . 'as a whole, null removes a key (it takes its default). Changing hosts[0] renames the site; the order of the routes is the order of routes. '
                . 'Unknown fields are refused. The whole site is validated again, as in the site editor. Read the site with get_site first and pass its updated_at as expected.',
            'input' => ['type' => 'object', 'required' => ['site', 'expected', 'changes'], 'properties' => [
                'site' => self::ref('site'), 'expected' => self::expected('site'), 'changes' => self::patch('site'),
            ]],
            'output' => 'id, site (the normalised site), updated_at (the new one), link, open_changes (as list_open_changes lists the site now, with OPENS and attention lines), notes, message.',
            'example_call' => ['site' => 'app.example.test', 'expected' => self::EX_AT, 'changes' => ['access' => ['conditions' => ['lan']], 'proxy' => ['read_timeout' => 300]]],
            'example_answer' => self::exSaved('site', ['hosts' => ['app.example.test'], 'access' => ['conditions' => ['lan'], '…' => '…'], 'proxy' => ['read_timeout' => 300, '…' => '…']],
                ['op' => 'change', 'kind' => 'site', 'name' => 'app.example.test', 'what' => ['access lan,cert → lan', 'proxy'], 'opens' => [], 'attention' => []]),
            'example_detail' => ['access.conditions: lan, cert → lan', 'proxy.read_timeout: 60 → 300'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['site'], 'missing' => 'Not saved: There is no site ….', 'nothing' => self::NOTHING]),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::updateSite($a['site'], $a['expected'], self::echoed('site', $a['site'], $a['changes']), $dry, $audit),
            fn(array $a, array $r) => 'Change site ' . $r['before']['hosts'][0],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function addSiteHosts(): array
    {
        return self::write([
            'name' => 'add_site_hosts', 'title' => 'Add host names to a site', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Append host names to a site; hosts[0] stays. A name the site already has is reported in notes, not refused. The whole site is validated again: '
                . 'a name of another site, the admin host name, a sign-in host, more than 50 names or a host outside the sign-in provider\'s cookie domain is refused.',
            'input' => ['type' => 'object', 'required' => ['site', 'expected', 'hosts'], 'properties' => [
                'site' => self::ref('site'), 'expected' => self::expected('site'),
                'hosts' => ['type' => 'array', 'minItems' => 1, 'maxItems' => 50, 'items' => ['type' => 'string', 'maxLength' => 253],
                    'description' => 'The host names to add, e.g. www.app.example.test.'],
            ]],
            'output' => 'As update_site: id, site, updated_at, link, open_changes (with the OPENS line for the new names), notes (names the site had already), message.',
            'example_call' => ['site' => 'app.example.test', 'expected' => self::EX_AT, 'hosts' => ['www.app.example.test']],
            'example_answer' => self::exSaved('site', ['hosts' => ['app.example.test', 'www.app.example.test'], '…' => '…'],
                ['op' => 'change', 'kind' => 'site', 'name' => 'app.example.test', 'what' => ['host names'], 'opens' => ['site app.example.test answers new host names: www.app.example.test'], 'attention' => []]),
            'example_detail' => ['hosts: app.example.test → app.example.test, www.app.example.test'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['site'], 'taken' => 'hosts: Host name already used by another site: ….',
                'nothing' => self::NOTHING . ' www.app.example.test is already a host name of this site.']),
            'annotations' => ['destructiveHint' => false, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::addSiteHosts($a['site'], $a['expected'], $a['hosts'], $dry, $audit),
            fn(array $a, array $r) => 'Add host names to site ' . $r['before']['hosts'][0],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function setRoute(): array
    {
        return self::write([
            'name' => 'set_route', 'title' => 'Add or replace a route', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Set one whole route of a site. With the id of an existing route it replaces that route; without an id the route is appended with the next free id. '
                . 'What the route leaves out takes the default (a route override left out takes the site\'s value). The order of the routes is changed with update_site. '
                . 'The whole site is validated again: e.g. a route that signs in on a site without a sign-in provider is refused.',
            'input' => ['type' => 'object', 'required' => ['site', 'expected', 'route'], 'properties' => [
                'site' => self::ref('site'), 'expected' => self::expected('site'),
                'route' => ['description' => 'The whole route: match, paths, listeners, action, status, redirect_url, redirect_code, strip_prefix, overrides; id to replace one.']
                    + self::whole('route', ['paths']),
            ]],
            'output' => 'As update_site: id, site (with the route as saved), updated_at, link, open_changes, notes (which route was added or replaced), message.',
            'example_call' => ['site' => 'app.example.test', 'expected' => self::EX_AT, 'route' => ['match' => 'prefix', 'paths' => ['/api/'], 'strip_prefix' => true,
                'action' => 'proxy', 'overrides' => ['access' => ['conditions' => ['lan']], 'backend' => self::EX_BACKEND_ID]]],
            'example_answer' => self::exSaved('site', ['hosts' => ['app.example.test'], 'routes' => [['id' => 'r1', '…' => '…'], ['id' => 'r2', 'match' => 'prefix', 'paths' => ['/api/'], '…' => '…']], '…' => '…'],
                ['op' => 'change', 'kind' => 'site', 'name' => 'app.example.test', 'what' => ['routes'], 'opens' => [], 'attention' => ['Traffic of app.example.test, new route /api/, goes to backend api (203.0.113.11:8080)']],
                ['Route r2 added at the end.']),
            'example_detail' => ['route added: r2: prefix /api/ (without the prefix) → proxy; access lan; backend api (203.0.113.11:8080)', 'Route r2 added at the end.'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['site'], 'no_route' => 'Not saved: Site app.example.test has no route r9. Leave out the id to add a route.']),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::setRoute($a['site'], $a['expected'], $a['route'], $dry, $audit),
            fn(array $a, array $r) => (trim((string)($a['route']['id'] ?? '')) === '' ? 'Add a route to site ' : 'Change route ' . $a['route']['id'] . ' of site ') . $r['before']['hosts'][0],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function removeRoute(): array
    {
        return self::write([
            'name' => 'remove_route', 'title' => 'Remove a route', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Remove one route of a site. The last route of an enabled site cannot go (disable the site, or delete it). A route that is gone already is reported, not removed twice.',
            'input' => ['type' => 'object', 'required' => ['site', 'expected', 'route'], 'properties' => [
                'site' => self::ref('site'), 'expected' => self::expected('site'),
                'route' => ['type' => 'string', 'pattern' => '^[a-z0-9]{1,16}$', 'description' => 'The id of the route (r1, r2, …), as get_site lists it.'],
            ]],
            'output' => 'As update_site: id, site (without the route), updated_at, link, open_changes (with the attention line for the removed route), notes, message.',
            'example_call' => ['site' => 'app.example.test', 'expected' => self::EX_AT, 'route' => 'r2'],
            'example_answer' => self::exSaved('site', ['hosts' => ['app.example.test'], 'routes' => [['id' => 'r1', '…' => '…']], '…' => '…'],
                ['op' => 'change', 'kind' => 'site', 'name' => 'app.example.test', 'what' => ['routes'], 'opens' => [], 'attention' => ['Site app.example.test: route /api/ is removed']],
                ['Route r2 removed.']),
            'example_detail' => ['route removed: r2: prefix /api/ → proxy', 'Route r2 removed.'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['site'], 'gone' => 'Not saved: Route r2 of site app.example.test is already gone.',
                'last' => 'routes: An enabled site needs at least one route.']),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::removeRoute($a['site'], $a['expected'], $a['route'], $dry, $audit),
            fn(array $a, array $r) => "Remove route {$a['route']} of site " . $r['before']['hosts'][0],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function deleteSite(): array
    {
        return self::write([
            'name' => 'delete_site', 'title' => 'Delete a site', 'group' => 'write_sites', 'page' => '/sites',
            'description' => 'Delete a site with its host names and routes from the working copy. The audit log keeps its configuration, so it can be created again; '
                . 'until Ready to apply, Changes can also put the working copy back to the newest revision. A site that is gone already is reported as already gone.',
            'input' => ['type' => 'object', 'required' => ['site', 'expected'], 'properties' => ['site' => self::ref('site'), 'expected' => self::expected('site')]],
            'output' => 'id, deleted (the configuration that went), link (Changes), open_changes (the removal as list_open_changes lists it), message.',
            'example_call' => ['site' => 'app.example.test', 'expected' => self::EX_AT],
            'example_answer' => self::exDeleted('site', ['hosts' => ['app.example.test'], '…' => '…'], 'app.example.test', 'Site app.example.test is deleted and no longer answers'),
            'example_detail' => ['hosts: app.example.test', 'backend: app (203.0.113.10:8080)', 'route r1: prefix / → proxy', 'The audit log keeps its configuration, so it can be created again.'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['site'], 'gone' => 'Not saved: Site app.example.test is already gone.']),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::removeSite($a['site'], $a['expected'], $dry, $audit),
            fn(array $a, array $r) => 'Delete site ' . $r['before']['hosts'][0],
            fn(array $a, array $r) => self::deleted($r));
    }

    // ---------------------------------------------------------------- backends

    private static function createBackend(): array
    {
        return self::write([
            'name' => 'create_backend', 'title' => 'Create a backend', 'group' => 'write_backends', 'page' => '/backends',
            'description' => 'Create a backend: the servers nginx proxies to, with protocol and TLS settings. What is left out takes the default. '
                . 'A backend with the same name exists already: refused, with its id. A site uses it once its proxy.backend (or a route\'s overrides.backend) names it.',
            'input' => self::whole('backend', ['name', 'servers']),
            'output' => 'id, backend (normalised), updated_at, link (the backend editor), open_changes, notes, message.',
            'example_call' => ['name' => 'app', 'protocol' => 'http', 'servers' => [['addr' => '203.0.113.10:8080'], ['addr' => '203.0.113.11:8080', 'backup' => true]]],
            'example_answer' => self::exSaved('backend', ['name' => 'app', 'protocol' => 'http', 'servers' => [['addr' => '203.0.113.10:8080', 'weight' => 1, 'backup' => false, '…' => '…'], '…'], '…' => '…'],
                ['op' => 'add', 'kind' => 'backend', 'name' => 'app', 'what' => ['203.0.113.10:8080', '203.0.113.11:8080'], 'opens' => [], 'attention' => []]),
            'example_detail' => ['servers: 203.0.113.10:8080, 203.0.113.11:8080 backup', 'protocol: http'],
            'errors' => self::errors(['exists' => 'Not saved: Backend app exists already. Its id: ….']),
            'annotations' => ['destructiveHint' => false, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::createBackend($a, $dry, $audit),
            fn(array $a, array $r) => 'New backend ' . $r['after']['name'],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function updateBackend(): array
    {
        return self::write([
            'name' => 'update_backend', 'title' => 'Change a backend', 'group' => 'write_backends', 'page' => '/backends',
            'description' => 'Change a backend with a merge patch (RFC 7396) in changes: servers replaces the list as a whole, null removes a key. Read it with get_backend first and '
                . 'pass its updated_at as expected. Its summary names the sites whose traffic goes elsewhere when the servers change (check_backend shows it before).',
            'input' => ['type' => 'object', 'required' => ['backend', 'expected', 'changes'], 'properties' => [
                'backend' => self::ref('backend'), 'expected' => self::expected('backend'), 'changes' => self::patch('backend'),
            ]],
            'output' => 'id, backend (normalised), updated_at (the new one), link, open_changes (with the attention lines: new addresses and the sites that use them), notes, message.',
            'example_call' => ['backend' => 'app', 'expected' => self::EX_AT, 'changes' => ['servers' => [['addr' => '203.0.113.12:8080']], 'keepalive' => 32]],
            'example_answer' => self::exSaved('backend', ['name' => 'app', 'servers' => [['addr' => '203.0.113.12:8080', '…' => '…']], 'keepalive' => 32, '…' => '…'],
                ['op' => 'change', 'kind' => 'backend', 'name' => 'app', 'what' => ['servers', 'keepalive'], 'opens' => [],
                    'attention' => ['Traffic of app.example.test goes to 203.0.113.12:8080 instead of 203.0.113.10:8080, 203.0.113.11:8080']]),
            'example_detail' => ['servers: 203.0.113.10:8080, 203.0.113.11:8080 backup → 203.0.113.12:8080', 'keepalive: 16 → 32'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['backend'], 'missing' => 'Not saved: There is no backend ….',
                'name' => 'name: A backend with this name exists.', 'nothing' => self::NOTHING]),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::updateBackend($a['backend'], $a['expected'], self::echoed('backend', $a['backend'], $a['changes']), $dry, $audit),
            fn(array $a, array $r) => 'Change backend ' . $r['before']['name'],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function deleteBackend(): array
    {
        return self::write([
            'name' => 'delete_backend', 'title' => 'Delete a backend', 'group' => 'write_backends', 'page' => '/backends',
            'description' => 'Delete a backend no site or route uses (otherwise refused with the list, as in the UI). The audit log keeps its configuration.',
            'input' => ['type' => 'object', 'required' => ['backend', 'expected'], 'properties' => ['backend' => self::ref('backend'), 'expected' => self::expected('backend')]],
            'output' => 'id, deleted (the configuration that went), link (Changes), open_changes, message.',
            'example_call' => ['backend' => 'app', 'expected' => self::EX_AT],
            'example_answer' => self::exDeleted('backend', ['name' => 'app', 'servers' => [['addr' => '203.0.113.10:8080', '…' => '…']], '…' => '…'], 'app', 'Backend app is deleted'),
            'example_detail' => ['servers: 203.0.113.10:8080', 'The audit log keeps its configuration, so it can be created again.'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['backend'], 'used' => 'Not saved: Still used by: app.example.test',
                'gone' => 'Not saved: Backend app is already gone.']),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Model::removeBackend($a['backend'], $a['expected'], $dry, $audit),
            fn(array $a, array $r) => 'Delete backend ' . $r['before']['name'],
            fn(array $a, array $r) => self::deleted($r));
    }

    // ---------------------------------------------------------------- sign-in providers

    private static function createProvider(): array
    {
        return self::write([
            'name' => 'create_signin_provider', 'title' => 'Create a sign-in provider', 'group' => 'write_signin', 'page' => '/signin',
            'description' => 'Create a Microsoft (Entra ID) sign-in provider without its client secret: no tool takes a secret. Enter the client secret on Sign-in in PSPM; '
                . 'Ready to apply refuses until then. PSPM assigns the port, as in the UI. The sign-in host may not be a site\'s host name, and through MCP not the admin host name.',
            'input' => self::whole('signin_provider', ['name', 'tenant_id', 'client_id', 'signin_host', 'email_domains']),
            'output' => 'id, provider (normalised, with the port and client_secret_set false), updated_at, link (Sign-in, where the secret is entered), open_changes, notes, message.',
            'example_call' => ['name' => 'Staff', 'tenant_id' => '0000aaaa-11bb-22cc-33dd-444444eeeeee', 'client_id' => '0000aaaa-11bb-22cc-33dd-555555ffffff',
                'signin_host' => 'auth.example.test', 'email_domains' => ['example.test']],
            'example_answer' => self::exSaved('signin_provider', ['name' => 'Staff', 'signin_host' => 'auth.example.test', 'cookie_domain' => 'example.test', 'port' => 4181,
                'client_secret_set' => false, '…' => '…'], ['op' => 'add', 'kind' => 'signin_provider', 'name' => 'Staff', 'what' => ['auth.example.test'],
                'opens' => ['new sign-in provider Staff: tenant 0000aaaa-11bb-22cc-33dd-444444eeeeee, client 0000aaaa-11bb-22cc-33dd-555555ffffff'], 'attention' => []],
                ['The provider has no client secret yet: enter it on Sign-in in PSPM. Ready to apply waits until then.']),
            'example_detail' => ['tenant: 0000aaaa-11bb-22cc-33dd-444444eeeeee, client: 0000aaaa-11bb-22cc-33dd-555555ffffff',
                'sign-in host: auth.example.test, cookie domain: example.test, port: 4181', 'e-mail domains: example.test', 'session: 24 h, checked again every 60 min',
                'The provider has no client secret yet: enter it on Sign-in in PSPM. Ready to apply waits until then.'],
            'errors' => self::errors(['secret' => Signin::NO_SECRET_INPUT, 'admin_host' => 'signin_host: ' . Signin::ADMIN_HOST_MCP,
                'exists' => 'Not saved: Provider Staff exists already. Its id: ….']),
            'annotations' => ['destructiveHint' => false, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Signin::createProvider($a, $dry, $audit),
            fn(array $a, array $r) => 'New sign-in provider ' . $r['after']['name'],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function updateProvider(): array
    {
        return self::write([
            'name' => 'update_signin_provider', 'title' => 'Change a sign-in provider', 'group' => 'write_signin', 'page' => '/signin',
            'description' => 'Change a sign-in provider with a merge patch (RFC 7396) on its fields. The port and both secrets stay as they are. Read it with '
                . 'list_signin_providers first and pass its updated_at as expected.',
            'input' => ['type' => 'object', 'required' => ['provider', 'expected', 'changes'], 'properties' => [
                'provider' => self::ref('signin_provider'), 'expected' => self::expected('signin_provider'), 'changes' => self::patch('signin_provider'),
            ]],
            'output' => 'id, provider (normalised), updated_at (the new one), link, open_changes (with OPENS lines, e.g. more e-mail domains), notes, message.',
            'example_call' => ['provider' => 'Staff', 'expected' => self::EX_AT, 'changes' => ['session_hours' => 12]],
            'example_answer' => self::exSaved('signin_provider', ['name' => 'Staff', 'session_hours' => 12, 'client_secret_set' => true, '…' => '…'],
                ['op' => 'change', 'kind' => 'signin_provider', 'name' => 'Staff', 'what' => [], 'opens' => [], 'attention' => []]),
            'example_detail' => ['session_hours: 24 → 12'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['signin_provider'], 'secret' => Signin::NO_SECRET_INPUT,
                'admin_host' => 'signin_host: ' . Signin::ADMIN_HOST_MCP, 'nothing' => self::NOTHING]),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Signin::updateProvider($a['provider'], $a['expected'], self::echoed('signin_provider', $a['provider'], $a['changes']), $dry, $audit),
            fn(array $a, array $r) => 'Change sign-in provider ' . $r['before']['name'],
            fn(array $a, array $r) => self::saved($r));
    }

    private static function deleteProvider(): array
    {
        return self::write([
            'name' => 'delete_signin_provider', 'title' => 'Delete a sign-in provider', 'group' => 'write_signin', 'page' => '/signin',
            'description' => 'Delete a sign-in provider no site signs in with (otherwise refused with the list). The audit log keeps its configuration, never a secret.',
            'input' => ['type' => 'object', 'required' => ['provider', 'expected'], 'properties' => [
                'provider' => self::ref('signin_provider'), 'expected' => self::expected('signin_provider')]],
            'output' => 'id, deleted (the configuration that went), link (Changes), open_changes, message.',
            'example_call' => ['provider' => 'Staff', 'expected' => self::EX_AT],
            'example_answer' => self::exDeleted('signin_provider', ['name' => 'Staff', 'signin_host' => 'auth.example.test', '…' => '…'], 'Staff', 'Sign-in provider Staff is deleted'),
            'example_detail' => ['sign-in host: auth.example.test', 'tenant: 0000aaaa-11bb-22cc-33dd-444444eeeeee, client: 0000aaaa-11bb-22cc-33dd-555555ffffff',
                'The audit log keeps its configuration, so it can be created again.'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['signin_provider'], 'used' => 'Not saved: Still used by: app.example.test',
                'gone' => 'Not saved: Provider Staff is already gone.']),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Signin::removeProvider($a['provider'], $a['expected'], $dry, $audit),
            fn(array $a, array $r) => 'Delete sign-in provider ' . $r['before']['name'],
            fn(array $a, array $r) => self::deleted($r));
    }

    // ---------------------------------------------------------------- proxy settings

    private static function updateProxySettings(): array
    {
        return self::write([
            'name' => 'update_proxy_settings', 'title' => 'Change the proxy settings', 'group' => 'write_settings', 'page' => '/settings',
            'description' => 'Change the proxy-wide settings with a merge patch (RFC 7396) in changes: ' . implode(', ', Settings::MCP_WRITABLE) . '. '
                . 'The admin host name, the admin access policy, the LAN ranges and the trusted CAs are not writable through MCP: they decide who reaches the UI and /mcp, '
                . 'and stay on Settings and Certificates in PSPM. Read the settings with get_settings first and pass their updated_at as expected.',
            'input' => ['type' => 'object', 'required' => ['expected', 'changes'], 'properties' => [
                'expected' => self::expected('setting'), 'changes' => self::patch('setting'),
            ]],
            'output' => 'id (global), settings (the global settings as saved), updated_at (the new one), link (Settings), open_changes (one item per changed setting), notes, message.',
            'example_call' => ['expected' => self::EX_AT, 'changes' => ['acme_email' => 'ops@example.test', 'hsts' => ['max_age' => 63072000]]],
            'example_answer' => ['id' => 'global', 'settings' => ['acme_email' => 'ops@example.test', 'hsts' => ['enabled' => true, 'max_age' => 63072000, 'include_subdomains' => true], '…' => '…'],
                'updated_at' => self::EX_AT2, 'link' => '/settings', 'open_changes' => [
                    ['op' => 'change', 'kind' => 'setting', 'id' => null, 'name' => 'acme_email', 'what' => [], 'opens' => [], 'attention' => [], 'changed_by' => 'alice (MCP)',
                        'changed_at' => '2026-11-29T09:14:31Z', 'via_mcp' => true],
                    ['op' => 'change', 'kind' => 'setting', 'id' => null, 'name' => 'hsts', 'what' => [], 'opens' => [], 'attention' => [], 'changed_by' => 'alice (MCP)',
                        'changed_at' => '2026-11-29T09:14:31Z', 'via_mcp' => true]],
                'notes' => [], 'message' => self::SAVED],
            'example_detail' => ['acme_email: admin@example.test → ops@example.test', 'hsts.max_age: 31536000 → 63072000'],
            'errors' => self::errors(['stale' => 'Not saved: ' . Model::STALE['setting'],
                'not_writable' => 'The arguments are not valid. - Unknown field: changes.admin_host. Allowed: ' . implode(', ', Settings::MCP_WRITABLE) . '.', 'nothing' => self::NOTHING]),
            'annotations' => ['destructiveHint' => true, 'openWorldHint' => false],
        ],
            fn(array $a, bool $dry, array $audit) => Settings::updateProxySettings($a['expected'], self::echoed('setting', null, $a['changes']), $dry, $audit),
            fn(array $a, array $r) => 'Change the proxy settings',
            fn(array $a, array $r) => self::saved($r));
    }

    // ---------------------------------------------------------------- check tools (read)

    private static function checkSite(): array
    {
        return self::check([
            'name' => 'check_site', 'title' => 'Check a site or a change', 'group' => 'sites', 'role' => 'viewer', 'page' => '/sites',
            'description' => 'Validate a change of a site, or a new site, exactly as update_site and create_site do, and save nothing. For a change, name the site and pass '
                . 'the merge patch as changes (expected is optional: without it, the stored version). For a new site, leave out site and pass the whole new site as changes, '
                . 'with backend or new_backend. Works with a read token.',
            'input' => ['type' => 'object', 'required' => ['changes'], 'properties' => [
                'site' => self::ref('site', 'The site to change: its id or its primary host name (hosts[0]). Leave it out to check a new site.'),
                'changes' => self::patch('site', 'For a change: a merge patch (RFC 7396) on the site, as update_site takes it. For a new site: the site, as create_site takes it.'),
                'expected' => self::expected('site', 'For a change: the updated_at read with get_site, to check that it is still the stored version. Optional.'),
                'backend' => self::ref('backend', 'For a new site: id or name of its existing backend.'),
                'new_backend' => ['description' => 'For a new site: a backend created with it, as create_backend takes it.'] + self::whole('backend', ['name', 'servers']),
            ]],
            'example_call' => ['site' => 'app.example.test', 'changes' => ['access' => ['conditions' => ['public']]]],
            'example_answer' => self::exChecked('site', ['hosts' => ['app.example.test'], 'access' => ['conditions' => ['public'], '…' => '…'], '…' => '…'],
                ['op' => 'change', 'kind' => 'site', 'name' => 'app.example.test', 'what' => ['access lan,cert → public'], 'opens' => ['site app.example.test accepts more: public'],
                    'attention' => [], 'line' => '~ site app.example.test: access lan,cert → public'], ['access.conditions: lan, cert → public']),
        ], function (array $a): array {
            if (!isset($a['site'])) {
                self::fresh('site', $a['changes'], isset($a['expected']));
                return Model::createSite($a['changes'], $a['backend'] ?? null, $a['new_backend'] ?? null, true);
            }
            if (isset($a['backend']) || isset($a['new_backend'])) throw new McpToolError('backend and new_backend are for a new site. To change the backend of a site, set proxy.backend in changes.');
            return Model::updateSite($a['site'], $a['expected'] ?? (string)(Model::resolveSite($a['site'])['updated_at'] ?? ''),
                self::echoed('site', $a['site'], $a['changes']), true);
        });
    }

    private static function checkBackend(): array
    {
        return self::check([
            'name' => 'check_backend', 'title' => 'Check a backend or a change', 'group' => 'sites', 'role' => 'viewer', 'page' => '/backends',
            'description' => 'Validate a change of a backend, or a new backend, exactly as update_backend and create_backend do, and save nothing. For a change it lists '
                . 'the sites whose traffic would go elsewhere. For a new backend, leave out backend and pass the whole backend as changes. Works with a read token.',
            'input' => ['type' => 'object', 'required' => ['changes'], 'properties' => [
                'backend' => self::ref('backend', 'The backend to change: its id or its name. Leave it out to check a new backend.'),
                'changes' => self::patch('backend', 'For a change: a merge patch (RFC 7396) on the backend, as update_backend takes it. For a new backend: the backend, as create_backend takes it.'),
                'expected' => self::expected('backend', 'For a change: the updated_at read with get_backend, to check that it is still the stored version. Optional.'),
            ]],
            'example_call' => ['backend' => 'app', 'changes' => ['servers' => [['addr' => '203.0.113.12:8080']]]],
            'example_answer' => self::exChecked('backend', ['name' => 'app', 'servers' => [['addr' => '203.0.113.12:8080', '…' => '…']], '…' => '…'],
                ['op' => 'change', 'kind' => 'backend', 'name' => 'app', 'what' => ['servers'], 'opens' => [],
                    'attention' => ['Traffic of app.example.test goes to 203.0.113.12:8080 instead of 203.0.113.10:8080'], 'line' => '~ backend app: servers'],
                ['servers: 203.0.113.10:8080 → 203.0.113.12:8080']),
        ], function (array $a): array {
            if (!isset($a['backend'])) {
                self::fresh('backend', $a['changes'], isset($a['expected']));
                return Model::createBackend($a['changes'], true);
            }
            return Model::updateBackend($a['backend'], $a['expected'] ?? (string)(Model::resolveBackend($a['backend'])['updated_at'] ?? ''),
                self::echoed('backend', $a['backend'], $a['changes']), true);
        });
    }

    private static function checkProvider(): array
    {
        return self::check([
            'name' => 'check_signin_provider', 'title' => 'Check a sign-in provider or a change', 'group' => 'admin', 'role' => 'admin', 'page' => '/signin',
            'description' => 'Validate a change of a sign-in provider, or a new one, exactly as update_signin_provider and create_signin_provider do, and save nothing. '
                . 'For a new provider, leave out provider and pass the whole provider as changes. Works with a read token.',
            'input' => ['type' => 'object', 'required' => ['changes'], 'properties' => [
                'provider' => self::ref('signin_provider', 'The provider to change: its id or its name. Leave it out to check a new provider.'),
                'changes' => self::patch('signin_provider', 'For a change: a merge patch (RFC 7396) on the provider, as update_signin_provider takes it. '
                    . 'For a new provider: the provider, as create_signin_provider takes it.'),
                'expected' => self::expected('signin_provider', 'For a change: the updated_at read with list_signin_providers, to check that it is still the stored version. Optional.'),
            ]],
            'example_call' => ['provider' => 'Staff', 'changes' => ['email_domains' => ['*']]],
            'example_answer' => self::exChecked('signin_provider', ['name' => 'Staff', 'email_domains' => ['*'], '…' => '…'],
                ['op' => 'change', 'kind' => 'signin_provider', 'name' => 'Staff', 'what' => [], 'opens' => ['sign-in provider Staff accepts more e-mail domains: *'],
                    'attention' => [], 'line' => '~ sign-in provider Staff'], ['email_domains: example.test → *']),
        ], function (array $a): array {
            if (!isset($a['provider'])) {
                self::fresh('signin_provider', $a['changes'], isset($a['expected']));
                return Signin::createProvider($a['changes'], true);
            }
            return Signin::updateProvider($a['provider'], $a['expected'] ?? (string)(Signin::resolve($a['provider'])['updated_at'] ?? ''),
                self::echoed('signin_provider', $a['provider'], $a['changes']), true);
        });
    }

    /** A new object to check: it has no id, no updated_at and no expected yet. */
    private static function fresh(string $kind, array $o, bool $expected): void
    {
        if ($expected || array_key_exists('id', $o) || array_key_exists('updated_at', $o)) {
            throw new McpToolError('A new ' . self::WHAT[$kind] . ' has no id, updated_at or expected yet. To check a change, name the ' . self::WHAT[$kind] . '.');
        }
    }

    // ---------------------------------------------------------------- the dry run and the save

    /**
     * A write tool from its definition and three functions: $run(args, dryRun, audit) is the
     * model function (→ Model::outcome()), $title(args, outcome) the write in words (the summary's
     * item when Review::compare() has none), $answer(args, outcome) what the client gets after the
     * save; Mcp adds the summary to it. The definition's example_detail are the detail lines of the
     * example answer's summary.
     */
    private static function write(array $t, Closure $run, Closure $title, Closure $answer): array
    {
        $name = $t['name'];
        if (!str_ends_with($t['output'], ', message.')) throw new LogicException("MCP tool $name: the output ends with message");
        $t['output'] = substr($t['output'], 0, -strlen('message.')) . self::SUMMARY . ', message.';
        $t['example_answer'] = self::exSummary($t['example_answer'], $t['example_detail'] ?? []);
        unset($t['example_detail']);
        return $t + [
            'kind' => 'write', 'role' => 'admin',
            'prepare' => function (array $a, McpContext $ctx) use ($run, $title): array {
                $r = self::settled($run($a, true, []));
                [$old, $new] = self::docs($r);
                return ['summary' => self::summary($title($a, $r), $r, $old, $new)];
            },
            'handler' => function (array $a, McpContext $ctx) use ($run, $answer, $name): array {
                // Audit::as() adds the same details to every audit entry of this call; the model takes them too
                $r = self::settled($run($a, false, ['via' => 'mcp', 'token' => (string)($ctx->token['label'] ?? ''), 'tool' => $name]));
                return $answer($a, $r);
            },
        ];
    }

    /** A check tool: $run(args) is the model function as a dry run. */
    private static function check(array $t, Closure $run): array
    {
        return $t + [
            'kind' => 'read',
            'output' => 'valid (true when it would save), errors (field → sentence, as the editor shows them), error (one sentence: stale, exists, unknown field, …), '
                . 'id (of an existing object), normalised (the object as it would be saved, defaults and adjusted values included), changes (the items list_open_changes would list, '
                . 'with OPENS and attention lines, and line in install.sh\'s words), detail (the detail lines of the summary the write would answer with), notes.',
            'errors' => ['missing' => 'There is no … .', 'shape' => 'The arguments are not valid. (unknown fields, wrong types)'],
            'annotations' => ['openWorldHint' => false],
            'handler' => function (array $a, McpContext $ctx) use ($run): array {
                try { return self::checked($run($a)); }
                catch (McpToolError $e) {   // a refusal of the write tool's (an echoed id that is not this object's) is an invalid change here
                    if (!str_starts_with($e->getMessage(), 'Not saved: ')) throw $e;
                    return self::checked(Model::outcome('', ['error' => substr($e->getMessage(), 11)]));
                }
            },
        ];
    }

    /** The answer of a check tool. */
    private static function checked(array $r): array
    {
        $out = ['valid' => $r['ok'], 'errors' => $r['errors'] ?: new stdClass(), 'error' => $r['error'], 'id' => $r['id'], 'normalised' => $r['after'] ?? $r['before'],
            'changes' => [], 'detail' => [], 'notes' => $r['notes']];
        if ($r['ok'] && !in_array('Nothing changed.', $r['notes'], true)) {
            [$old, $new] = self::docs($r);
            foreach (self::items($old, $new) as $it) {
                if (in_array($it['id'], [...self::NEW_ID, $r['new_backend']['id'] ?? null], true)) $it['id'] = null;
                $out['changes'][] = $it + ['line' => Review::line($it)];
            }
            $out['detail'] = self::detail($r, $old, $new);
        }
        if (isset($r['new_backend'])) $out['new_backend'] = ['id' => null] + $r['new_backend'];   // its id is drawn when it is saved
        return $out;
    }

    /** An outcome that is ok and changes something; otherwise the sentence for the client, thrown. */
    private static function settled(array $r): array
    {
        if (!$r['ok']) {
            if ($r['errors']) throw new McpToolError(self::INVALID, $r['error'] !== null ? [...$r['errors'], $r['error']] : $r['errors']);
            $s = (string)$r['error'];
            if ($r['id'] !== null && str_ends_with($s, 'exists already.')) $s .= " Its id: {$r['id']}.";
            throw new McpToolError("Not saved: $s");
        }
        if (in_array('Nothing changed.', $r['notes'], true)) {
            throw new McpToolError(implode(' ', [self::NOTHING, ...array_diff($r['notes'], ['Nothing changed.'])]));
        }
        return $r;
    }

    /**
     * A patch without the id and updated_at a client echoed from its read, when they are the
     * stored ones; a different id or updated_at is refused (an id cannot change; another
     * updated_at means the read was of another version).
     */
    private static function echoed(string $kind, ?string $ref, array $patch): array
    {
        if (!array_key_exists('id', $patch) && !array_key_exists('updated_at', $patch)) return $patch;
        $cur = match ($kind) {
            'site' => Model::resolveSite((string)$ref),
            'backend' => Model::resolveBackend((string)$ref),
            'signin_provider' => Signin::resolve((string)$ref),
            'setting' => ['id' => null, 'updated_at' => Settings::globalUpdatedAt() ?? ''],
        };
        if ($cur === null) return array_diff_key($patch, ['id' => 1, 'updated_at' => 1]);   // the model names what is missing
        if (array_key_exists('id', $patch) && $patch['id'] !== $cur['id']) {
            throw new McpToolError('Not saved: changes.id is not the id of this ' . self::WHAT[$kind] . '. An id cannot be changed.');
        }
        if (array_key_exists('updated_at', $patch) && $patch['updated_at'] !== (string)$cur['updated_at']) throw new McpToolError('Not saved: ' . Model::STALE[$kind]);
        return array_diff_key($patch, ['id' => 1, 'updated_at' => 1]);
    }

    // ---------------------------------------------------------------- answers

    private static function saved(array $r, array $extra = []): array
    {
        $kind = $r['kind'];
        $obj = $r['after'];
        if ($kind === 'signin_provider') $obj['client_secret_set'] = (bool)(Signin::provider((string)$r['id'])['has_secret'] ?? false);
        return ['id' => $r['id'], self::KEY[$kind] => $obj, 'updated_at' => $r['updated_at'], 'link' => self::link($kind, $r['id'])] + $extra
            + ['open_changes' => self::openChanges($r), 'notes' => array_values($r['notes']), 'message' => self::SAVED];
    }

    private static function deleted(array $r): array
    {
        return ['id' => $r['id'], 'deleted' => $r['before'], 'link' => '/changes', 'open_changes' => self::openChanges($r), 'message' => self::SAVED];
    }

    private static function newBackend(array $nb): array
    {
        $id = $nb['id'];
        return ['id' => $id, 'backend' => array_diff_key($nb, ['id' => 1]), 'updated_at' => Model::backend($id)['updated_at'] ?? null, 'link' => self::link('backend', $id)];
    }

    private static function link(string $kind, ?string $id): string
    {
        return match ($kind) { 'site' => "/sites/edit?id=$id", 'backend' => "/backends/edit?id=$id", 'signin_provider' => "/signin?id=$id", default => '/settings' };
    }

    /** The items of stage edits of list_open_changes that this write touched. */
    private static function openChanges(array $r): array
    {
        $items = Changes::editItems();
        if ($r['kind'] === 'setting') {
            $keys = array_unique(array_map(fn($f) => explode('.', $f)[0], Model::changedFields((array)$r['before'], (array)$r['after'])));
            return array_values(array_filter($items, fn($i) => $i['kind'] === 'setting' && in_array($i['name'], $keys, true)));
        }
        $nb = $r['new_backend']['id'] ?? null;
        return array_values(array_filter($items, fn($i) => $i['kind'] === $r['kind'] && $i['id'] === $r['id'] || $nb !== null && $i['kind'] === 'backend' && $i['id'] === $nb));
    }

    // ---------------------------------------------------------------- the summary of a write

    /** The working copy without and with the outcome: [old, new]. A new object gets a NEW_ID; create_site's new backend comes along. */
    private static function docs(array $r): array
    {
        $old = Model::document();
        $new = $old;
        if (isset($r['new_backend'])) $new = Model::documentWith('backend', $r['new_backend']['id'], array_diff_key($r['new_backend'], ['id' => 1]), $new);
        return [$old, Model::documentWith($r['kind'], $r['id'] ?? self::NEW_ID[$r['kind']] ?? null, $r['after'], $new)];
    }

    /** Review::compare() of two documents, with sorted keys as Changes compares them (stored rows and validated objects order keys differently). */
    private static function items(array $old, array $new): array
    {
        return Review::compare(ksort_deep($old), ksort_deep($new));
    }

    /**
     * The summary of an outcome (Model::outcome(), ok) between two documents, what the write
     * saves: the OPENS lines of Review::compare() first, then its attention lines, the items in
     * install.sh's words ($title when there is none), the detail. Built from validated fields only:
     * the outcome is what the validators returned, never the arguments. Mcp::summaryLines() makes
     * the answer's lines of it.
     */
    public static function summary(string $title, array $r, array $old, array $new): array
    {
        $items = self::items($old, $new);
        // the answer shows at most 60 lines of each (Mcp::summaryLines()): the person sees that there are more
        $cap = fn(array $l) => count($l) > 59 ? [...array_slice($l, 0, 58), '… and ' . (count($l) - 58) . ' more: check_site, check_backend or Changes list them all'] : $l;
        return ['opens' => $cap(array_merge([], ...array_column($items, 'opens'))), 'attention' => $cap(array_merge([], ...array_column($items, 'attention'))),
            'item' => $items ? implode('; ', array_map([Review::class, 'line'], $items)) : $title, 'detail' => $cap(self::detail($r, $old, $new))];
    }

    /** The detail of an outcome: what a create makes, what a change changes (old → new), what a delete takes away; then the notes. */
    public static function detail(array $r, array $old, array $new): array
    {
        $kind = $r['kind'];
        $lines = match (true) {
            $r['before'] === null => self::createLines($kind, $r['after'], $new),
            $r['after'] === null => self::deleteLines($kind, $r['before'], $old),
            default => self::changeLines($r['before'], $r['after'], $old, $new),
        };
        if (isset($r['new_backend'])) $lines[] = 'new backend ' . $r['new_backend']['name'] . ': ' . implode('; ', self::createLines('backend', $r['new_backend'], $new));
        return [...$lines, ...array_values(array_diff($r['notes'], ['Nothing changed.']))];
    }

    /** Every changed field with its old and new value; free text only as "description changed". */
    public static function changeLines(array $before, array $after, array $old, array $new): array
    {
        $out = [];
        foreach (Model::changedFields($before, $after) as $f) {
            if ($f === 'description') { $out[] = 'description changed'; continue; }
            if ($f === 'routes') { array_push($out, ...self::routeChanges((array)($before['routes'] ?? []), (array)($after['routes'] ?? []), $old, $new)); continue; }
            $out[] = "$f: " . self::value($f, self::at($before, $f), $old) . ' → ' . self::value($f, self::at($after, $f), $new);
        }
        return $out;
    }

    private static function createLines(string $kind, array $o, array $doc): array
    {
        switch ($kind) {
            case 'site':
                $l = ['hosts: ' . implode(', ', $o['hosts'])];
                if (empty($o['enabled'])) $l[] = 'enabled: false (the site answers nothing)';
                $l[] = 'backend: ' . self::backendText((string)$o['proxy']['backend'], $doc);
                $l[] = $o['tls']['mode'] === 'none' ? 'TLS: none (plain http)' : "TLS: {$o['tls']['mode']}, port 80: {$o['port80']}";
                $l[] = 'access: ' . Review::reach($o, $doc);
                if ($o['listeners']) $l[] = 'listeners: ' . self::value('listeners', $o['listeners'], $doc);
                foreach ($o['routes'] as $r) $l[] = 'route ' . self::routeText($r, $doc);
                return $l;
            case 'backend':
                $l = ['servers: ' . self::value('servers', $o['servers'], $doc), 'protocol: ' . $o['protocol']
                    . ($o['protocol'] === 'https' ? ", TLS verification {$o['tls_verify']}" . ($o['tls_name'] !== '' ? ", TLS name {$o['tls_name']}" : '') : '')];
                if ($o['custom_ca'] !== '') $l[] = 'custom CA: ' . self::value('custom_ca', $o['custom_ca'], $doc);
                return $l;
            case 'signin_provider':
                $l = ["tenant: {$o['tenant_id']}, client: {$o['client_id']}", "sign-in host: {$o['signin_host']}, cookie domain: {$o['cookie_domain']}, port: {$o['port']}"];
                foreach ($o['extra_domains'] ?? [] as $d) $l[] = "sign-in host: {$d['signin_host']}, cookie domain: {$d['cookie_domain']}";
                return [...$l, 'e-mail domains: ' . implode(', ', $o['email_domains']), "session: {$o['session_hours']} h, checked again every {$o['recheck_minutes']} min"];
        }
        return [];
    }

    private static function deleteLines(string $kind, array $o, array $doc): array
    {
        $l = match ($kind) {
            'site' => ['hosts: ' . implode(', ', (array)$o['hosts']), 'backend: ' . self::backendText((string)($o['proxy']['backend'] ?? ''), $doc),
                ...array_map(fn($r) => 'route ' . self::routeText($r, $doc), (array)($o['routes'] ?? []))],
            'backend' => ['servers: ' . self::value('servers', (array)$o['servers'], $doc)],
            'signin_provider' => ['sign-in host: ' . implode(', ', array_merge([$o['signin_host']], array_column($o['extra_domains'] ?? [], 'signin_host'))),
                "tenant: {$o['tenant_id']}, client: {$o['client_id']}"],
            default => [],
        };
        $l[] = 'The audit log keeps its configuration, so it can be created again.';
        return $l;
    }

    /** What changes in the list of routes, route by route (by id). */
    private static function routeChanges(array $was, array $is, array $old, array $new): array
    {
        $o = array_column($was, null, 'id'); $n = array_column($is, null, 'id');
        $out = [];
        foreach ($n as $id => $r) {
            if (!isset($o[$id])) { $out[] = 'route added: ' . self::routeText($r, $new); continue; }
            $fields = Model::changedFields($o[$id], $r);
            if (array_filter($fields, fn($f) => str_starts_with($f, 'overrides'))) {
                $fields = [...array_filter($fields, fn($f) => !str_starts_with($f, 'overrides')), 'overrides'];
            }
            foreach ($fields as $f) {
                $out[] = "route $id $f: " . ($f === 'overrides' ? self::overridesText((array)($o[$id]['overrides'] ?? []), $old) . ' → ' . self::overridesText((array)($r['overrides'] ?? []), $new)
                    : self::show(self::at($o[$id], $f) ?? ($f === 'strip_prefix' ? false : null)) . ' → ' . self::show(self::at($r, $f) ?? ($f === 'strip_prefix' ? false : null)));
            }
        }
        foreach ($o as $id => $r) if (!isset($n[$id])) $out[] = 'route removed: ' . self::routeText($r, $old);
        $kept = array_values(array_intersect(array_keys($o), array_keys($n)));
        if ($kept !== array_values(array_intersect(array_keys($n), array_keys($o)))) $out[] = 'routes in a new order: ' . implode(', ', array_keys($n));
        return $out;
    }

    /** A route in words: "r2: prefix /api/ (without the prefix) → proxy; access lan; backend api (203.0.113.11:8080)". */
    private static function routeText(array $r, array $doc): string
    {
        $act = match ($r['action'] ?? 'proxy') {
            'status' => 'status ' . ($r['status'] ?? 404),
            'redirect' => 'redirect ' . ($r['redirect_code'] ?? 302) . ' to ' . ($r['redirect_url'] ?? ''),
            'acme_proxy' => 'the ACME challenge to the backend',
            default => 'proxy',
        };
        $ls = (array)($r['listeners'] ?? ['all']);
        $ov = (array)($r['overrides'] ?? []);
        return ($r['id'] ?? '?') . ': ' . ($r['match'] ?? 'prefix') . ' ' . implode(' ', (array)($r['paths'] ?? []))
            . ($ls !== ['all'] ? ' on ' . implode(', ', $ls) : '') . (!empty($r['strip_prefix']) ? ' (without the prefix)' : '') . " → $act"
            . ($ov ? '; ' . self::overridesText($ov, $doc) : '');
    }

    private static function overridesText(array $ov, array $doc): string
    {
        $p = [];
        if (isset($ov['access']['conditions'])) $p[] = 'access ' . implode(', ', $ov['access']['conditions']);
        if (isset($ov['access']['signin'])) $p[] = 'sign-in ' . $ov['access']['signin'];
        if (isset($ov['max_body'])) $p[] = 'max body ' . $ov['max_body'];
        if (isset($ov['read_timeout'])) $p[] = 'read timeout ' . $ov['read_timeout'] . ' s';
        if (isset($ov['backend'])) $p[] = 'backend ' . self::backendText((string)$ov['backend'], $doc);
        return $p ? implode('; ', $p) : '(none)';
    }

    /** A field's value in words; ids as names, lists of objects line by line in short. */
    private static function value(string $f, mixed $v, array $doc): string
    {
        if ($v === null || $v === '' || $v === []) return '(none)';
        return match (true) {
            $f === 'proxy.backend' => self::backendText((string)$v, $doc),
            $f === 'access.signin.provider' => self::providerText((string)$v, $doc),
            $f === 'servers' => implode(', ', array_map(fn($s) => $s['addr'] . implode('', array_filter([
                ($s['weight'] ?? 1) !== 1 ? ' weight ' . $s['weight'] : '', !empty($s['backup']) ? ' backup' : '',
                ($s['max_fails'] ?? 1) !== 1 ? ' max_fails ' . $s['max_fails'] : '', ($s['fail_timeout'] ?? 10) !== 10 ? ' fail_timeout ' . $s['fail_timeout'] . ' s' : ''])), (array)$v)),
            $f === 'listeners' => implode(', ', array_map(fn($l) => $l['port'] . (!empty($l['tls']) ? ' TLS' : ''), (array)$v)),
            $f === 'headers.request' => implode(', ', array_map(fn($h) => $h['name'] . ': ' . (($h['type'] ?? 'text') === 'text' ? $h['value'] : '<' . $h['type'] . '>'), (array)$v)),
            $f === 'headers.response' => implode(', ', array_map(fn($h) => "{$h['name']}: {$h['value']}", (array)$v)),
            $f === 'custom_ca' => self::caText((string)$v),
            default => self::show($v),
        };
    }

    private static function show(mixed $v): string
    {
        if ($v === null || $v === '' || $v === []) return '(none)';
        if (is_bool($v)) return $v ? 'true' : 'false';
        if (is_array($v)) return array_is_list($v) && !array_filter($v, 'is_array') ? implode(', ', array_map([self::class, 'show'], $v)) : json_enc($v);
        return (string)$v;
    }

    private static function backendText(string $id, array $doc): string
    {
        if ($id === '') return '(none)';
        $b = array_column($doc['backends'] ?? [], null, 'id')[$id] ?? null;
        return $b ? $b['name'] . ' (' . implode(', ', array_column($b['servers'] ?? [], 'addr')) . ')' : $id;
    }

    private static function providerText(string $id, array $doc): string
    {
        if ($id === '') return '(none)';
        $p = array_column($doc['providers'] ?? [], null, 'id')[$id] ?? null;
        return $p ? $p['name'] : $id;
    }

    /** PEM certificates in short: how many, and the SHA-256 of the first. */
    private static function caText(string $pem): string
    {
        $n = substr_count($pem, '-----BEGIN CERTIFICATE-----');
        $fp = @openssl_x509_fingerprint($pem, 'sha256');
        return ($n === 1 ? 'a certificate' : "$n certificates") . ($fp ? ', SHA-256 ' . substr($fp, 0, 16) . '…' : '');
    }

    /** The value at a dotted path, or null. */
    private static function at(array $o, string $path): mixed
    {
        foreach (explode('.', $path) as $k) {
            if (!is_array($o) || !array_key_exists($k, $o)) return null;
            $o = $o[$k];
        }
        return $o;
    }

    // ---------------------------------------------------------------- schemas and examples

    private static function ref(string $kind, ?string $desc = null): array
    {
        return ['type' => 'string', 'minLength' => 1, 'maxLength' => 253, 'description' => $desc ?? match ($kind) {
            'site' => 'The site: its id or its primary host name (hosts[0]).',
            'backend' => 'The backend: its id or its name.',
            'signin_provider' => 'The sign-in provider: its id or its name.',
        }];
    }

    private static function expected(string $kind, ?string $desc = null): array
    {
        return ['type' => 'string', 'maxLength' => 64] + ($kind === 'setting' ? [] : ['minLength' => 1]) + ['description' => $desc ?? match ($kind) {
            'site' => 'The updated_at of the site exactly as get_site returned it. If the site changed since, nothing is saved.',
            'backend' => 'The updated_at of the backend exactly as get_backend returned it. If it changed since, nothing is saved.',
            'signin_provider' => 'The updated_at of the provider exactly as list_signin_providers returned it. If it changed since, nothing is saved.',
            'setting' => 'The updated_at of the global settings exactly as get_settings returned it (an empty string while they were never saved). If they changed since, nothing is saved.',
        }];
    }

    /** The merge patch of a change: every field of the kind; the id and updated_at of a read may be echoed. */
    private static function patch(string $kind, ?string $desc = null): array
    {
        $s = McpFields::schema($kind === 'setting' ? 'proxy_settings' : $kind, true);
        if ($kind !== 'setting') {
            $s['properties']['id'] = ['type' => 'string', 'maxLength' => 64, 'description' => 'May be left in from the read: ignored when it is this ' . self::WHAT[$kind] . '\'s id. An id cannot be changed.'];
        }
        $s['properties']['updated_at'] = ['type' => 'string', 'maxLength' => 64, 'description' => 'May be left in from the read: ignored when it is the stored updated_at. Pass the version read as expected.'];
        return ['type' => 'object', 'description' => $desc ?? 'A merge patch (RFC 7396) on the ' . self::WHAT[$kind] . ': objects merge key by key, lists replace the old list as a whole, '
            . 'null removes a key (it takes its default). Only the fields to change; unknown fields are refused.'] + $s;
    }

    /** A whole object of a kind (create, new_backend, set_route): no nulls; $required fields. */
    private static function whole(string $kind, array $required): array
    {
        return ['type' => 'object', 'required' => $required] + McpFields::schema($kind);
    }

    private static function errors(array $more): array
    {
        return ['invalid' => self::INVALID . ' Then each field with the sentence the editor in the UI shows, e.g. "- hosts: Host name already used by another site: …".',
            'unknown_field' => 'The arguments are not valid. - Unknown field: changes.… (a misspelt field is refused, never dropped).'] + $more;
    }

    private static function exSaved(string $kind, array $obj, array $item, array $notes = []): array
    {
        $id = ['site' => self::EX_ID, 'backend' => self::EX_BACKEND_ID, 'signin_provider' => self::EX_PROVIDER_ID][$kind];
        return ['id' => $id, self::KEY[$kind] => $obj, 'updated_at' => self::EX_AT2, 'link' => self::link($kind, $id),
            'open_changes' => [['id' => $id] + $item + ['changed_by' => 'alice (MCP)', 'changed_at' => '2026-11-29T09:14:31Z', 'via_mcp' => true]],
            'notes' => $notes, 'message' => self::SAVED];
    }

    private static function exDeleted(string $kind, array $obj, string $name, string $attention): array
    {
        $id = ['site' => self::EX_ID, 'backend' => self::EX_BACKEND_ID, 'signin_provider' => self::EX_PROVIDER_ID][$kind];
        return ['id' => $id, 'deleted' => $obj, 'link' => '/changes', 'open_changes' => [['op' => 'remove', 'kind' => $kind, 'id' => $id, 'name' => $name, 'what' => [],
            'opens' => [], 'attention' => [$attention], 'changed_by' => 'alice (MCP)', 'changed_at' => '2026-11-29T09:14:31Z', 'via_mcp' => true]], 'message' => self::SAVED];
    }

    /** An example answer with its summary, made from its open_changes and $detail the way Mcp::summaryLines() makes it, before message. */
    private static function exSummary(array $answer, array $detail): array
    {
        $items = $answer['open_changes'] ?? [];
        $lines = Mcp::summaryLines(['opens' => array_merge([], ...array_column($items, 'opens')), 'attention' => array_merge([], ...array_column($items, 'attention')),
            'item' => implode('; ', array_map([Review::class, 'line'], $items)), 'detail' => $detail]);
        $msg = array_key_exists('message', $answer) ? ['message' => $answer['message']] : [];
        return array_diff_key($answer, $msg) + ['summary' => $lines] + $msg;
    }

    private static function exChecked(string $kind, array $obj, array $item, array $detail): array
    {
        $id = ['site' => self::EX_ID, 'backend' => self::EX_BACKEND_ID, 'signin_provider' => self::EX_PROVIDER_ID][$kind];
        return ['valid' => true, 'errors' => new stdClass(), 'error' => null, 'id' => $id, 'normalised' => $obj, 'changes' => [['id' => $id] + $item], 'detail' => $detail, 'notes' => []];
    }
}
