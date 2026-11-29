<?php
// The model behind the MCP write tools: merge patch, shapes, unknown keys (required by tests/unit/run.php).
declare(strict_types=1);

// JSON Merge Patch, RFC 7396 appendix A (decoded as the MCP layer decodes: objects as arrays)
$mp = fn(string $t, string $p) => json_canonical(json_merge_patch(json_dec($t), json_dec($p)), false);
foreach ([
    ['{"a":"b"}', '{"a":"c"}', '{"a":"c"}'], ['{"a":"b"}', '{"b":"c"}', '{"a":"b","b":"c"}'], ['{"a":"b"}', '{"a":null}', '[]'],
    ['{"a":"b","b":"c"}', '{"a":null}', '{"b":"c"}'], ['{"a":["b"]}', '{"a":"c"}', '{"a":"c"}'], ['{"a":"c"}', '{"a":["b"]}', '{"a":["b"]}'],
    ['{"a":{"b":"c"}}', '{"a":{"b":"d","c":null}}', '{"a":{"b":"d"}}'], ['{"a":[{"b":"c"}]}', '{"a":[1]}', '{"a":[1]}'],
    ['["a","b"]', '["c","d"]', '["c","d"]'], ['{"a":"b"}', '["c"]', '["c"]'], ['{"e":null}', '{"a":1}', '{"a":1,"e":null}'],
    ['[1,2]', '{"a":"b","c":null}', '{"a":"b"}'], ['{}', '{"a":{"bb":{"ccc":null}}}', '{"a":{"bb":[]}}'],
] as [$t, $p, $want]) eq($mp($t, $p), $want, "merge patch $t + $p");
$site = Validate::defaultSite();
$m = json_merge_patch($site, ['access' => ['conditions' => ['public']], 'tls' => ['hsts' => ['mode' => 'on']]]);
eq([$m['access']['conditions'], $m['access']['denied'], $m['tls']['hsts']['mode'], $m['tls']['hsts']['max_age'], $m['tls']['mode']],
    [['public'], '403', 'on', 31536000, 'letsencrypt'], 'merge patch: objects merge key by key (the rest of access and tls stays)');
eq(json_merge_patch(['hosts' => ['a.pspm.test', 'b.pspm.test']], ['hosts' => ['c.pspm.test']]), ['hosts' => ['c.pspm.test']], 'merge patch: a list replaces the old list');
eq(json_merge_patch($site, ['routes' => []])['routes'], [], 'merge patch: an empty list empties a list');
eq(json_merge_patch($site, ['tls' => []])['tls'], $site['tls'], 'merge patch: an empty object changes nothing');
eq(json_merge_patch(['overrides' => ['max_body' => '1m', 'backend' => 'x']], ['overrides' => ['max_body' => null]]), ['overrides' => ['backend' => 'x']],
    'merge patch: null removes a key (a route override)');

// Shapes: every key the validators return is in the shape, and nothing else
$paths = function (mixed $v, string $at = '') use (&$paths): array {   // dotted key paths of a value or a shape; list elements as path.*
    if (!is_array($v)) return [$at];
    if (array_is_list($v)) return array_merge(...array_map(fn($x) => $paths($x, "$at.*"), $v));
    $out = [];
    foreach ($v as $k => $x) array_push($out, ...$paths($x, $at === '' ? (string)$k : "$at.$k"));
    return $out;
};
$leaves = function (mixed $v) use ($paths): array { $l = array_values(array_unique($paths($v))); sort($l); return $l; };
$doc = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/document.json'));
$bids = array_column($doc['backends'], 'id');
foreach ($doc['sites'] as $s) {
    [$vs] = Validate::site($s, $bids);
    eq(Model::unknownKeys($vs, 'site'), [], "shape: every key of fixture site {$s['hosts'][0]} (validated)");
}
eq(Model::unknownKeys(Validate::defaultSite(), 'site'), [], 'shape: every key of Validate::defaultSite()');
$route = ['id' => 'r9', 'match' => 'prefix', 'paths' => ['/unit-full/'], 'listeners' => ['https'], 'action' => 'proxy', 'status' => 404, 'redirect_url' => '',
    'redirect_code' => 302, 'strip_prefix' => true, 'overrides' => ['access' => ['conditions' => ['lan'], 'signin' => 'required'], 'max_body' => '5m', 'read_timeout' => 120, 'backend' => $bids[0]]];
$full = Validate::defaultSite();   // every optional part set once
$full['hosts'] = ['full.pspm.test'];
$full['proxy']['backend'] = $bids[0];
$full['access']['signin'] = ['mode' => 'required', 'provider' => $doc['providers'][0]['id'], 'groups' => ['g1'], 'emails' => ['a@pspm.test'], 'domains' => ['pspm.test']] + $full['access']['signin'];
$full['headers'] = ['request' => [['name' => 'X-Client', 'type' => 'client_addr', 'value' => '']], 'response' => [['name' => 'X-Frame-Options', 'value' => 'DENY']], 'hide' => ['Server']] + $full['headers'];
$full['listeners'] = [['port' => 8080, 'tls' => false]];
$full['routes'][] = $route;
[$nf, $ef] = Validate::site($full, $bids);
eq($ef, [], 'a site with every part set (a route with every override) validates');
eq($leaves(Model::shape('site')), $leaves($nf), 'the site shape is exactly what Validate::site() returns');
eq(Model::unknownKeys(end($nf['routes']), 'route'), [], 'shape: every key of a route with every override and strip_prefix');
$rs = Model::shape('route');
foreach (['strip_prefix', 'overrides.access.conditions.*', 'overrides.access.signin', 'overrides.max_body', 'overrides.read_timeout', 'overrides.backend'] as $k) {
    ok(in_array($k, $leaves($rs), true), "route shape has $k");
}
eq(Model::shape('site')['routes'][0], $rs, 'the route shape is the site\'s route element');
eq([Model::shape('site')['enabled'], Model::shape('site')['hosts'], $rs['status'], $rs['paths'], Model::shape('site')['headers']['request'][0]['type']],
    ['boolean', ['string'], 'integer', ['string'], 'string'], 'shape leaves are types; lists hold their element');
foreach ($doc['backends'] as $b) eq(Model::unknownKeys(Validate::backend($b)[0], 'backend'), [], "shape: every key of backend {$b['name']} (validated)");
eq($leaves(Model::shape('backend')), $leaves(Validate::backend($doc['backends'][0])[0]), 'the backend shape is exactly what Validate::backend() returns');
[$pv] = Signin::validate($doc['providers'][0]);
eq(Model::unknownKeys(array_diff_key($pv, ['type' => 1, 'port' => 1]), 'signin_provider'), [], 'shape: every key of Signin::validate() but type and port');
eq(Model::unknownKeys($pv, 'signin_provider'), ['type', 'port'], 'type and port are set by PSPM, not writable');
eq(array_keys(Model::shape('signin_provider')), array_keys(array_diff_key($pv, ['type' => 1, 'port' => 1])), 'the provider shape is exactly the rest');
$ps = array_keys(Model::shape('proxy_settings')); sort($ps);
$mw = Settings::MCP_WRITABLE; sort($mw);
eq($ps, $mw, 'the proxy settings shape is Settings::MCP_WRITABLE');
$fixed = array_values(array_diff(array_keys(Settings::GLOBAL_DEFAULTS), Settings::MCP_WRITABLE)); sort($fixed);
eq($fixed, ['admin_access', 'admin_host', 'lan_ranges'], 'every global setting is writable through MCP except the three that decide who reaches the UI');
eq(Model::unknownKeys(array_intersect_key(Validate::global($doc['global'])[0], array_flip(Settings::MCP_WRITABLE)), 'proxy_settings'), [], 'shape: every writable key of Validate::global()');

// Unknown keys and the wrong shape, per kind
eq(Model::unknownKeys(['tls' => ['mode' => 'none', 'mod' => 'x'], 'foo' => 1, 'enabled' => null], 'site'), ['tls.mod', 'foo'], 'unknownKeys site: nested and top level; null passes');
eq(Model::unknownKeys(['routes' => [['id' => 'r1'], ['paths' => ['/'], 'overides' => [], 'overrides' => ['host' => 'x', 'max_body' => '1m']]]], 'site'),
    ['routes.1.overides', 'routes.1.overrides.host'], 'unknownKeys site: each route against the route shape, by index');
eq(Model::unknownKeys(['headers' => ['request' => [['name' => 'X-A', 'type' => 'text', 'value' => 'v', 'when' => 'x']], 'response' => [['name' => 'X-B', 'value' => 'v', 'always' => true]]],
    'listeners' => [['port' => 8080, 'tls' => false, 'http2' => true]]], 'site'),
    ['headers.request.0.when', 'headers.response.0.always', 'listeners.0.http2'], 'unknownKeys site: header rows and listeners');
eq(Model::unknownKeys(['access' => ['signin' => ['mode' => 'required', 'provider' => 'x', 'claims' => []]]], 'site'), ['access.signin.claims'], 'unknownKeys site: sign-in');
eq(Model::unknownKeys(['id' => 'r2', 'paths' => ['/a/'], 'strip_prefix' => true, 'prefix' => true], 'route'), ['prefix'], 'unknownKeys route');
eq(Model::unknownKeys(['id' => 'x', 'name' => 'app', 'servers' => [['addr' => '203.0.113.5:80', 'weight' => 2, 'prio' => 1]]], 'backend'), ['id', 'servers.0.prio'], 'unknownKeys backend');
eq(Model::unknownKeys(['name' => 'Staff', 'email_domains' => ['pspm.test'], 'client_secret' => 'x', 'port' => 4190], 'signin_provider'), ['client_secret', 'port'], 'unknownKeys provider');
eq(Model::unknownKeys(['admin_host' => 'x.pspm.test', 'hsts' => ['max_age' => 0, 'preload' => true], 'lan_ranges' => []], 'proxy_settings'),
    ['admin_host', 'hsts.preload', 'lan_ranges'], 'unknownKeys proxy settings: the UI-only keys are not in the shape');
eq(Model::patchProblem(['enabled' => false, 'routes' => []], 'site'), null, 'patchProblem: a fitting patch');
eq(Model::patchProblem(['tls' => 'none', 'hosts' => ['a' => 'b.pspm.test'], 'enabled' => [true], 'routes' => ['r1'], 'foo' => 1], 'site'),
    'Unknown field: foo. Wrong type: tls must be an object, hosts must be a list, enabled must be a single value, routes.0 must be an object.', 'patchProblem: unknown keys and wrong types in one sentence');

// Route ids, changed fields, a document with one change
eq([Model::nextRouteId([]), Model::nextRouteId(['r1', 'r3']), Model::nextRouteId(['r1', 'api']), Model::nextRouteId(['api'])], ['r1', 'r4', 'r2', 'r1'], 'next free route id: one more than the highest rN');
eq(Model::changedFields($site, json_merge_patch($site, ['access' => ['conditions' => ['public']], 'enabled' => false, 'routes' => [], 'tls' => []])),
    ['enabled', 'access.conditions', 'routes'], 'changed fields: dotted, lists as one value');
$dw = Model::documentWith('site', $doc['sites'][1]['id'], ['hosts' => [$doc['sites'][1]['hosts'][0], 'more.pspm.test']] + $doc['sites'][1], $doc);
eq([count($dw['sites']), $dw['sites'][1]['hosts'][1], $dw['sites'][0], $dw['backends']], [count($doc['sites']), 'more.pspm.test', $doc['sites'][0], $doc['backends']], 'documentWith: one site replaced, the rest as it was');
eq(count(Model::documentWith('backend', $bids[1], null, $doc)['backends']), count($bids) - 1, 'documentWith: a removed backend');
$added = Model::documentWith('site', null, ['hosts' => ['added.pspm.test']] + Validate::defaultSite(), $doc)['sites'];
ok(count($added) === count($doc['sites']) + 1 && Validate::uuid(array_values(array_filter($added, fn($s) => $s['hosts'][0] === 'added.pspm.test'))[0]['id']), 'documentWith: a new site gets an id');
eq(Model::documentWith('setting', null, ['acme_email' => 'ops@pspm.test'] + $doc['global'], $doc)['global']['acme_email'], 'ops@pspm.test', 'documentWith: the global settings');
