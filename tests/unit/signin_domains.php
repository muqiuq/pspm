<?php
// One sign-in provider for several domains (extra_domains): validation, the stored form,
// oauth2-proxy, nginx (a sign-in server per host, $host picks the sign-in host), the review.
// Included by tests/unit/run.php (ok(), eq()); every variable here starts with sd.
declare(strict_types=1);

$sdDoc = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/document.json'));
$sdFacts = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/facts.json'));
$sdRender = fn(array $d) => (new Renderer(['id' => 1, 'document' => $d], $sdFacts))->render();
$sdP = $sdDoc['providers'][0];   // auth.example.ch, cookie domain example.ch
$sdSlug = Signin::slug($sdP['id']);
$sdExtra = [['signin_host' => 'auth.example.org', 'cookie_domain' => 'example.org']];

// validation
[$sdV, $sdE] = Signin::validate(['extra_domains' => [['signin_host' => 'Auth.Example.ORG']]] + $sdP);
eq([$sdE, $sdV['extra_domains']], [[], $sdExtra], 'extra domains: lower-cased, the cookie domain defaults to the sign-in host\'s parent');
eq(Signin::validate($sdP)[0]['extra_domains'], [], 'extra domains: none by default (a provider stored before them)');
$sdBad = fn(mixed $x) => Signin::validate(['extra_domains' => $x] + $sdP)[1]['extra_domains'] ?? null;
ok(str_contains((string)$sdBad([['signin_host' => 'auth.example.org', 'cookie_domain' => 'other.org']]), 'parent of it'), 'extra domains: the sign-in host must lie in its cookie domain');
ok(str_contains((string)$sdBad([['signin_host' => 'login.example.ch', 'cookie_domain' => 'example.ch']]), 'overlaps example.ch'), 'extra domains: the first cookie domain again is refused');
ok(str_contains((string)$sdBad([['signin_host' => 'auth.sub.example.ch', 'cookie_domain' => 'sub.example.ch']]), 'overlaps'), 'extra domains: a cookie domain inside another one is refused');
ok(str_contains((string)$sdBad([['signin_host' => 'auth.example.ch', 'cookie_domain' => 'auth.example.ch']]), 'twice'), 'extra domains: the first sign-in host again is refused');
ok(str_contains((string)$sdBad([['signin_host' => 'auth.example.org'], ['signin_host' => 'login.example.org']]), 'overlaps example.org'), 'extra domains: two entries for one domain are refused');
ok($sdBad([['signin_host' => '']]) !== null && $sdBad('auth.example.org') !== null && $sdBad(['auth.example.org']) !== null, 'extra domains: an empty host, a string, a list of strings are refused');
ok($sdBad(array_map(fn($i) => ['signin_host' => "auth.d$i.test"], range(1, Signin::MAX_EXTRA_DOMAINS + 1))) !== null, 'extra domains: at most MAX_EXTRA_DOMAINS');
ok(str_contains(Signin::validate(['cookie_domain' => 'example.org'] + $sdP)[1]['cookie_domain'] ?? '', 'More domains'), 'cookie domain: the error points to More domains');
eq(Signin::parseExtra("auth.example.org\r\n\n login.example.net  example.net \n"),
    [['signin_host' => 'auth.example.org', 'cookie_domain' => ''], ['signin_host' => 'login.example.net', 'cookie_domain' => 'example.net']], 'form: one domain per line, the cookie domain optional');
eq(Signin::formatExtra($sdExtra), 'auth.example.org example.org', 'form: written back as host and domain');

// the stored form: no extra_domains while there are none (stored and in revisions exactly as before)
eq(array_key_exists('extra_domains', Signin::stored($sdV + ['extra_domains' => []])), true, 'stored: kept while there are some');
eq(array_key_exists('extra_domains', Signin::stored(['extra_domains' => []] + $sdP)), false, 'stored: left out when empty');

// which sign-in host serves a site's host name
$sdM = ['extra_domains' => $sdExtra] + $sdP;
eq([Signin::signinHostFor($sdM, 'app.example.ch'), Signin::signinHostFor($sdM, 'example.org'), Signin::signinHostFor($sdM, 'www.example.org'), Signin::signinHostFor($sdM, 'example.net')],
    ['auth.example.ch', 'auth.example.org', 'auth.example.org', null], 'signinHostFor: by cookie domain, null outside every one');
eq(Signin::signinHosts($sdM), ['auth.example.ch', 'auth.example.org'], 'signinHosts: the first one first');
eq(Signin::outside($sdM, ['a.example.ch', 'b.example.org']), null, 'outside: hosts in both domains sign in');
ok(str_contains((string)Signin::outside($sdP, ['a.example.ch', 'b.example.org']), 'b.example.org is outside the cookie domain of provider Example staff (example.ch): add that domain'),
    'outside: names the host, the domains and the way out');

// oauth2-proxy: one domain renders as before; several: a relative redirect URL and every cookie domain
$sdOne = Signin::config($sdP, ['app.example.ch'], false);
ok(str_contains($sdOne, 'redirect_url = "https://auth.example.ch/oauth2/callback"') && str_contains($sdOne, 'cookie_domains = [".example.ch"]'), 'config: one domain unchanged');
$sdTwo = Signin::config($sdM, ['app.example.ch', 'www.example.org'], false);
ok(str_contains($sdTwo, 'redirect_url = "/oauth2/callback"') && str_contains($sdTwo, 'cookie_domains = [".example.ch", ".example.org"]')
    && str_contains($sdTwo, 'whitelist_domains = ["app.example.ch", "auth.example.ch", "auth.example.org", "www.example.org"]'), 'config: several domains');

// the document: a site in the second domain; conflicts of the sign-in hosts
$sdD = $sdDoc;
$sdD['providers'][0]['extra_domains'] = $sdExtra;
[$sdN, $sdErr, $sdDiff] = Model::normalizeDocument($sdD);
eq([$sdErr, $sdDiff, $sdN['providers'][0]['extra_domains']], [[], [], $sdExtra], 'document: a provider with more domains is valid, unchanged');
$sdSite = array_search('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', array_map(fn($s) => $s['access']['signin']['mode'] !== 'none' ? $s['access']['signin']['provider'] : '', $sdDoc['sites']), true);
ok($sdSite !== false, 'fixture: a site signs in with the provider');
$sdOut = $sdDoc; $sdOut['sites'][$sdSite]['hosts'][] = 'shop.example.org';
ok((bool)array_filter(Model::checkDocument($sdOut), fn($e) => str_contains($e, 'shop.example.org is outside the cookie domain')), 'document: a host outside every cookie domain is refused');
$sdIn = $sdD; $sdIn['sites'][$sdSite]['hosts'][] = 'shop.example.org';
eq(Model::checkDocument($sdIn), [], 'document: the same host inside the second domain passes');
$sdTwice = $sdD; $sdTwice['providers'][] = ['id' => 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee2', 'name' => 'Other', 'signin_host' => 'auth.example.org', 'port' => 4182] + $sdP;
ok(in_array('Sign-in host auth.example.org is used by two providers.', Model::checkDocument($sdTwice), true), 'document: a more sign-in host of another provider is refused');
$sdAdmin = $sdD; $sdAdmin['global']['admin_host'] = 'auth.example.org';
ok((bool)array_filter(Model::checkDocument($sdAdmin), fn($e) => str_contains($e, 'only the first sign-in host may be')), 'document: a more sign-in host may not be the admin host name');
$sdSiteHost = $sdD; $sdSiteHost['sites'][$sdSite]['hosts'][] = 'auth.example.org';
ok((bool)array_filter(Model::checkDocument($sdSiteHost), fn($e) => str_contains($e, 'auth.example.org is in two sites (or is a sign-in host)')), 'document: a site may not use a more sign-in host');

// nginx: a sign-in server per host; a site in one domain gets its sign-in host, a site in both picks it by $host
$sdR = $sdRender($sdD);
eq($sdR['errors'], [], 'render: no errors');
$sdConf = $sdR['files']['conf/signin.conf'];
ok(str_contains($sdConf, 'server_name auth.example.org;') && !str_contains($sdConf, 'map $host'), 'render: a server for the second sign-in host, no map while no site spans domains');
$sdName = "pspm-signin-$sdSlug-auth.example.org";
ok(in_array($sdName, array_column($sdR['summary']['pending_certs'], 'name'), true), 'render: the second sign-in host waits for a certificate of its own');
$sdSum = array_values(array_filter($sdR['summary']['providers'], fn($p) => $p['id'] === $sdP['id']))[0];
eq($sdSum['extra_hosts'], [['host' => 'auth.example.org', 'cert' => null]], 'summary: the more sign-in hosts for install.sh');
$sdSiteFile = 'sites/' . $sdDoc['sites'][$sdSite]['hosts'][0] . '.conf';
ok(str_contains($sdR['files'][$sdSiteFile], 'set $pspm_signin_host auth.example.ch;'), 'render: a site in the first domain keeps its sign-in host');
$sdR2 = $sdRender($sdIn);
eq($sdR2['errors'], [], 'render: a site in both domains renders');
ok(str_contains($sdR2['files'][$sdSiteFile], "set \$pspm_signin_host \$pspm_signin_host_$sdSlug;"), 'render: a site in both domains takes the sign-in host from the map');
ok(str_contains($sdR2['files']['conf/signin.conf'], "map \$host \$pspm_signin_host_$sdSlug {\n    hostnames;\n    default auth.example.ch;\n    .example.ch auth.example.ch;\n    .example.org auth.example.org;\n}\n"),
    'render: the map from host name to sign-in host');
ok(str_contains($sdR2['files']["oauth2-proxy/$sdSlug.cfg"], 'redirect_url = "/oauth2/callback"'), 'render: the provider\'s oauth2-proxy returns to the host it started on');
$sdCert = $sdFacts; $sdCert['certs'][] = ['name' => $sdName, 'fullchain' => "/etc/letsencrypt/live/$sdName/fullchain.pem", 'key' => "/etc/letsencrypt/live/$sdName/privkey.pem",
    'sans' => ['auth.example.org'], 'not_after' => '2027-02-01T00:00:00Z'];
$sdR3 = (new Renderer(['id' => 1, 'document' => $sdD], $sdCert))->render();
ok(str_contains($sdR3['files']['conf/signin.conf'], "ssl_certificate /etc/letsencrypt/live/$sdName/fullchain.pem;"), 'render: the second sign-in host serves HTTPS with its certificate');
eq(array_values(array_filter($sdR3['summary']['providers'], fn($p) => $p['id'] === $sdP['id']))[0]['extra_hosts'], [['host' => 'auth.example.org', 'cert' => $sdName]], 'summary: with its certificate name');

// the review: one more domain opens access; an old document without extra_domains is no change
$sdItems = Review::compare($sdDoc, $sdD);
eq(array_merge(...array_column($sdItems, 'opens')), ['sign-in provider Example staff signs in for one more domain: example.org (sign-in host auth.example.org)'], 'review: a more domain opens');
$sdOther = $sdD; $sdOther['providers'][0]['extra_domains'][0]['signin_host'] = 'login.example.org';
eq(array_merge(...array_column(Review::compare($sdD, $sdOther), 'opens')), ['sign-in provider Example staff answers for example.org on login.example.org instead of auth.example.org'], 'review: another sign-in host for a domain opens');
eq(array_merge(...array_column(Review::compare($sdD, $sdDoc), 'opens')), [], 'review: removing a domain opens nothing');
$sdNew = $sdD; $sdNew['providers'][0]['id'] = 'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee3';
ok(in_array('sign-in provider Example staff signs in for more domains: example.org', array_merge(...array_column(Review::compare($sdDoc, $sdNew), 'opens')), true), 'review: a new provider with more domains says so');

// the MCP shape and fields
$sdShape = Model::shape('signin_provider');
eq($sdShape['extra_domains'], [['signin_host' => 'string', 'cookie_domain' => 'string']], 'shape: extra_domains is a list of host and domain');
eq(Model::patchProblem(['extra_domains' => [['signin_host' => 'auth.example.org', 'port' => 1]]], 'signin_provider'), 'Unknown field: extra_domains.0.port.', 'shape: unknown keys in an entry');
$sdSchema = McpFields::schema('signin_provider')['properties']['extra_domains'];
eq([$sdSchema['type'], $sdSchema['items']['properties']['signin_host']['type'] ?? null, $sdSchema['maxItems'] ?? null], ['array', 'string', Signin::MAX_EXTRA_DOMAINS], 'schema: extra_domains');
