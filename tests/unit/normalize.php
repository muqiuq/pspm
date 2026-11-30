<?php
// The checked document is what gets rendered (docs/security-hardening.md §10.1): the differences
// between stored and checked values, the fields that decide access, byte-identical output.
// Included by tests/unit/run.php (ok(), eq()); every variable here starts with nz.
declare(strict_types=1);

$nzDoc = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/document.json'));
$nzFacts = json_dec((string)file_get_contents(__DIR__ . '/../fixtures/facts.json'));
$nzRender = fn(array $d) => (new Renderer(['id' => 1, 'document' => $d], $nzFacts))->render();
$nzSite = $nzDoc['sites'][0]['hosts'][0];

[$nzNorm, $nzErr, $nzDiff] = Model::normalizeDocument($nzDoc);
eq($nzErr, [], 'normalize: the fixture document has no errors');
eq($nzDiff, [], 'normalize: the fixture holds only checked values (the UI stores what the validators return)');
$nzClean = $nzRender($nzDoc);
eq($nzRender($nzNorm)['files'], $nzClean['files'], 'normalize: the checked document renders byte-identically to the stored one');
eq($nzClean['differences'], [], 'render: no differences for the fixture');
ok(isset($nzNorm['sites'][0]['id'], $nzNorm['backends'][0]['id'], $nzNorm['providers'][0]['id']), 'normalize: the ids are kept');
eq([Model::accessField('site', 'routes.3.paths'), Model::accessField('site', 'tls.profile'), Model::accessField('ca', 'cert_pem'),
    Model::accessField('global', 'admin_access'), Model::accessField('provider', 'name'), Model::accessField('backend', 'servers')],
    [true, false, true, true, false, false], 'access fields: routes, CAs, the admin access decide access; a TLS profile or a name does not');

// a line break in a stored value: the file gets the default, the difference is listed, access is not involved
$nzBad = $nzDoc;
$nzBad['sites'][0]['tls']['profile'] = "default\n    include /etc/cron.d/x.conf;";
$nzR = $nzRender($nzBad);
eq($nzR['errors'], [], 'render: an injected tls.profile is no error (the validators substitute the default)');
eq($nzR['files'], $nzClean['files'], 'render: an injected tls.profile never reaches a file');
eq(array_map(fn($d) => [$d['object'], $d['field'], $d['checked'], $d['access']], $nzR['differences']),
    [["site $nzSite", 'tls.profile', 'default', false]], 'render: the difference names the site, the field and the checked value');
ok(!str_contains(implode('', $nzR['files']), 'cron.d'), 'render: the injected text is nowhere in the output');
eq(Model::differenceProblems($nzR['differences']), [], 'a difference outside the access fields blocks nothing');

// an unknown access condition: the checked set is rendered, and the difference decides access
$nzBad = $nzDoc;
$nzBad['sites'][0]['access']['conditions'] = ['lan', "cert;\n    }\n    location / { return 200; }"];
$nzR = $nzRender($nzBad);
$nzLan = $nzDoc;
$nzLan['sites'][0]['access']['conditions'] = ['lan'];
eq($nzR['files'], $nzRender($nzLan)['files'], 'render: an injected condition renders as the checked set (lan)');
eq([count($nzR['differences']), $nzR['differences'][0]['field'], $nzR['differences'][0]['access']], [1, 'access.conditions', true], 'render: the difference decides access');
$nzProblems = Model::differenceProblems($nzR['differences']);
ok(count($nzProblems) === 1 && str_contains($nzProblems[0], "Site $nzSite") && str_contains($nzProblems[0], 'access.conditions'),
    'a difference in an access field blocks the commit, naming the site and the field');

// a route that proxies the ACME challenge renders from its checked paths, never from the stored ones
$nzBad = $nzDoc;
$nzBad['sites'][0]['routes'][] = ['id' => 'racme', 'match' => 'prefix', 'paths' => ['/internal/'], 'listeners' => ['all'], 'action' => 'acme_proxy',
    'status' => 404, 'redirect_url' => '', 'redirect_code' => 302, 'overrides' => []];
$nzGood = $nzBad;
$nzGood['sites'][0]['routes'][count($nzGood['sites'][0]['routes']) - 1]['paths'] = ['/.well-known/acme-challenge/'];
$nzR = $nzRender($nzBad);
eq($nzR['files'], $nzRender($nzGood)['files'], 'render: an acme_proxy route renders from its checked path');
ok((bool)array_filter($nzR['differences'], fn($d) => str_ends_with($d['field'], '.paths') && $d['access']), 'render: the path difference decides access');
ok(!str_contains($nzR['files']["sites/$nzSite.conf"] ?? '', '/internal/'), 'render: the stored path is not in the site file');

// a provider port that is not a number is an error, not a difference
$nzBad = $nzDoc;
$nzBad['providers'][0]['port'] = "8080\nhttp_address = \"0.0.0.0:80\"";
$nzR = $nzRender($nzBad);
ok((bool)array_filter($nzR['errors'], fn($e) => str_contains($e, 'no valid id or port')), 'render: a provider port that is not a number is refused');
eq($nzR['files'], [], 'render: nothing is rendered then');

// absent keys take their defaults silently (older revisions lack newer fields)
$nzOld = $nzDoc;
unset($nzOld['sites'][0]['tls']['hsts'], $nzOld['backends'][0]['keepalive'], $nzOld['global']['error_pages']);
[, $nzErr, $nzDiff] = Model::normalizeDocument($nzOld);
eq([$nzErr, $nzDiff], [[], []], 'normalize: a missing field is no difference');

// CAs: one certificate per PEM, rendered in its canonical form
$nzCa = function (string $cn): string {
    $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
    $csr = openssl_csr_new(['commonName' => $cn], $key, ['digest_alg' => 'sha256']);
    $cert = openssl_csr_sign($csr, null, $key, 2, ['digest_alg' => 'sha256', 'x509_extensions' => 'v3_ca']);
    openssl_x509_export($cert, $pem);
    return $pem;
};
$nzPem1 = $nzCa('Unit CA One');
$nzPem2 = $nzCa('Unit CA Two');
$nzWithCa = $nzDoc;
$nzWithCa['cas'] = [['id' => '44444444-4444-4444-8444-444444444444', 'name' => 'Unit CA', 'cert_pem' => $nzPem1, 'fingerprint_sha256' => PKI::fingerprint($nzPem1)]];
[$nzNorm, $nzErr, $nzDiff] = Model::normalizeDocument($nzWithCa);
eq([$nzErr, $nzDiff], [[], []], 'normalize: a CA in canonical PEM form is no difference');
$nzTwo = $nzWithCa;
$nzTwo['cas'][0]['cert_pem'] = $nzPem1 . $nzPem2;
ok((bool)array_filter(Model::checkDocument($nzTwo), fn($x) => str_contains($x, 'exactly one certificate')), 'a CA PEM with two certificates is refused');
$nzJunk = $nzWithCa;
$nzJunk['cas'][0]['cert_pem'] = "# a comment\n" . $nzPem1 . "trailing text\n";
[$nzNorm, $nzErr, $nzDiff] = Model::normalizeDocument($nzJunk);
eq($nzErr, [], 'a PEM with text around the certificate still parses');
eq([count($nzDiff), $nzDiff[0]['field'], $nzDiff[0]['access'], $nzNorm['cas'][0]['cert_pem']], [1, 'cert_pem', true, $nzPem1],
    'normalize: the PEM is rendered in canonical form, and the difference decides access');
$nzR = $nzRender($nzJunk);
eq($nzR['files']['ca/clients.pem'] ?? null, $nzPem1, 'render: the CA bundle holds the canonical PEM only');
