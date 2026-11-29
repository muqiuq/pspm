<?php
// The browser challenge from the outside (tests/nginx-check.sh; docs/browser-challenge.md §7):
//   php challenge-solve.php solve    < page.html   the POST body (url-encoded) with the solution, as the page's script sends it
//   php challenge-solve.php badnonce < page.html   the same, with a nonce for index 0 that is no solution
//   php challenge-solve.php sig  <key file> <site> <client key> <salt> <difficulty> <count> <expires> <url>
//   php challenge-solve.php pass <key file> <site> <client key> <expires>     a pass cookie's value
// sig and pass sign with the key nginx uses, to forge what a browser cannot: expired challenges and passes.
declare(strict_types=1);

$mode = $argv[1] ?? '';
$key = fn(string $file) => base64_decode(trim((string)file_get_contents($file)), true);
$solves = fn(string $salt, int $i, string $nonce, int $d) => str_starts_with(hash('sha256', "$salt:$i:$nonce"), str_repeat('0', $d));

if ($mode === 'solve' || $mode === 'badnonce') {
    $html = (string)stream_get_contents(STDIN);
    preg_match_all('/<input type="hidden" name="([a-z]+)" value="([^"]*)">/', $html, $m, PREG_SET_ORDER);
    $f = [];
    foreach ($m as [, $k, $v]) $f[$k] = html_entity_decode($v, ENT_QUOTES | ENT_HTML5);
    foreach (['url', 'salt', 'difficulty', 'count', 'expires', 'sig'] as $k) {
        if (!isset($f[$k])) { fwrite(STDERR, "the page has no field $k\n"); exit(1); }
    }
    $d = (int)$f['difficulty'];
    $nonces = [];
    for ($i = 0; $i < (int)$f['count']; $i++) {
        // the first solution from 0, as the page's worker finds it
        for ($n = 0; !$solves($f['salt'], $i, (string)$n, $d); $n++);
        $nonces[] = (string)$n;
    }
    if ($mode === 'badnonce') {
        for ($n = 0; $solves($f['salt'], 0, (string)$n, $d); $n++);
        $nonces[0] = (string)$n;
    }
    echo http_build_query($f), implode('', array_map(fn($n) => '&nonces%5B%5D=' . $n, $nonces));
    exit(0);
}
if ($mode === 'sig' && count($argv) === 10) {
    echo hash_hmac('sha256', implode('|', ['pspm-challenge-v1', ...array_slice($argv, 3)]), $key($argv[2]));
    exit(0);
}
if ($mode === 'pass' && count($argv) === 6) {
    echo 'v1.', $argv[5], '.', hash_hmac('sha256', "pspm-pass-v1|{$argv[3]}|{$argv[4]}|{$argv[5]}", $key($argv[2]));
    exit(0);
}
fwrite(STDERR, "usage: see the head of this file\n");
exit(2);
