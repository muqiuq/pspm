<?php
// Replay stored AI requests against a model and score the answers (docs/security-hardening.md §9):
//   ai-replay.php [--from=2026-11-01] [--to=2026-11-30] [--role=main|verify] [--model=<name>]
//                 [--aggressiveness=0.5] [--purpose=scan|behaviour] [--offline] [--json]
// Runs as pspm. Replay calls are logged under role "replay", outside every cap; nothing is blocked.
declare(strict_types=1);
require __DIR__ . '/../lib/bootstrap.php';
putenv('PSPM_ACTOR=system');
$opt = getopt('', ['from::', 'to::', 'role::', 'model::', 'aggressiveness::', 'purpose::', 'offline', 'json', 'help']);
if (isset($opt['help']) || $opt === false) {
    echo "usage: ai-replay.php [--from=DATE] [--to=DATE] [--role=main|verify] [--model=NAME] [--aggressiveness=0..1] [--purpose=scan|behaviour] [--offline] [--json]\n";
    exit(0);
}
try {
    foreach (['from', 'to'] as $k) if (isset($opt[$k]) && strtotime((string)$opt[$k]) === false) throw new InvalidArgumentException("--$k: not a date");
    if (isset($opt['aggressiveness']) && (!is_numeric($opt['aggressiveness']) || (float)$opt['aggressiveness'] < 0 || (float)$opt['aggressiveness'] > 1)) {
        throw new InvalidArgumentException('--aggressiveness: a number from 0 to 1');
    }
    if (isset($opt['purpose']) && !in_array($opt['purpose'], ['scan', 'behaviour'], true)) throw new InvalidArgumentException('--purpose: scan or behaviour');
    $r = Replay::run([
        'from' => isset($opt['from']) ? gmdate('c', (int)strtotime((string)$opt['from'])) : null,
        'to' => isset($opt['to']) ? gmdate('c', (int)strtotime((string)$opt['to'])) : null,
        'role' => (string)($opt['role'] ?? 'main'), 'model' => isset($opt['model']) ? (string)$opt['model'] : null,
        'aggressiveness' => isset($opt['aggressiveness']) ? (float)$opt['aggressiveness'] : null,
        'purpose' => (string)($opt['purpose'] ?? 'all'), 'offline' => isset($opt['offline']),
    ]);
    echo isset($opt['json']) ? json_enc($r, true) . "\n" : Replay::report($r);
} catch (Throwable $e) {
    fwrite(STDERR, 'ai-replay: ' . $e->getMessage() . "\n");
    exit(1);
}
