<?php
// What a revision changes, for the install.sh review (plan §6.3 step 3). Lines starting
// with OPENS are changes that widen access; install.sh shows them in red. The comparison
// is Review::compare() (lib/review.php), which Changes and MCP list per object too.
//   php review.php <old revision.json | /dev/null> <new revision.json>
declare(strict_types=1);
require __DIR__ . '/../lib/bootstrap.php';

$load = fn(string $f): array => Review::document($f === '/dev/null' || !is_readable($f) ? null : json_dec((string)file_get_contents($f)));
echo Review::text($load($argv[1] ?? '/dev/null'), $load($argv[2] ?? ''));
