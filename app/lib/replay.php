<?php
declare(strict_types=1);

/**
 * Replay and precision (docs/security-hardening.md §9): the stored requests of scan and
 * behaviour calls (ai_calls: pseudonymised data, the pseudonym map on this box) are sent again
 * to a model under the role "replay" (its own purpose, outside every cap; it decides nothing),
 * and the answers are scored against labels the box already has:
 *   - a block an admin removed within 30 days of the call  → the subject was benign (a false positive);
 *   - a key that is trusted, authorised or cleared          → benign;
 *   - a key blocked by a honeypot or re-armed as persistent within seven days of the call → an attacker.
 * The offline part needs no model: with the stored answers it says how many candidates and
 * blocks an aggressiveness would have produced. bin/ai-replay.php prints the report.
 */
final class Replay
{
    public const MAX_CALLS = 500;

    /**
     * @param array{from?: ?string, to?: ?string, role?: string, model?: ?string, aggressiveness?: ?float, offline?: bool, purpose?: string} $opt
     * @return array{calls: int, subjects: int, labelled: int, confusion: array{tp: int, fp: int, fn: int, tn: int}, precision: ?float, recall: ?float,
     *               cost: float, errors: int, differences: list<array>, offline: array<string, array{candidates: int, blocks: int}>, model: ?string}
     */
    public static function run(array $opt = []): array
    {
        $offline = (bool)($opt['offline'] ?? false);
        $aggr = isset($opt['aggressiveness']) ? max(0.0, min(1.0, (float)$opt['aggressiveness'])) : Blocks::aggressiveness();
        $minConf = Blocks::minConfidence($aggr);
        $m = null;
        if (!$offline) {
            $role = (string)($opt['role'] ?? 'main');
            $m = AI::model(in_array($role, ['main', 'verify'], true) ? $role : 'main');
            if (!empty($opt['model'])) $m['model'] = (string)$opt['model'];
            $m['role'] = 'replay';   // its own pause key, outside the caps of main and verify
            if ($m['model'] === '' || $m['key_enc'] === '') throw new RuntimeException('no model to replay against: set one under Settings → Models, or give --model with a configured role');
        }
        $w = ["role = 'main'", "purpose IN ('scan', 'behaviour')", 'error IS NULL', 'result IS NOT NULL'];
        $p = [];
        if (($opt['purpose'] ?? 'all') !== 'all') { $w[] = 'purpose = ?'; $p[] = $opt['purpose']; }
        if (!empty($opt['from'])) { $w[] = 'at >= ?::timestamptz'; $p[] = $opt['from']; }
        if (!empty($opt['to'])) { $w[] = 'at <= ?::timestamptz'; $p[] = $opt['to']; }
        $calls = DB::all('SELECT id, at, purpose, model, request, result, pseudonyms FROM ai_calls WHERE ' . implode(' AND ', $w) . ' ORDER BY id LIMIT ' . self::MAX_CALLS, $p);
        $out = ['calls' => count($calls), 'replayed' => 0, 'subjects' => 0, 'labelled' => 0, 'confusion' => ['tp' => 0, 'fp' => 0, 'fn' => 0, 'tn' => 0], 'precision' => null, 'recall' => null,
            'cost' => 0.0, 'errors' => 0, 'differences' => [], 'offline' => [], 'model' => $m['model'] ?? null, 'aggressiveness' => $aggr, 'min_confidence' => $minConf];
        $levels = isset($opt['aggressiveness']) ? [$aggr] : [0.0, 0.25, 0.5, 0.75, 1.0];
        foreach ($levels as $a) $out['offline'][(string)$a] = ['candidates' => 0, 'blocks' => 0];
        foreach ($calls as $c) {
            $req = json_dec($c['request']) ?: [];
            $res = json_dec($c['result']) ?: [];
            $map = json_dec($c['pseudonyms']) ?: [];
            $items = $c['purpose'] === 'scan' ? (array)($req['user']['subjects'] ?? []) : (array)($req['user']['findings'] ?? []);
            if (!$items) continue;
            $orig = self::decisions($c['purpose'], $res, $minConf);
            // the offline part: candidates and blocks per aggressiveness from the stored evidence and answers
            foreach ($levels as $a) {
                $need = Blocks::evidenceNeeded($a);
                $mc = Blocks::minConfidence($a);
                $dec = self::decisions($c['purpose'], $res, $mc);
                foreach ($items as $it) {
                    $id = self::idOf($c['purpose'], $it);
                    if ($c['purpose'] === 'scan') {
                        $ev = Blocks::evidence(['probes' => (int)($it['unknown_host_names'] ?? 0), 'exploits' => array_sum((array)($it['exploit_tags'] ?? [])),
                            'denied' => (int)($it['denied'] ?? 0), 'not_found' => (int)($it['not_found'] ?? 0)], $need);
                        if ($ev < 1) continue;
                    }
                    $out['offline'][(string)$a]['candidates']++;
                    if (!empty($dec[$id]['block'])) $out['offline'][(string)$a]['blocks']++;
                }
            }
            $new = $orig;
            if (!$offline) {
                try {
                    [$ans, $callId] = AI::callModel($m, 'replay', 'replay', (string)($req['system'] ?? ''), (array)$req['user'], null,
                        $c['purpose'] === 'scan' ? 'verdicts' : 'assessments', 'replay of call #' . $c['id']);
                    $out['replayed']++;
                    $out['cost'] += (float)(DB::val('SELECT coalesce(cost, 0) FROM ai_calls WHERE id = ?', [$callId]) ?? 0);
                    $new = self::decisions($c['purpose'], $ans, $minConf);
                } catch (Throwable) {
                    $out['errors']++;   // the AI log has it
                    continue;
                }
            }
            foreach ($items as $it) {
                $id = self::idOf($c['purpose'], $it);
                $pseudo = $c['purpose'] === 'scan' ? (string)($it['subject'] ?? '') : (string)($it['actor'] ?? '');
                $real = $map[$pseudo] ?? null;
                if ($c['purpose'] === 'behaviour' && ($it['kind'] ?? 'ip') !== 'ip') $real = null;   // only addresses have labels
                $out['subjects']++;
                $label = $real !== null && preg_match('#^[0-9a-fA-F.:]+/\d+$#', $real) ? self::label($real, $c['at']) : null;
                $o = !empty($orig[$id]['block']); $n = !empty($new[$id]['block']);
                if ($label !== null) {
                    $out['labelled']++;
                    $k = $label === 'attacker' ? ($n ? 'tp' : 'fn') : ($n ? 'fp' : 'tn');
                    $out['confusion'][$k]++;
                }
                if ($o !== $n || ($label === 'attacker' && !$n) || ($label === 'benign' && $n)) {
                    $out['differences'][] = ['call' => (int)$c['id'], 'at' => $c['at'], 'purpose' => $c['purpose'], 'subject' => $real ?? $pseudo, 'label' => $label,
                        'original' => ($orig[$id]['verdict'] ?? '-') . ($o ? ' → block' : ''), 'replay' => ($new[$id]['verdict'] ?? '-') . ($n ? ' → block' : ''),
                        'reason' => mb_substr((string)($new[$id]['reason'] ?? ''), 0, 200)];
                }
            }
        }
        $cf = $out['confusion'];
        $out['precision'] = $cf['tp'] + $cf['fp'] ? round($cf['tp'] / ($cf['tp'] + $cf['fp']), 3) : null;
        $out['recall'] = $cf['tp'] + $cf['fn'] ? round($cf['tp'] / ($cf['tp'] + $cf['fn']), 3) : null;
        $out['cost'] = round($out['cost'], 6);
        return $out;
    }

    /** The label of a key at the time of a call, from what the box learnt since: attacker, benign, or null. */
    public static function label(string $cidr, string $at): ?string
    {
        if (DB::val("SELECT 1 FROM block_history WHERE ip = ?::cidr AND removed_by IS NOT NULL AND removed_by NOT LIKE 'system%'
                AND created_at BETWEEN ?::timestamptz - interval '1 hour' AND ?::timestamptz + interval '30 days' LIMIT 1", [$cidr, $at, $at])) return 'benign';
        if (DB::val('SELECT 1 FROM trusted_ips WHERE ip >>= ?::cidr LIMIT 1', [$cidr]) || DB::val('SELECT 1 FROM cleared_ips WHERE ip >>= ?::cidr LIMIT 1', [$cidr])) return 'benign';
        if (DB::val("SELECT 1 FROM block_history WHERE ip = ?::cidr AND source IN ('trap', 'persist')
                AND created_at BETWEEN ?::timestamptz - interval '7 days' AND ?::timestamptz + interval '7 days' LIMIT 1", [$cidr, $at, $at])) return 'attacker';
        return null;
    }

    /** What an answer decides per item at a confidence floor: id → {verdict, block, reason}. */
    public static function decisions(string $purpose, array $ans, float $minConf): array
    {
        $o = [];
        if ($purpose === 'scan') {
            foreach ((array)($ans['verdicts'] ?? []) as $v) {
                if (!is_array($v) || !isset($v['subject'])) continue;
                $verdict = in_array($v['verdict'] ?? '', ['block', 'watch', 'benign'], true) ? $v['verdict'] : 'watch';
                $o[(string)$v['subject']] = ['verdict' => $verdict, 'block' => $verdict === 'block' && (float)($v['confidence'] ?? 0) >= $minConf, 'reason' => (string)($v['reason'] ?? '')];
            }
        } else {
            foreach ((array)($ans['assessments'] ?? []) as $a) {
                if (!is_array($a) || !isset($a['finding'])) continue;
                $class = in_array($a['class'] ?? '', ['attack', 'risky', 'normal'], true) ? $a['class'] : 'risky';
                $o[(string)$a['finding']] = ['verdict' => $class, 'block' => $class === 'attack' && (float)($a['confidence'] ?? 0) >= $minConf, 'reason' => (string)($a['reason'] ?? '')];
            }
        }
        return $o;
    }

    private static function idOf(string $purpose, array $it): string
    {
        return (string)($purpose === 'scan' ? ($it['subject'] ?? '') : ($it['finding'] ?? ''));
    }

    /** The report as text, for the command line. */
    public static function report(array $r): string
    {
        $cf = $r['confusion'];
        $pct = fn(?float $x) => $x === null ? '-' : (int)round(100 * $x) . ' %';
        $t = "Replay of {$r['calls']} calls" . ($r['model'] ? " ({$r['replayed']} re-sent)" : '') . ", {$r['subjects']} subjects, {$r['labelled']} with a label" . ($r['model'] ? " · model {$r['model']}" : ' · offline') . "\n";
        $t .= "Aggressiveness {$r['aggressiveness']} (blocks from confidence {$r['min_confidence']})\n\n";
        if ($r['model']) {
            $t .= "                 label attacker   label benign\n";
            $t .= sprintf("decided block    %-15d %d\n", $cf['tp'], $cf['fp']);
            $t .= sprintf("decided no block %-15d %d\n", $cf['fn'], $cf['tn']);
            $t .= 'Precision ' . $pct($r['precision']) . ', recall ' . $pct($r['recall']) . ', cost ' . $r['cost'] . ($r['errors'] ? ", {$r['errors']} calls failed (see the AI log)" : '') . "\n\n";
        }
        $t .= "What an aggressiveness would have produced from the stored evidence and answers:\n";
        foreach ($r['offline'] as $a => $x) $t .= sprintf("  aggressiveness %-5s %4d candidates, %4d blocks\n", $a, $x['candidates'], $x['blocks']);
        if ($r['differences']) {
            $t .= "\nCases that differ (replay against the original, or against the label):\n";
            foreach (array_slice($r['differences'], 0, 100) as $d) {
                $t .= sprintf("  #%-6d %s %-10s %-26s %-9s original: %-18s replay: %-18s %s\n", $d['call'], substr($d['at'], 0, 16), $d['purpose'], $d['subject'],
                    $d['label'] ?? '-', $d['original'], $d['replay'], $d['reason']);
            }
            if (count($r['differences']) > 100) $t .= '  … and ' . (count($r['differences']) - 100) . " more\n";
        }
        return $t;
    }
}
