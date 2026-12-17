<?php
// Security (plan §15, §14.5): scan, blocks, AI verdicts, behaviour, honeypots, blocklists, trust.
declare(strict_types=1);

$u = Auth::require('viewer');
$tab = (string)get('tab', 'overview');
$tabs = ['overview' => 'Overview', 'addresses' => 'Addresses', 'behaviour' => 'Behaviour', 'traps' => 'Honeypots', 'blocklists' => 'Blocklists', 'trusted' => 'Trusted', 'ailog' => 'AI log', 'verdicts' => 'AI verdicts'];
if (!isset($tabs[$tab])) $tab = 'overview';
$errors = [];
if (is_post()) {
    $a = (string)post('action');
    try {
        $back = '/security?tab=' . rawurlencode($tab);
        if (in_array($a, ['blocklist_save', 'blocklist_delete', 'scan_mode', 'breaker_reset'], true)) Auth::require('admin'); else Auth::require('operator');
        switch ($a) {
            case 'run_now':
                SecScan::setState('run_now', ['at' => gmdate('c'), 'by' => Audit::actor()]);
                flash('The scan runs a full round within a minute.');
                break;
            case 'scan_mode':
                $ai = AI::settings();
                $ai['mode'] = Validate::enum(post('mode'), ['enforce', 'dry-run', 'collect']) ?? throw new InvalidArgumentException('Invalid scan mode.');
                // a box that started with the verifier requirement may not choose enforce without one (docs/security-hardening.md §7.1)
                if ($ai['mode'] === 'enforce' && !empty($ai['verifier_required']) && !AI::configured('verify')) {
                    throw new InvalidArgumentException('Enforce needs a verification model on this box: set one under Settings → Models first.');
                }
                Settings::setScanMode($ai['mode']);
                // back to enforce: the feedback rule counts AI blocks from now on, and its note goes
                if ($ai['mode'] === 'enforce') Settings::set('scan', array_replace(Settings::get('scan', []), ['feedback_since' => SecScan::preciseNow(), 'feedback_tripped' => null]));
                Audit::log('scan.mode', null, ['mode' => $ai['mode']]);
                flash("Scan mode: {$ai['mode']}.");
                break;
            case 'breaker_reset':
                Blocks::resetBreakers();
                Audit::log('scan.breaker_reset');
                flash('Circuit breakers reset; every source blocks again.');
                break;
            case 'unblock':
                $c = IP::normCidr((string)post('ip')) ?? throw new InvalidArgumentException('Not an address.');
                Blocks::remove($c, trim((string)post('reason')), post('trust') === '1');
                flash("$c unblocked" . (post('trust') === '1' ? ' and trusted.' : '.'));
                break;
            case 'unlock_key':
                $ipk = trim((string)post('ip'));
                if (!IP::valid($ipk)) throw new InvalidArgumentException('Not an address.');
                if (!State::unlock(IP::clientKey($ipk))) throw new InvalidArgumentException('nginx did not answer; the lock ends by itself.');
                Audit::log('lock.remove', 'ip:' . IP::clientKey($ipk));
                flash(IP::clientKey($ipk) . ' unlocked.');
                break;
            case 'unblock_all':
                $n = DB::val("SELECT count(*) FROM blocks WHERE source <> 'manual'");
                foreach (DB::all("SELECT ip::text AS ip FROM blocks WHERE source <> 'manual'") as $b) Blocks::remove($b['ip'], 'remove all', false);
                flash("$n automatic blocks removed.");
                break;
            case 'finding':
                flash(Behaviour::act((int)post('id'), (string)post('do'), trim((string)post('note'))));
                break;
            case 'trap_state':
                Traps::setState((int)post('id'), (string)post('state'));
                flash('Trap updated.');
                break;
            case 'trap_pin':
                flash(Traps::pin((int)post('id')) ? 'Pinned: always active, counts towards the ' . Traps::MAX_ACTIVE . '.' : 'Unpinned: the ranking decides whether it stays active.');
                break;
            case 'trap_delete':
                DB::q('DELETE FROM traps WHERE id = ?', [(int)post('id')]);
                State::publish('traps');
                Audit::log('trap.delete', 'trap:' . (int)post('id'));
                flash('Trap deleted.');
                break;
            case 'trap_add':
                $host = trim((string)post('host')) ?: '*';
                if ($host !== '*' && !Validate::host($host)) throw new InvalidArgumentException('Host: a host name or *.');
                $id = Traps::add($host === '*' ? '*' : Validate::host($host), post('kind') === 'prefix' ? 'prefix' : 'exact', (string)post('path'), 'shadow', Audit::actor(), trim((string)post('note')));
                if (!$id) throw new InvalidArgumentException('Not an allowed trap path (it must start with /, a prefix needs at least ' . Traps::MIN_PREFIX . ' characters, and / or /.pspm/ are never traps).');
                State::publish('traps');
                Audit::log('trap.add', "trap:$id");
                flash('Trap added in shadow mode: it is matched and logged, but blocks only once you activate it.');
                break;
            case 'trust_add':
                $c = IP::normCidr((string)post('ip')) ?? throw new InvalidArgumentException('Not an address or network.');
                DB::q("INSERT INTO trusted_ips (ip, kind, source, note) VALUES (?::cidr, 'trusted', 'admin', ?) ON CONFLICT (ip) DO UPDATE SET kind = 'trusted', source = 'admin', note = excluded.note, expires_at = NULL",
                    [$c, mb_substr(trim((string)post('note')), 0, 200)]);
                Audit::log('trust.add', "ip:$c");
                State::publish('trusted');
                flash("$c is trusted: never blocked automatically, every port open in the firewall.");
                break;
            case 'trust_remove':
                DB::q('DELETE FROM trusted_ips WHERE ip = ?::cidr', [(string)post('ip')]);
                Audit::log('trust.remove', 'ip:' . post('ip'));
                State::publish('trusted');
                flash('Removed.');
                break;
            case 'blocklist_save':
                [$b, $errors] = Blocklists::validate(['name' => post('name'), 'url' => post('url'), 'format' => post('format'), 'field' => post('field'),
                    'refresh_hours' => post('refresh_hours'), 'mode' => post('mode'), 'enabled' => isset($_POST['enabled'])]);
                if ($errors) throw new InvalidArgumentException(implode(' ', $errors));
                $auth = trim((string)post('auth_header'));
                if ($auth !== '' && !preg_match('/^[A-Za-z0-9-]+: [\x20-\x7e]+$/', $auth)) throw new InvalidArgumentException('Header: "Name: value".');
                $bid = Validate::uuid(post('id'));
                // the stored header to another URL needs password and code (docs/security-hardening.md §8)
                $curList = $bid ? array_values(array_filter(Blocklists::all(), fn($x) => $x['id'] === $bid))[0] ?? null : null;
                if ($curList && $auth === '' && !isset($_POST['clear_auth']) && $curList['auth_header_enc'] && $curList['url'] !== $b['url'] && !Auth::reauthFresh()) {
                    flash('Sending the stored auth header to another URL needs your password and code first. Nothing was saved.', 'warning');
                    redirect('/reauth?next=' . rawurlencode('/security?tab=blocklists'));
                }
                Blocklists::save($bid, $b, $auth === '' ? (isset($_POST['clear_auth']) ? '' : null) : $auth);
                flash('Blocklist saved. It is fetched within 15 minutes (or now with "Fetch now").');
                break;
            case 'blocklist_fetch':
                $r = Blocklists::run((string)post('id'));
                flash('Fetched: ' . implode('; ', array_map(fn($k, $v) => "$k: " . ($v['message'] ?? ''), array_keys($r), $r)));
                break;
            case 'blocklist_accept':
                Blocklists::acceptHeld((string)post('id'));
                flash('The new list replaces the old one.');
                break;
            case 'blocklist_delete':
                Blocklists::delete((string)post('id'));
                flash('Blocklist deleted.');
                break;
        }
        redirect($back);
    } catch (InvalidArgumentException $e) {
        $errors = [$e->getMessage()];
    }
}
$ai = AI::settings();
$scan = Settings::get('scan', []);
page_start('Security', '/security');
echo '<h1 class="h4 mb-3">Security</h1>' . errors_box($errors) . '<ul class="nav nav-tabs mb-3">';
foreach ($tabs as $k => $l) echo '<li class="nav-item"><a class="nav-link' . ($k === $tab ? ' active' : '') . '" href="/security?tab=' . h($k) . '">' . h($l) . '</a></li>';
echo '</ul>';
$canOp = Auth::can('operator');
$canAdmin = Auth::can('admin');

if ($tab === 'overview'):
    $last = DB::one("SELECT * FROM scan_runs WHERE kind IN ('ingest', 'scan') ORDER BY id DESC LIMIT 1");
    $lastA = DB::one("SELECT * FROM scan_runs WHERE kind IN ('analyse', 'scan') ORDER BY id DESC LIMIT 1");
    $fw = Status::read('firewall');
    $blocks = DB::all('SELECT * FROM blocks WHERE expires_at > now() ORDER BY created_at DESC LIMIT 300');
    $bySource = [];
    foreach ($blocks as $b) $bySource[$b['source']] = ($bySource[$b['source']] ?? 0) + 1;
    ?>
    <div class="row g-3">
      <div class="col-lg-4"><div class="card"><div class="card-body small">
        <h2 class="h6">Scan</h2>
        <?php if ($problem = SecScan::health()['problem']): ?><div class="text-danger"><?= h($problem) ?></div><?php endif; ?>
        <div>Only enforce mode applies new AI and behaviour decisions. Existing rules, active traps, login bans and unknown-host protection stay on in all modes.</div>
        <div>Mode: <strong><?= h($ai['mode']) ?></strong> · AI: <?= AI::configured() ? h($ai['model']) : 'off (no model or key; set it in Settings)' ?></div>
        <div>Aggressiveness: <a href="/settings#ai"><?= h(Blocks::aggressiveness()) ?></a> (blocks from confidence <?= h(Blocks::minConfidence()) ?>,
          judged after <?= h(Blocks::evidenceNeeded()['probes']) ?> requests by IP or <?= h(Blocks::evidenceNeeded()['exploits']) ?> exploit attempts)</div>
        <?php $fb = Settings::get('scan', [])['feedback_tripped'] ?? null; if ($fb && $ai['mode'] === 'dry-run'): ?>
          <div class="text-warning-emphasis">Switched to dry-run by itself at <?= h(fmt_time($fb['at'])) ?>: admins removed <?= h($fb['removed']) ?> of <?= h($fb['blocks']) ?> AI blocks
            within 7 days. Check them (AI log), then set the mode back to enforce.</div><?php endif; ?>
        <div>Log scan: <?= $last ? ($last['finished_at'] ? h(ago($last['finished_at'])) : 'running') : 'never' ?> (every minute)</div>
        <div>Analysis: <?= $lastA ? ($lastA['finished_at'] === null ? 'running since ' . h(ago($lastA['started_at'])) : h(ago($lastA['started_at'])) . ', took '
            . h(human_secs(max(0, strtotime($lastA['finished_at']) - strtotime($lastA['started_at']))))) : 'never' ?> (every 4 minutes)
          <?php if ($lastA && $lastA['stats']): ?><details class="d-inline"><summary class="d-inline text-muted">details</summary><pre class="small mb-0"><?= h($lastA['stats']) ?></pre></details><?php endif; ?></div>
        <div>AI calls in 24 h: <?= AI::callsToday() ?> / <?= h($ai['daily_cap']) ?></div>
        <?php $ns = State::nginxStatus(); $locks = $ns['loaded']['locks']['count'] ?? null; ?>
        <div>Challenge locks: <?= $locks === null ? '<span class="text-muted">nginx not asked</span>' : h((string)$locks) ?>
          <span class="text-muted">(addresses answered with the browser challenge on every site until they solve it; a watch verdict, or a honeypot hit a browser made while following another page)</span>
          <?php if ($canOp): ?><form method="post" class="d-inline"><?= csrf_field() ?><input type="hidden" name="action" value="unlock_key">
            <input class="form-control form-control-sm d-inline w-auto" name="ip" placeholder="address"> <button class="btn btn-link btn-sm p-0">Unlock</button></form><?php endif; ?></div>
        <?php $paused = array_filter(array_map(fn($g) => Blocks::paused($g), array_combine(array_keys(Blocks::BREAKER_GROUPS), array_keys(Blocks::BREAKER_GROUPS))));
        foreach ($paused as $g => $p): ?>
          <div class="<?= $g === 'decisions' ? 'text-danger' : 'text-warning-emphasis' ?> mt-1">Circuit breaker: <?= h(Blocks::BREAKER_GROUPS[$g]) ?> paused <?= h(ago($p['at'] ?? null)) ?>,
            until <?= empty($p['until']) ? 'an admin resets it' : h(fmt_time($p['until'], 'Y-m-d H:i')) ?> (trip <?= (int)($p['trips'] ?? 1) ?>; the other protections go on).</div>
        <?php endforeach; if ($paused && $canAdmin) echo post_button('/security', 'Reset the breakers', ['action' => 'breaker_reset'], 'btn-outline-danger btn-sm mt-1'); ?>
        <?php if ($canOp): ?><div class="mt-2"><?= post_button('/security', 'Run now', ['action' => 'run_now']) ?></div><?php endif; ?>
        <?php if ($canAdmin): ?>
        <form method="post" class="d-flex gap-1 mt-2"><?= csrf_field() ?><input type="hidden" name="action" value="scan_mode">
          <select class="form-select form-select-sm" name="mode"><?php foreach (['enforce' => 'enforce', 'dry-run' => 'dry-run (report only)', 'collect' => 'collect (no AI calls)'] as $k => $l): ?><option value="<?= $k ?>" <?= $ai['mode'] === $k ? 'selected' : '' ?>><?= h($l) ?></option><?php endforeach; ?></select>
          <button class="btn btn-sm btn-outline-secondary">Set</button></form><?php endif; ?>
      </div></div></div>
      <div class="col-lg-8"><div class="card"><div class="card-body small">
        <?php if ($problem = State::problem($ns)): ?><div class="text-danger"><?= h($problem) ?></div><?php endif; ?>
        <h2 class="h6">Blocks <span class="text-muted"><?= count($blocks) ?> configured, <?= h((string)($ns['loaded']['blocked']['count'] ?? 'unknown')) ?> loaded in nginx<?= $fw ? ', ' . (int)(($fw['sets']['pspm-block4'] ?? 0) + ($fw['sets']['pspm-block6'] ?? 0)) . ' in the firewall' : '' ?></span></h2>
        <div><?php foreach ($bySource as $s => $n) echo badge('grey', "$s: $n") . ' '; ?></div>
        <table class="table table-sm mt-2"><thead><tr><th>Address</th><th>Source</th><th>Reason</th><th>Until (nginx)</th><th>Firewall</th><th></th></tr></thead><tbody>
        <?php foreach (array_slice($blocks, 0, 100) as $b): $fwUntil = $b['firewall'] ? ($b['firewall_until'] ?? $b['expires_at']) : null; ?>
          <tr><td><code><?= h($b['ip']) ?></code></td><td><?= h($b['source']) ?></td><td><?= h($b['reason']) ?></td><td><?= h(fmt_time($b['expires_at'])) ?></td>
            <td class="small"><?= $fwUntil === null ? '<span class="text-muted">nginx only</span>' : (strtotime($fwUntil) > time() ? 'until ' . h(fmt_time($fwUntil)) : 'ended')
                . ((int)$b['nginx_hits'] > 0 ? '<div class="text-muted">nginx saw ' . (int)$b['nginx_hits'] . ' requests' . ((int)$b['nginx_attack_hits'] > 0 ? ', ' . (int)$b['nginx_attack_hits'] . ' exploit' : '') . '</div>' : '') ?></td>
            <td class="text-nowrap"><?php if ($canOp): ?><form method="post" class="d-inline"><?= csrf_field() ?><input type="hidden" name="action" value="unblock"><input type="hidden" name="ip" value="<?= h($b['ip']) ?>">
              <input class="form-control form-control-sm d-inline w-auto" name="reason" placeholder="reason"> <button class="btn btn-link btn-sm p-0">Remove</button>
              <button class="btn btn-link btn-sm p-0" name="trust" value="1">Remove and trust</button></form><?php endif; ?></td></tr>
        <?php endforeach; ?></tbody></table>
        <?= $canOp && $blocks ? post_button('/security', 'Remove all automatic blocks', ['action' => 'unblock_all'], 'btn-outline-danger btn-sm', 'Remove every automatic block?') : '' ?>
      </div></div></div>
    </div>
<?php elseif ($tab === 'behaviour'):
    $findings = DB::all("SELECT * FROM risk_findings ORDER BY (status = 'open') DESC, created_at DESC LIMIT 200"); ?>
    <p class="small text-muted">Behaviour over time per address, certificate, signed-in user and access link (plan §15.7). Findings about authorised actors are never blocked automatically.
      In enforce mode, eligible findings can trigger a block after <?= h($ai['reaction_hours']) ?> hours.
      Disputed or unverified decisions require review and have no automatic deadline.</p>
    <?php $lastS = Behaviour::lastSearch(); $nextS = Behaviour::nextSearch(); ?>
    <p class="small">Search for findings every <?= h(Behaviour::intervalHours()) ?> hours (<a href="/settings#blocking">Settings</a>):
      last <?= $lastS ? h(date('Y-m-d H:i', $lastS)) : 'never' ?>, next <?= $nextS ? h(date('Y-m-d H:i', max($nextS, time()))) : 'with the next scan round' ?>.
      <em>Run now</em> on the overview searches at once. Reaction deadlines and reminders are checked every 4 minutes.</p>
    <table class="table table-sm small align-middle"><thead><tr><th>#</th><th>Actor</th><th>Pattern</th><th>Risk</th><th>Status</th><th>Evidence</th><th></th></tr></thead><tbody>
    <?php foreach ($findings as $f): $ev = json_dec($f['evidence']) ?? []; $assess = json_dec($f['ai'] ?? 'null'); ?>
      <tr class="<?= $f['status'] === 'open' ? '' : 'text-muted' ?>"><td><?= h($f['id']) ?></td>
        <td><?= h(Behaviour::describe($f['actor_type'], $f['actor'])) ?> <?= $f['authorised'] ? badge('red', 'authorised') : '' ?></td>
        <td><?= h(Behaviour::PATTERNS[$f['pattern']] ?? $f['pattern']) ?> <?= badge($f['class'] === 'attack' ? 'red' : 'amber', $f['class']) ?></td>
        <td><?= h($f['risk']) ?></td>
        <td><?= h($f['status']) ?><?php if ($f['status'] === 'open' && $f['deadline']): ?><div class="text-danger">blocks <?= h(ago($f['deadline'])) ?></div><?php endif; ?></td>
        <td><code class="small"><?= h(json_enc($ev)) ?></code><?php if ($assess): ?><div><?= h($assess['reason'] ?? '') ?> <span class="text-muted"><?= h($assess['suggested_action'] ?? '') ?></span></div><?php endif; ?>
          <?php if (!$assess): ?><div class="text-muted">not assessed by AI</div><?php endif; ?></td>
        <td class="text-nowrap"><?php if ($canOp && $f['status'] === 'open'): ?>
          <?php foreach (array_filter(['block' => $f['actor_type'] === 'ip' ? 'Block' : '', 'revoke_cert' => $f['actor_type'] === 'cert' ? 'Revoke certificate' : '',
              'revoke_link' => $f['actor_type'] === 'link' ? 'Revoke link' : '', 'end_clearance' => $f['actor_type'] === 'ip' && $f['authorised'] ? 'End clearance' : '',
              'expected' => 'Mark as expected', 'close' => 'Close']) as $do => $l): ?>
            <?= post_button('/security?tab=behaviour', $l, ['action' => 'finding', 'id' => $f['id'], 'do' => $do], 'btn-outline-secondary btn-sm') ?>
          <?php endforeach; endif; ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$findings): ?><tr><td colspan="7" class="text-muted">No findings.</td></tr><?php endif; ?></tbody></table>
<?php elseif ($tab === 'traps'):
    $traps = DB::all("SELECT * FROM traps ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'shadow' THEN 1 WHEN 'proposed' THEN 2 ELSE 3 END, rank NULLS LAST, score DESC, id LIMIT 600");
    $nActive = (int)DB::val("SELECT count(*) FROM traps WHERE state = 'active'");
    $lastRank = SecScan::state('last_trap_ranking');
    // why a trap is where it is (docs/security-ai-improvements.md §1)
    $why = function (array $t) use ($nActive): string {
        if ($t['state'] === 'active') return $t['pinned'] ? 'pinned: always active' : 'rank ' . $t['rank'] . ' of ' . Traps::MAX_ACTIVE;
        if ($t['state'] === 'shadow' && $t['eligible_at'] !== null) return 'waiting, rank ' . $t['rank'] . ': the ' . Traps::MAX_ACTIVE . ' places are taken by better ones';
        if ($t['state'] === 'shadow') return 'observed; eligible ' . ago(gmdate('c', strtotime((string)$t['shadow_since']) + Traps::TRACKS[$t['track']]['shadow_secs']));
        if ($t['state'] === 'proposed') return 'needs ' . Traps::TRACKS[$t['track']]['votes'] . ' votes and ' . Traps::TRACKS[$t['track']]['attackers'] . ' attackers';
        if ($t['state'] === 'rejected') return 'a backend serves this path';
        return '';
    }; ?>
    <p class="small text-muted">Paths only attackers ask for. The first request to an <em>active</em> trap from an untrusted address blocks it. <em>Shadow</em> traps are matched and logged only.
      A path that a backend serves is rejected and can never be activated.</p>
    <p class="small">Only the <?= Traps::MAX_ACTIVE ?> best are active (<?= $nActive ?> now). Score: distinct attackers in 30 days, ×1.5 on the fast track, ×1.2 for all hosts (*),
      × recency (1 within 7 days, 0.5 within 30, 0.2 older). Pinned traps are always active. A waiting trap replaces an active one when its score is 20 % higher;
      ranked once a day and after each mining run<?= $lastRank ? ' (last: ' . h(fmt_time($lastRank['at'])) . ')' : '' ?>.</p>
    <table class="table table-sm small align-middle"><thead><tr><th>Host</th><th>Path</th><th>State</th><th>Score</th><th>Track</th><th>Votes</th><th>Attackers</th><th>Hits</th><th>Note</th><th></th></tr></thead><tbody>
    <?php foreach ($traps as $t): ?>
      <tr><td><?= h($t['host']) ?></td><td><code><?= h($t['path']) ?></code><?= $t['kind'] === 'prefix' ? '…' : '' ?></td>
        <td><?= badge(['active' => 'red', 'shadow' => 'amber', 'proposed' => 'info', 'rejected' => 'grey'][$t['state']] ?? 'grey', $t['state']) ?> <?= $t['pinned'] ? badge('info', 'pinned') : '' ?>
          <div class="text-muted"><?= h($why($t)) ?></div></td>
        <td><?= h(round((float)$t['score'], 1)) ?></td>
        <td><?= h($t['track']) ?></td><td><?= h($t['votes']) ?></td><td><?= h($t['attackers']) ?></td><td><?= h($t['hits']) ?></td><td><?= h($t['note']) ?></td>
        <td class="text-nowrap"><?php if ($canOp): foreach (['active' => 'Activate', 'shadow' => 'Shadow', 'disabled' => 'Disable'] as $s => $l) if ($t['state'] !== $s && $t['state'] !== 'rejected') echo post_button('/security?tab=traps', $l, ['action' => 'trap_state', 'id' => $t['id'], 'state' => $s]) . ' ';
            echo post_button('/security?tab=traps', $t['pinned'] ? 'Unpin' : 'Pin', ['action' => 'trap_pin', 'id' => $t['id']]) . ' ' . post_button('/security?tab=traps', 'Delete', ['action' => 'trap_delete', 'id' => $t['id']], 'btn-outline-danger btn-sm'); endif; ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$traps): ?><tr><td colspan="10" class="text-muted">No traps yet. With an AI model set, the scan proposes them from refused requests; you can also add them here.</td></tr><?php endif; ?></tbody></table>
    <?php if ($canOp): ?>
    <form method="post" class="row g-2 col-xl-9"><?= csrf_field() ?><input type="hidden" name="action" value="trap_add">
      <div class="col-md-3"><input class="form-control form-control-sm" name="host" placeholder="host name or *" value="*"></div>
      <div class="col-md-2"><select class="form-select form-select-sm" name="kind"><option value="exact">exact</option><option value="prefix">prefix</option></select></div>
      <div class="col-md-3"><input class="form-control form-control-sm" name="path" placeholder="/.env"></div>
      <div class="col-md-2"><input class="form-control form-control-sm" name="note" placeholder="note"></div>
      <div class="col-md-2"><button class="btn btn-sm btn-primary w-100">Add (shadow)</button></div></form>
    <?php endif; ?>
<?php elseif ($tab === 'blocklists'):
    $lists = Blocklists::all();
    $fw = Status::read('firewall');
    $edit = Validate::uuid(get('id')) ? DB::one('SELECT * FROM blocklists WHERE id = ?', [get('id')]) : null; ?>
    <p class="small text-muted">Lists of addresses that the firewall drops on every port (or only counts, in observe mode). Private, reserved and allowed addresses are never affected.
      If a download fails, the last good list stays for up to 7 days.</p>
    <table class="table table-sm small align-middle"><thead><tr><th>Name</th><th>Mode</th><th>Status</th><th>Entries</th><th>Overlap with allowed</th><th>Last fetch</th><th></th></tr></thead><tbody>
    <?php foreach ($lists as $b): $st = json_dec($b['last_status']) ?? []; ?>
      <tr><td><?= h($b['name']) ?><div class="text-muted text-truncate"><?= h($b['url']) ?></div></td>
        <td><?= h($b['mode']) ?><?= $b['enabled'] ? '' : ' ' . badge('grey', 'disabled') ?></td>
        <td><?= badge($st['level'] ?? 'grey', $st['level'] ?? 'not fetched') ?> <?= h($st['message'] ?? '') ?></td>
        <td><?= h($st['entries'] ?? '—') ?></td><td><?= h(Blocklists::overlap($b['id'])) ?></td><td><?= h(ago($b['last_fetch_at'])) ?></td>
        <td class="text-nowrap"><?php if ($canOp): ?><?= post_button('/security?tab=blocklists', 'Fetch now', ['action' => 'blocklist_fetch', 'id' => $b['id']]) ?>
          <?= $b['held'] ? post_button('/security?tab=blocklists', 'Accept anyway', ['action' => 'blocklist_accept', 'id' => $b['id']], 'btn-outline-danger btn-sm', 'Replace the current list with the suspicious new one?') : '' ?><?php endif; ?>
          <?php if ($canAdmin): ?><a class="btn btn-sm btn-outline-secondary" href="/security?tab=blocklists&amp;id=<?= h($b['id']) ?>">Edit</a>
          <?= post_button('/security?tab=blocklists', 'Delete', ['action' => 'blocklist_delete', 'id' => $b['id']], 'btn-outline-danger btn-sm', "Delete {$b['name']}?") ?><?php endif; ?></td></tr>
    <?php endforeach; ?>
    <?php if (!$lists): ?><tr><td colspan="7" class="text-muted">No blocklists.</td></tr><?php endif; ?></tbody></table>
    <?php if ($fw): ?><p class="small">Firewall: <?= (int)(($fw['sets']['pspm-feed4'] ?? 0) + ($fw['sets']['pspm-feed6'] ?? 0)) ?> entries dropping, <?= (int)(($fw['sets']['pspm-watch4'] ?? 0) + ($fw['sets']['pspm-watch6'] ?? 0)) ?> observed.</p><?php endif; ?>
    <?php if ($canAdmin): $e = $edit ?? ['id' => '', 'name' => '', 'url' => '', 'format' => 'plain', 'field' => 'cidr', 'refresh_hours' => 24, 'mode' => 'observe', 'enabled' => true]; ?>
    <h2 class="h6"><?= $edit ? 'Edit ' . h($edit['name']) : 'Add a blocklist' ?></h2>
    <form method="post" class="card card-body col-xl-8"><?= csrf_field() ?><input type="hidden" name="action" value="blocklist_save"><input type="hidden" name="id" value="<?= h($e['id']) ?>">
      <div class="row g-2">
        <div class="col-md-4"><?= f_text('name', 'Name', $e['name']) ?></div>
        <div class="col-md-8"><?= f_text('url', 'URL (https)', $e['url']) ?></div>
        <div class="col-md-3"><?= f_select('format', 'Format', $e['format'], ['plain' => 'plain (one address/network per line)', 'jsonl' => 'JSON lines']) ?></div>
        <div class="col-md-3"><?= f_text('field', 'JSON field', $e['field']) ?></div>
        <div class="col-md-3"><?= f_text('refresh_hours', 'Refresh (hours)', $e['refresh_hours'], [], '', 'number') ?></div>
        <div class="col-md-3"><?= f_select('mode', 'Mode', $e['mode'], ['observe' => 'observe (count only)', 'block' => 'block']) ?></div>
        <div class="col-md-8"><?= f_text('auth_header', 'Auth header (optional, stored encrypted)', '', [], 'e.g. "Authorization: Bearer …"; empty keeps the current one') ?></div>
        <div class="col-md-4 pt-4"><?= f_check('enabled', 'Enabled', (bool)$e['enabled']) ?><?= $edit ? f_check('clear_auth', 'Remove the auth header', false) : '' ?></div>
      </div>
      <div><button class="btn btn-primary btn-sm">Save</button></div></form>
    <?php endif; ?>
<?php elseif ($tab === 'trusted'):
    $rows = DB::all("SELECT * FROM trusted_ips ORDER BY kind DESC, last_seen DESC LIMIT 500");
    $siteNames = array_column(DB::all('SELECT id, name FROM sites'), 'name', 'id');
    $scopeWords = function (string $pg) use ($siteNames): string {
        $s = array_values(array_filter(explode(',', trim($pg, '{}'))));
        if (!$s || in_array('*', $s, true)) return 'every site';
        return implode(', ', array_map(fn($x) => $siteNames[$x] ?? ($x === 'admin' ? 'the admin UI' : $x), $s));
    }; ?>
    <p class="small text-muted"><strong>Trusted</strong> (by an admin): never blocked automatically, every port open in the firewall.
      <strong>Authorised</strong> (certificate, access link, sign-in): web ports only, and only on the sites the authorisation happened on; elsewhere the address is
      judged like any other, but blocked in nginx only, never at the firewall. Expires after <?= (int)(Settings::get('trust', [])['authorised_days'] ?? 7) ?> days without a new authorisation.</p>
    <table class="table table-sm small"><thead><tr><th>Address</th><th>Kind</th><th>On</th><th>Source</th><th>Last seen</th><th>Note</th><th></th></tr></thead><tbody>
    <?php foreach ($rows as $r): ?><tr><td><code><?= h($r['ip']) ?></code></td><td><?= h($r['kind']) ?></td><td><?= h($r['kind'] === 'trusted' ? 'every site, every port' : $scopeWords((string)$r['scopes'])) ?></td>
      <td><?= h(preg_replace('/^(cert:[0-9a-f]{8})[0-9a-f]+$/', '$1…', $r['source'])) ?></td>
      <td><?= h(ago($r['last_seen'])) ?></td><td><?= h($r['note']) ?></td><td><?= $canOp ? post_button('/security?tab=trusted', 'Remove', ['action' => 'trust_remove', 'ip' => $r['ip']], 'btn-link btn-sm p-0') : '' ?></td></tr><?php endforeach; ?>
    </tbody></table>
    <?php if ($canOp): ?><form method="post" class="row g-2 col-xl-6"><?= csrf_field() ?><input type="hidden" name="action" value="trust_add">
      <div class="col-5"><input class="form-control form-control-sm" name="ip" placeholder="address or network"></div>
      <div class="col-4"><input class="form-control form-control-sm" name="note" placeholder="e.g. monitoring"></div>
      <div class="col-3"><button class="btn btn-sm btn-primary w-100">Trust</button></div></form><?php endif; ?>
<?php elseif ($tab === 'ailog'):
    // every API call of every model: what was sent, what came back, what PSPM did with it
    $n = in_array((int)get('n'), [10, 50, 200], true) ? (int)get('n') : 10;
    $calls = DB::all("SELECT * FROM ai_calls ORDER BY id DESC LIMIT $n");
    $fig = [];
    foreach (DB::all("SELECT role, count(*) AS calls, count(*) FILTER (WHERE error IS NOT NULL) AS errors, coalesce(sum(tokens_in), 0) AS tin,
                             coalesce(sum(tokens_out), 0) AS tout, sum(cost) AS cost, round(avg(duration_ms)) AS ms
                      FROM ai_calls WHERE at > now() - interval '24 hours' GROUP BY role") as $f) $fig[$f['role']] = $f;
    $removed = (int)DB::val("SELECT count(*) FROM block_history WHERE source = 'ai' AND removed_by IS NOT NULL AND removed_by NOT LIKE 'system%' AND created_at > now() - interval '7 days'");
    $aiBlocks = (int)DB::val("SELECT count(*) FROM block_history WHERE source = 'ai' AND created_at > now() - interval '7 days'");
    $byCall = [];
    if ($calls) {
        $ids = implode(',', array_map('intval', array_column($calls, 'id')));
        foreach (DB::all("SELECT * FROM ai_verdicts WHERE call_id IN ($ids) OR verify_call_id IN ($ids) ORDER BY id") as $v) {
            if ($v['call_id'] !== null) $byCall[$v['call_id']][] = $v;
            if ($v['verify_call_id'] !== null) $byCall[$v['verify_call_id']][] = $v;   // the verifier's call shows the same lines
        }
    }
    $pretty = fn($x) => h(json_encode($x, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)); ?>
    <p class="small">Every call to an AI model, with the data as it was sent (pseudonymised), the answer, and what PSPM did with it.
      Full requests and answers are kept for 30 days. Pseudonyms are resolved here only: the mapping never leaves the box.</p>
    <?php $injections = (int)DB::val("SELECT count(*) FROM ai_check_cache WHERE label = 'injection' AND at > now() - interval '24 hours'");
          $unchecked = (int)DB::val("SELECT count(*) FROM ai_calls WHERE role <> 'check' AND at > now() - interval '24 hours' AND request::text LIKE ?", ['%' . AI::CHECK_UNAVAILABLE . '%']); ?>
    <table class="table table-sm small mb-3"><thead><tr><th>Model (24 h)</th><th>Calls / cap</th><th>Errors</th><th>Tokens in / out</th><th>Cost</th><th>Average duration</th></tr></thead><tbody>
    <?php foreach (AI::ROLES as $role => $label): $f = $fig[$role] ?? null; $mm = AI::model($role); ?>
      <tr><td><?= h($label) ?> <span class="text-muted"><?= h($mm['model'] ?: 'not set') ?></span>
        <?= $role === 'check' ? '<div>injection attempts found: ' . ($injections ? badge('amber', (string)$injections) : '0') . '</div>'
            . '<div>prompts sent without the check: ' . ($unchecked ? badge('amber', (string)$unchecked) . ' (they carried only paths and product names)' : '0') . '</div>' : '' ?>
        <?php if ($pz = AI::paused($role)): ?><div><?= badge('amber', 'paused') ?> until <?= h(fmt_time($pz['until'], 'H:i')) ?> after HTTP <?= h($pz['status']) ?> (<?= h($pz['minutes']) ?> min)</div><?php endif; ?></td>
        <td><?= h($f['calls'] ?? 0) ?> / <?= h($mm['daily_cap']) ?></td><td><?= ($f['errors'] ?? 0) ? badge('red', (string)$f['errors']) : '0' ?></td>
        <td><?= h(number_format((int)($f['tin'] ?? 0))) ?> / <?= h(number_format((int)($f['tout'] ?? 0))) ?></td>
        <td><?= isset($f['cost']) && $f['cost'] !== null ? '$' . h(number_format((float)$f['cost'], 4)) : '—' ?></td><td><?= isset($f['ms']) ? h($f['ms']) . ' ms' : '—' ?></td></tr>
    <?php endforeach; ?>
    </tbody></table>
    <?php $agree = DB::one("SELECT count(*) FILTER (WHERE verify_verdict IS NOT NULL) AS asked,
                                   count(*) FILTER (WHERE verify_verdict IN ('block', 'attack')) AS agreed
                            FROM ai_verdicts WHERE kind IN ('verdict', 'behaviour') AND created_at > now() - interval '7 days'"); ?>
    <?php $prec = Blocks::precision(30); $pctOf = fn(?float $x) => $x === null ? '—' : (int)round(100 * $x) . ' %'; ?>
    <?php if ($prec['sources'] || $prec['models']): ?>
    <table class="table table-sm small mb-3"><thead><tr><th>Blocks in 30 days, by source and by model</th><th>Blocks</th><th>Removed by an admin</th><th>Share</th></tr></thead><tbody>
    <?php foreach ($prec['sources'] as $s => $x): ?><tr><td>source <?= h($s) ?></td><td><?= h($x['blocks']) ?></td><td><?= h($x['removed']) ?></td><td><?= h($pctOf($x['share'])) ?></td></tr><?php endforeach; ?>
    <?php foreach ($prec['models'] as $m => $x): ?><tr><td>model <?= h($m) ?></td><td><?= h($x['blocks']) ?></td><td><?= h($x['removed']) ?></td><td><?= h($pctOf($x['share'])) ?></td></tr><?php endforeach; ?>
    </tbody></table>
    <?php endif; ?>
    <p class="small">AI blocks in 7 days: <?= h($aiBlocks) ?>, removed by an admin since: <?= $removed ? badge($removed * 5 > max(1, $aiBlocks) ? 'amber' : 'grey', (string)$removed) : '0' ?>.
      A removed block counts as a wrong one (docs/security-hardening.md §9); <code>bin/ai-replay.php</code> replays stored requests against any model and scores them.
      <?php if ((int)$agree['asked']): ?>The verification model agreed on <?= h($agree['agreed']) ?> of <?= h($agree['asked']) ?> blocks in 7 days.<?php endif; ?></p>
    <div class="small mb-2">Show the last <?php foreach ([10, 50, 200] as $k): ?><a class="<?= $k === $n ? 'fw-bold' : '' ?>" href="/security?tab=ailog&amp;n=<?= $k ?>"><?= $k ?></a> <?php endforeach; ?>calls</div>
    <table class="table table-sm small align-middle"><thead><tr><th>When</th><th>Purpose</th><th>Model</th><th>Result</th><th>Duration</th><th>Tokens</th><th>Cost</th></tr></thead><tbody>
    <?php foreach ($calls as $c):
        $res = json_dec($c['result'] ?? 'null'); $ps = json_dec($c['pseudonyms']) ?: []; $vs = $byCall[$c['id']] ?? []; ?>
      <tr>
        <td class="text-nowrap"><?= h(fmt_time($c['at'], 'Y-m-d H:i:s')) ?></td>
        <?php $req = json_dec($c['request']) ?: []; $bl = is_array($req) ? ($req['batch'] ?? null) : null; if (is_array($req)) unset($req['batch']); ?>
        <td><?= h(AI::PURPOSES[$c['purpose']] ?? $c['purpose']) ?><?= $bl ? ' <span class="text-muted">batch ' . h($bl) . '</span>' : '' ?><div class="text-muted"><?= h(AI::ROLES[$c['role']] ?? $c['role']) ?></div></td>
        <td><?= h($c['model']) ?><?= $c['model_answer'] && $c['model_answer'] !== $c['model'] ? '<div class="text-muted">answered: ' . h($c['model_answer']) . '</div>' : '' ?></td>
        <td>
          <?php if ($c['error']): ?><?= badge('red', 'error') ?> <span class="text-break"><?= h(mb_substr($c['error'], 0, 240)) ?></span>
          <?php elseif ($vs): ?><ul class="list-unstyled mb-0"><?php foreach ($vs as $v): ?>
            <li><code><?= h($v['subject']) ?></code>: <?= $v['verdict'] !== null ? h($v['verdict']) . ($v['confidence'] !== null ? ' ' . h(round((float)$v['confidence'], 2)) : '') : '<span class="text-muted">no verdict</span>' ?>
              <?= $v['verify_verdict'] !== null ? '· verifier: ' . h($v['verify_verdict']) . ($v['verify_confidence'] !== null ? ' ' . h(round((float)$v['verify_confidence'], 2)) : '') . ' ' : '' ?>
              <?= $v['outcome'] ? '→ <strong>' . h($v['outcome']) . '</strong>' : '' ?><?= !empty(json_dec($v['evidence'])['injection_attempted']) ? ' ' . badge('amber', 'injection removed') : '' ?>
              <?= $v['reason'] ? ' <span class="text-muted">' . h(mb_substr($v['reason'], 0, 120)) . '</span>' : '' ?></li>
          <?php endforeach; ?></ul>
          <?php elseif ($c['purpose'] === 'check' && is_array($res) && isset($res[0]['label'])): $bad = array_filter($res, fn($x) => ($x['label'] ?? '') === 'injection'); ?>
            <?= count($res) - count($bad) ?> safe<?= $bad ? ', ' . badge('amber', count($bad) . ' injection') : '' ?>
            <?php if ($bad): ?><ul class="list-unstyled mb-0"><?php foreach ($bad as $x): ?><li><code><?= h($x['text'] ?? '') ?></code> <?= h(round((float)($x['score'] ?? 1), 2)) ?><?= !empty($x['invalid']) ? ' (answer not of the fixed type)' : '' ?></li><?php endforeach; ?></ul><?php endif; ?>
          <?php elseif ($c['purpose'] === 'test'): ?><?= ($res['ok'] ?? null) === true ? badge('green', 'ok') : badge('amber', 'unexpected answer') ?>
          <?php else: ?><?= badge('green', 'answered') ?><?php endif; ?>
          <?= !empty($res['_dropped']) ? '<div>' . badge('amber', $res['_dropped'] . ' dropped') . ' not of the expected type</div>' : '' ?>
          <details class="mt-1"><summary class="text-muted">show request and answer</summary>
            <div class="mt-1"><strong>Sent</strong> (HTTP <?= h($c['status']) ?>, <?= h(number_format(strlen(json_enc($req)))) ?> bytes)<pre class="small mb-1"><?= $pretty($req) ?></pre>
            <strong>Answer</strong><pre class="small mb-1"><?= h((string)$c['response']) ?></pre>
            <?php if ($ps): ?><strong>Pseudonyms</strong> (this box only)<pre class="small mb-0"><?php foreach ($ps as $k => $real) echo h("$k = $real") . "\n"; ?></pre><?php endif; ?></div>
          </details></td>
        <td class="text-nowrap"><?= h($c['duration_ms']) ?> ms</td>
        <td class="text-nowrap"><?= $c['tokens_in'] !== null ? h($c['tokens_in']) . ' / ' . h($c['tokens_out']) : '—' ?></td>
        <td><?= $c['cost'] !== null ? '$' . h(number_format((float)$c['cost'], 5)) : '—' ?></td>
      </tr>
    <?php endforeach; ?>
    <?php if (!$calls): ?><tr><td colspan="7" class="text-muted">No AI calls yet<?= AI::configured() ? '.' : ': set a main model under Settings → Models.' ?></td></tr><?php endif; ?>
    </tbody></table>
<?php elseif ($tab === 'addresses'):
    // address statistics and the record of one address (docs/security-hardening.md §11.3)
    $fig = Addresses::figures(30);
    $q = trim((string)get('q'));
    $cidr = $q !== '' ? Addresses::normalise($q) : null;
    $rec = $cidr !== null ? Addresses::record($cidr) : null;
    $sort = in_array(get('sort'), ['hits', 'until', 'newest'], true) ? (string)get('sort') : 'hits';
    $lists = Addresses::lists($sort);
    $siteNames = array_column(DB::all('SELECT id, name FROM sites'), 'name', 'id');
    $colors = ['ai' => '#0d6efd', 'trap' => '#dc3545', 'behaviour' => '#fd7e14', 'unknown-host' => '#6f42c1', 'persist' => '#842029', 'manual' => '#6c757d', 'login' => '#20c997'];
    $color = fn(string $s) => $colors[$s] ?? '#adb5bd';
    $maxDay = max(1, ...array_values(array_map('array_sum', $fig['per_day'])));   // a list: string keys would be named arguments
    $here = '/security?tab=addresses' . ($q !== '' ? '&q=' . rawurlencode($q) : '');
    $fwWords = function (array $b): string {
        if (!$b['firewall']) return 'nginx only';
        if ($b['firewall_until'] === null) return 'firewall for the whole block';
        return strtotime($b['firewall_until']) > time() ? 'firewall until ' . fmt_time($b['firewall_until']) : 'firewall phase over since ' . fmt_time($b['firewall_until']);
    };
    $pct = fn(?float $x) => $x === null ? '—' : (int)round(100 * $x) . ' %'; ?>
    <style>.pspm-bars{display:flex;align-items:flex-end;gap:2px;height:72px}.pspm-bars>div{flex:1;display:flex;flex-direction:column-reverse;min-width:4px}.pspm-bars span{display:block}
      .pspm-hours{display:flex;align-items:flex-end;gap:1px;height:40px}.pspm-hours>div{flex:1;background:#adb5bd;min-width:1px}.pspm-hours>div.d{background:#dc3545}</style>
    <form class="d-flex gap-2 mb-3" method="get"><input type="hidden" name="tab" value="addresses">
      <input class="form-control form-control-sm" name="q" value="<?= h($q) ?>" placeholder="address or network, e.g. 203.0.113.9 or 2001:db8::/48" style="max-width:28rem">
      <button class="btn btn-sm btn-primary">Look up</button></form>
    <?php if ($q !== '' && $cidr === null): ?><div class="alert alert-warning py-1 small">Not an address or network.</div><?php endif; ?>
    <?php if ($rec): $r = $rec; ?>
    <div class="card mb-3"><div class="card-body small">
      <h2 class="h6 d-flex flex-wrap align-items-center gap-2"><code><?= h($r['cidr']) ?></code>
        <?= $r['never_blocked'] ? badge('grey', 'never blocked (private range)') : '' ?>
        <?= $r['trust_level'] ? badge('green', $r['trust_level']) : '' ?>
        <?= $r['blocks'] ? badge('red', count($r['blocks']) === 1 ? 'blocked' : count($r['blocks']) . ' blocks') : '' ?>
        <?= $r['banned'] ? badge('amber', 'login ban') : '' ?>
        <?= $r['cleared'] ? badge('green', 'cleared') : '' ?>
        <?= $r['is_network'] ? badge('grey', 'network: the records of every address in it') : '' ?></h2>
      <div class="text-muted">First seen <?= $r['first_seen'] ? h(fmt_time($r['first_seen'])) : '—' ?> · last seen <?= $r['last_seen'] ? h(fmt_time($r['last_seen'])) : '—' ?>
        · <?= h($r['activity']['totals']['req']) ?> requests in 30 days (<?= h($r['activity']['totals']['denied']) ?> refused, <?= h($r['activity']['totals']['s404']) ?> not found,
        <?= h($r['activity']['totals']['exploits']) ?> exploit-shaped, <?= h($r['activity']['totals']['xs_req']) ?> caused by other pages)
        <?= $r['trap_hits'] ? '· ' . h($r['trap_hits']) . ' honeypot hits' : '' ?><?= $r['login_failures']['count'] ? ' · ' . h($r['login_failures']['count']) . ' failed sign-ins' : '' ?></div>
      <?php if ($canOp && !$r['never_blocked']): ?>
      <div class="d-flex flex-wrap gap-2 mt-2 align-items-center">
        <?php if ($r['blocks']): ?><?= post_button($here, 'Unblock', ['action' => 'unblock', 'ip' => $r['cidr']], 'btn-outline-secondary btn-sm') ?><?php else: ?>
        <form method="post" action="/access" class="d-flex gap-1"><?= csrf_field() ?><input type="hidden" name="action" value="block"><input type="hidden" name="ip" value="<?= h($r['cidr']) ?>">
          <select class="form-select form-select-sm" name="days" style="width:auto"><option value="1">1 day</option><option value="7" selected>7 days</option><option value="30">30 days</option><option value="365">1 year</option></select>
          <input class="form-control form-control-sm" name="reason" placeholder="reason" style="max-width:14rem"><button class="btn btn-outline-danger btn-sm">Block</button></form><?php endif; ?>
        <?php if ($r['trust_level'] !== 'trusted'): ?><?= post_button($here, 'Trust', ['action' => 'trust_add', 'ip' => $r['cidr'], 'note' => 'from the address record'], 'btn-outline-secondary btn-sm') ?><?php endif; ?>
        <a class="btn btn-outline-secondary btn-sm" href="/access">Clear for a site…</a>
      </div><?php endif; ?>
      <div class="row g-3 mt-1">
        <div class="col-lg-6">
          <?php if ($r['trust']): ?><h3 class="h6 mt-2">Trust</h3><ul class="mb-1"><?php foreach ($r['trust'] as $t): $sc = array_values(array_filter(explode(',', trim((string)$t['scopes'], '{}')))); ?>
            <li><code><?= h($t['ip']) ?></code> <?= h($t['kind']) ?>, <?= h($t['kind'] === 'trusted' || !$sc || in_array('*', $sc, true) ? 'every site' : implode(', ', array_map(fn($x) => $siteNames[$x] ?? ($x === 'admin' ? 'the admin UI' : $x), $sc))) ?>
              (<?= h(preg_replace('/^(cert:[0-9a-f]{8})[0-9a-f]+$/', '$1…', $t['source'])) ?>)<?= $t['expires_at'] ? ', until ' . h(fmt_time($t['expires_at'])) : '' ?><?= $t['note'] ? ' — ' . h($t['note']) : '' ?></li><?php endforeach; ?></ul><?php endif; ?>
          <?php if ($r['cleared']): ?><h3 class="h6 mt-2">Cleared</h3><ul class="mb-1"><?php foreach ($r['cleared'] as $c): ?>
            <li><code><?= h($c['ip']) ?></code> for <?= h($c['scope'] === 'admin' ? 'the admin UI' : ($c['site'] ?? $c['scope'])) ?><?= $c['link'] ? ' (link ' . h($c['link']) . ')' : '' ?><?= $c['expires_at'] ? ', until ' . h(fmt_time($c['expires_at'])) : ', permanent' ?></li><?php endforeach; ?></ul><?php endif; ?>
          <?php if ($r['banned']): ?><h3 class="h6 mt-2">Login bans</h3><ul class="mb-1"><?php foreach ($r['banned'] as $b): ?>
            <li><code><?= h($b['ip']) ?></code> until <?= h(fmt_time($b['expires_at'])) ?>: <?= h($b['reason']) ?></li><?php endforeach; ?></ul><?php endif; ?>
          <?php if ($r['blocks']): ?><h3 class="h6 mt-2">Blocked now</h3><ul class="mb-1"><?php foreach ($r['blocks'] as $b): ?>
            <li><code><?= h($b['ip']) ?></code> by <?= h($b['source']) ?> until <?= h(fmt_time($b['expires_at'])) ?>, <?= h($fwWords($b)) ?><?= (int)$b['nginx_hits'] ? '; nginx saw ' . h($b['nginx_hits']) . ' requests since the firewall phase' . ((int)$b['nginx_attack_hits'] ? ', ' . h($b['nginx_attack_hits']) . ' exploit-shaped' : '') . ($b['nginx_last_at'] ? ', last ' . h(ago($b['nginx_last_at'])) : '') : '' ?>
              <div class="text-muted"><?= h($b['reason']) ?></div></li><?php endforeach; ?></ul><?php endif; ?>
          <h3 class="h6 mt-2">Block history<?= $r['rearms'] ? ' · ' . h($r['rearms']) . ' re-arms' : '' ?></h3>
          <?php if ($r['history']): ?><table class="table table-sm mb-1"><thead><tr><th>When</th><th>Source</th><th>Step</th><th>Length</th><th>Reason</th><th>Removed</th></tr></thead><tbody>
            <?php foreach ($r['history'] as $hh): ?><tr><td class="text-nowrap"><?= h(fmt_time($hh['created_at'])) ?></td><td><?= h($hh['source']) ?><?= $hh['ip'] !== $r['cidr'] ? ' <code>' . h($hh['ip']) . '</code>' : '' ?></td>
              <td><?= h($hh['step']) ?></td><td><?= h(human_secs((int)$hh['duration_secs'])) ?></td><td><?= h($hh['reason']) ?></td>
              <td><?= $hh['removed_at'] ? h(fmt_time($hh['removed_at'])) . ' by ' . h($hh['removed_by']) . ($hh['removed_reason'] ? ': ' . h($hh['removed_reason']) : '') : '' ?></td></tr><?php endforeach; ?></tbody></table>
          <?php else: ?><div class="text-muted">never blocked</div><?php endif; ?>
          <?php if ($r['verdicts']): ?><h3 class="h6 mt-2">AI verdicts</h3><table class="table table-sm mb-1"><thead><tr><th>When</th><th>Kind</th><th>Verdict</th><th>Verifier</th><th>Outcome</th><th>Reason</th></tr></thead><tbody>
            <?php foreach ($r['verdicts'] as $v): ?><tr><td class="text-nowrap"><?= h(fmt_time($v['created_at'])) ?></td><td><?= h($v['kind']) ?></td>
              <td><?= h($v['verdict']) ?><?= $v['confidence'] !== null ? ' ' . h(round((float)$v['confidence'], 2)) : '' ?></td>
              <td><?= $v['verify_verdict'] ? h($v['verify_verdict']) . ($v['verify_confidence'] !== null ? ' ' . h(round((float)$v['verify_confidence'], 2)) : '') : '' ?></td>
              <td><?= h($v['outcome']) ?></td><td><?= h($v['reason']) ?></td></tr><?php endforeach; ?></tbody></table><?php endif; ?>
          <?php if ($r['findings']): ?><h3 class="h6 mt-2">Behaviour findings</h3><table class="table table-sm mb-1"><thead><tr><th>When</th><th>Pattern</th><th>Class</th><th>Risk</th><th>Status</th><th>Note</th></tr></thead><tbody>
            <?php foreach ($r['findings'] as $f): ?><tr><td class="text-nowrap"><?= h(fmt_time($f['created_at'])) ?></td><td><?= h($f['pattern']) ?></td><td><?= h($f['class']) ?></td><td><?= h($f['risk']) ?></td>
              <td><?= h($f['status']) ?><?= $f['acted_by'] ? ' by ' . h($f['acted_by']) : '' ?></td><td><?= h($f['note']) ?></td></tr><?php endforeach; ?></tbody></table><?php endif; ?>
        </div>
        <div class="col-lg-6">
          <h3 class="h6 mt-2">Activity, 30 days<?= $r['is_network'] ? ' (' . h($r['activity']['addresses']) . ' addresses)' : '' ?></h3>
          <?php if ($r['activity']['hours']): $maxH = max(1, ...array_column($r['activity']['hours'], 'req')); ?>
          <div class="pspm-hours" title="requests per hour; red: mostly refused"><?php foreach ($r['activity']['hours'] as $hh): ?>
            <div class="<?= $hh['denied'] * 2 > $hh['req'] ? 'd' : '' ?>" style="height:<?= max(2, (int)round(40 * $hh['req'] / $maxH)) ?>px" title="<?= h(fmt_time($hh['hour'])) ?>: <?= h($hh['req']) ?> requests, <?= h($hh['denied']) ?> refused, <?= h($hh['s404']) ?> not found"></div><?php endforeach; ?></div>
          <div class="text-muted"><?= count($r['activity']['hours']) ?> active hours, <?= h($r['activity']['first_at'] ? fmt_time($r['activity']['first_at']) : '') ?> – <?= h($r['activity']['last_at'] ? fmt_time($r['activity']['last_at']) : '') ?></div>
          <?php else: ?><div class="text-muted">no requests in 30 days</div><?php endif; ?>
          <?php if ($r['activity']['outcomes']): ?><div class="mt-2"><strong>Outcomes:</strong> <?php foreach ($r['activity']['outcomes'] as $k => $n) echo '<code>' . h($k) . '</code> ' . h($n) . ' '; ?></div><?php endif; ?>
          <?php if ($r['activity']['tags']): ?><div><strong>Exploit tags:</strong> <?php foreach ($r['activity']['tags'] as $k => $n) echo badge('amber', "$k $n") . ' '; ?></div><?php endif; ?>
          <?php if ($r['activity']['sites']): ?><div><strong>Sites:</strong> <?= h(implode(', ', array_map(fn($s) => $siteNames[$s] ?? $s, $r['activity']['sites']))) ?></div><?php endif; ?>
          <?php if ($r['activity']['paths']): ?><div class="mt-2"><strong>Paths</strong> (outsider-written)<ul class="mb-1"><?php foreach ($r['activity']['paths'] as $p => $n): ?><li><code><?= h($p) ?></code> <?= h($n) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
          <?php if ($r['activity']['user_agents']): ?><div><strong>User agents</strong> (outsider-written)<ul class="mb-1"><?php foreach ($r['activity']['user_agents'] as $ua => $n): ?><li><code><?= h($ua) ?></code> <?= h($n) ?></li><?php endforeach; ?></ul></div><?php endif; ?>
          <?php if ($r['refused_paths']): ?><div class="mt-2"><strong>Refused paths</strong> (30 days; honeypots marked)<ul class="mb-1"><?php foreach ($r['refused_paths'] as $p): ?>
            <li><code><?= h($p['host'] . $p['path']) ?></code> <?= h($p['refused']) ?> refused, last <?= h($p['day']) ?><?= $p['trap'] ? ' ' . badge('red', 'honeypot') : '' ?></li><?php endforeach; ?></ul></div><?php endif; ?>
          <?php if ($r['login_failures']['count']): ?><div class="mt-2"><strong>Failed sign-ins:</strong> <?= h($r['login_failures']['count']) ?>, last <?= h(fmt_time($r['login_failures']['last_at'])) ?></div><?php endif; ?>
        </div>
      </div>
    </div></div>
    <?php endif; ?>
    <div class="row g-3">
      <div class="col-lg-4"><div class="card h-100"><div class="card-body small">
        <h2 class="h6">Blocked now</h2>
        <div class="display-6"><?= h($fig['blocked_now']['total']) ?></div>
        <div><?= h($fig['blocked_now']['firewall']) ?> in the firewall phase (dropped on every port) · <?= h($fig['blocked_now']['nginx_phase']) ?> in the nginx phase · <?= h($fig['blocked_now']['nginx_only']) ?> nginx only</div>
        <div class="mt-1"><strong>Persistent:</strong> <?= h($fig['blocked_now']['persistent']) ?> kept sending in their nginx phase, <?= h($fig['blocked_now']['attacking']) ?> with exploit-shaped requests;
          <?= h($fig['rearmed']) ?> re-armed in 30 days (the firewall back, the block stepped up).</div>
        <div class="mt-1"><strong>Repeat offenders:</strong> <?= h($fig['repeat_offenders']) ?> addresses with two or more automatic blocks in 180 days (their next block is 90 days).</div>
        <div class="mt-1"><strong>Trust:</strong> <?= h($fig['trust']['trusted']) ?> trusted, <?= h($fig['trust']['authorised']) ?> authorised everywhere, <?= h($fig['trust']['scoped']) ?> on some sites;
          <?= h($fig['cleared']) ?> cleared; <?= h($fig['banned']) ?> login bans.</div>
      </div></div></div>
      <div class="col-lg-4"><div class="card h-100"><div class="card-body small">
        <h2 class="h6">Blocks placed per day, 30 days</h2>
        <div class="pspm-bars"><?php foreach ($fig['per_day'] as $day => $srcs): ?><div title="<?= h($day) ?>: <?= h(array_sum($srcs)) ?><?php foreach ($srcs as $s => $n) echo ' · ' . h("$s $n"); ?>">
          <?php foreach ($srcs as $s => $n): ?><span style="height:<?= max(1, (int)round(72 * $n / $maxDay)) ?>px;background:<?= h($color($s)) ?>"></span><?php endforeach; ?></div><?php endforeach; ?></div>
        <div class="mt-1"><?php foreach ($colors as $s => $c): ?><span class="me-2"><span style="display:inline-block;width:.7em;height:.7em;background:<?= h($c) ?>"></span> <?= h($s) ?></span><?php endforeach; ?></div>
        <h2 class="h6 mt-3">Re-offence after a block</h2>
        <table class="table table-sm mb-1"><thead><tr><th>Step</th><th>Expired</th><th>Blocked again within 30 days</th></tr></thead><tbody>
          <?php foreach ($fig['reoffence'] as $step => $x): ?><tr><td><?= h($step) ?> (<?= h(human_secs(Blocks::DURATIONS[$step - 1])) ?>)</td><td><?= h($x['expired']) ?></td><td><?= h($x['again']) ?> (<?= h($pct($x['rate'])) ?>)</td></tr><?php endforeach; ?></tbody></table>
        <div class="text-muted">Automatic blocks that ended between 180 and 30 days ago, so every 30-day window is complete. This is the number that says whether 1, 7 and 90 days are right.</div>
      </div></div></div>
      <div class="col-lg-4"><div class="card h-100"><div class="card-body small">
        <h2 class="h6">Removed by admins, 30 days</h2>
        <table class="table table-sm mb-1"><thead><tr><th>Source</th><th>Blocks</th><th>Removed</th><th>Share</th></tr></thead><tbody>
          <?php foreach ($fig['precision']['sources'] as $s => $x): ?><tr><td><?= h($s) ?></td><td><?= h($x['blocks']) ?></td><td><?= h($x['removed']) ?></td><td><?= h($pct($x['share'])) ?></td></tr><?php endforeach; ?>
          <?php if (!$fig['precision']['sources']): ?><tr><td colspan="4" class="text-muted">no blocks in 30 days</td></tr><?php endif; ?></tbody></table>
        <?php if ($fig['precision']['models']): ?><table class="table table-sm mb-1"><thead><tr><th>Model</th><th>Blocks</th><th>Removed</th><th>Share</th></tr></thead><tbody>
          <?php foreach ($fig['precision']['models'] as $m => $x): ?><tr><td><?= h($m) ?></td><td><?= h($x['blocks']) ?></td><td><?= h($x['removed']) ?></td><td><?= h($pct($x['share'])) ?></td></tr><?php endforeach; ?></tbody></table><?php endif; ?>
        <div class="text-muted">A removed block counts as a wrong one. The AI switches itself to dry-run above <?= (int)(100 * SecScan::FEEDBACK_SHARE) ?> % in 7 days.
          <code>bin/ai-replay.php</code> on the box replays stored requests against any model and scores them.</div>
        <?php if ($fig['networks']): ?><h2 class="h6 mt-3">Networks with several blocked addresses, 30 days</h2>
          <ul class="mb-0"><?php foreach ($fig['networks'] as $n): ?><li><a href="/security?tab=addresses&amp;q=<?= h(rawurlencode($n['net'])) ?>"><code><?= h($n['net']) ?></code></a> <?= h($n['addresses']) ?> addresses</li><?php endforeach; ?></ul><?php endif; ?>
      </div></div></div>
    </div>
    <h2 class="h6 mt-4">Blocked now
      <small class="text-muted fw-normal">sort by <?php foreach (['hits' => 'requests while blocked', 'until' => 'expiry', 'newest' => 'newest'] as $k => $l): ?><?= $sort === $k ? '<strong>' . h($l) . '</strong>' : '<a href="/security?tab=addresses&amp;sort=' . h($k) . '">' . h($l) . '</a>' ?> <?php endforeach; ?></small></h2>
    <table class="table table-sm small"><thead><tr><th>Address</th><th>Source</th><th>Reason</th><th>Until (nginx)</th><th>Firewall</th><th>Seen while blocked</th></tr></thead><tbody>
      <?php foreach ($lists['blocked'] as $b): ?><tr><td><a href="/security?tab=addresses&amp;q=<?= h(rawurlencode($b['ip'])) ?>"><code><?= h($b['ip']) ?></code></a></td><td><?= h($b['source']) ?></td><td><?= h($b['reason']) ?></td>
        <td class="text-nowrap"><?= h(fmt_time($b['expires_at'])) ?></td><td><?= h($fwWords($b)) ?></td>
        <td><?= (int)$b['nginx_hits'] ? h($b['nginx_hits']) . ' requests' . ((int)$b['nginx_attack_hits'] ? ', ' . h($b['nginx_attack_hits']) . ' exploit-shaped' : '') . ($b['nginx_last_at'] ? ', last ' . h(ago($b['nginx_last_at'])) : '') : '' ?></td></tr><?php endforeach; ?>
      <?php if (!$lists['blocked']): ?><tr><td colspan="6" class="text-muted">No blocks.</td></tr><?php endif; ?></tbody></table>
    <div class="row g-3">
      <div class="col-lg-6"><h2 class="h6 mt-3">Repeat offenders, 180 days</h2>
        <table class="table table-sm small"><thead><tr><th>Address</th><th>Blocks</th><th>Sources</th><th>Longest</th><th>Last</th></tr></thead><tbody>
        <?php foreach ($lists['repeat'] as $x): ?><tr><td><a href="/security?tab=addresses&amp;q=<?= h(rawurlencode($x['ip'])) ?>"><code><?= h($x['ip']) ?></code></a></td><td><?= h($x['n']) ?></td><td><?= h($x['sources']) ?></td>
          <td><?= h(human_secs((int)$x['longest'])) ?></td><td class="text-nowrap"><?= h(fmt_time($x['last_at'])) ?></td></tr><?php endforeach; ?>
        <?php if (!$lists['repeat']): ?><tr><td colspan="5" class="text-muted">None.</td></tr><?php endif; ?></tbody></table></div>
      <div class="col-lg-6"><h2 class="h6 mt-3">Last removals</h2>
        <table class="table table-sm small"><thead><tr><th>Address</th><th>Source</th><th>Removed</th><th>By</th><th>Why</th></tr></thead><tbody>
        <?php foreach ($lists['removals'] as $x): ?><tr><td><a href="/security?tab=addresses&amp;q=<?= h(rawurlencode($x['ip'])) ?>"><code><?= h($x['ip']) ?></code></a></td><td><?= h($x['source']) ?></td>
          <td class="text-nowrap"><?= h(fmt_time($x['removed_at'])) ?></td><td><?= h($x['removed_by']) ?></td><td><?= h($x['removed_reason']) ?></td></tr><?php endforeach; ?>
        <?php if (!$lists['removals']): ?><tr><td colspan="5" class="text-muted">None.</td></tr><?php endif; ?></tbody></table></div>
    </div>
<?php else:
    $rows = DB::all('SELECT * FROM ai_verdicts ORDER BY id DESC LIMIT 200'); ?>
    <table class="table table-sm small"><thead><tr><th>When</th><th>Kind</th><th>Subject</th><th>Verdict</th><th>Confidence</th><th>Reason</th><th>Outcome</th><th>Evidence sent</th></tr></thead><tbody>
    <?php foreach ($rows as $r): ?><tr><td class="text-nowrap"><?= h(fmt_time($r['created_at'])) ?></td><td><?= h($r['kind']) ?></td><td><code><?= h($r['subject']) ?></code></td>
      <td><?= h($r['verdict']) ?></td><td><?= $r['confidence'] !== null ? h(round((float)$r['confidence'], 2)) : '' ?></td><td><?= h($r['reason']) ?></td><td><?= h($r['outcome']) ?></td>
      <td><details><summary>show</summary><pre class="small mb-0"><?= h(json_encode(json_dec($r['evidence']), JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES)) ?></pre></details></td></tr><?php endforeach; ?>
    <?php if (!$rows): ?><tr><td colspan="8" class="text-muted">No AI verdicts yet.</td></tr><?php endif; ?></tbody></table>
<?php endif;
page_end();
