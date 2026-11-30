<?php
// Global settings (plan §7.1). Static ones go through revisions; login protection is runtime.
declare(strict_types=1);

$u = Auth::require('admin');
$g = Settings::global();
$login = Settings::get('login');
$errors = [];
$rt = [];
// the MCP connector (docs/mcp-connector.md §4): off by default; takes effect at once, like the runtime settings
if (is_post() && post('action') === 'mcp') {
    $mcpOn = isset($_POST['mcp_enabled']);
    Settings::set('mcp', ['enabled' => $mcpOn]);
    Audit::log('settings.mcp', 'settings:mcp', ['enabled' => $mcpOn]);
    flash($mcpOn ? 'The MCP connector is switched on. Every user can create a token on MCP connector → Tokens.'
        : 'The MCP connector is switched off. Every call to /mcp is refused until it is switched on again.');
    redirect('/settings#mcp');
}
if (is_post() && in_array(post('action'), ['runtime', 'test_mail'], true)) {
    if (post('action') === 'test_mail') {
        $to = Validate::email((string)post('test_to'));
        $ok = $to && Notify::mail([$to], '[PSPM] Test e-mail', "This is a test from PSPM.\n", $err);
        flash($ok ? "Test mail sent to $to." : 'The test mail failed: ' . ($to ? $err : 'not an e-mail address'), $ok ? 'success' : 'danger');
        redirect('/settings#runtime');
    }
    // A stored secret's destination (docs/security-hardening.md §8): sending a stored key or password to
    // another place, while it stays stored, needs password and code again; otherwise nothing is saved.
    $moves = [];
    $cur = AI::settings();
    $kept = fn(string $p) => trim((string)post("{$p}_key")) === '' && !isset($_POST["{$p}_key_clear"]);
    if ($cur['key_enc'] !== '' && $kept('ai') && (trim((string)post('ai_base_url')) ?: AI::DEFAULTS['base_url']) !== $cur['base_url']) $moves[] = 'the API URL of the main model';
    foreach (['check' => ['Injection check', AI::CHECK_DEFAULTS, 'ai_check'], 'verify' => ['Verification model', AI::VERIFY_DEFAULTS, 'ai_verify']] as $p => [$label, $defaults, $key]) {
        $m = array_replace($defaults, (array)Settings::get($key, []));
        $same = isset($_POST["{$p}_same"]);
        $stored = $same ? $cur['key_enc'] !== '' : (string)$m['key_enc'] !== '';
        $where = [trim((string)post("{$p}_base_url")), $same, $p === 'check' ? (Validate::enum(post('check_type'), array_keys(AI::CHECK_TYPES)) ?? 'decisions') : ''];
        $was = [(string)$m['base_url'], (bool)$m['same_as_main'], $p === 'check' ? (string)$m['type'] : ''];
        if ($stored && $kept($p) && $where !== $was) $moves[] = "the API of the $label";
    }
    $sm = Notify::smtp();
    if ($sm['pass_enc'] !== '' && trim((string)post('smtp_pass')) === '' && [trim((string)post('smtp_host')), Validate::int(post('smtp_port'), 1, 65535) ?? 587,
        Validate::enum(post('smtp_security'), ['starttls', 'tls', 'none']) ?? 'starttls'] !== [(string)$sm['host'], (int)$sm['port'], (string)$sm['security']]) $moves[] = 'the SMTP relay';
    if ($moves && !Auth::reauthFresh()) {
        flash('Changing where a stored key or password is sent (' . implode(', ', $moves) . ') needs your password and code first. Nothing was saved.', 'warning');
        redirect('/reauth?next=' . rawurlencode('/settings'));
    }
    $lf = ['max_failures' => Validate::int(post('max_failures'), 3, 1000), 'window_secs' => Validate::int(post('window_mins'), 1, 1440),
        'ban_secs' => Validate::int(post('ban_hours'), 1, 8760)];
    if (in_array(null, $lf, true)) $errors['login'] = 'Sign-in protection: whole numbers within range.';
    else Settings::set('login', ['max_failures' => $lf['max_failures'], 'window_secs' => $lf['window_secs'] * 60, 'ban_secs' => $lf['ban_secs'] * 3600]);
    $freshAi = Settings::get('ai') === null;   // nothing saved yet: a new installation (docs/security-hardening.md §7.1)
    $ai = AI::settings();
    $u = trim((string)post('ai_base_url'));
    if ($u !== '' && ($p = AI::urlProblem($u))) $errors['ai_base_url'] = "Main model, API URL: $p";
    else $ai['base_url'] = $u ?: AI::DEFAULTS['base_url'];
    $ai['model'] = preg_match('#^[A-Za-z0-9._:/@-]{0,100}$#', trim((string)post('ai_model'))) ? trim((string)post('ai_model')) : $ai['model'];
    if (trim((string)post('ai_key')) !== '') $ai['key_enc'] = Crypto::seal(trim((string)post('ai_key')));
    if (isset($_POST['ai_key_clear'])) $ai['key_enc'] = '';
    $ai['daily_cap'] = Validate::int(post('ai_daily_cap'), 1, 10000) ?? $ai['daily_cap'];
    $ai['timeout'] = Validate::int(post('ai_timeout'), 10, 900) ?? $ai['timeout'];
    $ai['batch'] = Validate::int(post('ai_batch'), 1, 50) ?? $ai['batch'];
    $ai['round_budget'] = 60 * (Validate::int(post('round_minutes'), 1, 60) ?? intdiv((int)$ai['round_budget'], 60));
    $ag = str_replace(',', '.', trim((string)post('ai_aggressiveness', '')));
    if ($ag !== '' && (!is_numeric($ag) || (float)$ag < 0 || (float)$ag > 1)) $errors['ai_aggressiveness'] = 'Blocking aggressiveness: a number from 0 to 1, e.g. 0.5.';
    elseif ($ag !== '') $ai['aggressiveness'] = round((float)$ag, 2);
    unset($ai['confidence']);   // replaced by the aggressiveness (0.85 at 0.5)
    $ai['analyse_authorised'] = isset($_POST['ai_authorised']);
    $ai['reaction_hours'] = Validate::int(post('reaction_hours'), 1, 720) ?? $ai['reaction_hours'];
    $ai['lock_hours'] = Validate::int(post('lock_hours'), 1, 168) ?? $ai['lock_hours'];
    $ai['watch_locks'] = isset($_POST['watch_locks']);
    Settings::set('ai', $ai);
    // the injection check
    $ck = array_replace(AI::CHECK_DEFAULTS, (array)Settings::get('ai_check', []));
    $ck['type'] = Validate::enum(post('check_type'), array_keys(AI::CHECK_TYPES)) ?? 'decisions';
    $ck['timeout'] = Validate::int(post('check_timeout'), 10, 900) ?? $ck['timeout'];
    $ck['model'] = preg_match('#^[A-Za-z0-9._:/@-]{0,100}$#', trim((string)post('check_model'))) ? trim((string)post('check_model')) : $ck['model'];
    $ck['same_as_main'] = isset($_POST['check_same']);
    $u = trim((string)post('check_base_url'));
    if ($u !== '' && ($p = AI::urlProblem($u))) $errors['check_base_url'] = "Injection check, API URL: $p";
    else $ck['base_url'] = $u;
    if (trim((string)post('check_key')) !== '') $ck['key_enc'] = Crypto::seal(trim((string)post('check_key')));
    if (isset($_POST['check_key_clear'])) $ck['key_enc'] = '';
    $ck['daily_cap'] = Validate::int(post('check_daily_cap'), 1, 100000) ?? $ck['daily_cap'];
    $ck['threshold'] = max(0.05, min(0.99, (float)post('check_threshold', $ck['threshold'])));
    $pl = trim((string)post('check_labels'));
    if ($pl !== '' && strlen($pl) <= 200 && @preg_match('/' . str_replace('/', '\/', $pl) . '/i', 'x') !== false) $ck['positive_labels'] = $pl;
    elseif ($pl !== '') $errors['check_labels'] = 'Injection labels: a pattern, e.g. injection|jailbreak|^LABEL_1$';
    Settings::set('ai_check', $ck);
    // the verifier
    $vf = array_replace(AI::VERIFY_DEFAULTS, (array)Settings::get('ai_verify', []));
    $vf['model'] = preg_match('#^[A-Za-z0-9._:/@-]{0,100}$#', trim((string)post('verify_model'))) ? trim((string)post('verify_model')) : $vf['model'];
    $vf['same_as_main'] = isset($_POST['verify_same']);
    $u = trim((string)post('verify_base_url'));
    if ($u !== '' && ($p = AI::urlProblem($u))) $errors['verify_base_url'] = "Verification model, API URL: $p";
    else $vf['base_url'] = $u;
    if (trim((string)post('verify_key')) !== '') $vf['key_enc'] = Crypto::seal(trim((string)post('verify_key')));
    if (isset($_POST['verify_key_clear'])) $vf['key_enc'] = '';
    $vf['daily_cap'] = Validate::int(post('verify_daily_cap'), 1, 100000) ?? $vf['daily_cap'];
    $vf['timeout'] = Validate::int(post('verify_timeout'), 10, 900) ?? $vf['timeout'];
    Settings::set('ai_verify', $vf);
    // A verifier for enforce (docs/security-hardening.md §7.1): a box that saves its first model without one runs in
    // dry-run until one is set, and may not choose enforce before. An existing box keeps blocking and is warned.
    if ($freshAi && $ai['model'] !== '' && $ai['mode'] === 'enforce' && !AI::configured('verify')) {
        $ai['mode'] = 'dry-run'; $ai['verifier_required'] = true;
        Settings::set('ai', $ai);
        flash('AI blocks on this box need a verification model (an independent second opinion). Until one is set under Models, the scan runs in dry-run: it reports what it would block.', 'warning');
    }
    Settings::set('unknown_hosts', ['threshold' => Validate::int(post('unknown_threshold'), 0, 1000) ?? 5, 'window' => 60 * (Validate::int(post('unknown_window'), 1, 1440) ?? 60)]);
    Settings::set('traps', ['enabled' => isset($_POST['traps_enabled'])]);
    Settings::set('trust', ['authorised_days' => Validate::int(post('authorised_days'), 1, 365) ?? 7]);
    $fs = str_replace(',', '.', trim((string)post('firewall_share', '')));
    if ($fs !== '' && (!is_numeric($fs) || (float)$fs < 0 || (float)$fs > 1)) $errors['firewall_share'] = 'Firewall share: a number from 0 to 1, e.g. 0.5.';
    elseif ($fs !== '') Settings::set('blocking', ['firewall_share' => round((float)$fs, 2)]);
    Settings::set('behaviour', ['interval_hours' => Validate::int(post('behaviour_hours'), 1, 168) ?? Behaviour::DEFAULT_INTERVAL_HOURS]);
    Settings::set('pki', ['strict' => isset($_POST['pki_strict'])]);
    // the browser challenge (docs/browser-challenge.md §4.7): a field left empty keeps its value, one out of bounds the default
    $chIn = Settings::challenge();
    foreach (array_keys(Validate::CHALLENGE) as $k) if (trim((string)post("challenge_$k")) !== '') $chIn[$k] = post("challenge_$k");
    [$chal, $ce] = Validate::challenge($chIn);
    $errors += $ce;
    Settings::set('challenge', $chal);
    Settings::set('firewall_enforcement', isset($_POST['firewall_enforcement']));
    $smtp = Notify::smtp();
    $smtp['host'] = preg_match('/^[A-Za-z0-9.-]{0,253}$/', trim((string)post('smtp_host'))) ? trim((string)post('smtp_host')) : $smtp['host'];
    $smtp['port'] = Validate::int(post('smtp_port'), 1, 65535) ?? 587;
    $smtp['security'] = Validate::enum(post('smtp_security'), ['starttls', 'tls', 'none']) ?? 'starttls';
    if ($smtp['security'] === 'none' && $smtp['host'] !== '' && !(IP::valid($smtp['host']) && IP::isPrivate($smtp['host']))) {
        $errors['smtp_security'] = 'Without TLS only for a relay at a private IP address.';
        $smtp['security'] = 'starttls';
    }
    $smtp['user'] = mb_substr(trim((string)post('smtp_user')), 0, 200);
    if (trim((string)post('smtp_pass')) !== '') $smtp['pass_enc'] = Crypto::seal((string)post('smtp_pass'));
    $smtp['from'] = Validate::email((string)post('smtp_from')) ?? '';
    $smtp['extra'] = array_values(array_filter(array_map(fn($e) => Validate::email($e), preg_split('/[\s,]+/', (string)post('smtp_extra'), -1, PREG_SPLIT_NO_EMPTY) ?: [])));
    Settings::set('smtp', $smtp);
    if (trim((string)post('backup_pass')) !== '') {
        if ($e = PKI::passphraseProblem((string)post('backup_pass'))) $errors['backup_pass'] = $e;
        else Settings::set('backup', ['passphrase_enc' => Crypto::seal((string)post('backup_pass'))]);
    }
    Audit::log('settings.runtime', 'settings:runtime', ['ai_model' => $ai['model'], 'smtp_host' => $smtp['host']]);
    State::publish('meta', 'certs', 'traps');
    if (!$errors && array_key_exists((string)post('test_role'), AI::ROLES)) {
        // "Save and test": the settings above are saved; now one fixed, harmless request (the AI log keeps it)
        $role = (string)post('test_role');
        try {
            $t = AI::test($role);
            flash('Saved. ' . AI::ROLES[$role] . ': ' . ($t['ok'] ? 'answered correctly' : 'answered, but not as asked') . " in {$t['ms']} ms (model "
                . ($t['model'] ?? '?') . '). The call is in Security → AI log.', $t['ok'] ? 'success' : 'warning');
        } catch (Throwable $e) {
            flash('Saved. ' . AI::ROLES[$role] . ': ' . mb_substr($e->getMessage(), 0, 400), 'danger');
        }
        redirect('/settings#models');
    }
    if (!$errors) { flash('Saved. These settings take effect at once.'); redirect('/settings#runtime'); }
}
if (is_post() && !in_array(post('action'), ['runtime', 'test_mail'], true)) {
    $in = [
        'admin_host' => post('admin_host'), 'admin_access' => (array)post('admin_access', []),
        'acme_email' => post('acme_email'),
        'lan_ranges' => preg_split('/[\s,]+/', trim((string)post('lan_ranges')), -1, PREG_SPLIT_NO_EMPTY) ?: [],
        'tls_profile' => post('tls_profile'), 'security_headers' => isset($_POST['security_headers']), 'error_pages' => isset($_POST['error_pages']),
        'hsts' => ['enabled' => isset($_POST['hsts_enabled']), 'max_age' => post('hsts_max_age'), 'include_subdomains' => isset($_POST['hsts_sub'])],
        'rate_standard' => ['rate' => post('std_rate'), 'burst' => post('std_burst')],
        'rate_strict' => ['rate' => post('strict_rate'), 'burst' => post('strict_burst')],
    ];
    [$norm, $errors] = Validate::global($in);
    if ($norm['admin_host'] !== '' && Model::hostConflicts([$norm['admin_host']], null)) $errors['admin_host'] = 'This host name belongs to a site.';
    // the updated_at the form was rendered with: a change saved meanwhile (another admin, MCP) is not overwritten
    if (!$errors && ($err = Settings::saveGlobal($norm, isset($_POST['global_updated_at']) ? (string)post('global_updated_at') : null))) $errors['global_save'] = $err;
    if (!$errors) {
        Audit::log('settings.update', 'settings:global', ['admin_host' => $norm['admin_host']]);
        flash('Configuration saved. It takes effect with the next apply: mark it ready on Changes, then run install.sh.');
        redirect('/settings');
    }
    $g = array_replace($g, $in);
}
page_start('Settings', '/settings');
$card = function (string $id, string $title, string $what): string {
    return '<div class="card mb-3" id="' . h($id) . '"><div class="card-header"><h3 class="h6">' . h($title) . '</h3>'
        . '<div class="small text-muted">' . h($what) . '</div></div><div class="card-body">';
};
$end = '</div></div>';
// One field group per model (docs/security-ai-improvements.md §4); $p is the field prefix.
$modelGroup = function (string $role, string $p, string $what, array $m, array $extra = []) use ($errors): string {
    $o = '<fieldset class="border rounded p-2 mb-3"><legend class="h6 float-none w-auto px-1 mb-1">' . h(AI::ROLES[$role]) . '</legend>'
        . '<div class="small text-muted mb-2">' . h($what) . '</div>';
    $o .= implode('', $extra['before'] ?? []);
    $o .= f_text("{$p}_model", 'Model', $m['model'], [], $extra['model_help'] ?? '');
    $o .= ($extra['same'] ?? '') . '<div class="' . h($extra['same_class'] ?? '') . '">';
    $o .= f_text("{$p}_base_url", 'API base URL', $m['base_url'], $errors, $extra['url_help'] ?? 'OpenAI-compatible, e.g. https://openrouter.ai/api/v1', 'text', "{$p}_base_url");
    $o .= f_text("{$p}_key", 'API key' . ($m['key_enc'] ? ' (set; empty keeps it)' : ''), '', [], 'Stored encrypted.', 'password', '', ['autocomplete' => 'new-password']);
    $o .= $m['key_enc'] ? f_check("{$p}_key_clear", 'Remove the key', false) : '';
    $o .= '</div>' . implode('', $extra['after'] ?? []);
    $o .= '<div class="row align-items-end"><div class="col-6">' . f_text("{$p}_timeout", 'Answer within (seconds)', $m['timeout'], [], 'Longer requests are cut off and logged; 10–900.', 'number') . '</div></div>';
    $o .= '<div class="row align-items-end"><div class="col-6">' . f_text("{$p}_daily_cap", 'Calls per day at most', $m['daily_cap'], [], '', 'number') . '</div>'
        . '<div class="col-6 mb-3"><button class="btn btn-sm btn-outline-secondary" name="test_role" value="' . h($role) . '">Save and test</button>'
        . ' <span class="small text-muted">saves this page first</span></div></div>';
    return $o . '</fieldset>';
};
$ai = AI::settings(); $smtp = Notify::smtp(); $uh = Settings::get('unknown_hosts', []);
?>
<h1 class="h4 mb-2">Settings</h1>
<p class="mb-2">Two kinds of settings: <strong>configuration</strong> is part of a revision and takes effect when it is applied
  with <code>install.sh</code>; <strong>runtime</strong> settings take effect as soon as they are saved.</p>
<nav class="section-nav small mb-4">
  <strong>Configuration:</strong> <a href="#admin-ui">Admin UI</a> · <a href="#certificates">Certificates</a> · <a href="#site-defaults">Site defaults</a> · <a href="#rate-limits">Rate limits</a>
  <span class="mx-2">|</span>
  <strong>Runtime:</strong> <a href="#signin-protection">Sign-in protection</a> · <a href="#models">Models</a> · <a href="#ai">AI decisions</a> · <a href="#blocking">Blocking and trust</a> · <a href="#mail">E-mail</a> · <a href="#backups">Backups</a> · <a href="#mcp">MCP connector</a>
</nav>

<div class="settings-group col-xxl-10" id="configuration">
<h2 class="h5">Configuration <span class="badge text-bg-warning align-middle">applied with install.sh</span></h2>
<?= errors_box(isset($errors['global_save']) ? [$errors['global_save']] : (array_diff_key($errors, ['login' => 1, 'smtp_security' => 1, 'backup_pass' => 1, 'ai_base_url' => 1, 'check_base_url' => 1, 'verify_base_url' => 1, 'ai_aggressiveness' => 1]
    + array_fill_keys(array_map(fn($k) => "challenge_$k", array_keys(Validate::CHALLENGE)), 1)) ? ['Please correct the marked fields.'] : [])) ?>
<form method="post"><?= csrf_field() ?><input type="hidden" name="global_updated_at" value="<?= h(Settings::globalUpdatedAt() ?? '') ?>">
<div class="row g-3">
  <div class="col-lg-6">
    <?= $card('admin-ui', 'Admin UI', 'Where the UI answers and who may open it; password and code are always needed.') ?>
      <?= f_text('admin_host', 'Admin host name', $g['admin_host'], $errors, 'Empty: the UI answers by IP, to private addresses only. Once set and its certificate exists, the UI answers only there (and through the SSH tunnel). It may be the sign-in host of a Microsoft provider; that host\'s /oauth2/ stays public.') ?>
      <div class="mb-3"><span class="form-label d-block">Who may open the UI on the host name</span>
        <?= f_check('admin_access[]', 'LAN', in_array('lan', $g['admin_access'], true), '', 'lan') ?>
        <?= f_check('admin_access[]', 'Access links for the admin UI (Access page; needs the admin host name)', in_array('cleared', $g['admin_access'], true), '', 'cleared') ?>
        <?= f_check('admin_access[]', 'Client certificate', in_array('cert', $g['admin_access'], true), '', 'cert') ?>
        <?= f_check('admin_access[]', 'Everyone (password and code only)', in_array('public', $g['admin_access'], true), '', 'public') ?>
        <?= field_err($errors, 'admin_access') ?></div>
      <?= f_area('lan_ranges', 'LAN ranges', implode("\n", $g['lan_ranges']), $errors, 'Used by the LAN condition of the UI and of every site. One network per line.', 4) ?>
    <?= $end ?>
    <?= $card('certificates', 'Certificates', 'Let\'s Encrypt account details.') ?>
      <?= f_text('acme_email', 'Let\'s Encrypt e-mail (optional)', $g['acme_email'], $errors, 'Expiry warnings from Let\'s Encrypt. PSPM watches expiry anyway (Certificates page).') ?>
    <?= $end ?>
  </div>
  <div class="col-lg-6">
    <?= $card('site-defaults', 'Site defaults', 'TLS and response headers for every site that does not set its own.') ?>
      <?= f_select('tls_profile', 'TLS profile', $g['tls_profile'], ['intermediate' => 'intermediate (TLS 1.2 + 1.3)', 'modern' => 'modern (TLS 1.3 only)']) ?>
      <?= f_check('security_headers', 'Security headers (nosniff, Referrer-Policy, hide X-Powered-By)', (bool)$g['security_headers']) ?>
      <?= f_check('error_pages', 'PSPM error pages (403, 404, 429, 502, 503, 504)', (bool)$g['error_pages']) ?>
      <?= f_check('hsts_enabled', 'HSTS', (bool)$g['hsts']['enabled']) ?>
      <div class="row"><div class="col-md-6"><?= f_text('hsts_max_age', 'HSTS max-age (s)', $g['hsts']['max_age'], $errors, '', 'number') ?></div>
        <div class="col-md-6 pt-md-4"><?= f_check('hsts_sub', 'includeSubDomains', (bool)$g['hsts']['include_subdomains']) ?></div></div>
    <?= $end ?>
    <?= $card('rate-limits', 'Rate limits', 'Requests per second per address; a site chooses standard or strict.') ?>
      <div class="row">
        <div class="col-6"><?= f_text('std_rate', 'Standard: requests/s', $g['rate_standard']['rate'], $errors, '', 'number') ?></div>
        <div class="col-6"><?= f_text('std_burst', 'Standard: burst', $g['rate_standard']['burst'], $errors, '', 'number') ?></div>
        <div class="col-6"><?= f_text('strict_rate', 'Strict: requests/s', $g['rate_strict']['rate'], $errors, '', 'number') ?></div>
        <div class="col-6"><?= f_text('strict_burst', 'Strict: burst', $g['rate_strict']['burst'], $errors, '', 'number') ?></div>
      </div>
    <?= $end ?>
  </div>
</div>
<button class="btn btn-primary">Save configuration</button> <span class="small text-muted ms-2">Then mark it ready on <a href="/changes">Changes</a> and run <code>install.sh</code>.</span>
</form>
</div>

<div class="settings-group col-xxl-10 mt-5" id="runtime">
<h2 class="h5">Runtime <span class="badge text-bg-success align-middle">takes effect at once</span></h2>
<?= errors_box(array_intersect_key($errors, ['login' => 1, 'smtp_security' => 1, 'backup_pass' => 1, 'ai_base_url' => 1, 'check_base_url' => 1, 'verify_base_url' => 1, 'ai_aggressiveness' => 1])) ?>
<?php if (!Auth::reauthFresh()): ?>
<p class="small text-muted">Sending a stored key or password to another API URL or mail server asks for your password and code:
  <a href="/reauth?next=/settings">confirm it is you</a> first, then save. A new key typed with the new URL needs no confirmation.</p>
<?php endif; ?>
<form method="post" id="test-mail-form"><?= csrf_field() ?><input type="hidden" name="action" value="test_mail"></form>
<form method="post" autocomplete="off"><?= csrf_field() ?><input type="hidden" name="action" value="runtime">
<div class="row g-3">
  <div class="col-lg-6">
    <?= $card('signin-protection', 'Sign-in protection', 'Failed sign-ins to the UI from one address lead to a ban on every site.') ?>
      <div class="row">
        <div class="col-4"><?= f_text('max_failures', 'Failures', $login['max_failures'], $errors, '', 'number', 'login') ?></div>
        <div class="col-4"><?= f_text('window_mins', 'within (min)', intdiv((int)$login['window_secs'], 60), [], '', 'number') ?></div>
        <div class="col-4"><?= f_text('ban_hours', 'ban for (h)', intdiv((int)$login['ban_secs'], 3600), [], '', 'number') ?></div>
      </div>
    <?= $end ?>
    <?= $card('models', 'Models', 'One field group per model. Only pseudonymised evidence leaves the box; every call is in Security → AI log.') ?>
      <?= $modelGroup('main', 'ai', 'Scan verdicts, behaviour assessments and honeypot proposals. Empty model: AI off; honeypots and the guards keep working.', AI::model('main'),
          ['model_help' => 'e.g. a fast, inexpensive model',
           'after' => [f_text('ai_batch', 'Items per request', $ai['batch'], [], 'Addresses or findings per call (honeypot mining: 6 × as many paths); a request also stops at about 12 KB. '
               . 'Smaller requests answer faster. The verifier gets the same batches. 1–50.', 'number')]]) ?>
      <?php $ck = AI::model('check'); ?>
      <?= $modelGroup('check', 'check', 'Screens every attacker-written string (paths, user agents) before a model sees it. Its answer has one fixed type, '
          . '{label: safe|injection, score}; anything else counts as injection. Flagged strings are removed and the address is tagged. Off or failing: '
          . 'user agents are left out and only path-shaped paths are sent.', $ck, [
          'before' => [f_select('check_type', 'Type', $ck['type'], AI::CHECK_TYPES)],
          'model_help' => 'Decision model: e.g. typesafe/jev-1.14. Chat: the model id. Classifier: a name for the log and the cache. Empty: off.',
          'url_help' => 'Decision model: the decisions endpoint (empty: ' . AI::DECISIONS_URL . '). Classifier: the full URL that takes {"inputs": [...]}. Chat: the OpenAI-compatible base URL.',
          'same' => f_check('check_same', 'Same key as the main model (a chat check also uses its URL)', $ck['same_as_main']),
          'after' => [f_text('check_threshold', 'Injection from score', $ck['threshold'], [], '0.05–0.99; the score is the probability of an injection'),
              f_text('check_labels', 'Classifier labels that mean injection', $ck['positive_labels'], $errors, 'Classifier API only: a pattern over the labels, case-insensitive.')]]) ?>
      <?php $vf = AI::model('verify'); $mainM = AI::model('main');
      $oneModel = $ai['mode'] === 'enforce' && AI::configured('main') && !AI::configured('verify');
      $sameModel = $vf['model'] !== '' && $vf['model'] === $mainM['model'] && ($vf['same_as_main'] || $vf['base_url'] === $mainM['base_url']); ?>
      <?= $modelGroup('verify', 'verify', 'An independent second opinion on every automatic block, with the same evidence but not the first verdict. Both must say block; '
          . 'if they disagree, the address becomes a finding with the reaction time. Honeypot proposals count only when it agrees. Empty: off, as before.', $vf, [
          'before' => array_merge($oneModel ? ['<div class="alert alert-warning py-2 small mb-2">AI blocks on this box rest on one model. Set a verification model here: '
                  . 'an attacker then has to fool two models, and a mistake of one is caught by the other.</div>'] : [],
              $sameModel ? ['<div class="alert alert-warning py-2 small mb-2">The verification model is the main model at the same API: at temperature 0 that is a repetition, not a second opinion. '
                  . 'Choose a model of another family.</div>'] : []),
          'model_help' => 'Best from another model family than the main model, e.g. a stronger one. Empty: off.',
          'same' => f_check('verify_same', 'Same API URL and key as the main model', $vf['same_as_main'])]) ?>
    <?= $end ?>
    <?= $card('ai', 'AI decisions', 'How AI answers turn into blocks; these apply to every model.') ?>
      <?php $need = Blocks::evidenceNeeded(); ?>
      <?= f_text('ai_aggressiveness', 'Blocking aggressiveness', $ai['aggressiveness'], $errors, '0–1, default 0.5: 0 blocks only on overwhelming evidence, 1 on the first clear signs. '
          . 'Now the AI judges an address only after, within 24 hours, ' . $need['probes'] . ' requests by IP address or for unknown host names, '
          . $need['exploits'] . ' for exploit paths at a site, ' . $need['denied'] . ' refused or ' . $need['not_found'] . ' not found (or a mix), '
          . 'and blocks from confidence ' . Blocks::minConfidence() . '. Honeypots still block on the first hit; the unknown-host rule (Blocking and trust) keeps its own count.',
          'number', '', ['min' => '0', 'max' => '1', 'step' => '0.01']) ?>
      <?= f_check('ai_authorised', 'Also analyse authorised actors (pseudonymised; reported, never blocked)', (bool)$ai['analyse_authorised']) ?>
      <?= f_text('reaction_hours', 'Reaction time for risky findings (hours)', $ai['reaction_hours'], [], 'No reaction within this time blocks the (untrusted) address.', 'number') ?>
      <?= f_check('watch_locks', 'A watch verdict locks the address: the browser challenge on every site until it is solved', (bool)($ai['watch_locks'] ?? true)) ?>
      <?= f_text('lock_hours', 'A lock lasts (hours)', $ai['lock_hours'] ?? 24, [], 'Also for honeypot and unknown-host hits a browser made while following another page. 1–168; a solved challenge ends it earlier.', 'number') ?>
      <?= f_text('round_minutes', 'AI time per analysis round (minutes)', intdiv((int)$ai['round_budget'], 60), [], 'After this, no new batch starts; the rest comes back in the next round (every 4 minutes). 1–60.', 'number') ?>
    <?= $end ?>
  </div>
  <div class="col-lg-6">
    <?= $card('blocking', 'Blocking and trust', 'Automatic blocks, honeypots, the firewall, and how long authorisations last.') ?>
      <div class="row"><div class="col-6"><?= f_text('unknown_threshold', 'Unknown host names before a block', $uh['threshold'] ?? 5, [], '0 turns the rule off', 'number') ?></div>
        <div class="col-6"><?= f_text('unknown_window', 'within (minutes)', intdiv((int)($uh['window'] ?? 3600), 60), [], '', 'number') ?></div></div>
      <?= f_check('traps_enabled', 'Honeypots', (bool)(Settings::get('traps', [])['enabled'] ?? true)) ?>
      <?= f_check('firewall_enforcement', 'Firewall enforcement (blocks and blocklists drop on every port)', (bool)Settings::get('firewall_enforcement')) ?>
      <?= f_text('authorised_days', 'Authorised addresses expire after (days without a new authorisation)', (int)(Settings::get('trust', [])['authorised_days'] ?? 7), [], 'Default 7. An authorisation counts on the site it happened on.', 'number') ?>
      <?= f_text('firewall_share', 'Firewall share of an automatic block', Blocks::firewallShare(), $errors, '0–1, default 0.5: the firewall drops the address for this share of the block, nginx refuses it for all of it. '
          . 'What a blocked address still sends is counted; exploit requests bring the firewall back and step the block up. 1: the firewall for the whole block, as before. Blocks escalate 1 → 7 → 90 days.',
          'number', '', ['min' => '0', 'max' => '1', 'step' => '0.05']) ?>
      <?= f_text('behaviour_hours', 'Search for risky behaviour every (hours)', Behaviour::intervalHours(), [], 'Default 12. Looks at the last 24 hours each time. Reaction deadlines and reminders are checked every 4 minutes regardless.', 'number') ?>
      <?= f_check('pki_strict', 'Strict certificates: from a CA that PSPM issues with, only certificates PSPM issued count', (bool)(Settings::get('pki', [])['strict'] ?? true)) ?>
    <?= $end ?>
    <?php $ch = Settings::challenge(); $hashes = (($ch['count_min'] + $ch['count_max']) / 2) * 16 ** $ch['difficulty']; ?>
    <?= $card('challenge', 'Browser challenge', 'The proof of work of sites and routes whose access has the condition Browser challenge. One setting for every site.') ?>
      <div class="row"><div class="col-4"><?= f_text('challenge_difficulty', 'Difficulty', $ch['difficulty'], $errors, '1–6 leading hex zeros; each step costs 16 times more', 'number') ?></div>
        <div class="col-4"><?= f_text('challenge_count_min', 'Nonces, from', $ch['count_min'], $errors, '1–10', 'number') ?></div>
        <div class="col-4"><?= f_text('challenge_count_max', 'to', $ch['count_max'], $errors, 'random in between', 'number') ?></div></div>
      <div class="row"><div class="col-6"><?= f_text('challenge_ttl', 'A challenge is valid for (seconds)', $ch['ttl'], $errors, '60–1800', 'number') ?></div>
        <div class="col-6"><?= f_text('challenge_pass_hours', 'A pass lasts (hours)', $ch['pass_hours'], $errors, '1–720; then the browser solves again', 'number') ?></div></div>
      <div class="form-text">Now about <?= h(number_format($hashes)) ?> hashes on average: around <?= h(Validate::challengeSeconds($hashes)) ?> on a laptop,
        several times longer on a phone. A script costs about the same, and a headless browser solves it like any other: the challenge keeps out clients
        that do not run JavaScript. Defaults: difficulty 4, 1–5 nonces, 300 s, 24 h.</div>
    <?= $end ?>
    <?= $card('mail', 'E-mail notifications', 'SMTP relay for findings, health problems and account events. Each user sets their address under Account.') ?>
      <div class="row"><div class="col-8"><?= f_text('smtp_host', 'Host', $smtp['host'], [], 'Empty: no e-mail') ?></div><div class="col-4"><?= f_text('smtp_port', 'Port', $smtp['port'], [], '', 'number') ?></div></div>
      <?= f_select('smtp_security', 'Security', $smtp['security'], ['starttls' => 'STARTTLS (port 587)', 'tls' => 'TLS (port 465)', 'none' => 'none (relay at a private address only)'], $errors) ?>
      <div class="row"><div class="col-6"><?= f_text('smtp_user', 'User (optional)', $smtp['user'], [], '') ?></div>
        <div class="col-6"><?= f_text('smtp_pass', 'Password' . ($smtp['pass_enc'] ? ' (set)' : ''), '', [], 'Sent only over TLS', 'password', '', ['autocomplete' => 'new-password']) ?></div></div>
      <?= f_text('smtp_from', 'Sender', $smtp['from'], [], 'Default: pspm@' . pspm_conf('BOX_FQDN', 'this-box')) ?>
      <?= f_text('smtp_extra', 'Extra recipients for findings and health', implode(' ', $smtp['extra']), [], 'Addresses that are not users, e.g. a team mailbox') ?>
      <div class="input-group input-group-sm"><input class="form-control" form="test-mail-form" name="test_to" placeholder="send a test mail to …" value="<?= h($u['email'] ?? '') ?>">
        <button class="btn btn-outline-secondary" form="test-mail-form">Send test e-mail</button></div>
      <div class="form-text">Uses the saved settings: save first.</div>
    <?= $end ?>
    <?= $card('backups', 'Backups', 'Nightly at 03:17: a database dump and a JSON export whose secrets are encrypted with this passphrase.') ?>
      <?= f_text('backup_pass', 'Passphrase for the secrets in nightly backups' . (Settings::get('backup', [])['passphrase_enc'] ?? '' ? ' (set)' : ''), '', $errors, 'At least 16 characters. Keep it outside this box: without it the secrets in a backup cannot be restored.', 'password', '', ['autocomplete' => 'new-password']) ?>
    <?= $end ?>
  </div>
</div>
<button class="btn btn-primary">Save runtime settings</button>
</form>
<form method="post" class="mt-4 col-lg-6" action="/settings"><?= csrf_field() ?><input type="hidden" name="action" value="mcp">
  <?= $card('mcp', 'MCP connector', 'When on, MCP clients such as Claude Code and VS Code chat reach PSPM at /mcp with a token from MCP connector → Tokens; when off, every call is refused.') ?>
    <?= f_check('mcp_enabled', 'Switched on', Mcp::enabled(), 'Off by default. Switching off keeps the tokens, but none of them works until it is switched on again.') ?>
    <button class="btn btn-primary btn-sm">Save</button>
    <span class="small text-muted ms-2">Tokens, the reference of every tool and the client setup: <a href="/connector">MCP connector</a>.</span>
  <?= $end ?>
</form>
</div>
<?php page_end();
