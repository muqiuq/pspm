// PSPM UI behaviour. Loaded as a file (strict CSP: no inline scripts).
(function () {
  'use strict';

  // QR code for TOTP enrolment, drawn locally (the secret never leaves the browser).
  var qr = document.getElementById('qr');
  if (qr && window.qrcode) {
    var q = window.qrcode(0, 'M');
    q.addData(qr.getAttribute('data-otpauth'));
    q.make();
    var img = document.createElement('img');
    img.src = q.createDataURL(5, 2);
    img.alt = 'QR code for your authenticator app';
    qr.appendChild(img);
  }

  // Repeatable rows: <div data-rows="x"> + <template data-template="x"> + [data-add-row="x"].
  var counter = 1000;
  document.addEventListener('click', function (e) {
    var t = e.target;
    var add = t.closest('[data-add-row]');
    if (add) {
      var name = add.getAttribute('data-add-row');
      var tpl = document.querySelector('template[data-template="' + name + '"]');
      var box = document.querySelector('[data-rows="' + name + '"]');
      if (tpl && box) {
        var html = tpl.innerHTML.replace(/__i__/g, String(counter++));
        box.insertAdjacentHTML('beforeend', html);
      }
      return;
    }
    var rm = t.closest('[data-remove-row]');
    if (rm) { var row = rm.closest('[data-row]'); if (row) row.remove(); return; }
    var mv = t.closest('[data-move]');
    if (mv) {
      var r = mv.closest('[data-row]');
      if (mv.getAttribute('data-move') === 'up' && r.previousElementSibling) r.parentNode.insertBefore(r, r.previousElementSibling);
      if (mv.getAttribute('data-move') === 'down' && r.nextElementSibling) r.parentNode.insertBefore(r.nextElementSibling, r);
      return;
    }
    var cp = t.closest('[data-copy]');
    if (cp) {
      var src = document.querySelector(cp.getAttribute('data-copy'));
      if (src) {
        src.select();
        if (navigator.clipboard) navigator.clipboard.writeText(src.value); else document.execCommand('copy');
        var old = cp.textContent; cp.textContent = 'Copied'; setTimeout(function () { cp.textContent = old; }, 1500);
      }
    }
  });

  // Colour mode switch (theme.js keeps the choice and applies it).
  function markTheme() {
    var c = window.pspmTheme ? window.pspmTheme.choice() : 'auto';
    document.querySelectorAll('[data-theme-set]').forEach(function (b) {
      var on = b.getAttribute('data-theme-set') === c;
      b.classList.toggle('active', on);
      b.setAttribute('aria-pressed', on ? 'true' : 'false');
    });
  }
  document.addEventListener('click', function (e) {
    var b = e.target.closest && e.target.closest('[data-theme-set]');
    if (b && window.pspmTheme) { window.pspmTheme.set(b.getAttribute('data-theme-set')); markTheme(); }
  });
  markTheme();

  // Confirmation for dangerous buttons: <form data-confirm="…">.
  document.addEventListener('submit', function (e) {
    var f = e.target;
    var msg = f.getAttribute && f.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  // Access policy presets fill in the condition checkboxes.
  document.querySelectorAll('[data-preset-target]').forEach(function (sel) {
    sel.addEventListener('change', function () {
      if (!sel.value) return;
      var want = sel.value.split(',');
      document.querySelectorAll('input[name="conditions[]"]').forEach(function (cb) { cb.checked = want.indexOf(cb.value) >= 0; });
    });
  });

  // A freshly issued .p12 is in the page itself (no second request, nothing cached).
  var p12 = document.getElementById('p12dl');
  if (p12) {
    var save = function (e) {
      if (e) e.preventDefault();
      var bin = atob(p12.getAttribute('data-b64')), buf = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      var a = document.createElement('a');
      a.href = URL.createObjectURL(new Blob([buf], { type: 'application/x-pkcs12' }));
      a.download = p12.getAttribute('data-name');
      document.body.appendChild(a); a.click(); a.remove();
    };
    p12.addEventListener('click', save);
    if (p12.getAttribute('data-autostart')) save();
  }

  // MCP tokens: "expires in 5 h 12 min", counted down from the seconds the server gave (the browser's clock does not matter).
  // The words are mcp_left() in lib/layout.php.
  var lefts = document.querySelectorAll('[data-left]');
  if (lefts.length) {
    var t0 = Date.now();
    var words = function (s) {
      if (s <= 0) return 'expired';
      var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
      if (h > 0) return h + ' h ' + m + ' min';
      return m > 0 ? m + ' min' : s + ' s';
    };
    var tick = function () {
      var gone = Math.floor((Date.now() - t0) / 1000);
      lefts.forEach(function (el) { el.textContent = words(parseInt(el.getAttribute('data-left'), 10) - gone); });
    };
    setInterval(tick, 1000);
  }

  // MCP connector → Tools: the search box filters the tools by every word typed (name, description, parameters, examples).
  var search = document.querySelector('[data-tool-search]');
  if (search) {
    var tools = Array.prototype.slice.call(document.querySelectorAll('[data-tool]'));
    tools.forEach(function (t) { t.pspmText = t.textContent.toLowerCase(); });
    var count = document.querySelector('[data-tool-count]'), none = document.querySelector('[data-tool-none]');
    var filter = function () {
      var want = search.value.toLowerCase().split(/\s+/).filter(Boolean), shown = 0;
      tools.forEach(function (t) {
        var ok = want.every(function (w) { return t.pspmText.indexOf(w) >= 0; });
        t.hidden = !ok;
        if (ok) shown++;
      });
      document.querySelectorAll('[data-tool-group]').forEach(function (g) { g.hidden = !g.querySelector('[data-tool]:not([hidden])'); });
      if (count) count.textContent = (want.length ? shown + ' of ' : '') + tools.length + (tools.length === 1 ? ' tool' : ' tools');
      if (none) none.hidden = shown > 0;
    };
    search.addEventListener('input', filter);
    if (search.value) filter();
  }

  if (window.bootstrap) document.querySelectorAll('[data-bs-toggle="tooltip"]').forEach(function (el) { new window.bootstrap.Tooltip(el); });
})();
