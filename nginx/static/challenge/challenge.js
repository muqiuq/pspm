// The browser challenge (docs/browser-challenge.md §4.6): solve PBC's proof of work in Web
// Workers, one index per worker, then submit the form with nonces[] as PBC's page does.
(() => {
    'use strict';
    const form = document.getElementById('pspm-pow');
    const status = document.getElementById('pspm-status');
    const error = document.getElementById('pspm-error');
    const retry = document.getElementById('pspm-retry');
    if (!form || !status) return;
    const salt = form.elements.salt.value;
    const difficulty = parseInt(form.elements.difficulty.value, 10);
    const count = parseInt(form.elements.count.value, 10);
    const workers = [];
    let stopped = false;

    const fail = (why) => {
        stopped = true;
        workers.forEach((w) => w.terminate());
        document.body.classList.add('pspm-done');
        status.textContent = 'The browser check could not finish.';
        error.textContent = why;
        error.hidden = false;
        retry.hidden = false;
    };
    retry.addEventListener('click', () => window.location.reload());
    if (!(difficulty >= 1 && count >= 1 && /^[0-9a-f]{32}$/.test(salt))) { fail('The page is incomplete. Reload it.'); return; }
    if (typeof Worker !== 'function') { fail('Your browser does not support web workers, which this check needs.'); return; }

    const slow = setTimeout(() => { if (!stopped) status.textContent = 'Still working…'; }, 20000);
    const nonces = new Array(count);
    let next = 0;
    let done = 0;

    const submit = () => {
        clearTimeout(slow);
        for (const n of nonces) {
            const input = document.createElement('input');
            input.type = 'hidden';
            input.name = 'nonces[]';
            input.value = n;
            form.appendChild(input);
        }
        status.textContent = 'Done. Forwarding…';
        form.submit();
    };

    const start = () => {
        if (stopped || next >= count) return;
        const index = next++;
        let w;
        try { w = new Worker('/.pspm/challenge/worker.js'); } catch (e) { fail('The check could not start.'); return; }
        workers.push(w);
        w.onmessage = (e) => {
            w.terminate();
            if (stopped) return;
            nonces[index] = String(e.data.nonce);
            if (++done === count) submit(); else start();
        };
        w.onerror = (e) => { e.preventDefault(); fail('The check stopped with an error.'); };
        w.postMessage({ salt, index, difficulty });
    };

    const parallel = Math.max(1, Math.min(count, navigator.hardwareConcurrency || 2, 4));
    for (let i = 0; i < parallel; i++) start();
})();
