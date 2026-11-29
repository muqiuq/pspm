// The browser challenge's worker against the shared vectors (docs/browser-challenge.md §7):
//   node tests/challenge-vectors.js
// SHA-256 of fixed inputs (one and two blocks) and the first nonce from 0, as PHP and Lua find it.
'use strict';
const path = require('path');
const { sha256hex, solve } = require(path.join(__dirname, '../nginx/static/challenge/worker.js'));
const v = require(path.join(__dirname, 'fixtures/challenge.json'));
let n = 0, fails = 0;
const eq = (got, want, what) => { n++; if (got !== want) { fails++; console.log(`FAIL ${what}: got ${got}, want ${want}`); } };
for (const [input, hash] of v.sha256) eq(sha256hex(input), hash, `sha256 of ${input.length} characters`);
for (const s of v.solve) eq(solve(s.salt, s.index, s.difficulty), s.nonce, `first nonce ${s.salt}:${s.index} difficulty ${s.difficulty}`);
console.log(`${n} checks, ${fails} failed`);
process.exit(fails ? 1 : 0);
