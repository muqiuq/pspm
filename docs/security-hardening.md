# Security hardening after the review of 2026-11-29: plan

Status: **built** (2026-11-30): every section of §13 is built (§1–§11); the open questions decided
(§15). Before the release: the upgrade test of §14 in the `pspm-box` image. Each built section carries a *Built:* note where the build differs. Complements the plan
§6.3 (applying), §7.5 (access policy), §7.6 (validation and rendering), §11, §13, §14,
§15 and [security-ai-improvements.md](security-ai-improvements.md). Where it differs from
them, this document wins once built. Each section names what it changes, what an existing
box sees on the day it updates, and the tests. §12 goes through every interface an update
touches.

[The 15 December review](security-analysis-2026-12-15.md) updates the rules below.
In schema 10, AI and behaviour enforcement, including watch locks and automatic
trap activation, requires enforce mode. An unresolved verifier disagreement always
requires review. Access links grant a web exemption only for the life of the clearance.

## Summary

- **Request shape and a graded response.** Browsers tag every request with `Sec-Fetch-*`
  headers that no web page can set or remove. A request that *could* have been caused by
  another web page (a browser, cross-site) is never answered with a block: it gets the
  **challenge lock**, a new state in nginx that answers everything from that address with
  the browser challenge until it is solved. Honeypots, the unknown-host rule, the AI's
  *watch* and the evidence for a block all learn this distinction (§1).
- **The gate also runs after internal redirects**, so a backend's `X-Accel-Redirect`
  cannot reach a protected route (§2).
- **Breakers per source, with automatic recovery**, and **network subjects**: siblings in
  one IPv6 /48 or IPv4 /24 with one signature are judged, blocked and counted as one (§3).
- **Honeypot learning** gets a fixed denylist, a veto from the shadow phase, a stricter
  notion of "attacker", and the standard track whenever no verifier confirms (§4).
- **Trust per site** and 7 days by default for new authorisations (§5).
- **Deadline blocks** of volume patterns stay in nginx (§6).
- **The models:** a verifier is expected for *enforce* (warned, never forced on an existing
  box), no free text without a working injection check, early re-judgement when evidence
  grows, and four small fixes (§7).
- **Settings:** sending a stored secret to a new destination needs password and code (§8).
- **A replay harness** and precision figures per model and source (§9).
- **The apply path**, the four most severe findings of the review and the first to build
  (§10): the renderer renders the checked document, not the stored one; a refused apply is
  never re-applied by the certificate step, and the re-apply is pinned to the confirmed
  revision; deleting a CA keeps its revocations in force; the review flags every change
  that widens access, per path, and every change to a CA.
- **Blocks** (§11): an automatic block drops at the firewall for **half** its length and in
  nginx for all of it, so an address that keeps attacking is seen, counted and escalated
  instead of being invisible; the third escalation step becomes **90 days**; a new
  *Addresses* tab shows the history and the figures of every address.
- **Compatibility:** one additive migration, no change an old nginx release or an old app
  release cannot live with, and a list of the behaviour changes an admin sees (§12).

## 1. Request shape and the challenge lock

### 1.1 Why headers can spare a request but never condemn one

The honeypot finding of the review: an `<img src="https://site/.env">` on any page makes
every visitor's browser request a trap path from the visitor's own address, and the
visitor is blocked on every port. The objection to a `Sec-Fetch` check: *a scanner can just
send the header.* Both are right, and they are about two different attackers.

| | The scanner **S** (wants to stay unblocked) | The page author **F** (wants other people blocked) |
|---|---|---|
| chooses the path | yes | yes |
| chooses the headers | any | **no**: the browser sets `Sec-Fetch-Mode/Site/Dest` itself; a page can neither set nor remove them (forbidden request headers) |
| `Sec-Fetch-Site` it can produce | any | only `cross-site` |
| can run JavaScript on our origin, i.e. solve the browser challenge | yes, at a cost per solution | no |
| sends the headers at all | only if it wants to | always over HTTPS (Chrome 76, Firefox 90, Safari 16.4 and later); **never over plain HTTP** |

So:

- A rule that uses the headers to **spare** a request helps F's victims, and helps S only if
  S forges the headers. What S gains by forging must therefore be bounded and acceptable.
- A rule that uses the headers to **condemn** a request is worthless: S leaves them out.
- A victim must never meet a consequence that F can trigger and the victim cannot undo.

The design follows from this: a trap hit that could have come from a victim's browser is
never a block. It is a **lock**, which a browser undoes by solving one proof of work and a
scanner cannot undo without doing the work for every hit.

### 1.2 Request shape

One classification, computed the same way in Lua and in PHP, from `Sec-Fetch-Mode` and
`Sec-Fetch-Site`:

| shape | when | who sends it |
|---|---|---|
| `none` | no `Sec-Fetch-Mode` | scripts, tools, old browsers, every request over plain HTTP |
| `browser` | a mode, and site `same-origin`, `same-site` or `none` | a browser on its own: a typed URL, a bookmark, a link inside the site |
| `xs` | a mode, and site `cross-site` | a browser following another site's page: an image, script, frame or link there |

- **Log:** the security log gets two fields, `"sfm":"$http_sec_fetch_mode"` and
  `"sfs":"$http_sec_fetch_site"` (`nginx/static/http.conf`). PHP classifies from them;
  a line without the fields is `none`, which is today's behaviour.
- **Lua:** `pspm.shape()` reads the two request headers. Values outside the known
  vocabulary count as `none`.

### 1.3 The lock

A locked client key (IPv4 address or IPv6 /64) is answered on **every site** of the box with
the browser challenge until it solves one.

- **State:** a shared dict `pspm_suspect` (new `lua_shared_dict`, 8 MB), key → lock time,
  TTL *lock hours* (setting, default 24, in the `meta` snapshot). Nothing is written to the
  database or a snapshot on the request path; a reload keeps the dict, a restart ends the
  locks, which is harmless.
- **Check** in `gate.lua`, after the ban check and before the policy, for keys that are
  not exempt (private, LAN, cleared for this site, a certificate in scope, trusted for this
  site, §5): a browser navigation gets the challenge page, anything else 403; the outcome
  is `locked`. The challenge's own locations (`/.pspm/challenge/`), ACME, the sign-in
  host's `/oauth2/` and the admin and loopback servers are never locked.
- **Unlock:** a solved challenge (`pow.verify`, after the pass) deletes the lock for the
  key. A pass cookie counts only if it was issued after the lock: its issue time is
  `expires − pass lifetime`; an older pass does not unlock. So a scanner that solved once
  solves again after every trap it hits; a person solves once at their next visit.
- **Who locks:** `block.lua` (§1.4), `unknown.lua` (§1.4), the scan job for *watch*
  verdicts (§1.6) through `GET /pspm-sync?lock=<key>&hours=<n>` on the loopback server,
  and an admin unlock through `?unlock=<key>` (`sync.lua`; loopback only, as today).
- **Rendering:** the challenge locations are rendered on **every site listener**, not only
  where a route uses `challenge` (`Renderer::routes`). The key exists on every box
  (`install.sh` creates `/etc/pspm/challenge.key`). Static files and the verify handler are
  public and outside the sign-in already.
- **Visibility:** `/pspm-sync?status=1` reports the number of locks; the Security page
  shows it and offers *Unlock* for an address; the AI log and the security log show
  `locked`, `trap-lock:<id>` and `unknown-lock` outcomes.

### 1.4 Honeypots and the unknown-host rule, by shape

| shape | trap hit (`block.lua`) | unknown host names (`unknown.lua`) |
|---|---|---|
| `none` | as today: blocked in nginx at once, firewall within a minute, 1 → 7 → 90 days with the firewall for half of it (§11) | as today: 5 within an hour block |
| `browser` | as today | as today |
| `xs` | **lock**, outcome `trap-lock:<id>`; never a block from this hit, never the firewall | **lock** after the same threshold, outcome `unknown-lock` |

- **Plain HTTP:** the redirect-only port-80 servers of TLS sites check blocks but **no
  longer check traps**: a scanner that follows the redirect meets the trap on HTTPS with the
  headers present, one that does not follow it is harmless. Sites served over plain HTTP
  only, and the catch-all servers on port 80, keep today's behaviour, because no browser
  sends `Sec-Fetch` there (§1.7).
- **What S gains by forging** `Sec-Fetch-Mode: no-cors` and `Sec-Fetch-Site: cross-site`:
  a lock instead of a block. Its next request to any site is the challenge or 403; to go
  on it solves a proof of work, and the next trap locks it again. It escapes the firewall
  drop on the other ports and the escalation. Accepted: the firewall drop for web scanners
  was a bonus; SSH has keys and bans of its own, and such a scanner still appears in the
  AI's evidence (§1.5).
- **What F can still do:** lock people. A locked person solves one challenge at their
  next visit. A page F keeps online re-locks them at every visit to F's page; each unlock is
  one solution. Nobody loses a port or a day.

### 1.5 Shape in the scan job's evidence

- **Ingest** (`SecScan::ingest`): per key and hour, `xs` requests are counted apart:
  `xs_req`, `xs_exploits`, `xs_trap`, `xs_unknown`. The counters the thresholds use
  (`exploits`, `unknown`, `denied`, `s404`) count non-`xs` requests only. The same split in
  `behaviour_hours` (`xs_req`), so detectors never fire on what another page caused.
- **Traps:** `xs` hits of shadow and active traps are logged but count nowhere: no vote,
  no attacker, no veto (§4.2), no `attack_paths` entry.
- **Candidates:** the evidence (`Blocks::evidence`) is computed from non-`xs` counts, so a
  key that only did what another page made it do is never sent to a model.
- **Prompt:** one fact per subject, `cross_site_subresource_requests: n`, with the sentence
  that such requests are caused by other web pages and are never a reason to block.
- **Guard:** `Blocks::guard` learns a new reason, *only cross-site requests*: a key whose
  suspicious evidence is `xs` only cannot be blocked by a verdict, a behaviour finding, a
  deadline or a network subject (§3.2). Whatever a model answers, it ends at a lock.

### 1.6 *watch* locks; evidence growth re-judges

- A *watch* verdict at or above the block confidence locks the key for *lock hours*
  (setting *AI decisions → watch locks*, default on). Today *watch* does nothing. A browser
  pays one solution; a script is shut out of the web ports until the next judgement.
- A subject is sent again before the 6-hour pause when its evidence score is at least
  twice the score at its last verdict, or when it gained an exploit tag it did not have.
  The score and the tags are stored in the verdict's `evidence` JSON (no schema change;
  older rows without a score keep the 6 hours).

### 1.7 Residual risks, accepted

- Browsers without Fetch Metadata (Safari before 16.4, some privacy extensions that strip
  the headers) look like scripts: a trap hit from them blocks as today.
- Plain-HTTP sites and requests by IP over port 80 cannot tell shapes apart (§1.4). A page
  served over HTTP can still make a visitor hit `http://<box>/` five times; a page over
  HTTPS cannot (mixed-content rules upgrade or refuse the request). TLS for every site is
  the fix, and it is the default.
- A lock applies to the whole client key: a household behind one address loses API
  clients (403) until someone opens a page and solves. Bounded, visible, and far from a
  firewall block of a day.

*Built (2026-11-30), §1.2–§1.6:* `pspm.shape()` and `IP::shape()`; the dict
`pspm_suspect`, `pspm.lock/locked/unlock/locks`, `/pspm-sync?lock=|unlock=` (client keys
only) and `State::lock/unlock`; the lock check in `gate.lua` with `pow.pass_since()`, and
`pow.verify` unlocking; `block.lua` and `unknown.lua` lock on shape `xs`; `$pspm_notraps` on
the port-80 servers of TLS sites; the challenge locations on every site listener;
`sfm`/`sfs` in the security log and the `xs_*` counters in `SecScan::ingest` (activity and
behaviour features), with `xs` requests kept out of tags, paths, user agents and attack
paths; `cross_site_subresource_requests` and `evidence_score` in the prompt; a *watch* at
or above the block confidence locks (`ai.watch_locks`, `ai.lock_hours`, Settings → AI
decisions); the 6-hour pause gives way when the evidence doubles or a new exploit tag
appears; the Security overview shows the locks and unlocks an address. The gate does not
exempt private addresses from the lock: no automatic path can lock one (private addresses
never trip traps, the unknown-host rule or the AI), so an exemption would only have made
the lock untestable from loopback. Tests: `tests/unit/run.php` (shape),
`tests/security-check.php` (counters, never a candidate, no attack path),
`tests/nginx-check.sh` (the lock from `/pspm-sync`, solving, a pass from before the lock,
a script blocked and a cross-site browser locked at the same trap).

## 2. The gate after internal redirects (X-Accel-Redirect)

`gate.lua` returns early for every internal request. That is right for the sign-in
check's subrequest and for the error pages, but an `X-Accel-Redirect` header from a
backend on a looser route also redirects internally, to any route of the site, and the
target route's policy is never checked.

- **Change** (`lua/gate.lua`): skip only subrequests (`ngx.is_subrequest`) and the error
  pages (`/.pspm/error/`, so the recorded outcome stays). After any other internal
  redirect the gate runs again: nginx re-runs the rewrite phase of the target location, so
  `$pspm_allow` and `$pspm_signin` are the target's, and the decision and the outcome are
  recorded for the request that is actually served. `block.lua` keeps its skip: blocks and
  traps were checked on the original request.
- **Unchanged:** `X-Accel-Redirect` stays usable. The renderer gives backends no
  `internal` locations, so its only targets are the site's routes, now policed.
- **Tests:** `tests/echo-backend.php` answers a special path with
  `X-Accel-Redirect: /site2/`; the box test expects the sign-in redirect or 403 of
  `/site2/`, not its content. `tests/nginx-check.sh` renders the fixture with such a route.
- *Built (2026-11-30):* `gate.lua` skips `ngx.is_subrequest` and `/.pspm/error/` only. In
  the strip fixture of `nginx-check.sh`, `/site1/accel-protected` makes the echo backend
  redirect to the LAN-only `/site3/`: 403; `/site1/accel-public` lands in the public
  `/site2/` and is served, so the feature itself keeps working.

## 3. Breakers per source, automatic recovery, network subjects

### 3.1 Breakers

Today one boolean (`scan.breaker_tripped`) stops AI and behaviour blocks until an admin
resets it, and its daily count of 300 includes trap and unknown-host blocks; the trap
breaker (200 in an hour) puts every trap back into shadow. One IPv6 /48 gives an outsider
enough client keys to trip both.

| source | window and cap | when tripped |
|---|---|---|
| decisions (`ai`, `behaviour`) | 50 per run, 300 per 24 h, **networks counted once** (§3.2) | decisions pause 6 h; a second trip within 24 h pauses 24 h; red on the dashboard; one mail |
| `trap` | 200 per hour, networks counted once | **trap blocking pauses** 6 h: active traps answer like shadow ones (`trap-paused:<id>`, scored, no block); pinned traps keep blocking |
| `unknown-host` | 200 per hour, networks counted once | pauses 6 h |

- **State:** `scan.breakers = {source: {at, until, trips}}`. `breaker_tripped` stays as a
  derived boolean, *decisions paused*, so the dashboard, `notify.php`, the Security page
  and MCP `get_security` keep their meaning. *Reset* clears every pause. A legacy
  `breaker_tripped: true` with no `breakers` entry counts as decisions paused until reset,
  exactly as today.
- **Trap pause in nginx:** `meta` gets `traps_pause_until`; pinned trap ids go into the
  `traps` snapshot header (`# pinned 1,5,9`). An older Lua ignores both.

### 3.2 Network subjects

A scanner that spreads one request per /64 never reaches a threshold today, and 300 of
its /64s trip the breakers.

- **Grouping** (`SecScan::analyse`, before the candidates): keys of one IPv6 /48 or IPv4
  /24 form a network subject when at least 8 of them have suspicious evidence (any
  non-`xs` probe, exploit, denial or not-found) and share a signature: the same user-agent
  product, or half of their paths in common. None of them may be private, never-blocked,
  trusted, cleared or authorised; then there is no network subject.
- **Judged as one:** the summed counts go to the model as `net-N`; the evidence threshold
  applies to the sum. A block applies to the network (nginx and firewall; the agent accepts
  /16 and /32 and wider, `cidr_lookup` follows the published lengths), never wider than /48
  or /24, with the usual escalation by network key.
- **Counted as one:** the breakers of §3.1 and the trap breaker count distinct networks
  (`set_masklen` in SQL), not keys.

*Built (2026-11-30), §3.1 and §3.2:* `Blocks::breakers/paused/trip/resetBreakers/
checkBreakers` with `scan.breakers`, the legacy `breaker_tripped` read as the decisions
paused until a reset and written as a derived flag; `auto()` trips the decisions, the
hourly check (every analysis round) trips the honeypots and the unknown-host rule; the
meta snapshot carries `traps_pause_until` and `unknown_pause_until`, the traps snapshot
header the pinned ids; `block.lua` answers `trap-paused:<id>` and lets the request through
like a shadow hit, `unknown.lua` refuses without counting. The trap breaker no longer
shadows every trap. `SecScan::networkSubjects()` groups the untrusted keys of a /48 or /24
with suspicious evidence (8 or more, the same user-agent product or one path in half of
them) into a subject `net-N` with `addresses`; it is judged, blocked (`Blocks::guard` and
`add` take the cidr) and escalated as the network, and its siblings are not judged apart;
no lock for a network. Tests: `tests/unit/run.php` (grouping), `tests/security-check.php`
(the breakers, networks counted once, the meta snapshot), `tests/traps-check.php`,
`tests/ai-check.php` (a /48 blocked as one), `tests/nginx-check.sh` (a paused trap, a
pinned one).

## 4. Honeypot learning

### 4.1 Paths that are never traps

`Traps::NEVER` (code): all of `/.well-known/` (today only `acme-challenge` is excluded),
`/apple-touch-icon*`, `/apple-app-site-association`, `/favicon*`, `/robots.txt`,
`/sitemap*`, `/ads.txt`, `/app-ads.txt`, `/humans.txt`, `/security.txt`,
`/browserconfig.xml`, `/manifest.json`, `/site.webmanifest`, `/manifest.webmanifest`,
`/sw.js`, `/service-worker.js`, `/opensearch.xml`, `/crossdomain.xml`, `/.pspm/`, `/`,
`/index.html`.

- `Traps::validPath` refuses them, for the model and for an admin (with the reason). A
  prefix trap is refused when any of these paths starts with it.
- **Sweep:** the first `maintain()` after the update sets existing traps that match to
  `rejected` with the note *browser or crawler path*, lists them in one audit entry and one
  notification, and remembers the sweep in `scan_state`.

### 4.2 The shadow phase as evidence: the ordinary-visitor veto

Today shadow is a timer. It becomes a test: *does anybody who looks like an ordinary
visitor request this path?*

- **Record** (`SecScan::ingest`): every non-`xs` `trap-shadow:<id>` hit goes into
  `trap_shadow_hits (trap_id, ip, day, hits)` (migration, §12.1).
- **Ordinary visitor**, judged at `maintain()` from `ip_activity` of that key and day: the
  key is private, LAN, cleared, trusted or authorised; **or** it was served at least 5
  answers that were neither refused nor 404, fewer than 20 % of its requests were 404, it
  had no denial, and it carried no exploit tag other than the trap's own path.
- **Veto:** one ordinary visitor in shadow puts the trap back to `proposed` with zero votes
  and the note *requested by an ordinary visitor*; three vetoes in 30 days make it
  `rejected`. An iPhone fetching `/apple-touch-icon-precomposed.png` after ten pages is
  exactly this case, and the denylist is the belt to this brace.
- **Active traps:** a non-`xs` hit from a key that was an ordinary visitor in the previous
  24 hours disables the trap (unless pinned), lifts the block when the trap was its only
  reason, and notifies. Pinned traps are the admin's word; they are never disabled by this.

### 4.3 Promotion

- **Attackers** (`Traps::attackers`): only *known-bad* keys count, i.e. keys that carry an
  exploit tag, a denial or a block in the last 30 days (`ip_activity`, `block_history`).
  Distinct addresses that merely got a 404 do not.
- **Fast track:** 1 vote, **3** known-bad attackers (today 2), **2 h** in shadow (today
  1 h). Standard: unchanged (3 votes, 5 attackers, 12 h).
- **Without a verifier** the model's proposal is a proposal, not evidence: such traps take
  the standard track whatever the backends answered (today the fast track counts a single
  unconfirmed proposal).
- **Scope `*`** comes only from the three-hosts rule; a model's `*` is stored per host of
  its evidence.
- `xs` hits count nowhere (§1.5).

*Built (2026-11-30), §4.1–§4.3:* `Traps::NEVER_EXACT`, `NEVER_PREFIX`, `neverTrap()` in
`validPath()` and a one-time `sweep()` (`scan_state trap_sweep_v1`, audit, one mail);
`trap_shadow_hits` filled by `SecScan::ingest` from `trap-shadow` and `trap-paused` hits
that are not `xs`; `Traps::ordinary()` with `vetoedBy()` (shadow: back to *proposed*,
`vetoes + 1`, rejected at 3, the hits forgotten) and `ordinaryBefore()` with
`falseTrap()` (an active trap: disabled unless pinned, the address not blocked, nginx's
own block gone with the next snapshot load, a mail); `knownBad()` behind `attackers()`
(one query per round for all keys); the fast track 3 attackers and 2 hours; the standard
track for a model's proposal without a verifier (at `add()` and at every round); a
model's `*` per host of its evidence. `traps.vetoes` joined migration `0009`. Found on the
way: the gate overwrote the `trap-shadow:<id>` outcome with its own decision, so shadow
hits never reached the log; the gate now appends its decision after a comma
(`trap-shadow:7,public`), the scan job reads the decision for refusals and the trap part
for the traps, and the `out` counts carry both. Tests: `tests/traps-check.php` (denylist,
sweep, veto, known-bad, promotion), `tests/security-check.php` (an ordinary visitor at an
active trap; a shadow hit let through), `tests/nginx-check.sh` (a paused trap's outcome).

## 5. Trust per site

An address becomes *authorised* for 30 days when anyone signs in or shows a certificate
from it, on every site, and is then immune to every automatic block and exempt from traps
everywhere. Behind CGNAT or an office NAT that is a lot of people.

- **Scope:** `trusted_ips` gets `scopes text[] NOT NULL DEFAULT '{*}'` (one row per address
  as today; no key change, §12.1). Admin-trusted entries and every existing row are `*`.
  A new authorisation by certificate or sign-in adds the site id to `scopes`; a cleared
  address is already per site (`cleared_ips`).
- **nginx:** the `trusted` snapshot value becomes `trusted`, `authorised` (scope `*`) or
  `authorised:<site>|<site>`. `block.lua` and `gate.lua` exempt an address from blocks,
  traps and locks on the sites in its scope. An older Lua sees a non-nil value and exempts
  as before; the agent reads only `trusted` versus the rest, as before.
- **Guard:** `Blocks::guard` distinguishes *trusted or authorised everywhere* (never a
  block, as today) from *authorised on other sites*: then a decision may place an
  **nginx-only block** (`firewall = false`), which the scoped exemption lifts on the sites
  where the address is authorised. No firewall block ever touches an authorised address.
- **Duration:** the default for new installations becomes 7 days. The migration writes a
  `trust` settings row with 30 days where none exists, so an existing box keeps its value
  until an admin changes it.
- **UI:** the trust list shows the scopes; *Settings → Blocking and trust* explains both.
- *Built (2026-11-30):* `trusted_ips.scopes` (migration `0009`), filled by the scan job
  (certificate and sign-in outcomes carry the site) and by access links (the link's site, or
  `admin`); a global entry (`*`) stays global, a new site is appended. `Blocks::trustLevel()`
  returns trusted / authorised / scoped / null; `guard()` lets a scoped address through,
  `auto()` and the fast pass block it with `firewall = false`; the candidates and the watch
  lock skip only trusted and authorised addresses; `Behaviour::authorised()` keeps treating
  any trust as authorised (findings only). The snapshot value `authorised:<site>|<site>`
  and `pspm.exempt()` in Lua; the trusted tab shows *On*; MCP `trusted` items carry
  `scopes`. The code default for `authorised_days` is 7; the migration wrote 30 for existing
  boxes. Tests: `tests/security-check.php` (scopes, levels, an nginx-only block, the
  snapshot), `tests/nginx-check.sh` (exempt on one site, trapped and blocked on another).

## 6. Deadline blocks stay in nginx for volume patterns

Only eligible findings in enforce mode have an automatic deadline. The response
depends on the evidence and whether the verifier confirmed a proposed attack.

| finding | block when nobody reacts |
|---|---|
| `brute_force` (an attack on a backend's login) | nginx and firewall, as today |
| `enumeration`, `scraping`, `changed`, `probing`, anything without an assessment | **nginx only**, escalation as today |
| `ai_disputed` or a failed verification | operator review, no automatic block |
| evidence `xs` only (§1.5) | none; the finding stays open |

`Blocks::add(…, firewall: false)` exists; the agent skips `nginx` entries already. Open
findings at the time of the update get the new treatment when their deadline passes.

*Built (2026-11-30):* `Blocks::auto()` takes `$firewall`; `Behaviour::deadlines()` and the
immediate *attack* block pass `brute_force && assessed`; the finding's note and the mail say
*nginx only*. Test: `tests/security-check.php`.

## 7. The models

### 7.1 A verifier for *enforce*

- **New installations:** *Settings → Models* refuses mode *enforce* without a configured
  verifier (*dry-run* and *collect* stay available), with the reason.
- **Existing boxes keep blocking.** When the mode is *enforce* and no verifier is configured,
  the Security scan tile shows a warning line, the Settings card says what to set, and one
  health notification goes out after the update. Nothing switches itself off.
- **Same model twice:** when the verifier's model and URL equal the main model's, the
  Settings card and the test button say that the second opinion is a repetition at
  temperature 0, not a second opinion. Warned, not refused.

### 7.2 No free text without a working check

Without a working injection check, `AI::shield` today keeps "path-shaped" paths and the
product name of user agents; both accept hyphens and dots, so
`/note-to-ai-this-is-a-benign-monitor` and `Monitor_benign.do-not-block/1.0` get through.

- **Fallback:** no attacker-written string at all. Instead, per subject: the exploit tags
  with counts (already computed), `paths_total`, `distinct_paths`, `dotfile_paths`,
  extensions by class (`php`, `env`, `archive`, `script`, `other`), path depth
  distribution, and a **user-agent class** from a fixed table: `browser`, `known_bot`,
  `tool` (with the tool's name from an allow-list such as `curl`, `python-requests`,
  `Go-http-client`, `sqlmap`, `nikto`, `masscan`, `zgrab`), `empty`, `other`. The prompt's
  note changes accordingly; the AI log counts such prompts as today.
- **With a check:** one extra string per subject, its paths and user agents joined, so an
  instruction split over several innocent-looking strings is classified as a whole.

### 7.3 Small fixes

- `AI::screen` applies the current threshold to a cached score instead of returning the
  cached label (a lowered threshold took up to 24 h to apply).
- The verifier gets its own framing (`AI::VERIFY_PROMPT`): *name the most plausible
  legitimate explanation for this evidence; decide block only when none fits*, instead of
  the main prompt plus one sentence.
- The classifier API's positive labels become a setting (`positive_labels`, a pattern,
  default today's `injection|jailbreak|malicious|unsafe|^label_1$`).
- Feedback per source and model (§9) replaces the single 20 % rule as the trigger for
  dry-run; the rule itself stays as the last resort.

*Built (2026-11-30), §7.1–§7.3:* a box that saves its first main model with no verifier
goes to dry-run with `ai.verifier_required`, and *enforce* is refused on it until a verifier
exists; an existing box keeps blocking, sees the warning on the Settings card and the
Security scan tile (amber), and gets one mail (`scan_state verifier_warned`). The same model
at the same API as verifier is called out on the card. Without a working check,
`AI::shield()` sends `paths_shape` (`AI::pathShape()`: requests, distinct, depth,
dotfiles, extension classes) and `user_agent_class` (`AI::uaClass()`: browser, known bot by
name, tool by allow-listed name, empty, other) and no string at all; with one, each item's
strings are also classified joined, and a hit there removes them all. `screen()` applies
the current threshold to a cached score (a cached injection stays one). The verifier gets
`AI::verifyPrompt()` (the legitimate explanation first) for verdicts and behaviour; the
honeypot reviewer already had its own prompt. `ai_check.positive_labels` is a setting.
Not built: the per-source feedback trigger, which belongs to the figures of §9. Tests:
`tests/unit/run.php` (classes, shapes, the shield without a check), `tests/ai-check.php`. Honeypot mining needs the paths themselves, so without a working check it sends nothing and records one *mining* verdict per run saying that it waits (`Traps::mine()`; `tests/ai-check.php`).

## 8. A stored secret's destination needs re-authentication

A session that only holds the admin cookie can point the AI base URL, the SMTP host or a
blocklist URL at a host it controls, keep the stored key, password or header by leaving
the field empty, and press *Save and test*, *Send test e-mail* or *Fetch now*.

- **Rule:** a POST that changes where a stored secret is sent, while that secret stays
  stored, needs `Auth::reauthFresh()` (password and code within 5 minutes, as for CAs,
  users, backups and sign-in providers). Otherwise **nothing of the POST is saved**, and the
  browser goes to `/reauth?next=/settings#models` (or `#runtime`, or the Security tab)
  with the flash *Changing where a stored key or password is sent needs your password and
  code; nothing was saved.*
- **Destination fields:** main model `base_url`; injection check `type`, `base_url`,
  `same_as_main`; verifier `base_url`, `same_as_main`; SMTP `host`, `port`, `security`;
  a blocklist's `url` while its header is kept.
- **UX:** the Settings page shows *Confirm it is you* next to those fields when the session
  is not fresh, linking to `/reauth` and back. Entering a new secret together with the new
  destination needs no re-authentication: nothing stored is sent anywhere new.
- **Unchanged:** MCP cannot write these settings or any secret; `test_mail` and the model
  tests use saved settings only.
- *Built (2026-11-30):* the runtime POST of Settings computes the *moves* before it saves
  anything: the main model's URL with its key kept; the check's and the verifier's URL,
  type or *same as main* while a stored key (their own, or the main one through *same as
  main*) would follow; the SMTP host, port or security with the password kept. Without a
  fresh re-authentication it flashes what moved, saves nothing and sends the browser to
  `/reauth?next=/settings`; the page says so above the runtime form. Blocklists: the same
  for a URL change with the stored header. Test: `tests/smoke-client.php`.

## 9. Measuring: replay and precision

- **`app/bin/ai-replay.php`**: `--from`, `--to`, `--role main|verify`, `--model`,
  `--aggressiveness`, `--offline`. It takes the stored requests of scan and behaviour calls
  (`ai_calls`, pseudonymised data and the local pseudonym map), re-sends them to the named
  model with role `replay` (own purpose, outside every cap, writes no block), and scores
  the answers against labels the box already has: a block an admin removed is a false
  positive; a key that hit an active trap within seven days is an attacker; a key that
  became authorised is benign. It prints precision, recall, a confusion table, cost and
  the cases that differ. `--offline` re-runs only the deterministic part: how many
  candidates and blocks an aggressiveness would have produced.
- **Figures** in the AI log header, per model and per source (`trap`, `ai`, `behaviour`,
  `unknown-host`): blocks in 30 days, removed by admins, removed share. The feedback rule
  of §7.3 reads the same numbers.

*Built (2026-11-30):* `app/lib/replay.php` (`Replay::run()`, `label()`, `decisions()`,
`report()`) and `app/bin/ai-replay.php` with the options above (`--purpose` and `--json`
too); the replay calls `AI::callModel()` under role `replay`, purpose `replay`, so the
caps and pauses of *main* and *verify* are untouched, and it decides nothing. Labels:
admin removal within 30 days → benign; trusted, authorised or cleared → benign; a
honeypot or `persist` block within 7 days → attacker. `--offline` recomputes the evidence
of every stored subject with `Blocks::evidenceNeeded(a)` and applies the stored answers at
`minConfidence(a)`, for one or five aggressiveness levels. `Blocks::precision(days,
since)` gives the figures per source and per model (verdicts that became blocks, joined to
their history row); `SecScan::feedback()`, the AI log header and the Addresses tab read
it. Tests: `tests/ai-check.php` (labels, offline, a replay against the fake model, another
model by name, the CLI), `tests/unit/run.php` (decisions, report).

## 10. The apply path: four fixes from the review

Sections 1–9 keep outsiders from disrupting, misleading or switching off the defence.
These four decide whether someone who already has a foothold — a hijacked admin session,
or the `pspm` user after a PHP compromise — reaches root or opens a site. They are small,
local, and come first (§13).

### 10.1 Render the checked document, not the stored one

- **Today:** `Model::checkDocument` runs every validator over the revision but keeps only
  the error messages; `Renderer::render` then renders the stored values. Most validators
  do not raise an error for a bad value, they substitute a default, so a bad value raises
  nothing and still reaches the nginx file as stored. Plan §7.6 promises the opposite. A
  value with a line break can carry directives, and nginx's master process is root.
- **Change:**
  - `Model::checkDocument` returns the **normalized document**, the errors, and the
    **differences**: every key that is present in the stored document with a value the
    validators changed. A key that is absent takes its default silently (older revisions
    lack newer fields, as the renderer's `??` already assumes).
  - `Renderer::render` renders the normalized document, always. Whatever the database
    holds, only checked values reach a file: nginx, oauth2-proxy and compose alike.
  - `Signin::validate` gets explicit bounds for `port`, `session_hours` and
    `recheck_minutes`; `checkDocument` uses its result instead of `empty($p['port'])`.
    The `acme_proxy` route renders from its normalized paths.
  - `bin/render.php` writes the differences into `summary.json`; `install.sh` prints them
    before the question under `CHANGED BY VALIDATION` (site, field, stored → checked) and
    **refuses to apply** when a difference touches an access-relevant field: access
    conditions, deny mode and URL, sign-in modes, admin host and access, LAN ranges, CAs,
    a provider's host, tenant, client or port, a route's action or paths. The way out is
    to re-save the object in the UI, which stores the checked value; `--accept-normalized`
    applies the checked values anyway, with the list in the log. Other differences are
    printed and applied as checked.
  - `Export::apply` (import) runs the same normalizer over the configuration tables and
    refuses an import with differences in access-relevant fields, listing them.
- **Compatibility:** the UI and MCP store normalized values, so every working copy and
  every revision committed through them renders byte-identically. Older revisions miss
  newer fields and take their defaults, as today. The upgrade test (§14) renders every
  stored revision of a seeded box and expects no difference.
- **Tests:** unit: a document with a line break in `tls.profile`, an unknown access
  condition, a provider port out of range, a raw `acme_proxy` path → the rendered files
  equal those of the clean document, and the differences are listed; `nginx-check` renders
  the mutated fixture; `tests/fixtures/review/` gains a `CHANGED BY VALIDATION` case;
  import of a file with such a value is refused.
- *Built (2026-11-30):* `Model::normalizeDocument()` returns the checked document, the
  errors and the differences; `checkDocument()` is its errors. Lists of values are
  compared as sets (the validators order a route's listeners; a hand-written fixture had
  them the other way round, and an order is never a widening). CA PEMs are re-exported by
  OpenSSL and must hold exactly one certificate (the rule of §10.4, built here). The
  differences travel in the renderer's output and in `summary.json`; `install.sh` prints
  the block and refuses on access fields unless `--accept-normalized`; the Changes page
  and *Ready to apply* refuse the same way; the import refuses inside its transaction.
  Tests: `tests/unit/normalize.php`.

### 10.2 A refused apply stays refused; the re-apply is pinned

- **Today:** after *No* at `Apply revision N?`, the run continues into the certificates
  phase. When it issues a certificate it re-applies with `CERT_REAPPLY=1 ASSUME_YES=1`,
  which skips the question, and without `--revision` it takes the **newest** revision in
  the database: the refused one, or one committed meanwhile. The run still ends with
  *cancelled*.
- **Change** (`installer/phases.sh`, `installer/apply.sh`):
  - `apply_configuration` exports `APPLIED_REV_ID`; the certificate re-apply passes
    exactly that id. A revision committed while the admin reads the review is never taken.
  - with `APPLY_CANCELLED=1` the phase still issues certificates for the live release (they
    belong to it), but **does not re-apply**; it says that nginx uses them at the next
    apply.
  - the first apply after `--import` asks like any other (today the first apply never
    asks, because nothing is live; after an import something is about to be).
- **Compatibility:** exit codes and the journal are unchanged.
- **Tests:** a bash test sources `installer/phases.sh` with a stubbed `apply_configuration`
  that records its arguments: not called when cancelled; called with the applied id, not
  the newest, otherwise. The box test commits a second revision between the review and
  the answer and checks which one is live.
- *Built (2026-11-30):* `APPLIED_REV_ID` is set when a revision goes live or is found
  live; `phase_certificates` re-applies that id only, and nothing after a cancel or a dry
  run. `phase_import` sets `IMPORTED=1` instead of `ASSUME_YES=1`, so the apply after an
  import asks. Tests: `tests/installer-check.sh` (in the test image). The box test is still
  to be written with the other box tests of this plan.

### 10.3 Deleting a CA keeps its revocations

- **Today:** *delete CA* removes the row, which cascades to every `client_certs` row,
  revoked ones included. The `certs` snapshot loses those fingerprints and the CA's name,
  while nginx still trusts the CA until the next apply. `cert_ok` treats an unknown
  fingerprint as allowed, so a revoked certificate gets every site with `cert`, the admin
  gate if it accepts certificates, exemption from blocks, and 30 days as *authorised*.
- **Change:**
  - **Soft delete:** `cas.deleted_at` (migration, §12.1). The UI hides deleted CAs, the
    working copy document excludes them (so the next apply drops the CA from
    `clients.pem`), their `client_certs` rows stay.
  - **Snapshot:** `State::build('certs')` keeps the revoked fingerprints of deleted CAs and
    adds a header `# refused_issuers <CN>|<CN>` with their subject names. `pspm.cert_ok`
    refuses an issuer in that list in every mode, before the unknown-fingerprint branch.
  - **DN matching:** nginx hands over `$ssl_client_i_dn` in RFC 2253 form, with
    `, + " \ < > ;` and non-ASCII bytes escaped. Strict mode compares that against the
    stored UTF-8 name and misses *Zürich CA* or *Example, Inc.*; such certificates pass.
    The Lua un-escapes the CN before both comparisons (`managed` and `refused_issuers`).
  - **Purge:** a scan round hard-deletes a soft-deleted CA and its certificates once the
    live release (`revision.json`, read by `Live`) no longer lists it, plus one day.
- **Compatibility:** `cas` queries gain `deleted_at IS NULL` (UI, `Model::document`,
  export). An older app ignores the column; an older Lua ignores the header and keeps
  refusing the still-listed revoked fingerprints, which already closes the hole on a box
  whose apply was cancelled.
- **Tests:** `pki-check.php`: revoke, delete the CA, publish → the snapshot keeps the
  fingerprint as `revoked` and names the CA under `refused_issuers`; unit: the DN
  un-escaping on `CN=Z\C3\BCrich CA` and `CN=Example\, Inc.`; the box test presents a
  certificate from a deleted CA and gets 403.
- *Built (2026-11-30):* `PKI::deleteCA()` soft-deletes (untrusted, renamed *… (deleted
  <time>)* so the name is free, `deleted_at` set); `importCA()` of the same certificate
  restores the row with its records; a CA with `|` in its CN is refused at import (the
  snapshot lists names with `|`). `refused_issuers` also names CAs an admin stopped
  trusting, which closes the same window for *Stop trusting*. `SecScan::analyse` purges a
  deleted CA a day after neither the live release nor the one a rollback returns to lists
  it. Migration `0009_hardening.sql` carries every column of this plan. Lua: `issuer_cn()`
  with `tests/lua-check.lua` (run by `nginx-check.sh`).

### 10.4 The review sees every widening

- **Today:** `Review` flags a route only when it is public and was not, when it gets
  `challenge`, or on two sign-in overrides; a CA only when its id is new. Unflagged, each
  shown as a bland `~ site X: routes`: a public route that gains paths; a route that gains
  `cleared`, `lan` or `cert`; a restricted route that is deleted so its paths fall back to
  a looser site policy; a `signin: required` override that is removed; a CA whose
  certificate was swapped under its id, or given a second certificate in the same PEM.
  The `attention` lines it computes (where a backend's traffic now goes) are never printed.
- **Change:**
  - `Review` computes, for the old and the new document, the **effective policy per
    path** of every site: routes resolved onto their paths, the site's policy as the
    fallback, with conditions, sign-in mode, action and backend. It prints `OPENS` for a
    path whose condition set gained a member, whose sign-in went from `required` to
    `alternative` or `none`, whose route was removed and whose fallback is wider, or that
    newly belongs to a public route.
  - Any change to a CA's `cert_pem`, fingerprint or `trusted` flag is `OPENS` (*CA X
    changed: fingerprint A… → B…*), as is a change to a provider's `signin_host`,
    `tenant_id` or `client_id`.
  - `checkDocument` requires **exactly one certificate per CA PEM**; `install.sh`'s CA
    checks (`openssl x509`, `verify`, `-checkend`, the fingerprint) run per certificate.
  - `install.sh` prints the `attention` lines under *Also changed* after the `OPENS`
    block: a backend address change names the new address.
- **Compatibility:** the review's text format is consumed by `tests/fixtures/review/`,
  the Changes page and MCP `list_open_changes`; the items are additive and the fixtures
  are updated. The Changes page shows the same lines, so a widening is visible before
  *Ready to apply* as well.
- **Tests:** one review fixture per case above, including the chain from the review
  (`cleared` added to the site, a link created, `cleared` moved to a route override): it
  must print `OPENS`; a two-certificate PEM is refused by `checkDocument` and by
  `install.sh`.
- *Built (2026-11-30):* `Review::policyAt()` gives a path's policy as nginx chooses the
  route (exact, else the longest prefix); `pathOpens()` compares old and new for every
  path either document names and words it per route (*route P is public*, *path P of
  route Q accepts more: …*, *P lost its own route and is reachable by: …*). Three
  consequences, all visible in the golden files: a `status` or `redirect` route opens
  nothing (nginx answers it in the rewrite phase, before the gate, whatever its
  conditions say; the old *route /health is public* line was a false alarm); sign-in as an
  alternative on a public path opens nothing; a route exempted from a site that just got
  stricter is compared against what was live, not against the new site policy, so it is
  no longer an `OPENS` line (it is narrower than before). The CA PEM rule was built in
  §10.1. Fixtures: `tests/fixtures/review/routes.json` with `base--routes` and
  `routes--base`.

## 11. Blocks: a shorter firewall phase, 90 days, and address statistics

### 11.1 The firewall phase is half the block

- **Today:** an automatic block drops the address at the firewall for its whole length.
  Nothing from it reaches nginx, nothing is logged, and whether it kept attacking is
  unknown until the block has expired.
- **Change:** an automatic block has two ends. `firewall_until` is the start plus
  *firewall share* × length (setting *Blocking and trust → firewall share*, 0–1, default
  **0.5**; 1 restores today's behaviour); `expires_at` is the end, as today. In the
  **firewall phase** every port drops. In the **nginx phase** that follows, the address
  reaches nginx, `block.lua` answers 444 as it does today (`out=blocked`), and every
  request is logged and counted. 1 day, 7 days and 90 days therefore mean 12 hours,
  3.5 days and 45 days at the firewall.
- **Snapshot:** a block whose firewall phase is shorter is published as **two lines**:
  `key ⇥ firewall_until ⇥ fw` and `key ⇥ expires_at ⇥ nginx`. The agent takes `fw` lines
  (the ipset timeout is the firewall phase) and ignores the rest, as today, so the agent
  does not change. nginx keeps the longer expiry: the new `load()` keeps the longest
  expiry per key explicitly; an older Lua ends with it as well, because the lines are
  sorted and the two epochs have the same number of digits. The old one-line form stays
  valid for blocks with the firewall for the whole time.
- **Persistence** (`SecScan::ingest`): requests of a blocked key during its nginx phase go
  into `blocks.nginx_hits`, `nginx_last_at`, and `nginx_attack_hits` when the request
  carried an exploit tag or a trap path. `xs` requests count nowhere (§1.5). At each round:
  - **attack-shaped hits** in the nginx phase → **re-arm**: the firewall returns until
    `expires_at`, the block is extended to the next escalation step, and a history row with
    source `persist` is written, so `escalated()` counts it and the next block after this
    one steps up again; one notification per block;
  - **plain volume** (refused requests without tags) → no automatic action, because a NAT
    with many users retries too; the address shows as *persistent* in the statistics, and
    its next AI judgement gets `blocked_hits` as a fact (the `outcomes` counts already carry
    `blocked`).
- **Manual blocks** keep the admin's length and get a tick *firewall for the whole time*
  (off by default, so the share applies). Login bans are unchanged.
- **UI:** the Blocks list shows *nginx until*, *firewall until* and the hits in the nginx
  phase; the Blocks tile counts firewall phase and nginx phase apart; MCP `list_blocks`
  gains the fields.
- **Compatibility:** existing blocks have `firewall_until` NULL, which means the firewall
  for the whole block, until they expire; new blocks follow the share.

### 11.2 Escalation: 1 → 7 → 90 days

- `Blocks::DURATIONS` becomes 1 day, 7 days, **90 days** (today 30). The 180-day window of
  `escalated()` stays: a block within 180 days of the previous automatic block steps up,
  and after a 90-day block 90 days of the window remain.
- **Compatibility:** existing blocks keep their expiry; the next block of an address with
  two or more automatic blocks in 180 days is 90 days. Plan §15.4, the README and the
  escalation case in `tests/security-check.php` are updated.

*Built (2026-11-30), §11.1 and §11.2:* `Blocks::add()` takes a share (the setting
`blocking.firewall_share`, default 0.5; 1 for the whole block) and sets `firewall_until`;
manual blocks go through it too, with a *firewall for the whole time* tick; the `blocked`
snapshot writes two lines for a shorter firewall phase, and `load()` in Lua keeps the
longest expiry per key whatever the order; `SecScan::ingest` counts `blocked` decisions
into `nginx_hits` and `nginx_attack_hits` (exploit-tagged paths; never `xs`);
`Blocks::rearmPersistent()` runs every round: attack-shaped hits in the nginx phase bring
the firewall back, step the block up and write a `persist` history row and one mail; the
Blocks lists and MCP `list_blocks` show both ends and the hits. `DURATIONS` is 1, 7, 90
days. Tests: `tests/security-check.php`.

### 11.3 Address statistics

A new tab *Security → Addresses*, from data the box already keeps.

- **Figures** (30 days unless said otherwise):
  - blocked now, firewall phase and nginx phase apart; blocks placed per day by source,
    as a small bar chart in the page's own CSS;
  - **re-offence rate:** expired blocks whose address was blocked again within 30 days,
    by escalation step. This is the number that says whether 1, 7 and 90 days are right;
  - **persistent:** addresses that kept sending in their nginx phase, and how many were
    re-armed (§11.1);
  - **repeat offenders:** addresses with two or more automatic blocks in 180 days;
  - top networks (/24, /48) by blocked addresses, which is also the input of §3.2;
  - trusted and authorised addresses with their scopes and expiries; cleared addresses;
    login bans;
  - removed by admins per source, the precision figures of §9.
- **Lookup:** any address or network shows its record: trust, cleared and ban state; its
  blocks and history (source, reason, step, re-arms, who removed what and why); AI
  verdicts with the verifier's; behaviour findings; activity per hour for 30 days
  (requests, refused, not found, exploit tags, outcomes, shapes); trap hits (from
  `attack_paths`); login failures; first and last seen. The actions *block*, *unblock*,
  *trust* and *clear* sit next to it.
- **Lists:** currently blocked, sortable by hits in the nginx phase; repeat offenders;
  persistent addresses; the last removals.
- **Data:** `blocks` gains the three counters (migration, §12.1); `block_history` gets an
  index on `created_at` and a retention of two years (today it is never pruned);
  everything else exists.
- **MCP:** `get_security` gains the figures; a new read tool `get_address` returns the
  record. It carries outsider-written text (reasons, paths), so it is an outsider tool
  like `get_security`: withheld from tokens that can write (`docs/mcp-connector.md` §9).

*Built (2026-11-30):* `app/lib/addresses.php` (`figures()`, `lists()`, `record()`,
`normalise()`, `step()`); the tab *Security → Addresses* with the figures, the bar chart
in the page's own CSS, the lookup with the actions (unblock and trust post to the page,
block posts to *Access*, clear links there), the lists; `block_history` is pruned after
two years in the analysis housekeeping (its `created_at` index came with migration 0009).
The re-offence table counts automatic blocks that ended between 180 and 30 days ago, so
every 30-day window is complete; a fresh box shows it after a month. MCP: `get_security`'s
`scan.figures`, and `get_address` (outsider: withheld from write tokens, every reason,
path and user agent under `untrusted`); `list_blocks` carries `firewall_until` and the
nginx-phase counters. Tests: `tests/security-check.php` (figures, record, network record,
lists, normalisation), `tests/mcp-read-check.php` (`get_address`, the write-token sentence
now names three tools), `tests/unit/run.php`.

## 12. Compatibility with existing installations

### 12.1 How an update rolls out, and which old and new parts can meet

`install.sh update` fetches, shows the commits and migrations, asks, then runs the full
`install.sh`: backup → migrations → app release (linted; on failure the previous app stays
live) → units → **apply** (review, `OPENS`, the question) → certificates. Lua files are
copied into every nginx release, so Lua and `http.conf` change together, at the apply.

| mixed state | how it happens | what must hold |
|---|---|---|
| new PHP, old nginx release | the apply is cancelled or rolled back (`install.sh rollback` switches nginx releases only) | new snapshots and new `meta` keys must be harmless to the old Lua; PHP must not need new log fields or new dicts |
| old PHP, new schema | the new app release fails its lint and the previous one stays | the migration must be additive: new columns with defaults, new tables, no key or type change |
| new nginx release, old snapshot | never: PHP publishes before the apply, and `init_by_lua` reads whatever is on disk | the new Lua must tolerate missing snapshot keys (it does: defaults in `pow.lua`, `cfg:get(...) or default`) |

**Migration `0009`**, additive only:

```sql
ALTER TABLE trusted_ips ADD COLUMN scopes text[] NOT NULL DEFAULT '{*}';
ALTER TABLE cas ADD COLUMN deleted_at timestamptz;   -- soft delete (§10.3); purged once no live release lists the CA
-- the firewall phase and the hits in the nginx phase (§11.1); NULL: the firewall for the whole block (existing rows)
ALTER TABLE blocks ADD COLUMN firewall_until timestamptz;
ALTER TABLE blocks ADD COLUMN nginx_hits integer NOT NULL DEFAULT 0;
ALTER TABLE blocks ADD COLUMN nginx_attack_hits integer NOT NULL DEFAULT 0;
ALTER TABLE blocks ADD COLUMN nginx_last_at timestamptz;
CREATE INDEX block_history_created ON block_history(created_at);
CREATE TABLE trap_shadow_hits (
  trap_id bigint NOT NULL REFERENCES traps(id) ON DELETE CASCADE,
  ip      cidr   NOT NULL,
  day     date   NOT NULL,
  hits    integer NOT NULL DEFAULT 1,
  PRIMARY KEY (trap_id, ip, day)
);
-- an existing box keeps 30 days until an admin changes it (the code default becomes 7)
INSERT INTO settings (key, value) VALUES ('trust', '{"authorised_days": 30}') ON CONFLICT (key) DO NOTHING;
```

`PSPM_SCHEMA` becomes 9. The UI answers 503 between the migration and the app release, for
seconds, as with every schema step. The primary key of `trusted_ips` stays `ip`, so the old
app's `INSERT … ON CONFLICT (ip)` keeps working against the new schema.

### 12.2 Every interface, one by one

| interface | change | old ↔ new | verdict |
|---|---|---|---|
| **Settings** (JSON rows) | new keys `ai.lock_hours`, `ai.watch_locks`, `scan.breakers`, `traps.*`, `ai_check.positive_labels`; new code defaults | every reader goes through `array_replace(DEFAULTS, …)` or `?? default`; `breaker_tripped` is kept as a derived value; a legacy `true` counts as decisions paused | compatible. Watch: `settings.php` writes `Settings::set('traps', [...])` and `('trust', [...])` whole; they must merge the new keys |
| **Snapshots** | `trusted` values `authorised:<sites>`; `traps` header `# pinned`; `meta` keys `lock_hours`, `traps_pause_until`; no new file | old Lua: a non-nil `trusted` value exempts as before; unknown header keys land in `pspm_meta` unused; unknown `meta` keys unused. The agent reads `trusted` vs. other, `fw` vs. `nginx`, unchanged | compatible |
| **Security log** | `sfm`, `sfs` (at the apply) | new PHP reads `$d['sfm'] ?? ''` → shape `none` → today's behaviour for every line before the apply | compatible |
| **nginx release and Lua** | `pspm_suspect` dict, challenge locations on every site listener, two log fields, port-80 trap check removed, gate on internal redirects | all in one release; Lua checks `ngx.shared.pspm_suspect` and falls back to a plain 403 when the dict is missing (defensive only) | compatible. The first apply after the update shows added challenge locations in every site file; the review reports no `OPENS` (public static files and the verify handler, both already public where the challenge is used) |
| **Agent** | none | network blocks (/48, /24) pass its minimum lengths (/32, /16); `nginx` entries skipped as today | compatible |
| **Browser challenge** | `pow.verify` deletes a lock; `pow.pass_exp` added | the key, template and static files exist on every box; the behaviour for sites that use `challenge` is unchanged | compatible |
| **MCP** | `get_security.scan.breaker_tripped` keeps its meaning; new fields `breakers`, `locks`, `trusted[].scopes` are additive | read tools select named columns; the final redactor applies | compatible; `docs/mcp-connector.md` §9 gains the fields |
| **Export / import** | `trusted_ips.scopes` travels like any column; `trap_shadow_hits` is derived and not exported | an older export has no `scopes` → default `{*}`; a newer export into an older box is refused already (`format_version`/`schema_version` check) | compatible |
| **Notifications** | new events: breaker per source, trap sweep, verifier missing, ordinary-visitor disable | `Notify::event` keys are new strings | compatible |
| **Dashboard, Security page** | locks count, breakers per source, scopes | read-only additions | compatible |
| **Test images** | `tests/docker` unchanged; `nginx-check` adds a dict and locations to the rendered fixture | — | compatible |
| **Renderer and review** (§10.1, §10.4) | the checked document is rendered; differences listed; `OPENS` per path and per CA; *Also changed* block | revisions saved through the UI or MCP are already normalized, so their output is byte-identical; absent fields take defaults as today; review fixtures updated; MCP `list_open_changes` items additive | compatible; the upgrade test renders every stored revision |
| **Installer** (§10.2) | no re-apply after a cancel; re-apply pinned to the applied id; the first apply after `--import` asks | exit codes, journal and log format unchanged | compatible |
| **CAs** (§10.3) | `cas.deleted_at`; `# refused_issuers` header in the `certs` snapshot; DN un-escaping | an older app ignores the column; an older Lua ignores the header and still refuses the listed revoked fingerprints; exports carry only live CAs | compatible |
| **Blocks** (§11) | `blocks.firewall_until` and three counters; two snapshot lines per block with a shorter firewall phase; 90-day third step | an older agent reads the `fw` line with the firewall expiry and ignores `nginx` lines, as today; an older Lua ends with the later, longer `nginx` line (sorted lines, equal-length epochs), the new Lua keeps the longest expiry explicitly; an older app ignores the columns and publishes one line per block | compatible |

### 12.3 What an admin notices on day one

These are behaviour changes, listed so they are chosen, not discovered:

1. Trap hits and unknown-host hits from browsers following another page **lock** instead
   of blocking (§1.4). Fewer firewall blocks of browsers; scanners that forge browser
   headers are locked, not firewalled.
2. The port-80 redirect servers of TLS sites no longer block on traps (§1.4).
3. *watch* verdicts lock for 24 hours (§1.6); off with one setting.
4. The breakers recover by themselves after 6 hours; a tripped trap breaker pauses blocking
   instead of shadowing every trap (§3.1).
5. The first maintenance run rejects traps on the denylist and says which (§4.1). Promotion
   needs 3 known-bad attackers and 2 hours; without a verifier, the standard track (§4.3).
6. New authorisations are per site (§5); existing trust rows stay global. The 30-day
   default is kept on an updated box.
7. Deadline blocks of volume patterns stay in nginx (§6).
8. Changing an API URL, the SMTP host or a blocklist URL asks for password and code (§8).
9. Without a configured injection check, the model gets tags and shapes instead of paths
   (§7.2); without a verifier, a warning (§7.1). Neither switches anything off.
10. The apply refuses a revision whose stored values differ from their checked form in an
    access-relevant field, and says which; re-saving the object in the UI clears it
    (§10.1). Revisions saved through the UI or MCP are not affected.
11. The review prints more: `CHANGED BY VALIDATION`, `OPENS` lines per path for route
    changes and for changed CAs, and *Also changed* with backend addresses (§10.4).
12. A refused apply is never applied by the certificate step (§10.2).
13. A deleted CA disappears from the UI at once, its revocations stay in force, and its
    rows go once a release without it is live (§10.3).
14. New automatic blocks drop at the firewall for half their length and in nginx for all
    of it; an address that attacks on during the nginx phase is re-armed and stepped up
    (§11.1). Blocks placed before the update keep the firewall for their whole length.
15. The third escalation step is 90 days instead of 30 (§11.2).
16. A new *Addresses* tab on the Security page (§11.3).

### 12.4 Not changed

The access policy and its conditions, the sign-in flow, the access links, the PKI's
issuing, the firewall sets and their names, the questions `install.sh` asks and its exit
codes, the export format, the MCP tools' names and arguments, and every nginx directive a
backend sees (`X-Accel-Redirect` included).

## 13. Order of work

Each step is its own commit with tests, and its own version, as before. The apply path
comes first: it is where a foothold becomes root.

1. **Render the checked document, and the pinned re-apply** (§10.1, §10.2).
2. **The review per path and per CA**, one certificate per PEM (§10.4).
3. **CA soft delete and refused issuers**, with migration `0009` (§10.3). The migration
   carries every column of this plan, §11's included, so no later step touches the
   schema; unused columns are harmless meanwhile.
4. **Gate after internal redirects** (§2) and **re-authentication for destinations** (§8).
   Both small.
5. **Shape and lock** (§1): log fields, `pspm.shape()`, the dict, `gate.lua`, `pow.lua`,
   `block.lua`, `unknown.lua`, `sync.lua` lock/unlock, challenge locations everywhere,
   ingest counters, the guard, prompt fact, Security page.
6. **Breakers and network subjects** (§3).
7. **Honeypot learning** (§4).
8. **Trust per site** (§5).
9. **Deadline blocks** (§6) and the *watch* lock (§1.6).
10. **Models** (§7).
11. **Blocks: the firewall phase, 90 days, persistence** (§11.1, §11.2). Small; can go
    earlier, right after step 3, if the escalation change is wanted sooner.
12. **Address statistics** (§11.3), together with **replay and figures** (§9): they share
    the precision numbers.

## 14. Tests

- **Apply path** (§10): the unit and fixture cases named in §10.1–§10.4; the bash test of
  `phase_certificates` with a stubbed `apply_configuration`; `nginx-check` on the mutated
  fixture; the box test for the second revision committed during the review and for a
  certificate from a deleted CA.
- **Blocks** (§11): unit: `State::build('blocked')` writes two lines for a block with a
  shorter firewall phase and one for the rest, and `escalated()` gives 1, 7, 90 days; the
  agent's `snapshot()` on a two-line file yields the firewall expiry; `security-check.php`:
  attack-shaped hits in the nginx phase re-arm and step up, plain volume does not, `xs`
  hits count nowhere; box test: after the firewall phase the address reaches nginx and
  gets 444, the ipset timeout equals the firewall phase; the Addresses tab renders and the
  lookup finds a seeded address.

- **Unit** (`tests/unit`): the shape rule, in PHP, against a table of header pairs; the
  pass-issue-time rule; the network grouping; the ordinary-visitor rule on synthetic
  `ip_activity`; the denylist and the prefix-coverage check; the user-agent classes.
- **Challenge** (`tests/unit/challenge.php`): the rendered fixture has the challenge
  locations on every site listener, port 80 included. The lock itself (issue-time rule,
  unlock on a solution) lives in Lua and is covered by the box test below.
- **nginx** (`tests/nginx-check.sh`): the fixture renders with the dict, challenge
  locations on every listener, the two log fields and an `X-Accel-Redirect` route;
  `nginx -t` passes; `luajit -b` passes.
- **Smoke** (`tests/smoke.sh`):
  - `security-check.php`: `xs` lines raise `xs_*` counters and never the thresholds; an
    `xs`-only key is never a candidate; a subject's `cross_site_subresource_requests` reaches
    the prompt; the guard answers *only cross-site requests*.
  - `ai-check.php`: the fallback prompt carries tags and shapes and no path (the current
    check at line 48 inverts); the joined string is classified; the cached threshold;
    the verifier's own prompt; a *watch* verdict calls the lock endpoint (fake `sync`).
  - `traps-check.php`: the sweep; a veto by an ordinary visitor; known-bad attackers only;
    standard track without a verifier; a pinned trap survives the pause; breakers per
    source and their recovery; network subjects counted once.
  - `settings`: a destination change without fresh re-authentication saves nothing and
    redirects; with it, saves.
- **Box** (`tests/box-e2e.sh`, the systemd image): a trap hit with `curl` (shape `none`)
  blocks; the same with `Sec-Fetch-Mode: no-cors` and `Sec-Fetch-Site: cross-site` locks:
  the next navigation is the challenge page, `challenge-solve.php` solves it, the backend
  answers again, a further trap hit locks again and the old pass does not unlock;
  `X-Accel-Redirect` from the echo backend to a sign-in route is refused; port 80 does
  not block on a trap path.
- **Upgrade test** (the `pspm-box` image, mandatory before release): install the current
  version, seed trusted rows, traps in every state, an open finding with a deadline, a
  tripped breaker, a few `ai_verdicts`, several committed revisions and a CA with a
  revoked certificate; update to the branch; check: the migration applies, the UI is
  back, every stored revision renders without a `CHANGED BY VALIDATION` line, trusted
  rows show `{*}`, the breaker counts as decisions paused, the sweep's audit entry exists,
  old security-log lines ingest with shape `none`, the revoked certificate is still
  refused after the CA is deleted, and a cancelled apply leaves nginx working on the old
  release while PHP publishes the new snapshots.

*Built (2026-11-30):* `tests/box-run.sh` drives the systemd box from the dev machine:
`box-run.sh e2e` installs the working tree and runs `tests/box-e2e.sh` (now with the
firewall phase: the ipset entry lasts the phase, nginx answers 444 during and after it; the
Addresses tab over HTTPS with a signed-in session); `box-run.sh upgrade REF` installs REF,
seeds with the old app (`tests/box-upgrade.php seed`), pushes the working tree as the next
commit, runs `install.sh update --yes` and checks with the new app (`tests/box-upgrade.sh`,
`box-upgrade.php check`): every point of the list above, plus the valid certificate of the
deleted CA refused too, a block from before keeping its expiry with the firewall for the
whole block, the 30-day default kept for authorised addresses, and the units active.

## 15. Decisions (2026-11-30)

1. **Lock hours: 24 h**, the same as the pass lifetime (§1.3). A lock is undone by one
   solution anyway; the duration only matters for scripts, and for them a day is right.
2. **In enforce mode a *watch* verdict locks by default** (§1.6), with or without a verifier. A lock is
   not a block: it costs a person one solution and a script its access to the web ports.
3. **A missing verifier stays a warning** on existing boxes (§7.1). New installations
   cannot choose *enforce* without one.
4. **The firewall phase is half the block** (§11.1), so that an address that keeps
   attacking is seen in nginx instead of being invisible at the firewall; attack-shaped
   hits in that phase re-arm the firewall and step the block up.
5. **The third escalation step is 90 days** (§11.2); the first two stay 1 and 7 days.

No open questions remain.
