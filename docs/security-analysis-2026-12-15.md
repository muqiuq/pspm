# PSPM intrusion prevention review and fixes

15 December 2026 · PSPM 0.7.0 · baseline `4579ba1eaa33` · updated working tree, schema 10

## Verdict after the fixes

**The access gate and packet filtering worked in the lab.** nginx rejected protected requests before they reached the application. In a fresh network namespace with the old agent state on disk, the updated agent restored the rules and sets. The kernel dropped test traffic over IPv4 and IPv6 while an independent control client could still connect. The regression tests now cover all six findings below.

**Keep the layered design.** The site and route policy can stop the first unauthorised request. Traps, rate controls, behavioural analysis and firewall blocks reduce repeated abuse. Public routes still receive permitted requests before a scanner can classify them. Require identity on sensitive routes, isolate backend ingress and keep authorisation inside each application. An IP address can represent many people.

**A successful test cannot establish whether a particular deployment was compromised.** Answering that question requires application, identity and host records from the deployment. No production settings, traffic, links or credentials were changed in this work.

## What changed and how it was verified

| Original finding | Change | Verification |
| --- | --- | --- |
| 1. Firewall reported entries absent from the kernel | The [agent](../agent/pspm-agent.php) rebuilds at setup, compares actual members before reuse and after swaps, and reports observed and expected counts. It retains unexpired last-known blocks and login bans on failed reads and reports the failure. A valid empty snapshot clears them. | [Firewall integration](../tests/firewall-check.sh) checked real DROP counters after restart, an equal-size substitution, an empty set, missing and truncated files, and intentional removal. |
| 2. Access secrets reached both logs and activity records | [nginx](../nginx/static/http.conf) omits query strings and redacts access-link paths. [Ingestion](../app/lib/secscan.php) also cleans old log records. [History export](../app/lib/export.php) redacts link paths and omits access URLs from attack-path training data. The form defaults to one use through tomorrow UTC with a one-hour grant. | [nginx tests](../tests/nginx-check.sh) checked rejected requests, encoded paths and callback queries. [End-to-end tests](../tests/box-e2e.sh) checked successful redemption. [Export tests](../tests/export-check.php) checked old history and a complete round trip. |
| 3. A refresh erased a new block | [Lua](../lua/pspm.lua) keeps immediate decisions in a separate shared dictionary for up to a day. A published block takes over. Dismissals and manual removals carry timestamps so delayed events cannot undo them. | Repeated refreshes preserved a pending block. A stale dismissal could not clear a newer hit. A truncated file preserved the published block. Intentional removal restored access. |
| 4. Failed or delayed ingestion looked healthy | The [scanner](../app/lib/secscan.php) commits the cursor, aggregates and decisions in one transaction, drains the rotated log first and retries publication separately. The [dashboard](../app/lib/dashboard.php) and [notifications](../app/lib/notify.php) report failures, gaps, backlog, stale completion and nginx version mismatches. | [Recovery tests](../tests/protection-check.php) forced a database write failure and a failed sync. After retry, one event produced one durable block. Tests distinguished missing, idle, partial and rotated logs. |
| 5. Automated responses could penalise legitimate traffic | Cross-site subrequests have separate counters. New AI and behaviour blocks, watch locks and automatic trap activation require enforce mode. A verifier disagreement or failure on a proposed block leaves a finding for operator review. PSPM sends one reminder after the reaction period and never schedules a block on that dispute. Existing protections, including active traps and unknown-host rules, continue in all modes. | 2,000 cross-site events produced no behavioural finding for that IP. A high-confidence watch verdict contacted the lock endpoint only in enforce mode. [AI tests](../tests/ai-check.php) exercised agreement, disagreement, an unavailable verifier and an overdue dispute. |
| 6. Revoking a link left a web exception | [Clearances](../app/lib/access.php) carry a separate site, address, link and expiry. The [snapshot](../app/lib/state.php) uses the longest remaining grant for the site. A link no longer adds a second trust record. | [Grant tests](../tests/access-check.php) revoked a permanent and a timed grant independently. The final revocation removed the address from both published inputs to the web exception. |

### Other protections included

- New HTTPS backends use system certificate authorities by default. nginx returned 200 for a trusted matching name and 502 for a wrong name or untrusted issuer. A feed with a custom credential stopped at a 302, while the public feed followed the HTTPS redirect.
- The [installer](../installer/phases.sh) separates the PostgreSQL owner from `pspm_runtime`, rotates the previously shared owner password and keeps the owner file root-only. The runtime still needs broad access to application records. It cannot create roles or databases, create permanent objects in the public schema, or write the migration ledger.
- [Backup tools](../scripts/export.sh) send passphrases and key data through private input streams. Imports check the encryption cost and table columns. [TLS transfer](../app/bin/tls_material.py) accepts matching active `pspm-*` key pairs and chains and ignores source hooks, account data and renewal directives, including in legacy archives. The [certificate test](../tests/tls-check.py) verified both formats, rejection of a mismatched key, restrictive key permissions and Certbot recognition. A CLI export and restore also completed on a disposable box.

## Deployment checklist

1. Use the normal installer upgrade with a verified backup. [Migration 0010](../db/migrations/0010_protection.sql) changes the clearance key, removes legacy link trust rows, discounts mixed historical behaviour totals and cancels questionable deadlines. The installer republishes counted snapshots before firewall setup. Deploy the app, Lua, agent and database changes together.
2. **Revoke or replace still-valid links exposed before this update.** Restrict historical logs, exports and forwarded copies. The upgrade leaves existing link tokens and use limits intact. Check mixed legacy trust records, especially for addresses also used for sign-in or certificates.
3. Review existing HTTPS backends with verification disabled. Set a matching DNS name for IP backends. Use the final destination URL for credentialed feeds. After a TLS transfer, verify the destination's ACME account and renewal with `certbot renew --dry-run`. Transfer separately managed certificate names separately.
4. Check the source addresses PSPM sees. Keep management services on a restricted network, limit direct backend and published container ports, and require MFA. Confirm that traps and feeds are actually configured. Start with report-only AI, review open disputes and sample allowed and blocked traffic against independent application events.
5. Verify fresh completed scans, matching nginx serials and kernel counts, and a working alert destination. Test both denied and permitted clients after a real host reboot. Pending decisions live in shared memory until ingestion, so a full nginx stop can lose an unpublished decision. If rotation outruns the retained log files, the scanner can report the gap but cannot reconstruct missing events.

## Test scope

The updated PHP suite passed **958 checks**. nginx integration passed, including **36 Lua checks**. Installer checks and the PostgreSQL smoke suite passed without the original PHP warnings. A fresh Debian systemd install and the [end-to-end suite](../tests/box-e2e.sh) passed. The [schema 9 to 10 upgrade](../tests/box-upgrade.sh) preserved block expiry, certificate decisions and a live clearance. Revoking that older link ended its exemption. A seeded overdue dispute stayed open without a deadline. The installer warned that the container could not enable time synchronisation.

After restarting the upgraded systemd container, the boot service restored the IPv4 and IPv6 blocks and web ports. Kernel counts matched expectations, nginx confirmed the snapshot versions, the protected route returned 403 and the public control returned 200. A separate packet test replaced the network namespace while preserving disk state. These tests did not reboot a physical host.

Tests used synthetic traffic, a local model fixture, disposable certificates and test credentials. Real model accuracy, a successful live identity-provider sign-in, public ACME renewal, peak feed sizes, production log forwarding and incident history remain outside this test.

---

## Original observations before remediation

The following observations refer to commit `4579ba1eaa33` and describe the original risks. The linked source files now contain the fixes above.

### What the baseline tests established

| Control | Result | Practical limit |
| --- | --- | --- |
| [Site and route gate](../lua/gate.lua) | A public route returned 200. A protected route returned 403 with no upstream response. The integration suite also denied protected redirects, status actions and internal redirects. | Conditions are alternatives. Required sign-in adds a check. Alternative sign-in gives another way in. |
| [Client certificates](../lua/pspm.lua) and [sign-in](../lua/gate.lua) | Lua tests denied revoked and out-of-scope certificates and denied certificate access on cold start without policy. A failed refresh retained the last complete policy. An unavailable required sign-in service produced 503. | A retained policy can predate a revocation. Check the [loaded policy version](../app/pages/certificates.php). Live Microsoft sign-in was outside this review. |
| [Honeypots](../lua/block.lua) and [unknown hosts](../lua/unknown.lua) | The active test trap and the subsequent request both logged 444, meaning nginx closed the connection. Five unknown-host requests triggered the default block. Cross-site trap tests produced a challenge lock. | A fresh, migrated database contained **zero traps, zero feeds and no configured AI model**. Enable and verify actual rules. Learning also needs a working [injection check](../app/lib/traps.php). |
| [Firewall](../agent/pspm-agent.php) | Ingestion created an IPv4 /32 block and an IPv6 /64 block. After agent sync, both DROP counters increased and the blocked retries produced no nginx entries. An unrelated IPv4 client still received 200. | PSPM scheduled 24 hours of blocking with 12 hours of firewall coverage. I shortened the firewall expiry for testing. nginx continued to refuse requests after kernel expiry. Removal restored 200 over both protocols. |
| [Browser challenge](../lua/gate.lua) | The suite checked expiry, reuse, locks and a subsequent required sign-in. Passing created no trust entry. | Proof of work raises automation cost. It establishes neither identity nor human presence. [OWASP bot management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Bot_Management_and_Anti-Automation_Cheat_Sheet.html) |

The [ingest timer](../systemd/pspm-secscan.timer) runs every minute. The [agent](../systemd/pspm-agent.path) watches for changes and also runs [every minute](../systemd/pspm-agent.timer). [Analysis](../app/lib/secscan.php) runs roughly every four minutes. By default, [traffic verdicts](../app/lib/secscan.php) have a [15-minute minimum interval](../app/lib/ai.php) between automatic rounds. [Behaviour searches](../app/lib/behaviour.php) run every 12 hours. Queues, model availability and evidence thresholds add delay.

## Original priority findings

### 1. High — Firewall reports can disagree with the kernel

**Observed.** I simulated a restart by keeping the snapshots and saved agent state while starting with a fresh kernel network namespace. I ran the [boot service's setup and sync steps](../systemd/pspm-firewall.service), then synced again. Both reports showed healthy rules and no errors.

| Set | Reported entries | Actual entries | Fresh namespace without the saved cache |
| --- | ---: | ---: | ---: |
| IPv4 blocks | 1 | 0 | 1 |
| IPv6 blocks | 1 | 0 | 1 |
| Web ports | 2 | 0 | 2 |
| IPv4 web exceptions | 1 | 0 | 1 |

[Setup creates the sets](../agent/pspm-agent.php). The [cache check](../agent/pspm-agent.php) accepts an existing set and matching saved input hash as proof that the entries are present. It returns the expected count. A separate failure test showed that a [missing block snapshot](../agent/pspm-agent.php) cleared both populated block sets without an error. Restoring the file restored the entries.

This can remove packet filtering for host services or lose intended exceptions. nginx has its own checks. **Fix** by rebuilding at boot and whenever a set is created, checking actual membership periodically, and reporting observed and expected state separately. Distinguish a valid empty snapshot from an unavailable one. Preserve unexpired blocks on read failure and alert. Require both families to pass a restart test with unchanged input, real packet counters and a permitted control client.

### 2. High for reusable links — Both nginx logs contain the access secret

**Observed.** A disposable one-use HTTPS link returned 303. Its exact token appeared in both `access.log` and `pspm-security.log`. A lowercased copy reached the activity database. The test link was spent. A copy of a [still-valid reusable link](../app/lib/access.php) could grant another address access wherever the site accepts clearance. [Expiry and use limits are optional](../app/pages/access.php).

**Fix** the [log formats](../nginx/static/http.conf) before writing either file. Record the route and outcome, omit access secrets and callback query values, and sanitise before [aggregation](../app/lib/secscan.php). Restrict historical copies and revoke exposed links that remain usable. Default to short-lived, single-use links. Verify with synthetic markers on successful and rejected requests, including forwarded logs and exports. [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html#data-to-exclude)

### 3. High for automatic blocking — A refresh can erase a new block

**Observed.** A settings snapshot refresh between a trap hit and ingestion removed the immediate block. The public test route returned 200 again until ingestion persisted the block. The protected route's separate access policy still applies. [Immediate blocks](../lua/pspm.lua) share storage with [snapshot entries](../lua/pspm.lua), and the loader deletes keys absent from the last published file.

**Fix** by keeping pending decisions separate until the scanner accepts or dismisses each one. Honour explicit removals and bound the lifetime of pending entries. Test concurrent refreshes, delayed ingestion and intentional reversals. Use the [certificate policy's staged publication](../lua/cert_policy.lua) as a model for validating new state before replacing working state.

### 4. High for detection reliability — A silent scanner can look healthy

**Observed.** An absent test log and a healthy log with no new requests produced identical completed runs with zero lines and no error. The [dashboard](../app/lib/dashboard.php) uses run start time for freshness. Its [active nginx count](../app/lib/dashboard.php) comes from PostgreSQL.

**Source review.** The [reader saves its cursor](../app/lib/secscan.php) before [aggregation and durable block writes](../app/lib/secscan.php). A failure between those steps risks lost decisions. A backlog larger than the per-run limit can also leave unread records in the rotated file when the cursor moves to the new one.

**Fix** by committing progress with durable, retry-safe processing. Finish each rotated file before advancing. Alert on unreadable input, processing lag, failed runs and mismatched snapshot versions. Test rotation with a backlog and an interrupted write. Each test event should produce exactly one decision after recovery.

### 5. Medium — Automated responses can penalise legitimate traffic

Keep the [evidence thresholds](../app/lib/blocks.php), [circuit breakers](../app/lib/blocks.php) and second opinion. Use AI for triage until local data shows that its decisions are accurate enough to enforce. The tests below show why the operating mode matters.

| Case | Evidence | Recommended change |
| --- | --- | --- |
| Cross-site traffic only | Ingesting 2,000 synthetic cross-site asset log entries from one address in one hour produced zero AI candidates but one scraping finding. After advancing its deadline, PSPM blocked the address in nginx in `collect` mode with zero model calls. [Totals accumulate before classification](../app/lib/secscan.php) and [feed the detector](../app/lib/behaviour.php). | Keep separate eligible request, byte and timing totals. Require independent evidence at the [final decision](../app/lib/behaviour.php). Add a high-volume case to the [existing cross-site tests](../tests/security-check.php). |
| Dry-run | A local fake model returning `watch` at 0.95 increased live nginx locks from zero to one in [“report only” mode](../app/pages/security.php). [Watch locks](../app/lib/secscan.php) sit outside the [automatic block check](../app/lib/blocks.php). A locked API client can receive 403. | Disable watch locks during evaluation. Centralise mode checks and test that simulated decisions cannot change live enforcement. State separately which deterministic rules remain active. |
| Verifier disagreement | The [smoke tests](../tests/ai-check.php) confirmed that disagreement deferred a block. An unattended [dispute](../app/lib/secscan.php) still became an nginx block at the [deadline](../app/lib/behaviour.php), normally 24 hours. | Require new evidence, verifier agreement or explicit approval before blocking a disputed case. Escalate unanswered alerts to an operator. |

### 6. Medium — Revocation removes clearance but can leave a blocking exemption

**Observed.** After [revoking the test link](../app/lib/access.php), the clearance count fell from one to zero. The route grant ended. A [trust record](../app/lib/access.php) remained and the next agent sync loaded a [firewall web exception](../agent/pspm-agent.php). The address retained an exemption from [some abuse controls](../lua/pspm.lua). The firewall applies the exception across web ports, while nginx can distinguish sites.

**Fix** by tracking each exemption's source, site and expiry independently. On revocation, recompute the remaining exemptions and publish both lists. Verify that an unrelated valid grant survives and that the last revoked grant leaves no residual exception.

## Original deployment assessment

1. **Keep PSPM at the edge and restrict backend ingress to it.** The [design assumes the peer is the client](pspm-plan.md#112-login-protection). New sites accept [LAN, clearance or a certificate](../app/lib/validate.php). A private load balancer can make outside clients appear local. A clearance also applies to everyone sharing the [same IPv4 address or IPv6 /64](../app/lib/ip.php). Verify the address PSPM sees. Require sign-in or scoped client certificates for sensitive routes and test every override. [NIST SP 800-207](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-207.pdf) explains the risk of trusting location alone.
2. **Limit exposure independently.** PSPM's [INPUT chain](../agent/pspm-agent.php) drops listed sources and returns other traffic to the host policy. Restrict management ports separately and review [Docker port publishing](https://docs.docker.com/engine/network/packet-filtering-firewalls/). Enable [upstream certificate verification](../app/lib/render.php) for HTTPS backends. The [editor defaults to off](../app/pages/backend_edit.php). Test rejection of the wrong hostname and an untrusted issuer. [nginx verification reference](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_ssl_verify)
3. **Contain a compromise.** The test PHP connection reported `rolsuper=true`, consistent with the [installer](../installer/phases.sh), [runtime connection](../app/lib/db.php) and [PostgreSQL image](https://github.com/docker-library/docs/blob/master/postgres/README.md#postgres_user). Production Compose [isolates the database network](../docker/compose.yml). Separate migration and runtime privileges. Keep the UI and MCP on a management network, retain MFA and review write tokens. Revisit the [earlier backup and feed credential findings](security-analysis-2026-12-01.md) before enabling those workflows.
4. **Measure missed attacks and collateral damage.** Correlate sanitised proxy events with application authorisation failures, identity events and host alerts outside the appliance. Review samples of allowed and blocked traffic, especially shared IPv4 addresses and IPv6 /64s. [Admin removals](../app/lib/blocks.php) and [replay labels](../app/lib/replay.php) are useful signals, but cannot measure missed intrusions. Track decision-to-enforcement delay, actual set membership, false blocks and confirmed incidents by source. Keep application permissions, patching and per-account rate limits in the backend.

## Baseline verification and scope

The [PHP suite](../tests/unit/run.php) passed 954 checks. The [nginx integration suite](../tests/nginx-check.sh) passed, including 36 [Lua checks](../tests/lua-check.lua). The [installer checks](../tests/installer-check.sh) and [PostgreSQL smoke suite](../tests/run-smoke.sh) passed, including [credential concurrency](../tests/credential-races.php). The smoke run emitted nine PHP warnings about the missing generated `scope` field during [export](../app/lib/export.php) and [import](../app/lib/export.php). The round-trip assertions passed.

Additional checks used disposable Debian containers, nginx 1.26.3, PHP 8.4.28, PostgreSQL 18.3, a [rendered fixture](../tests/render-fixture.php), an echo backend, isolated clients and real iptables/ipset rules. I invoked the jobs manually and used synthetic records and a local [model stub](../tests/fake-ai.php) with adjusted watch confidence. The restart test simulated loss of kernel state. It did not reboot a Debian host.

No production configuration, traffic, live identity provider, real model accuracy or dependency advisories were assessed. The next release check should cover a full systemd reboot with persisted state and verify both permitted and denied traffic from independent clients. The results above establish control behaviour in the lab. They cannot determine whether a deployed box has experienced an intrusion.
