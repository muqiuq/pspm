# PSPM security analysis

Reviewed 2026-12-01 against PSPM 0.6.0, commit `fd9c5952f35b`.

## Fixes in 0.6.1

| Finding in 0.6.0 | Behavior after updating |
| --- | --- |
| **1. Revoked certificates after restart** | nginx requires a complete certificate policy before a client certificate can grant access. A failed refresh keeps the last complete policy. A cold start without one denies certificate access and keeps public routes available. Restoring the file and syncing resumes certificate access. |
| **5. Redirecting a stored AI key** | Changing where PSPM sends a saved key requires a recent admin password and one-time code. This also covers an injection checker that shares the main key and has its own URL. |
| Restricted status and redirect routes | PSPM checks access before returning the configured status or redirect. A denied visitor receives the site's denial response. |
| Empty certificate scope | Issuing or editing a certificate with “Only the selected sites” requires at least one existing site. An invalid edit preserves the saved scope. |
| Concurrent link and one-time code use | Two simultaneous visits to a one-use link produce one grant. Revocation prevents a waiting visit from creating a new grant. Only one request can consume an authenticator time step, including during enrolment. |
| Generated PKI passwords | New client bundles get passwords with 160 random bits. New CA passphrase suggestions use 192 random bits. |

**For existing installations**, the normal installer update regenerates the certificate policy from the database before applying the new nginx configuration. Existing client bundles, CA passphrases, authenticator enrolments, access links, and saved provider settings carry over. A certificate previously recorded as `all` keeps that scope. The old record cannot distinguish a deliberate global grant from an accidental empty selection. Review global certificates intended for particular sites. To strengthen previously generated passwords, change the CA passphrase or reissue the client bundle as applicable.

**Upgrade verification.** A fresh installation and in-place updates from 0.5.0 and 0.6.0 passed in disposable systemd containers. The installer reported a time-synchronization warning in the test environment. Both updates preserved the old CA passphrase, client bundle password, session, enrolled authenticator, link, and shared provider key. Live HTTPS checks covered a failed policy refresh, a cold nginx restart with the file missing, and recovery after restoring it. Overlapping requests against PostgreSQL verified single-use links and TOTP consumption. [Installer checks](../tests/box-upgrade.sh) · [Credential concurrency checks](../tests/credential-races.php)

The findings below describe the reviewed 0.6.0 release.

**Start with the access logs if you use access links.** Every visit puts the secret link in two log files, even on a healthy proxy. Review who can read those files and any forwarded copies, and revoke exposed links that still work. The certificate issue matters most for sites that rely on client certificates alone. The two backup findings arise during command-line recovery or export. The AI finding requires an existing admin session and a stored provider key.

## Scope and evidence

The review followed requests through the generated nginx listeners, Lua access gate, PHP UI, and MCP connector. It also covered the database and snapshot handoff, outbound requests carrying credentials, and the installer’s apply and recovery paths. Findings are based on source at the commit above. Severity reflects both impact and prerequisites. Tests ran in disposable containers against repository fixtures. Production configuration, historical logs, and dependency advisories were outside the review.

## High-priority findings

### 1. A former employee’s revoked certificate can work again after a restart

Suppose an employee leaves. You revoke their client certificate in PSPM, but they still have their copy and its private key. The certificate itself has not expired. To refuse it, nginx needs two pieces of information. It checks who issued the certificate, then it consults a local file from PSPM that says which certificates have been revoked and where the others may be used.

If nginx starts from scratch and cannot read that second file, startup continues. In that state, nginx can accept the former employee’s certificate solely because it recognizes the issuer. That can reopen a certificate-only site to the former employee. A site that also requires sign-in still asks for it. [Certificate decision](../lua/pspm.lua#L137) · [Snapshot loading](../lua/pspm.lua#L307) · [Startup](../lua/pspm.lua#L348)

**Fix.** Allow a certificate to grant access only after its policy file has loaded completely. Keep the last good copy during a refresh. Verify that a revoked certificate is refused after a failed refresh and after a fresh start with the file missing.

### 2. Using a secret access link leaves a reusable copy in two logs

Suppose you send a contractor a link that grants their address access to a private site. The secret is part of the URL. When the contractor opens it, nginx writes the URL to both its ordinary access log and its security log. Someone who can read either log or a forwarded copy can use that same link to grant access to their own address if the link still has uses left and has not expired or been revoked. The form allows links with unlimited uses and no expiration date. An access link for the admin UI only opens the login page to that address. The admin password and one-time code are still required. [Log formats](../nginx/static/http.conf#L26) · [Link handler](../app/lib/render.php#L641) · [Grant checks](../app/lib/access.php#L70) · [Link defaults](../app/pages/access.php#L119)

**Fix.** Log that a link was used and whether it succeeded, and remove the secret from both logs before writing them. Apply the same rule to sign-in callback query values. Check both files with a dummy link, including when the request is rejected. Revoke still-usable links exposed in older logs.

### 3. Restoring a certificate backup can give its source control of the new server

Suppose you use the command-line restore to move HTTPS certificates from an old proxy to a new one. The backup can contain both private keys and scripts that Certbot, the certificate renewal service, runs automatically. The restore accepts the whole directory. If the old proxy was compromised when the backup was made, the restore can install an unwanted script on the new proxy. When Certbot runs it, the script has full administrator privileges on the new server.

This requires an operator to accept a backup containing TLS material. A correct backup passphrase is compatible with this scenario because the unwanted script may already have been present when the backup was encrypted. [Standalone restore](../scripts/_common.sh#L14) · [Installer restore](../installer/phases.sh#L485) · [Renewal timer](../installer/phases.sh#L396) · [Certbot hook behavior](https://eff-certbot.readthedocs.io/en/stable/using.html#renewing-certificates)

**Fix.** Import validated certificates and matching keys from a private staging directory. Recreate renewal settings and scripts from the new server’s trusted installation. Verify that an archive containing unexpected files is rejected before any live files are replaced.

### 4. Even a legitimate backup can reveal its secrets while the command runs

During a command-line import or export, PSPM includes the backup passphrase in the command it uses to launch a helper program. During a TLS export, another helper’s command line also contains a readable copy of the certificate archive, including the server’s private keys. On a host where a second local account or a monitoring tool can see running commands, that observer can capture these values. A monitoring system that records commands may keep them after the backup finishes.

Someone who sees the passphrase and gets the export file can decrypt its protected contents. Someone who captures the TLS archive directly already has the server keys. This can happen while making a backup from a healthy server, before the encrypted file has been shared with anyone. [Export wrapper](../scripts/export.sh#L17) · [Import wrapper](../scripts/import.sh#L8) · [Installer import](../installer/phases.sh#L473) · [Linux process arguments](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html)

**Fix.** Give helpers the passphrase and key data through private input streams. Keep plaintext server keys in the privileged backup helper. Verify with dummy secrets that the command lines and process-monitoring records contain only nonsecret arguments.

### 5. Someone with an open admin session can redirect the stored AI key

PSPM can pay for AI requests using a saved provider key. Changing which service receives that key is meant to ask the admin for their password and a fresh one-time code, even when they are already signed in. That extra check matters if someone takes over an unlocked admin browser.

The optional service that screens text for the AI can use the main provider key while having its own server address. For the non-chat screening modes, the settings form and the sender disagree about which key will be used. The form can accept a change of address without asking again. When the next check runs, PSPM can send the saved main key to the new address. Its operator could then use whatever permissions or spending allowance that key carries. [Settings check](../app/pages/settings.php#L26) · [Key and address selection](../app/lib/ai.php#L100) · [Outgoing request](../app/lib/ai.php#L292)

**Fix.** Have the settings form check the exact key and destination the sender will use. Verify that moving any saved key to a new destination requires fresh authentication, including when two services share the key.

## Other findings

Each item below is **Medium**. The prerequisite in the middle column identifies which deployments or workflows are affected.

| Finding | Exposure and impact | Remediation and verification |
| --- | --- | --- |
| Restricted status and redirect routes answer before authorization | An explicit status or redirect action emits an nginx rewrite-phase `return`. A caller who fails the route policy can still receive the configured status or redirect target. This reveals the route response. Proxied backend content still goes through the gate. [Renderer](../app/lib/render.php#L461) · [nginx request phases](https://nginx.org/en/docs/dev/development_guide.html#http_phases) | Emit the response in the content phase, as PSPM already does for its prefix redirect. Check protected and public instances of both actions. |
| An empty restricted certificate scope becomes global | If an operator selects “only these sites” and submits no valid site IDs, both issuance and scope editing pass an empty list. The PKI stores that as `all`. A holder can then satisfy the certificate condition on other sites, including the admin host if configured. [Form handlers](../app/pages/certificates.php#L65) · [Issuance](../app/lib/pki.php#L234) · [Scope updates](../app/lib/pki.php#L274) | Represent “all” explicitly. Reject an empty restricted selection on both paths and preserve the existing scope on an invalid edit. |
| Link redemption and TOTP consumption allow concurrent reuse | A valid link’s use count, expiry, and revocation are checked before the grant transaction. A concurrent redemption can exceed its cap or create a grant after revocation. TOTP likewise checks the previous time step and updates it unconditionally, so simultaneous verifications can accept one code twice. Both require possession of a valid credential. [Link redemption and revocation](../app/lib/access.php#L56) · [OTP verification](../app/lib/auth.php#L107) | Serialize redemption with revocation and condition the TOTP update on a strictly increasing step. Verify that two overlapping uses of a one-use credential produce only one success. |
| HTTPS upstreams default to unchecked certificates | Selecting HTTPS for a new backend leaves verification off. An actor able to intercept the backend connection could impersonate it and receive application traffic or forwarded credentials. [UI default](../app/pages/backend_edit.php#L9) · [Validation](../app/lib/validate.php#L204) · [Proxy TLS settings](../app/lib/render.php#L516) | Default new HTTPS backends to system or configured CA verification, require an explicit insecure exception, and inventory existing exceptions before migration. Check wrong-name and untrusted certificates. |
| Authenticated blocklist redirects can disclose custom credentials | An authenticated HTTPS feed may redirect to another host. libcurl protects standard Authorization and Cookie headers across hosts by default, but ordinary custom headers such as API-key headers follow the redirect. [Header input](../app/pages/security.php#L94) · [Fetcher](../app/lib/blocklists.php#L110) · [libcurl redirect rules](https://curl.se/libcurl/c/CURLOPT_FOLLOWLOCATION.html) | Limit credentialed redirects to the original origin or strip all credentials on an origin change. Verify with a synthetic custom header and two controlled origins. |
| The PHP runtime uses a PostgreSQL superuser | A fresh installation uses the image’s bootstrap superuser for normal PHP requests and for migrations. Compromise of the runtime database credential therefore exposes cluster administration as well as application data. The container’s socket-only networking limits reachability. [Credential creation](../installer/phases.sh#L146) · [Database container](../docker/compose.yml#L5) · [PHP connection](../app/lib/db.php#L9) · [PostgreSQL image roles](https://github.com/docker-library/docs/blob/master/postgres/README.md#postgres_user) | Separate bootstrap, migration and runtime roles. Verify that the application and scheduled jobs work with bounded table and sequence grants and that the runtime role cannot administer roles or alter the schema. |
| Generated PKI passwords have a small offline guessing space | The PKCS#12 password generator has 500,000 possible outputs, about 19 bits. The suggested five-word CA passphrase draws from the same 50-word list, about 28 bits. A copied client bundle or wrapped CA key allows offline guessing. User-supplied CA passphrases have their own strength. [Generators and CA wrapping](../app/lib/pki.php#L13) · [Bundle creation](../app/lib/pki.php#L229) | Generate bundle passwords from at least 128 random bits and offer equivalently strong CA passphrases. Reissue exposed client bundles and replace CA passphrases chosen from the old suggestions. |
| Backup parsing trusts file-selected work factors and column names | Import preview uses Argon2 memory and operation limits from the file before authentication. A malformed backup can exhaust recovery resources during preview. During confirmed import, row keys also become SQL identifiers without a per-table allowlist. The UI requires an admin and recent reauthentication. [Preview entry point](../app/pages/backup.php#L9) · [Decryption](../app/lib/export.php#L121) · [Row insertion](../app/lib/export.php#L198) | Accept only supported, bounded KDF profiles and known columns for the declared format. Validate the entire document before replacement. Check that malformed input leaves the database intact and that supported older exports still restore. |

## Verification of the 0.6.0 baseline

| Existing suite | Result in this review |
| --- | --- |
| [PHP unit suite](../tests/unit/run.php) | 909 checks passed, zero failures. |
| [nginx and Lua integration](../tests/nginx-check.sh) | Passed. Rendered configurations loaded, and the existing protected proxy and internal-redirect cases enforced their policies. |
| [PostgreSQL-backed smoke suite](../tests/run-smoke.sh) | Passed, including UI authentication, PKI, access links, export/import, security analysis, and MCP checks. |

The passing suites establish a baseline for fixes. The failure, concurrency, and confidentiality checks proposed above are acceptance criteria for those fixes. This review did not exercise them against a deployed proxy.
