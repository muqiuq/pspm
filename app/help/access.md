# Access policies and access links

Every site has a policy: a request is let in when **any** of its conditions is true.

| Condition | Met when |
|---|---|
| LAN | the client address is in the LAN ranges (*Settings*) |
| Cleared | the address was cleared **for this site** with an access link |
| Client certificate | the client shows a valid certificate for this site |
| Browser challenge | the browser solved a proof of work for this site (below) |
| Public | always |

A route can have its own policy, for example one public path on an otherwise closed site.

## Browser challenge

*Browser challenge* is **public, with a toll**: anyone gets in whose browser solves a short proof of work. It keeps out
clients that do not run JavaScript: most vulnerability scanners, scrapers and scripts. It does **not** stop a headless
browser or a determined attacker, so it is no protection for anything that needs one: use a certificate, an access
link or sign-in for that.

- A browser without a pass gets a page, *Checking your browser*, which solves the work and forwards it to the page it
  asked for. That takes about a tenth of a second at the default settings, and longer on a phone.
- The pass is a cookie for this site and the address it was solved from. It lasts 24 hours by default; a new address
  (another network, IPv4 instead of IPv6) solves again.
- Passing grants nothing else: the address is not trusted or authorised, and it can still be blocked.
- Requests that are not a page in a browser (APIs, images linked from elsewhere, monitoring) get 403 without a pass.
  Give them a route of their own, e.g. `/api/` with *Public* or *LAN*.
- Search engines do not index pages behind the challenge. Paths that should be indexed (`/robots.txt`, `/sitemap.xml`,
  the pages themselves) need a route with *Public*.
- Combine it like the others: *LAN or browser challenge* lets the LAN in directly. With sign-in *required*, visitors
  solve first and then sign in. Sign-in as an *alternative* does not go with it: anyone who solves gets in anyway.
- *Settings → Browser challenge* sets the difficulty, the number of nonces and how long challenges and passes last,
  for every site at once. A change takes effect at once.
- Its key is created by `install.sh` (`/etc/pspm/challenge.key`, root only). Deleting it and running `install.sh` ends
  every pass.

## Access links

An access link opens **one site** for the address it is opened from.

- Create it on *Access*, for a site whose policy contains *Cleared*.
- The link lives on the site's own host name: `https://<site>/.pspm/access/<token>`. It is shown once; send it to the person it is for.
- The form defaults to one use, a one-hour grant and a link expiry at the end of tomorrow UTC.
- Revoking a link ends that link's clearances and web exemptions. Any other valid grant stays in effect.
- Everyone behind the same IPv4 address or IPv6 /64 shares a clearance. Use a scoped certificate or required sign-in when identity matters.
- In the firewall, a cleared address passes only on the web ports, never SSH.

## Bans and blocks

- 30 failed sign-ins within an hour ban an address for 24 hours (*Settings*).
- Blocks on *Access* apply in nginx and, unless marked *nginx only*, in the firewall on every port.
- A block has two phases: the firewall drops the address for a share of the block (*Settings → Blocking and trust*, half by default; tick *firewall for the whole time* for all of it), nginx refuses it for the whole block. What the address still sends in the nginx phase is counted and shown; exploit-shaped requests there bring the firewall back and step the block up.
- Automatic blocks escalate: 1 day, then 7 days, then 90 days (two or more blocks in 180 days).
- *Security → Addresses* shows the figures (blocks by phase and per day, re-offence after a block, persistent addresses, repeat offenders, removals by admins) and the record of any address or network: trust, blocks and history, AI verdicts, findings, activity, refused paths, failed sign-ins.
- Private, loopback and link-local addresses are never banned or blocked.
