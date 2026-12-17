# Recovery

All of these run on the server as root and need only the database.

| Problem | Command |
|---|---|
| Forgotten password | `sudo /opt/pspm/scripts/reset-password.sh <user>` (or `--generate`) |
| Lost authenticator | `sudo /opt/pspm/scripts/reset-otp.sh <user>` |
| No admin can sign in | `sudo /opt/pspm/scripts/create-admin.sh <user>` |
| Your address is banned or blocked | `sudo /opt/pspm/scripts/unblock-ip.sh <address>` |
| An MCP token leaked, or a client misbehaves | `sudo /opt/pspm/scripts/revoke-mcp.sh <user>` (or `--all`) |
| The admin host name is broken | use the SSH tunnel: `ssh -L 9443:127.0.0.1:9443 root@<box>`, then `https://localhost:9443/` |
| A bad configuration is live | `sudo /opt/pspm/install.sh rollback` |
| The firewall locks something out | `sudo /opt/pspm/install.sh firewall off` |

There are no OTP recovery codes: a lost authenticator is always reset with the script. Each script run is recorded in the audit log.

## Moving TLS certificates

Use `sudo /opt/pspm/scripts/export.sh --with-tls -o backup.json` to include the active
`pspm-*` certificate chains, private keys and `never-block` file. Keep the passphrase
separate from the backup.

Restore with `sudo /opt/pspm/scripts/import.sh backup.json`. The destination keeps its
own renewal hooks and account. Check `sudo certbot certificates` after restoration
and run `sudo certbot renew --dry-run` when DNS points to this box. Manage certificates
with other names separately.
