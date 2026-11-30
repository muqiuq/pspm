# MCP connector

PSPM answers MCP clients, such as Claude Code and VS Code chat, at `/mcp`. It answers on the same addresses as this UI, behind the same admin access policy. A client reads what your role can see in the UI and never gets a password, key or other secret. With a read-and-write token, an admin's client can also change sites, routes, backends, sign-in providers and the proxy settings. A write saves to the working copy straight away, without asking. Nothing it writes goes live by itself: on *Changes* an admin ticks that they reviewed what came through MCP, marks the change ready and runs `install.sh`, as for every change.

Tokens, the reference of every tool, this setup with your box's address filled in, and the calls made are on [MCP connector](/connector) (in the user menu).

## Tokens

- An admin switches the connector on in *Settings → MCP connector*. It is off by default.
- Create a token on *MCP connector → Tokens*, with your password and a current code. It is shown once.
- A token is valid for **8 hours** from creation. Nothing extends it: the next day, create a new one.
- *Read only* reads what your role sees. *Read and write* (admin role only) also writes, at most 25 times. Each write saves to the working copy straight away; nothing goes live before *Ready to apply* on *Changes* and `install.sh`.
- A *Read and write* token gets no outsider-written data: no `get_security`, no `get_address`, no `get_ai_log`, and no request paths, user agents or other text outsiders wrote in any other answer. That text is where injected instructions arrive.
- **Two tokens, two sessions.** Look at blocks, traps and the AI log with a read token, in a session that does not configure. Configure in another session, with a read-and-write token.
- At most 5 valid tokens per user. *Revoke* ends one at once. Changing your password, an OTP reset or a disabled account revokes them all. Signing out does not.
- The token goes in the `Authorization` header and never into a file, a repository or an environment variable.

## Claude Code: once

A small helper prints the header from the system keychain. Claude Code runs it at every connection (`headersHelper`). Save it as `~/.local/bin/pspm-mcp-headers` and run `chmod 700 ~/.local/bin/pspm-mcp-headers`:

```sh
#!/bin/sh
# ~/.local/bin/pspm-mcp-headers: the PSPM token as a header, from the keychain
t=$(security find-generic-password -s pspm-mcp -w) || exit 1     # macOS keychain
# t=$(secret-tool lookup service pspm-mcp) || exit 1             # Linux (libsecret)
printf '{"Authorization": "Bearer %s"}\n' "$t"
```

On Linux, comment out the macOS line and remove the `#` in front of the Linux line. Then add the server for your user:

```bash
claude mcp add-json --scope user pspm \
  '{"type": "http", "url": "https://<this box>/mcp", "headersHelper": "$HOME/.local/bin/pspm-mcp-headers"}'
```

- **User scope** keeps the server out of every project's `.mcp.json`, so it is in no repository. The helper runs without a folder trust dialog.
- **Permissions:** allow the read tools, e.g. `mcp__pspm__read_help`. Whether Claude Code asks before a write tool is up to these permission settings: PSPM does not make it ask. Keep the write tools out of the allow rules to keep Claude Code's prompt. Either way, nothing goes live before *Ready to apply* on *Changes*, with the tick *I reviewed what was changed through MCP*, and `install.sh`.
- **Two sessions:** the helper hands every connection the token that is in the keychain. Store the read token for a session that looks at security data, and the read-and-write token for a session that configures; end the one before you start the other.

## Claude Code: every day

1. In PSPM: *MCP connector → Tokens*, with your password and a code. Copy the token.
2. Store it in the keychain with the command for your system (below). It asks for the value, so the token stays out of the shell history. On macOS, `-U` replaces yesterday's.
3. That is all. When a call gets a 401, Claude Code runs the helper again, reconnects and retries the call once. A session that started with yesterday's token picks up today's at its next call. Otherwise use `/mcp` → *Reconnect*.

| System | Store the token |
|---|---|
| macOS | `security add-generic-password -U -a pspm -s pspm-mcp -w` |
| Linux | `secret-tool store --label='PSPM MCP token' service pspm-mcp` |

Without a new token, calls fail with PSPM's sentence: *This token expired at 17:42. Create a new one in PSPM: MCP connector → Tokens.*

## VS Code chat

Add the server to your user `mcp.json` (*MCP: Open User Configuration*). VS Code asks for the token when it starts the server and keeps it in its secret storage, so the file holds no secret:

```json
{
  "inputs": [
    { "type": "promptString", "id": "pspm-token", "description": "PSPM MCP token", "password": true }
  ],
  "servers": {
    "pspm": {
      "type": "http",
      "url": "https://<this box>/mcp",
      "headers": { "Authorization": "Bearer ${input:pspm-token}" }
    }
  }
}
```

**Every day:** VS Code keeps the token it asked for and does not ask again by itself, and it has no helper like Claude Code's. Create a new token in PSPM. Then open the user `mcp.json`, hover over the `pspm-token` input, where VS Code shows that a value is stored, and choose *Clear*. Restart the server (*MCP: List Servers* → pspm → *Restart*). VS Code asks for the new token.

## By IP address or through the SSH tunnel

On the admin host name the certificate is from Let's Encrypt, so there is nothing more to set up. By IP address and through the SSH tunnel (`ssh -L 9443:127.0.0.1:9443 root@<box>`, then `https://127.0.0.1:9443/mcp`), PSPM shows its own self-signed IP certificate, and the client must trust it:

- **Claude Code:** download the certificate from *MCP connector → Setup*, compare its SHA-256 fingerprint with the one shown there, and start Claude Code with `NODE_EXTRA_CA_CERTS=/path/to/pspm-ip.crt`, e.g. `export NODE_EXTRA_CA_CERTS="$HOME/.config/pspm/pspm-ip.crt"` in your shell profile.
- **VS Code:** add the certificate to the operating system's certificate store and trust it for TLS (macOS: Keychain Access, *Always Trust*).

On the server, `sudo /opt/pspm/install.sh status` prints the same fingerprint, and so does the report at the end of every `install.sh` run.

## What a client cannot do

- Create tokens, read secrets, or change who reaches the UI: the admin host name, the admin access policy, the LAN ranges and the trusted CAs stay in the UI.
- Make anything live: *Ready to apply* and `install.sh` stay human steps.
- Read outsider-written data with a read-and-write token: security data needs a read token.
- Connect from claude.ai or Claude Desktop custom connectors: they connect from Anthropic's cloud, and the UI is never on a public address.
