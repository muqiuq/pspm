<?php
// MCP tokens for root's scripts (docs/mcp-connector.md §4.1). Run as pspm with PSPM_ACTOR set.
// Revokes only: tokens are created on the MCP connector page, by their own user.
//   mcp.php revoke <user> | --all
//   mcp.php list                      the valid tokens
declare(strict_types=1);
require __DIR__ . '/../lib/bootstrap.php';
putenv('PSPM_ACTOR=' . (getenv('PSPM_ACTOR') ?: 'root (script)'));

$cmd = $argv[1] ?? '';
$who = $argv[2] ?? '';
try {
    switch ($cmd) {
        case 'revoke':
            if ($who === '') { fwrite(STDERR, "usage: mcp.php revoke <user> | --all\n"); exit(64); }
            if ($who === '--all') {
                $n = Audit::as(Audit::actor(), ['by_script' => true], fn() => McpTokens::revokeAll('revoked by script'));
                echo "MCP tokens revoked: $n (all users)\n";
                break;
            }
            $u = DB::one('SELECT id, username FROM users WHERE username = ?', [strtolower($who)]);
            if (!$u) {
                fwrite(STDERR, "no user '$who'. Existing: " . implode(', ', array_column(DB::all('SELECT username FROM users ORDER BY 1'), 'username')) . "\n");
                exit(5);
            }
            $n = Audit::as(Audit::actor(), ['by_script' => true], fn() => McpTokens::revokeUser((int)$u['id'], 'revoked by script'));
            echo "MCP tokens revoked for {$u['username']}: $n\n";
            break;
        case 'list':
            foreach (DB::all("SELECT u.username, t.label, t.scope, t.prefix, t.expires_at, t.write_count FROM mcp_tokens t JOIN users u ON u.id = t.user_id
                              WHERE t.revoked_at IS NULL AND t.expires_at > now() ORDER BY u.username, t.expires_at") as $t) {
                printf("%-20s %-24s %-5s pspm_mcp_%s… until %s, %d writes\n", $t['username'], $t['label'], $t['scope'], $t['prefix'], $t['expires_at'], $t['write_count']);
            }
            break;
        default:
            fwrite(STDERR, "usage: mcp.php revoke <user> | --all | list\n");
            exit(64);
    }
} catch (Throwable $e) {
    fwrite(STDERR, 'error: ' . $e->getMessage() . "\n");
    exit(3);
}
