#!/bin/bash
# Revoke MCP tokens: every valid token of one user, or of everyone. Tokens are created only on
# the MCP connector page; this only revokes.   sudo revoke-mcp.sh <user> | --all
. "$(dirname "$(readlink -f "$0")")/_common.sh"
who=${1:-}; [[ -n $who ]] || { echo "usage: $0 <user> | --all" >&2; exit 64; }
pspm_bin mcp revoke "$who" || exit $?
log_script "MCP tokens revoked for $who"
