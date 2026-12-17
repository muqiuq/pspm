#!/bin/bash
# Run on a development host. All rule changes happen inside disposable containers.
# Build tests/docker/Dockerfile as pspm-test:trixie first.
set -euo pipefail
cd "$(dirname "$0")/.."
image=${PSPM_TEST_IMAGE:-pspm-test:trixie}
lab=pspm-firewall-$$
docker network create --internal --ipv6 --subnet 198.51.100.0/24 --subnet 2001:db8:1::/64 "$lab" >/dev/null
cleanup() {
    docker rm -f "$lab-edge" "$lab-client" "$lab-control" >/dev/null 2>&1 || true
    docker volume rm "$lab-state" >/dev/null 2>&1 || true
    docker network rm "$lab" >/dev/null
}
trap cleanup EXIT
docker volume create "$lab-state" >/dev/null
edge() {
    docker run -d --network "$lab" --name "$lab-edge" --ip 198.51.100.2 --ip6 2001:db8:1::2 --cap-add NET_ADMIN \
        -v "$PWD/agent:/agent:ro" -v "$lab-state:/var/lib/pspm" "$image" \
        bash -ec 'mkdir -p /etc/pspm /var/lib/pspm/state /var/log/pspm; touch /etc/pspm/{never-block,webports}
        php -S 0.0.0.0:80 -t /tmp & exec php -S "[::]:443" -t /tmp' >/dev/null
    sleep 1
}
inside() { docker exec "$lab-edge" "$@"; }
agent() { inside php /agent/pspm-agent.php "$@"; }
client() { docker exec "$lab-$1" curl --noproxy '*' -s --max-time 1 -o /dev/null -w '%{http_code}' "http://$2/" || true; }
sync_ok() {
    agent sync
    inside jq -e '(.errors == []) and (.sets == .expected_sets)' /var/lib/pspm/status/firewall.json >/dev/null
}
packets() {
    [[ $(client client 198.51.100.2) == 000 && $(client client '[2001:db8:1::2]:443') == 000 ]]
    [[ $(client control 198.51.100.2) == 404 ]]
    for fam in iptables ip6tables; do
        inside "$fam" -nvxL PSPM-INPUT | awk '/DROP.*pspm-block/ && $1 > 0 {seen=1} END {exit !seen}'
    done
    echo "ok   IPv4 and IPv6 DROP counters and permitted control"
}
edge
docker run -d --network "$lab" --name "$lab-client" --ip 198.51.100.3 --ip6 2001:db8:1::3 "$image" sleep infinity >/dev/null
docker run -d --network "$lab" --name "$lab-control" --ip 198.51.100.4 "$image" sleep infinity >/dev/null
inside bash -ec 'cd /var/lib/pspm/state
    exp=$(($(date +%s)+3600))
    printf "# pspm snapshot blocked\n# serial 1\n# entries 2\n198.51.100.3/32\t%s\tfw\n2001:db8:1::/64\t%s\tfw\n" "$exp" "$exp" > blocked.tsv
    printf "# pspm snapshot banned\n# serial 1\n# entries 0\n" > banned.tsv
    printf "site|198.51.100.4\t%s\tlink\n" "$exp" >cleared.tsv'
[[ $(client client 198.51.100.2) == 404 && $(client client '[2001:db8:1::2]:443') == 404 ]]
agent setup
sync_ok
packets
docker rm -f "$lab-edge" >/dev/null
edge
agent setup
sync_ok
sync_ok
inside ipset test pspm-webports 443
inside ipset test pspm-allowweb4 198.51.100.4
packets
inside ipset del pspm-block4 198.51.100.3
inside ipset add pspm-block4 198.51.100.4
inside ipset flush pspm-block6
sync_ok
inside ipset test pspm-block4 198.51.100.3
packets
echo "ok   saved state after restart, empty set and same-count drift"
file=/var/lib/pspm/state/blocked.tsv
inside mv "$file" "$file.old"
if agent sync; then exit 1; fi
inside jq -e '.errors | length > 0' /var/lib/pspm/status/firewall.json >/dev/null
packets
inside bash -ec 'head -n3 "$1.old" >"$1"' _ "$file"
if agent sync; then exit 1; fi
packets
inside bash -ec 'printf "# pspm snapshot blocked\n# serial 2\n# entries 0\n" >"$1"' _ "$file"
sync_ok
[[ $(client client 198.51.100.2) == 404 && $(client client '[2001:db8:1::2]:443') == 404 ]]
echo "ok   missing and incomplete snapshots retained, valid empty snapshot applied"

# No valid blocked snapshot read before (agent state lost): the firewall's blocks stand in,
# a new login ban from the valid banned snapshot still loads, and both survive a restart.
block_client() {
    inside bash -ec 'exp=$(($(date +%s)+3600))
        printf "# pspm snapshot blocked\n# serial %s\n# entries 2\n198.51.100.3/32\t%s\tfw\n2001:db8:1::/64\t%s\tfw\n" "$2" "$exp" "$exp" >"$1"' _ "$file" "$1"
}
one_error() { inside jq -e '(.errors | length) == 1 and (.sets == .expected_sets)' /var/lib/pspm/status/firewall.json >/dev/null; }
block_client 3
sync_ok
inside rm /var/lib/pspm/agent-state.json
inside bash -ec 'printf "# pspm snapshot blocked\n# serial 4\n# entries 9\n" >"$1"
    printf "# pspm snapshot banned\n# serial 2\n# entries 1\n198.51.100.5/32\t%s\tlogin\n" $(($(date +%s)+3600)) >"${1%/*}/banned.tsv"' _ "$file"
if agent sync; then exit 1; fi
one_error
packets
inside ipset test pspm-block4 198.51.100.5
docker rm -f "$lab-edge" >/dev/null
edge
agent setup
if agent sync; then exit 1; fi
one_error
packets
inside ipset test pspm-block4 198.51.100.5
block_client 5
sync_ok
inside ipset test pspm-block4 198.51.100.5
echo "ok   without a last valid snapshot the firewall's blocks stay, a new ban loads, both survive a restart"

# A set above VERIFY_ALWAYS entries: the count is checked on every sync, the members only
# every VERIFY_SECS (forced here by clearing the agent's verification time).
inside bash -ec 'mkdir -p "$1/blocklists"
    { printf "# pspm blocklist big\n# mode block\n"
      awk -v until=$(($(date +%s)+3600)) "BEGIN { for (i = 0; i < 70000; i++) printf \"11.%d.%d.%d\t%d\t-\n\", int(i / 65536), int(i / 256) % 256, i % 256, until }"
    } >"$1/blocklists/big.tsv"' _ /var/lib/pspm/state
sync_ok
inside jq -e '.sets["pspm-feed4"] == 70000' /var/lib/pspm/status/firewall.json >/dev/null
inside ipset flush pspm-feed4
sync_ok
inside ipset test pspm-feed4 11.1.17.111
inside ipset del pspm-feed4 11.0.0.1
inside ipset add pspm-feed4 11.200.0.1
sync_ok
inside ipset test pspm-feed4 11.200.0.1
inside bash -ec 'jq ".verified[\"pspm-feed4\"] = 0" "$1" >"$1.new" && mv "$1.new" "$1"' _ /var/lib/pspm/agent-state.json
sync_ok
inside ipset test pspm-feed4 11.0.0.1
if inside ipset test pspm-feed4 11.200.0.1 2>/dev/null; then exit 1; fi
echo "ok   a large set: flushed one restored at once, an equal-size replacement at the next member comparison"
