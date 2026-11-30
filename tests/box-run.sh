#!/bin/bash
# Run install.sh end to end in the systemd box (tests/docker/systemd/Dockerfile) and the box checks. On the dev machine.
#   tests/box-run.sh e2e              a fresh install of the working tree, then tests/box-e2e.sh
#   tests/box-run.sh upgrade [REF]    a fresh install of REF (default: the last release tag), then tests/box-upgrade.sh:
#                                     it seeds with the old app, updates to the working tree, checks with the new app
# The box keeps running afterwards for a look (docker exec -it pspm-box bash); PSPM_BOX names it (default pspm-box).
# Never real domains: install.sh really calls Let's Encrypt; the checks use .test names with fake certificates.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
mode=${1:-e2e}
ref=${2:-$(git describe --tags --abbrev=0 2>/dev/null)}
box=${PSPM_BOX:-pspm-box}
[[ $mode == e2e || $mode == upgrade ]] || { echo "usage: $0 e2e | upgrade [REF]"; exit 1; }
[[ $mode == e2e || -n $ref ]] || { echo "upgrade: no release tag found; give REF"; exit 1; }
docker rm -f "$box" >/dev/null 2>&1
docker volume rm "$box-docker" >/dev/null 2>&1
docker run -d --privileged --name "$box" --hostname proxy.pspm.test -v "$box-docker:/var/lib/docker" -v "$PWD:/src:ro" pspm-box:trixie >/dev/null || exit 1
sleep 5
# the repository the box installs from: a bare origin whose first commit is the working tree (e2e) or REF (upgrade)
docker exec "$box" bash -c 'git config --global user.email t@pspm.test; git config --global user.name tester; git config --global init.defaultBranch main
    git init -q --bare /srv/pspm.git && mkdir -p /tmp/w' || exit 1
if [[ $mode == upgrade ]]; then git archive "$ref" | docker exec -i "$box" tar -xf - -C /tmp/w || exit 1
else docker exec "$box" bash -c 'cd /src && tar --exclude=./tests/docker --exclude=./.git -cf - . | tar -xf - -C /tmp/w' || exit 1; fi
docker exec "$box" bash -c 'cd /tmp/w && git init -q && git add -A && git commit -qm first && git remote add origin /srv/pspm.git && git push -q origin main && git clone -q /srv/pspm.git /opt/pspm' || exit 1
echo "installing $([[ $mode == upgrade ]] && echo "$ref" || echo 'the working tree') in $box …"
# exit 2 is "OK with warnings": the box has no real certificates and no NTP
docker exec "$box" bash -c '/opt/pspm/install.sh --yes >/root/install-run1.out 2>&1; rc=$?; echo "install exit $rc"; grep -E "✗|Result" /root/install-run1.out | tail -n 5; [[ $rc == 0 || $rc == 2 ]]' || exit 1
docker exec "$box" bash "/src/tests/box-$mode.sh"
