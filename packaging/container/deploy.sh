#!/bin/sh
# Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
# SPDX-License-Identifier: GPL-3.0-or-later

# Builds the image of packaging/container from the working tree, copies it over
# ssh to a host with podman and (re)creates the container there, keeping its
# data. For a test or development server.
#
#   DEPLOY_HOST=root@host DEPLOY_LISTEN=192.0.2.10:9443 \
#   DEPLOY_DATA=/srv/softethervpn packaging/container/deploy.sh
#
# DEPLOY_DATA holds vpnserver/, log/ and webadmin/ (created 0700 if missing).
# The container uses the host network and restarts always. NET_ADMIN, NET_RAW
# and /dev/net/tun let vpnserver make Local Bridges (to a network interface or
# to a tap device of the host); without them it answers error 84.
# DEPLOY_VPNSERVER_IMAGE sets the vpnserver image the image is built on
# (default: the one in the Containerfile).
set -eu

host=${DEPLOY_HOST:?DEPLOY_HOST is required (user@host)}
listen=${DEPLOY_LISTEN:?DEPLOY_LISTEN is required (address:port of the web interface)}
data=${DEPLOY_DATA:?DEPLOY_DATA is required (data directory on the host)}
name=${DEPLOY_NAME:-softethervpn}

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
sha=$(git rev-parse --short=7 HEAD)
[ -z "$(git status --porcelain --untracked-files=no)" ] || sha=$sha-dirty
tag=localhost/softether-webadmin:dev-$sha

echo "==> build $tag"
make build
set -- -q -f packaging/container/Containerfile -t "$tag"
[ -z "${DEPLOY_VPNSERVER_IMAGE:-}" ] || set -- "$@" --build-arg VPNSERVER_IMAGE="$DEPLOY_VPNSERVER_IMAGE"
podman build "$@" . >/dev/null

echo "==> copy to $host"
podman save "$tag" | ssh -o BatchMode=yes "$host" podman load -q

echo "==> recreate $name"
ssh -o BatchMode=yes "$host" sh -s -- "$tag" "$name" "$listen" "$data" <<'REMOTE'
set -eu
tag=$1 name=$2 listen=$3 data=$4
install -d -m 0700 "$data/vpnserver" "$data/log" "$data/webadmin"
podman tag "$tag" localhost/softether-webadmin:dev
if podman container exists "$name"; then
	podman stop -t 30 "$name" >/dev/null
	podman rm "$name" >/dev/null
fi
podman run -d --name "$name" --net=host --restart=always \
	--cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
	--log-driver k8s-file --log-opt max-size=10mb \
	-e WEBADMIN_LISTEN="$listen" \
	-v "$data/vpnserver:/var/lib/softether" \
	-v "$data/log:/var/log/softether" \
	-v "$data/webadmin:/var/lib/softether-webadmin" \
	localhost/softether-webadmin:dev >/dev/null
sleep 6
podman ps --filter name="^$name\$" --format '{{.Names}} {{.Image}} {{.Status}}'
# Keep the current image and the previous one.
podman images localhost/softether-webadmin --format '{{.CreatedAt}} {{.Repository}}:{{.Tag}}' |
	grep -v ':dev$' | sort -r | awk 'NR > 2 {print $NF}' | xargs -r podman rmi >/dev/null 2>&1 || true
REMOTE
