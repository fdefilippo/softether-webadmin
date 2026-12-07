#!/bin/sh
# Copyright (C) 2026 Francesco Defilippo <francesco@defilippo.org>
# SPDX-License-Identifier: GPL-3.0-or-later

# Starts vpnserver and softether-webadmin; when either stops, stops the other
# and exits, so that the container's restart policy brings both back.
set -eu

# Remote administration from loopback only, before vpnserver ever starts
# (its administrator password is empty until the first-access setup). An
# existing file is kept.
mkdir -p /var/lib/softether
chmod 0700 /var/lib/softether
if [ ! -e /var/lib/softether/adminip.txt ]; then
	(umask 077 && printf '# Created by the softether-webadmin container.\n127.0.0.1/32\n::1/128\n' >/var/lib/softether/adminip.txt)
fi

mkdir -p /etc/softether-webadmin /var/lib/softether-webadmin /run/softether-webadmin
chmod 0700 /var/lib/softether-webadmin /run/softether-webadmin
printf 'listen = "%s"\n' "${WEBADMIN_LISTEN:-127.0.0.1:9443}" >/etc/softether-webadmin/config.toml

/usr/local/bin/vpnserver execsvc &
vpn=$!
/usr/local/bin/softether-webadmin serve --config /etc/softether-webadmin/config.toml &
web=$!

stop() {
	kill -TERM "$web" 2>/dev/null || true
	kill -TERM "$vpn" 2>/dev/null || true
	wait "$web" 2>/dev/null || true
	wait "$vpn" 2>/dev/null || true
}
trap 'stop; exit 0' TERM INT

while kill -0 "$vpn" 2>/dev/null && kill -0 "$web" 2>/dev/null; do
	sleep 2 &
	wait $! || true
done
echo "entrypoint: vpnserver or softether-webadmin stopped; stopping the container" >&2
stop
exit 1
