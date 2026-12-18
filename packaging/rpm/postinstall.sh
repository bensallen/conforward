#!/bin/sh
set -eu

if [ -x /usr/bin/systemd-tmpfiles ]; then
	/usr/bin/systemd-tmpfiles --create /usr/lib/tmpfiles.d/conforward.conf
else
	install -d -m 2750 -o conforward -g conforward-feed /run/conforward
fi

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
	systemctl daemon-reload >/dev/null 2>&1 || :
fi
