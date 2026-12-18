#!/bin/sh
set -u

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
	systemctl daemon-reload >/dev/null 2>&1 || :
fi

# Keep users, configuration, logs, and state. Only remove the runtime directory.
if [ "$1" -eq 0 ]; then
	rmdir /run/conforward 2>/dev/null || :
fi
