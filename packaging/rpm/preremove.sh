#!/bin/sh
set -u

# $1 is zero on removal and nonzero on upgrade.
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then
	systemctl stop conforwardd-frontend.service conforwardd.service >/dev/null 2>&1 || :
	systemctl disable conforwardd-frontend.service conforwardd.service >/dev/null 2>&1 || :
fi
