#!/bin/sh
set -eu

if [ -x /usr/bin/systemd-sysusers ]; then
	/usr/bin/systemd-sysusers - <<'EOF'
u conforward - "conforward collector" /var/lib/conforward
u conforward-frontend - "conforward frontend" /var/lib/conforward-frontend
g conforward-feed -
m conforward conforward-feed
m conforward-frontend conforward-feed
EOF
else
	getent group conforward-feed >/dev/null || groupadd --system conforward-feed
	getent passwd conforward >/dev/null || useradd --system --user-group \
		--groups conforward-feed --home-dir /var/lib/conforward \
		--shell /sbin/nologin --comment "conforward collector" conforward
	getent passwd conforward-frontend >/dev/null || useradd --system --user-group \
		--groups conforward-feed --home-dir /var/lib/conforward-frontend \
		--shell /sbin/nologin --comment "conforward frontend" conforward-frontend
fi
