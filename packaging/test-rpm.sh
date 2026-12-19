#!/bin/bash
# Test-install the native-architecture RPMs in each target distribution.
# Run make test-rpm, or run this after goreleaser release --snapshot --clean.
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dist=${DIST:-$root/dist}
arch=$(uname -m)

package() {
	local name=$1 release=$2
	local -a found
	mapfile -t found < <(find "$dist" -maxdepth 1 -type f \
		-name "$name-[0-9]*-1.$release.$arch.rpm" -printf '%f\n')
	if [ "${#found[@]}" -ne 1 ]; then
		echo "want one $name RPM for $release/$arch, found ${#found[@]}" >&2
		return 1
	fi
	printf '%s\n' "${found[0]}"
}

run_test() {
	local release=$1 image=$2 main mock
	main=$(package conforward "$release")
	mock=$(package conforward-mockbmc "$release")
	echo "== $image: $main"
	podman run --rm -q -v "$dist:/packages:ro,Z" "$image" \
		sh -eu -s -- "/packages/$main" "/packages/$mock" "$release" "$arch" <<'TEST'
main=$1
mock=$2
release=$3
arch=$4

rpm -Uvh "$main" "$mock"
rpm -q --qf '%{NAME} %{RELEASE} %{ARCH}\n' conforward conforward-mockbmc |
	grep -F "conforward $release $arch"
getent passwd conforward
getent passwd conforward-frontend
id conforward | grep -F conforward-feed
id conforward-frontend | grep -F conforward-feed

/usr/bin/conforwardd collector --version | grep -F 'group lookup: nss'
/usr/bin/conforward --version
/usr/bin/mockbmc --help >/dev/null
/usr/bin/conforwardd collector --check | grep -F '0 consoles'
runuser -u conforward -- /usr/bin/conforwardd collector --check | grep -F '0 consoles'
runuser -u conforward-frontend -- /usr/bin/conforwardd frontend --check | grep -F '0 consoles'
if command -v systemd-analyze >/dev/null; then
	systemd-analyze verify /usr/lib/systemd/system/conforward-collector.service \
		/usr/lib/systemd/system/conforward-frontend.service
fi

test "$(stat -c %a /etc/conforward)" = 750
test "$(stat -c %G /etc/conforward)" = conforward-feed
test "$(stat -c %a /etc/conforward/conforward.yaml)" = 640
test "$(stat -c %G /etc/conforward/conforward.yaml)" = conforward-feed
test "$(stat -c %a /run/conforward)" = 2750
test "$(stat -c %U /run/conforward)" = conforward
test "$(stat -c %G /run/conforward)" = conforward-feed
rpm -V conforward conforward-mockbmc

echo '# local setting: preserved' >>/etc/conforward/conforward.yaml
rpm --reinstall "$main"
grep -F '# local setting: preserved' /etc/conforward/conforward.yaml
/usr/bin/conforwardd collector --check | grep -F '0 consoles'

rpm -e conforward-mockbmc conforward
test ! -e /usr/bin/conforwardd
test ! -e /usr/bin/conforward
test ! -e /usr/bin/mockbmc
getent passwd conforward >/dev/null
TEST
}

run_test sles15 registry.suse.com/bci/bci-base:15.7
run_test suse16 registry.opensuse.org/opensuse/leap:16.0
run_test el10 registry.access.redhat.com/ubi10/ubi:latest

echo "RPM install tests passed for $arch"
