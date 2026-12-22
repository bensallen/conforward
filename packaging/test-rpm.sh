#!/bin/bash
# Test-install the native-architecture RPMs in each target distribution.
# Run make test-rpm for all targets, or --native in the target distribution.
set -euo pipefail

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
dist=${DIST:-$root/dist}
arch=$(uname -m)

package() {
	local name=$1
	local -a found=("$dist/$name"-[0-9]*-1."$arch".rpm)
	if [ -e "${found[0]}" ]; then
		found=("${found[@]##*/}")
	else
		found=()
	fi
	if [ "${#found[@]}" -ne 1 ]; then
		echo "want one $name RPM for $arch, found ${#found[@]}" >&2
		return 1
	fi
	printf '%s\n' "${found[0]}"
}

run_native_tests() {
	local main=$1
	local mock=$2
	local release=$3
	local arch=$4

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
}

if [ "${1:-}" = "--native" ]; then
	if [ "$#" -ne 1 ]; then
		echo "usage: $0 --native" >&2
		exit 2
	fi
	main=$(package conforward)
	mock=$(package conforward-mockbmc)
	echo "== native: $main"
	run_native_tests "$dist/$main" "$dist/$mock" 1 "$arch"
	echo "RPM install tests passed for $arch"
	exit 0
fi

if [ "${1:-}" = "--test-files" ]; then
	shift
	if [ "$#" -ne 4 ]; then
		echo "usage: $0 --test-files MAIN MOCK RELEASE ARCH" >&2
		exit 2
	fi
	run_native_tests "$1" "$2" "$3" "$4"
	exit 0
fi

run_test() {
	local image=$1 main mock
	local release=1
	main=$(package conforward)
	mock=$(package conforward-mockbmc)
	echo "== $image: $main"
	podman run --rm -q \
		-v "$dist:/packages:ro,Z" \
		-v "$root/packaging/test-rpm.sh:/test-rpm.sh:ro,Z" \
		"$image" bash /test-rpm.sh --test-files \
		"/packages/$main" "/packages/$mock" "$release" "$arch"
}

run_test registry.suse.com/bci/bci-base:15.7
run_test registry.opensuse.org/opensuse/leap:16.0
run_test registry.access.redhat.com/ubi10/ubi:latest

echo "RPM install tests passed for $arch"
