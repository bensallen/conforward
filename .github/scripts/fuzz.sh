#!/bin/bash
# Spend a short, bounded time on every Go fuzz target in the repository.
# Usage: .github/scripts/fuzz.sh [FUZZTIME]   (default 5s)
set -euo pipefail

fuzztime=${1:-5s}
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
cd "$root"

find cmd internal pkg -name '*_test.go' -type f | sort |
while read -r file; do
	pkg=./$(dirname "$file")
	for fn in $(sed -nE 's/^func (Fuzz[A-Za-z0-9_]+)\(f \*testing\.F\).*/\1/p' "$file"); do
		echo "==> $pkg $fn ($fuzztime)"
		go test -run '^$' -timeout 90s -fuzz "^${fn}$" -fuzztime "$fuzztime" "$pkg"
	done
done
