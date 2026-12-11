#!/bin/bash
set -euo pipefail

# Fails unless each world-id-* version the main workspace locks equals the pinned rev's, as
# e2e/Cargo.lock records it; otherwise [patch.crates-io] does not apply and the types split.
# The main Cargo.toml may accept a range, so the main Cargo.lock holds the version it builds.

cd "$(dirname "$0")"
locked() {
    grep -A2 "^name = \"$1\"$" "$2" | grep -B1 "^source = \"$3" | sed -n 's/^version = "\(.*\)"$/\1/p'
}
status=0
while read -r name; do
    version="$(locked "$name" ../Cargo.lock registry+)"
    pinned="$(locked "$name" Cargo.lock git+)"
    if [[ -z "$version" || "$pinned" != "$version" ]]; then
        echo "$name: main workspace locks ${version:-none}, the pinned rev has ${pinned:-none}" >&2
        status=1
    fi
done < <(sed -nE 's/^(world-id-[a-z-]+) = .*/\1/p' ../Cargo.toml)
exit "$status"
