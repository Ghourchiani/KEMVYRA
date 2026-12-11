#!/usr/bin/env bash
# Short fuzzing smoke run for the `fuzz` Compose profile.
#
# Runs each cargo-fuzz target for a bounded number of iterations so the profile
# finishes quickly. Long campaigns are a separate, operator-driven activity.
set -euo pipefail

cd "$(dirname "$0")/../fuzz"

echo "== fuzz targets =="
cargo fuzz list

for target in $(cargo fuzz list); do
    echo "== fuzzing ${target} (2000 runs) =="
    cargo fuzz run "${target}" -- -runs=2000 -timeout=10
done
