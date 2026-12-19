#!/bin/sh
# Build the project inside a Linux container and run the end-to-end tests.
# SANITIZE=ON tests/run.sh   -> build with ASan/UBSan
# usage: tests/run.sh [unittest args, e.g. TestAuth.test_root_denied]
set -e
cd "$(dirname "$0")/.."
docker build -q -t tinyftp-dev . >/dev/null
docker run --rm -e SANITIZE -e ASAN_OPTIONS=detect_leaks=0 -v "$PWD":/work:ro tinyftp-dev sh -c '
  set -e
  mkdir -p /tmp/build && cd /tmp/build
  cmake -DCMAKE_BUILD_TYPE=Debug -DSANITIZE="${SANITIZE:-OFF}" /work >/dev/null
  make 2>&1 | grep -E "warning|error" || true
  cd /work
  python3 -W ignore tests/e2e.py /tmp/build/tinyftp "$@"
' sh "$@"
