#!/bin/sh
# Build the project inside a Linux container and run the end-to-end tests.
# usage: tests/run.sh [unittest args, e.g. TestAuth.test_root_denied]
set -e
cd "$(dirname "$0")/.."
docker build -q -t tinyftp-dev . >/dev/null
docker run --rm -v "$PWD":/work:ro tinyftp-dev sh -c '
  set -e
  mkdir -p /tmp/build && cd /tmp/build
  cmake -DCMAKE_BUILD_TYPE=Debug /work >/dev/null
  make 2>&1 | grep -E "warning|error" || true
  cd /work
  python3 -W ignore tests/e2e.py /tmp/build/tinyftp "$@"
' sh "$@"
