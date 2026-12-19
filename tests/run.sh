#!/bin/sh
# Build the project inside a Linux container, run the unit tests and the end-to-end tests.
#   tests/run.sh                  all tests
#   SANITIZE=ON tests/run.sh      build with ASan/UBSan
#   tests/run.sh TestAuth         extra args are passed to the e2e unittest runner
set -e
cd "$(dirname "$0")/.."
docker build -q -t tinyftp-dev . >/dev/null
docker run --rm -e SANITIZE -e ASAN_OPTIONS=detect_leaks=0 -v "$PWD":/work:ro tinyftp-dev sh -c '
  set -e
  mkdir -p /tmp/build && cd /tmp/build
  cmake -DCMAKE_BUILD_TYPE=Debug -DWERROR=ON -DSANITIZE="${SANITIZE:-OFF}" /work >/dev/null
  make 2>&1 | grep -E "warning|error" || true
  make 2>&1 | tail -1 >/dev/null
  ctest --output-on-failure | tail -4
  cd /work
  python3 -W ignore tests/e2e.py /tmp/build/tinyftpd "$@"
' sh "$@"
