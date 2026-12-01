#!/usr/bin/env bash
# Runs the tests in this directory with the REAL pacman, pacman-key and gpg inside a throw-away Arch container.
# No network: the repository is served over HTTPS inside the container by a test CA. Nothing on the host is touched.
# usage: tests/container/run.sh [unittest arguments]     IMAGE=... (default sunshineos-builder; needs python and makepkg)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
exec docker run --rm --memory 2g --network none --add-host repo.test:127.0.0.1 --name "${NAME:-t4-keys-realpac-$$}" \
  -v "$ROOT:/rk:ro" -w /rk/tests/container "${IMAGE:-sunshineos-builder}" python3 -B -m unittest "${@:-real_pacman}"
