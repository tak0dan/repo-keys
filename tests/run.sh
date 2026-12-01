#!/bin/sh
# Unit tests: throw-away gpg keys, file:// repositories, a fake pacman-key. Real pacman: tests/container/run.sh
cd "$(dirname "$0")/.." && exec python3 -B -m unittest discover -s tests "$@"
