#!/usr/bin/env python3
"""Test double for pacman-key: same gpg calls as pacman 7.1, on a throw-away --gpgdir."""
import os
import subprocess
import sys

args = sys.argv[1:]
assert args[0] == "--gpgdir", args
gpgdir, op, rest = args[1], args[2], args[3:]
if not os.path.exists(os.path.join(gpgdir, "FAKE-KEYRING")):
    sys.exit("fake pacman-key: refusing to touch a keyring that is not a test keyring")
with open(os.path.join(gpgdir, "calls.log"), "a") as log:
    log.write(" ".join([op, *(a for a in rest if op != "--add")]) + "\n")
if os.environ.get("FAKE_PK_FAIL") == op:
    sys.exit(f"fake pacman-key: injected failure for {op}")
gpg = ["gpg", "--homedir", gpgdir, "--no-permission-warning"]


def call(extra, data=None):
    if subprocess.run(gpg + extra, input=data).returncode:
        sys.exit(1)


if op == "--add":
    call(["--quiet", "--batch", "--import", *rest])
elif op == "--lsign-key":
    if os.environ.get("FAKE_PK_FAIL") != "silent-lsign":
        for key in rest:
            call(["--command-fd", "0", "--quiet", "--batch", "--lsign-key", key], b"y\ny\n")
elif op != "--updatedb":
    sys.exit(f"fake pacman-key: unsupported {op}")
call(["--batch", "--check-trustdb"])
