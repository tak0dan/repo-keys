# repo-keys

Current version: 1.0.0.

Rotates the signing keys of a custom pacman repository. A key is trusted only if its full fingerprint is in a local pins
file, or a key statement signed by an already trusted key introduces it. Nothing downloaded is trusted by itself.

## Client

    repo-keys sync   --name NAME --url https://.../     # as root, before each system update
    repo-keys status --name NAME                        # read only; 8 = pacman's keyring needs a sync
    repo-keys verify --name NAME FILE FILE.sig          # other downloads signed by the same keys; offline

Pins: `/usr/share/repo-keys/NAME.pins` (package) and `/etc/repo-keys/NAME.pins` (local). Lines are 40-hex
fingerprints, `#` comments, and optionally `min-serial N`. State: `/var/lib/repo-keys/NAME/`.
Options can also come from `/etc/repo-keys.conf`, section `[repo-keys]`.

| exit | meaning | keyring |
|---|---|---|
| 0 | trust is current and the database signature is good | updated |
| 3 | offline, or a file is missing on the server | previous trust, repaired if needed |
| 4 | key statement refused | previous trust |
| 5 | bad database (or `verify`) signature | previous trust |
| 6 | pacman-key or gpg failed | rolled back |
| 7 | configuration or damaged state | untouched |
| 8 | `status`: repair needed | untouched |

## Files the server must offer (flat names: release assets cannot hold directories)

`NAME.gpg`, `NAME-trusted`, `NAME.db`, `NAME.db.sig`, and once statements are used `NAME-keys.json`,
`NAME-keys.json.sig`, `NAME-keys-N.json`, `NAME-keys-N.json.sig` (every serial: clients that missed rotations walk them).
Upload every statement file again on every release; keep your publish directory.

## Publisher

    repo-keys statement new    --name NAME --dir DIR --sign-with FPR [--valid FPR ...] [--gnupghome HOME]
    repo-keys statement rotate --name NAME --dir DIR --sign-with FPR [--add FPR] [--retire FPR] [--revoke FPR]

Rotate in two releases: add the new key (signed by the old one), then, after clients had time, retire or revoke it.
pacman itself must never see a database signed by a key clients cannot yet learn about.

## Tests

`tests/run.sh` (throw-away keys, stand-in pacman-key) and `tests/container/run.sh` (real pacman and pacman-key in a
disposable container without network).

## Licence

Code: GPL-3.0-or-later, see [LICENSE](LICENSE).
