"""repo-keys against the real pacman, pacman-key and gpg. Run only through run.sh: it rewrites /etc/pacman.*."""
import functools
import glob
import http.server
import os
import shutil
import signal
import ssl
import subprocess
import threading
import time
import unittest

if not os.path.exists("/.dockerenv"):
    raise SystemExit("refusing to run outside a container: this suite rewrites the pacman configuration and keyring")

TOOL = "/rk/bin/repo-keys"
NAME = "testrepo"
OK, OFFLINE, REJECTED, BAD_DB, APPLY, CONFIG, REPAIR = 0, 3, 4, 5, 6, 7, 8
T = "/tmp/rkc"
WWW = T + "/www"
REPO = WWW + "/r"
GNUPG = "/etc/pacman.d/gnupg"
PRISTINE = T + "/gnupg-pristine"
KEYS = T + "/pub-home"
PINS = T + "/pins"
STATE = T + "/state"
CACHE = "/var/cache/pacman/pkg"
KEYRINGS = "/usr/share/pacman/keyrings"
FPR = {}
PKGS = {}
SERVER = None


def sh(*cmd, check=True, **kw):
    kw.setdefault("timeout", 300)
    p = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, **kw)
    if check and p.returncode:
        raise AssertionError(f"{cmd}: {p.returncode}\n{p.stdout}{p.stderr}")
    return p


def gpg(*args, home=KEYS):
    return sh("gpg", "--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "loopback", "--passphrase", "", *args)


def export(path, *labels):
    gpg("--yes", "--output", path, "--export", *(FPR[x] for x in labels))


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(data)


class Quiet(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def start_server():
    global SERVER
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(T + "/tls/server.crt", T + "/tls/server.key")
    http.server.ThreadingHTTPServer.allow_reuse_address = True
    SERVER = http.server.ThreadingHTTPServer(("127.0.0.1", 443), functools.partial(Quiet, directory=WWW))
    SERVER.socket = ctx.wrap_socket(SERVER.socket, server_side=True)
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()


def stop_server():
    global SERVER
    if SERVER:
        SERVER.shutdown()
        SERVER.server_close()
        SERVER = None


def kill_agents():
    for home in (GNUPG, KEYS):
        sh("gpgconf", "--homedir", home, "--kill", "all", check=False)


def setUpModule():
    os.makedirs(T + "/tls")
    tls = T + "/tls/"
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=rk test CA",
       "-keyout", tls + "ca.key", "-out", tls + "ca.crt", "-addext", "basicConstraints=critical,CA:TRUE",
       "-addext", "keyUsage=critical,keyCertSign")
    sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=repo.test", "-keyout", tls + "server.key",
       "-out", tls + "server.csr")
    write(tls + "ext", "subjectAltName=DNS:repo.test\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\nsubjectKeyIdentifier=hash\n")
    sh("openssl", "x509", "-req", "-in", tls + "server.csr", "-CA", tls + "ca.crt", "-CAkey", tls + "ca.key",
       "-CAcreateserial", "-days", "2", "-extfile", tls + "ext", "-out", tls + "server.crt")
    shutil.copy(tls + "ca.crt", "/etc/ca-certificates/trust-source/anchors/rk-test.crt")
    sh("update-ca-trust")
    os.makedirs(KEYS, 0o700)
    for label in ("K1", "K2", "K3", "EVIL"):
        out = gpg("--status-fd", "1", "--quick-gen-key", f"{label} <{label}@test.invalid>", "ed25519", "sign", "never").stdout
        FPR[label] = [l.split()[3] for l in out.splitlines() if "KEY_CREATED" in l][0]
    # real packages, built by the real makepkg
    sh("useradd", "-m", "rkbuild", check=False)
    for pkg in ("rk-a", "rk-b"):
        d = f"{T}/build/{pkg}"
        write(d + "/PKGBUILD", f"pkgname={pkg}\npkgver=1\npkgrel=1\narch=(any)\npackage() {{ echo {pkg} > \"$pkgdir/{pkg}\"; }}\n")
        sh("chown", "-R", "rkbuild", d)
        os.chmod(T, 0o755)
        sh("runuser", "-u", "rkbuild", "--", "env", "HOME=/home/rkbuild", "makepkg", "-df", "--noconfirm", cwd=d)
        PKGS[pkg] = glob.glob(d + f"/{pkg}-1-1-any.pkg.tar.*")[0]
    # the real keyring, created by the real pacman-key
    shutil.rmtree(GNUPG, ignore_errors=True)
    sh("pacman-key", "--init", timeout=900)
    kill_agents()
    sh("cp", "-a", GNUPG, PRISTINE)
    shutil.copy("/etc/pacman.conf", T + "/pacman.conf.orig")


def tearDownModule():
    stop_server()
    kill_agents()


def wrapper(body):
    """A pacman-key that misbehaves in one place and otherwise IS the real pacman-key."""
    path = T + "/pk-wrapper"
    write(path, "#!/bin/bash\n" + body + '\nexec /usr/bin/pacman-key "$@"\n')
    os.chmod(path, 0o755)
    return path


class Base(unittest.TestCase):
    SIGLEVEL = "PackageRequired DatabaseOptional"

    def setUp(self):
        kill_agents()
        for d in (GNUPG, WWW, STATE):
            shutil.rmtree(d, ignore_errors=True)
        for f in glob.glob(KEYRINGS + f"/{NAME}*") + glob.glob(CACHE + "/rk-*") + glob.glob("/var/lib/pacman/sync/*"):
            os.unlink(f)
        for p in ("rk-a", "rk-b"):
            sh("pacman", "-Rdd", "--noconfirm", p, check=False)
        sh("cp", "-a", PRISTINE, GNUPG)
        os.makedirs(REPO)
        write("/etc/pacman.conf", f"[options]\nArchitecture = auto\nSigLevel = Required DatabaseOptional\n\n"
              f"[{NAME}]\nSigLevel = {self.SIGLEVEL}\nServer = https://repo.test/r\n")
        write(PINS, FPR["K1"] + "\n")
        start_server()
        self.keyring("K1")
        self.repo("K1")

    def tearDown(self):
        stop_server()

    # -- publisher
    def keyring(self, *labels):
        export(f"{REPO}/{NAME}.gpg", *labels)
        write(f"{REPO}/{NAME}-trusted", "".join(f"{FPR[x]}:4:\n" for x in labels))

    def sign(self, path, label):
        gpg("--yes", "--local-user", FPR[label], "--output", path + ".sig", "--detach-sign", path)

    def repo(self, db, a=None, b=None, required=None):
        """(Re)publish the repository: database signed by `db`, packages by `a` and `b`."""
        for f in glob.glob(REPO + f"/{NAME}.db*") + glob.glob(REPO + f"/{NAME}.files*") + glob.glob(REPO + "/rk-*"):
            os.unlink(f)
        files = []
        for pkg, label in (("rk-a", a or db), ("rk-b", b or db)):
            dst = os.path.join(REPO, os.path.basename(PKGS[pkg]))
            shutil.copy(PKGS[pkg], dst)
            self.sign(dst, label)
            files.append(dst)
        sh("repo-add", "-q", f"{REPO}/{NAME}.db.tar.gz", *files)
        self.sign(f"{REPO}/{NAME}.db.tar.gz", db)
        shutil.copy(f"{REPO}/{NAME}.db.tar.gz.sig", f"{REPO}/{NAME}.db.sig")
        os.utime(f"{REPO}/{NAME}.db.tar.gz")

    def publish(self, mode, signer, *args, expect=OK):
        p = sh("python3", "-B", TOOL, "statement", mode, "--config", "/dev/null", "--name", NAME, "--dir", REPO,
               "--sign-with", FPR[signer], "--gnupghome", KEYS, *(FPR.get(a, a) for a in args), check=False)
        self.assertEqual(p.returncode, expect, p.stdout + p.stderr)

    # -- client
    def argv(self, *extra):
        return ["python3", "-B", TOOL, *extra, "--config", "/dev/null", "--name", NAME, "--url", "https://repo.test/r",
                "--pins", PINS, "--state-dir", STATE, "--timeout", "5", "--deadline", "20"]

    def sync(self, expect=OK, pacman_key=None):
        extra = ["--pacman-key", pacman_key] if pacman_key else []
        p = sh(*self.argv("sync"), *extra, check=False)
        self.output = p.stdout + p.stderr
        self.assertEqual(p.returncode, expect, self.output)

    def status(self):
        return sh(*self.argv("status"), check=False)

    # -- the real pacman
    def refresh(self):
        for f in glob.glob("/var/lib/pacman/sync/*"):
            os.unlink(f)
        return sh("pacman", "-Syy", "--noconfirm", check=False)

    def install(self, pkg):
        sh("pacman", "-Rdd", "--noconfirm", pkg, check=False)
        for f in glob.glob(CACHE + "/rk-*"):
            os.unlink(f)
        return sh("pacman", "-S", "--noconfirm", pkg, check=False)

    def pacman_ok(self, *pkgs):
        p = self.refresh()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        for pkg in pkgs or ("rk-a",):
            p = self.install(pkg)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def pacman_refuses_package(self, pkg):
        self.assertEqual(self.refresh().returncode, 0)
        p = self.install(pkg)
        self.assertNotEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertNotEqual(sh("pacman", "-Q", pkg, check=False).returncode, 0)
        return p.stdout + p.stderr

    # -- inspection
    def ring(self):
        """Keys, their disabled flag and every certification, as the real keyring stores them."""
        out = sh("gpg", "--homedir", GNUPG, "--no-permission-warning", "--lock-never", "--batch", "--with-colons",
                 "--fingerprint", "--list-sigs").stdout
        rows = []
        for line in out.split("\n"):
            f = line.split(":")
            if f[0] == "pub":
                rows.append(("pub", f[4], "D" in f[11]))
            elif f[0] in ("fpr", "sig", "rev"):
                rows.append((f[0], f[9] if f[0] == "fpr" else f[4], f[10] if f[0] != "fpr" else ""))
        return sorted(map(str, rows))

    def has(self, label):
        return sh("pacman-key", "--list-keys", FPR[label], check=False).returncode == 0

    def serial(self):
        p = f"{STATE}/{NAME}/state.json"
        if not os.path.exists(p):
            return None
        import json
        with open(p) as fh:
            return json.load(fh)["serial"]

    def baseline(self):
        self.publish("new", "K1")
        self.sync()
        self.pacman_ok()

    def unchanged(self, code):
        """A failing sync: same keyring, same state, no foreign key."""
        before = self.ring(), self.serial()
        self.sync(code)
        self.assertEqual((self.ring(), self.serial()), before, self.output)
        self.assertFalse(self.has("EVIL"))


class FirstRun(Base):
    def test_pacman_refuses_before_sync_and_accepts_after(self):
        self.assertNotEqual(self.refresh().returncode, 0, "real pacman accepted an unknown key")
        self.sync()
        self.pacman_ok("rk-a", "rk-b")
        self.assertEqual(self.status().returncode, OK)

    def test_published_foreign_key_is_not_imported(self):
        self.keyring("K1", "EVIL")
        self.sync()
        self.assertFalse(self.has("EVIL"))
        self.repo("K1", a="EVIL")
        self.pacman_refuses_package("rk-a")

    def test_attacker_replaces_everything_before_first_sync(self):
        self.keyring("EVIL")
        self.repo("EVIL")
        ring = self.ring()
        self.sync(BAD_DB)
        self.assertEqual(self.ring(), ring, self.output)
        self.assertFalse(self.has("EVIL"))
        self.assertIn(self.serial(), (None, 0))  # no statement was accepted
        self.assertNotEqual(self.refresh().returncode, 0)

    def test_second_run_changes_nothing(self):
        self.sync()
        before = self.ring()
        self.sync()
        self.assertEqual(self.ring(), before)

    def test_status_detects_deleted_key_and_sync_repairs_it(self):
        self.sync()
        sh("pacman-key", "--delete", FPR["K1"])
        self.assertEqual(self.status().returncode, REPAIR)
        self.sync()
        self.assertEqual(self.status().returncode, OK)
        self.pacman_ok()

    def test_keyring_with_the_arch_keys_is_left_alone(self):
        sh("pacman-key", "--populate", "archlinux", timeout=900)
        before = set(self.ring())
        self.sync()
        self.assertTrue(before <= set(self.ring()), "an existing key or certification changed")
        self.pacman_ok()


class Rotation(Base):
    def test_add_then_retire(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.keyring("K1", "K2")
        self.repo("K2", a="K1", b="K2")
        self.sync()
        self.pacman_ok("rk-a", "rk-b")
        self.publish("rotate", "K2", "--retire", "K1")
        self.repo("K2", a="K1", b="K2")
        self.sync()
        self.assertIn("disabled", self.output)
        self.pacman_refuses_package("rk-a")
        self.pacman_ok("rk-b")
        # sunshine-update's repair path and keyring post_install run --populate: it must not bring the old key back
        export(f"{KEYRINGS}/{NAME}.gpg", "K1", "K2")
        write(f"{KEYRINGS}/{NAME}-trusted", f"{FPR['K1']}:4:\n{FPR['K2']}:4:\n")
        sh("pacman-key", "--populate", NAME)
        self.pacman_refuses_package("rk-a")
        self.pacman_ok("rk-b")
        self.sync()
        self.pacman_refuses_package("rk-a")
        self.assertEqual(self.status().returncode, OK)

    def test_revoked_key_is_rejected_by_pacman(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.keyring("K1", "K2")
        self.repo("K2")
        self.sync()
        self.publish("rotate", "K2", "--revoke", "K1")
        self.sync()
        self.repo("K1")
        self.assertNotEqual(self.refresh().returncode, 0, "pacman accepted a database signed by a revoked key")
        self.unchanged(BAD_DB)
        self.repo("K2", a="K1")
        self.pacman_refuses_package("rk-a")

    def test_client_that_missed_two_rotations_follows_flat_history(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.publish("rotate", "K2", "--add", "K3", "--retire", "K1")
        self.publish("rotate", "K3", "--retire", "K2")
        self.assertFalse(any(os.path.isdir(os.path.join(REPO, f)) for f in os.listdir(REPO)))
        self.keyring("K1", "K2", "K3")
        self.repo("K3")
        self.sync()
        self.assertEqual(self.serial(), 4)
        self.pacman_ok("rk-a")
        self.repo("K3", a="K2")
        self.pacman_refuses_package("rk-a")

    def test_missing_history_step(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.publish("rotate", "K2", "--add", "K3", "--retire", "K1")
        self.publish("rotate", "K3", "--retire", "K2")
        os.unlink(f"{REPO}/{NAME}-keys-2.json")
        self.keyring("K1", "K2", "K3")
        self.repo("K3")
        self.unchanged(REJECTED)

    def test_verify_other_downloads_against_the_real_keyring(self):
        self.sync()
        blob = T + "/manifest.json"
        write(blob, "{}\n")
        self.sign(blob, "K1")
        run = lambda: sh(*self.argv("verify"), blob, blob + ".sig", check=False).returncode
        self.assertEqual(run(), OK)
        self.sign(blob, "EVIL")
        self.assertEqual(run(), BAD_DB)


class Offline(Base):
    def test_server_down_keeps_a_working_system(self):
        self.baseline()
        stop_server()
        start = time.monotonic()
        self.unchanged(OFFLINE)
        self.assertLess(time.monotonic() - start, 60)
        p = self.install("rk-a")  # database cached earlier, download fails: pacman itself reports it
        self.assertNotEqual(p.returncode, 0)

    def test_offline_fresh_system_trusts_only_the_pinned_local_key(self):
        stop_server()
        export(f"{KEYRINGS}/{NAME}.gpg", "K1", "EVIL")
        write(f"{KEYRINGS}/{NAME}-trusted", f"{FPR['K1']}:4:\n")
        self.sync(OFFLINE)
        self.assertFalse(self.has("EVIL"))
        local = f"{REPO}/{os.path.basename(PKGS['rk-a'])}"
        p = sh("pacman", "-U", "--noconfirm", local, check=False)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)

    def test_missing_database_signature_is_offline_not_trusted(self):
        self.baseline()
        os.unlink(f"{REPO}/{NAME}.db.sig")
        self.unchanged(OFFLINE)

    def test_untrusted_tls_certificate(self):
        os.unlink("/etc/ca-certificates/trust-source/anchors/rk-test.crt")
        sh("update-ca-trust")
        try:
            self.sync(OFFLINE)
            self.assertIn("CERTIFICATE_VERIFY_FAILED", self.output)
        finally:
            shutil.copy(T + "/tls/ca.crt", "/etc/ca-certificates/trust-source/anchors/rk-test.crt")
            sh("update-ca-trust")


class RejectedStatement(Base):
    def test_altered_after_signing(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        path = f"{REPO}/{NAME}-keys.json"
        with open(path) as fh:
            text = fh.read()
        write(path, text.replace(FPR["K2"], FPR["EVIL"]))
        self.keyring("K1", "K2", "EVIL")
        self.unchanged(REJECTED)
        self.pacman_ok()

    def test_signed_by_a_stranger(self):
        self.baseline()
        os.rename(REPO, REPO + ".good")
        os.makedirs(REPO)
        self.publish("new", "EVIL")
        self.publish("rotate", "EVIL", "--add", "K1")
        self.keyring("K1", "EVIL")
        self.repo("EVIL")
        self.unchanged(REJECTED)
        shutil.rmtree(REPO + ".good")

    def test_rollback_to_an_older_statement(self):
        self.baseline()
        old = {}
        for n in ("keys.json", "keys.json.sig"):
            with open(f"{REPO}/{NAME}-{n}", "rb") as fh:
                old[n] = fh.read()
        self.publish("rotate", "K1", "--add", "K2")
        self.keyring("K1", "K2")
        self.sync()
        for n, data in old.items():
            with open(f"{REPO}/{NAME}-{n}", "wb") as fh:
                fh.write(data)
        self.unchanged(REJECTED)
        self.pacman_ok()


class BadDatabaseSignature(Base):
    def both_refuse(self):
        self.unchanged(BAD_DB)
        p = self.refresh()
        self.assertNotEqual(p.returncode, 0, "real pacman accepted what repo-keys refused: " + p.stdout)

    def test_signed_by_a_stranger(self):
        self.baseline()
        self.keyring("K1", "EVIL")
        self.repo("EVIL")
        self.both_refuse()

    def test_database_changed_after_signing(self):
        self.baseline()
        with open(f"{REPO}/{NAME}.db.tar.gz", "ab") as fh:
            fh.write(b"x")
        self.both_refuse()

    def test_valid_rotation_with_bad_database_is_not_applied(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.keyring("K1", "K2", "EVIL")
        self.repo("EVIL")
        self.unchanged(BAD_DB)
        self.assertFalse(self.has("K2"))
        self.assertEqual(self.serial(), 1)
        self.repo("K2")
        self.sync()
        self.assertEqual(self.serial(), 2)
        self.pacman_ok()


class ApplyFailure(Base):
    """The real pacman-key fails or is interrupted half way: the real keyring must come back."""

    def rotated(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.keyring("K1", "K2")
        self.repo("K2")

    def check_rolled_back(self, code, pacman_key):
        before = self.ring(), self.serial()
        self.sync(code, pacman_key=pacman_key)
        self.assertEqual((self.ring(), self.serial()), before, self.output)
        self.repo("K1")
        self.pacman_ok()
        self.repo("K2")
        self.sync()
        self.pacman_ok()

    def test_lsign_fails(self):
        self.rotated()
        self.check_rolled_back(APPLY, wrapper('[[ " $* " == *" --lsign-key "* ]] && exit 1'))

    def test_lsign_silently_does_nothing(self):
        self.rotated()
        self.check_rolled_back(APPLY, wrapper('[[ " $* " == *" --lsign-key "* ]] && exit 0'))

    def test_failure_after_the_key_was_really_signed(self):
        self.rotated()
        self.check_rolled_back(APPLY, wrapper(
            'if [[ " $* " == *" --lsign-key "* ]]; then /usr/bin/pacman-key "$@"; exit 1; fi'))

    def test_sigterm_after_real_lsign(self):
        self.rotated()
        pk = wrapper(f'if [[ " $* " == *" --lsign-key "* ]]; then /usr/bin/pacman-key "$@"; touch {T}/signed; sleep 20; exit 0; fi')
        if os.path.exists(T + "/signed"):
            os.unlink(T + "/signed")
        before = self.ring(), self.serial()
        p = subprocess.Popen([*self.argv("sync"), "--pacman-key", pk], stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True, start_new_session=True)
        for _ in range(600):
            if os.path.exists(T + "/signed"):
                break
            time.sleep(0.1)
        self.assertTrue(os.path.exists(T + "/signed"))
        p.send_signal(signal.SIGTERM)
        out = p.communicate(timeout=60)[0]
        self.assertNotEqual(p.returncode, 0, out)
        self.assertEqual((self.ring(), self.serial()), before, out)
        subprocess.run(["pkill", "-f", "sleep 20"], check=False)
        self.sync()
        self.pacman_ok()


class FirstRunRequired(FirstRun):
    SIGLEVEL = "PackageRequired DatabaseRequired"


class RotationRequired(Rotation):
    SIGLEVEL = "PackageRequired DatabaseRequired"


class BadDatabaseSignatureRequired(BadDatabaseSignature):
    SIGLEVEL = "PackageRequired DatabaseRequired"
