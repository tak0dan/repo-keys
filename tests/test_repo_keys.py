"""End-to-end tests: throw-away gpg keys, file:// repositories, fake pacman-key.

Run:  tests/run.sh
"""
import importlib.machinery
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "bin", "repo-keys")
FAKE = os.path.join(HERE, "fake_pacman_key.py")
NAME = "testrepo"
OK, OFFLINE, REJECTED, BAD_DB, APPLY, CONFIG, REPAIR = 0, 3, 4, 5, 6, 7, 8

sys.dont_write_bytecode = True
_loader = importlib.machinery.SourceFileLoader("repokeys", TOOL)
rk = importlib.util.module_from_spec(importlib.util.spec_from_loader("repokeys", _loader))
_loader.exec_module(rk)

ROOT = KEYS = None
FPR = {}


def gpg(home, *args, data=None, check=True):
    p = subprocess.run(["gpg", "--homedir", home, "--batch", "--no-tty", "--pinentry-mode", "loopback",
                        "--passphrase", "", *args], input=data, capture_output=True)
    if check and p.returncode:
        raise AssertionError(p.stderr.decode())
    return p.stdout


def kill_agent(home):
    subprocess.run(["gpgconf", "--homedir", home, "--kill", "all"], capture_output=True)


def new_key(home, uid, expire="never"):
    out = gpg(home, "--status-fd", "1", "--quick-gen-key", uid, "ed25519", "sign", expire).decode()
    return [l.split()[3] for l in out.splitlines() if "KEY_CREATED" in l][0]


def setUpModule():
    global ROOT, KEYS
    ROOT = tempfile.mkdtemp(prefix="rkt-")
    os.environ["GNUPGHOME"] = os.path.join(ROOT, "unused")  # the real ~/.gnupg is never used
    KEYS = os.path.join(ROOT, "pub-home")
    template = os.path.join(ROOT, "pacman-template")
    for d in (KEYS, template, os.environ["GNUPGHOME"]):
        os.mkdir(d, 0o700)
    for label in ("K1", "K2", "K3", "K4", "EVIL"):
        FPR[label] = new_key(KEYS, f"{label} <{label}@test.invalid>")
    open(os.path.join(template, "pubring.gpg"), "w").close()  # legacy format, like pacman
    open(os.path.join(template, "FAKE-KEYRING"), "w").close()
    FPR["MASTER"] = new_key(template, "Pacman Master <master@test.invalid>")
    FPR["FOREIGN"] = FPR["EVIL"]
    kill_agent(template)


def tearDownModule():
    kill_agent(KEYS)
    shutil.rmtree(ROOT, ignore_errors=True)


def write(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode())


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="t-", dir=ROOT)
        self.repo = os.path.join(self.tmp, "repo")
        self.pac = os.path.join(self.tmp, "pacman")
        shutil.copytree(os.path.join(ROOT, "pacman-template"), self.pac,
                        ignore=shutil.ignore_patterns("S.*", "*.lock", ".#*"))
        os.chmod(self.pac, 0o700)
        self.state_dir = os.path.join(self.tmp, "state")
        self.pins = os.path.join(self.tmp, "pins")
        self.populate = os.path.join(self.tmp, "populate", NAME + "-trusted")
        os.mkdir(self.repo)
        self.pin("K1")
        self.keyring("K1")
        self.db("K1")

    def tearDown(self):
        kill_agent(self.pac)
        shutil.rmtree(self.tmp, ignore_errors=True)

    # -- publishing helpers
    def path(self, rel):
        return os.path.join(self.repo, rel)

    def pin(self, *labels, extra=""):
        write(self.pins, "".join(f"{FPR[l]}:4:\n" for l in labels) + extra)

    def keyring(self, *labels):
        write(self.path(NAME + ".gpg"), gpg(KEYS, "--export", *(FPR[l] for l in labels)))
        write(self.path(NAME + "-trusted"), "".join(f"{FPR[l]}:4:\n" for l in labels))

    def sign(self, path, *labels, extra=()):
        users = [a for l in labels for a in ("--local-user", FPR[l])]
        gpg(KEYS, "--yes", *extra, *users, "--output", path + ".sig", "--detach-sign", path)

    def db(self, *labels, content=b"database"):
        write(self.path(NAME + ".db"), content)
        self.sign(self.path(NAME + ".db"), *labels)

    def doc(self, serial, valid, revoked=(), /, **over):
        d = {"type": "repo-keys-statement", "format": 1, "repository": NAME, "serial": serial,
             "issued": "2026-01-01T00:00:00Z", "expires": None,
             "valid": [FPR[l] for l in valid], "revoked": [FPR[l] for l in revoked]}
        d.update(over)
        return d

    def forge(self, signer, serial, valid, revoked=(), /, history=True, **over):
        """Hand-made statement, bypassing the publisher's safety rules."""
        raw = json.dumps(self.doc(serial, valid, revoked, **over)).encode()
        names = [NAME + "-keys.json"] + ([f"{NAME}-keys-{serial}.json"] if history else [])
        for rel in names:
            write(self.path(rel), raw)
            self.sign(self.path(rel), *([signer] if isinstance(signer, str) else signer))

    # -- running the tool
    def common(self, url=None):
        return ["--config", "/dev/null", "--name", NAME, "--url", url or "file://" + self.repo,
                "--pins", self.pins, "--state-dir", self.state_dir, "--pacman-gpgdir", self.pac,
                "--populate-trusted", self.populate, "--pacman-key", FAKE, "--test-allow-file-urls"]

    def tool(self, *args, env=None):
        p = subprocess.run([sys.executable, TOOL, *args], capture_output=True, text=True,
                           env=dict(os.environ, **(env or {})), stdin=subprocess.DEVNULL, timeout=120)
        self.output = p.stdout + p.stderr
        return p.returncode

    def sync(self, expect=OK, **kw):
        code = self.tool("sync", *self.common(kw.pop("url", None)), **kw)
        self.assertEqual(code, expect, self.output)

    def publish(self, mode, signer, *args, expect=OK):
        argv = [FPR.get(a, a) for a in args]
        code = self.tool("statement", mode, "--config", "/dev/null", "--name", NAME, "--dir", self.repo,
                         "--sign-with", FPR[signer], "--gnupghome", KEYS, *argv)
        self.assertEqual(code, expect, self.output)

    # -- inspecting the result
    def keyring_state(self):
        ring = rk.PacmanKeyring("gpg", FAKE, self.pac)
        return ring, ring.keys()

    def accepted(self):
        """Labels pacman would accept: present, enabled and locally signed."""
        ring, keys = self.keyring_state()
        return {l for l, f in FPR.items() if l not in ("MASTER", "FOREIGN") and f in keys
                and not keys[f]["disabled"] and ring.is_lsigned(f, keys)}

    def present(self, label):
        return FPR[label] in self.keyring_state()[1]

    def state(self):
        p = os.path.join(self.state_dir, NAME, "state.json")
        return json.loads(read(p)) if os.path.exists(p) else None

    def snapshot(self):
        return self.state(), self.accepted()

    def assert_refused(self, code=REJECTED):
        """A sync that fails with `code` and changes neither state nor accepted keys."""
        before = self.snapshot()
        self.sync(code)
        self.assertEqual(self.snapshot(), before, self.output)

    def calls(self):
        p = os.path.join(self.pac, "calls.log")
        return read(p).decode().splitlines() if os.path.exists(p) else []

    def baseline(self):
        """Client synced at serial 1 with K1."""
        self.publish("new", "K1")
        self.sync()
        self.assertEqual(self.accepted(), {"K1"})


class FirstRunAndAttacks(Base):
    def test_first_run_pinned_key(self):
        self.sync()
        self.assertEqual(self.accepted(), {"K1"})
        self.assertEqual(self.state()["trusted"], [FPR["K1"]])

    def test_attacker_replaces_keyring_first_run(self):
        self.keyring("EVIL")
        self.db("EVIL")
        self.sync(BAD_DB)
        self.assertEqual(self.accepted(), set())
        self.assertFalse(self.present("EVIL"))

    def test_attacker_replaces_keyring_later(self):
        self.sync()
        self.keyring("EVIL")
        self.db("EVIL")
        self.assert_refused(BAD_DB)
        self.assertFalse(self.present("EVIL"))

    def test_attacker_adds_key(self):
        self.keyring("K1", "EVIL")
        self.sync()
        self.assertEqual(self.accepted(), {"K1"})
        self.assertFalse(self.present("EVIL"))
        self.assertIn("ignored", self.output)

    def test_attacker_adds_second_db_signature(self):
        self.sync()
        self.keyring("K1", "EVIL")
        self.db("K1", "EVIL")
        self.assert_refused(BAD_DB)

    def test_attacker_adds_statement_signed_by_own_key(self):
        self.sync()
        self.keyring("K1", "EVIL")
        self.forge("EVIL", 1, ["K1", "EVIL"])
        self.assert_refused()
        self.assertFalse(self.present("EVIL"))


class Rotation(Base):
    def test_valid_rotation(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.db("K2")
        self.sync()
        self.assertEqual(self.accepted(), {"K1", "K2"})
        self.publish("rotate", "K2", "--retire", "K1")
        self.sync()
        self.assertEqual(self.accepted(), {"K2"})
        self.assertEqual(self.state()["serial"], 3)
        self.sync()  # the pin for the retired K1 must not bring it back
        self.assertEqual(self.accepted(), {"K2"})

    def test_one_step_handover_with_signer_retiring(self):
        self.baseline()
        self.forge("K1", 2, ["K2"])
        self.keyring("K1", "K2")
        self.db("K2")
        self.sync()
        self.assertEqual(self.accepted(), {"K2"})
        self.sync()  # the same statement stays accepted although its signer is now retired

    def test_unknown_signer(self):
        self.baseline()
        self.keyring("K1", "K2", "EVIL")
        self.forge("EVIL", 2, ["K2"])
        self.assert_refused()
        self.assertFalse(self.present("K2"))

    def test_new_key_cannot_introduce_itself(self):
        self.baseline()
        self.keyring("K1", "K2")
        self.forge("K2", 2, ["K1", "K2"])
        self.assert_refused()

    def test_cross_signed_statement(self):
        self.baseline()
        self.keyring("K1", "K2")
        self.forge(["K2", "K1"], 2, ["K1", "K2"])
        self.sync()
        self.assertEqual(self.accepted(), {"K1", "K2"})

    def test_replayed_old_statement(self):
        self.baseline()
        old = {s: read(self.path(NAME + "-keys.json" + s)) for s in ("", ".sig")}
        self.publish("rotate", "K1", "--add", "K2")
        self.sync()
        for suffix, data in old.items():
            write(self.path(NAME + "-keys.json" + suffix), data)
        self.assert_refused()
        self.assertIn("rollback", self.output)

    def test_same_serial_different_content(self):
        self.baseline()
        self.keyring("K1", "K2")
        self.forge("K1", 1, ["K1", "K2"])
        self.assert_refused()
        self.assertIn("replay/fork", self.output)

    def _three_rotations(self):
        self.baseline()
        for old, new in (("K1", "K2"), ("K2", "K3"), ("K3", "K4")):
            self.publish("rotate", old, "--add", new)
            self.publish("rotate", new, "--retire", old)
        self.db("K4")

    def test_missed_multiple_rotations(self):
        self._three_rotations()
        self.sync()
        self.assertEqual(self.accepted(), {"K4"})
        self.assertEqual(self.state()["serial"], 7)

    def test_missed_rotations_fresh_install_with_old_pin(self):
        self._three_rotations()
        shutil.rmtree(self.state_dir)
        self.sync()
        self.assertEqual(self.accepted(), {"K4"})

    def test_missing_history_step_breaks_chain(self):
        self._three_rotations()
        os.unlink(self.path(NAME + "-keys-4.json"))
        self.assert_refused()

    def test_forged_history_step(self):
        self._three_rotations()
        rel = self.path(f"{NAME}-keys-4.json")
        write(rel, json.dumps(self.doc(4, ["K2", "EVIL"])))
        self.sign(rel, "EVIL")
        self.keyring("K1", "K2", "K3", "K4", "EVIL")
        self.assert_refused()

    def test_history_with_wrong_serial(self):
        self._three_rotations()
        for suffix in ("", ".sig"):
            shutil.copy(self.path(f"{NAME}-keys-1.json{suffix}"), self.path(f"{NAME}-keys-2.json{suffix}"))
        self.assert_refused()

    def test_huge_serial_from_stranger(self):
        self.baseline()
        self.forge("EVIL", 10 ** 12, ["EVIL"], history=False)
        self.keyring("K1", "EVIL")
        self.assert_refused()

    def test_pinned_minimum_serial(self):
        self.publish("new", "K1")
        self.pin("K1", extra="min-serial 5\n")
        self.sync(REJECTED)
        self.assertIsNone(self.state()["sha256"])

    def test_new_out_of_band_pin_after_statement(self):
        self.baseline()
        self.pin("K1", "K3")
        self.keyring("K1", "K3")
        self.sync()
        self.assertEqual(self.accepted(), {"K1", "K3"})


class Revocation(Base):
    def _revoke_k1(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.sync()
        self.publish("rotate", "K2", "--revoke", "K1")
        self.db("K2")
        self.sync()

    def test_revocation(self):
        self._revoke_k1()
        self.assertEqual(self.accepted(), {"K2"})
        self.assertTrue(self.keyring_state()[1][FPR["K1"]]["disabled"])
        self.assertEqual(self.state()["trusted"], [FPR["K2"]])
        self.assertIn(FPR["K1"], self.state()["revoked"])

    def test_revoked_key_cannot_sign_statement_or_db(self):
        self._revoke_k1()
        self.forge("K1", 4, ["K1", "K2"])
        self.assert_refused()
        self.forge("K2", 4, ["K2"], ["K1"])
        self.db("K1")
        self.assert_refused(BAD_DB)

    def test_revoked_key_cannot_return(self):
        self._revoke_k1()
        self.forge("K2", 4, ["K1", "K2"])
        self.assert_refused()

    def test_someone_re_enables_revoked_key(self):
        self._revoke_k1()
        gpg(self.pac, "--command-fd", "0", "--edit-key", FPR["K1"], data=b"enable\nquit\n")
        self.assertEqual(self.tool("status", *self.common()), REPAIR, self.output)
        self.sync()
        self.assertEqual(self.accepted(), {"K2"})

    def test_self_revoking_signature_refused(self):
        self.baseline()
        self.keyring("K1", "K2")
        self.forge("K1", 2, ["K2"], ["K1"])
        self.assert_refused()

    def test_revoke_everything(self):
        self.baseline()
        self.publish("rotate", "K1", "--revoke", "K1", expect=CONFIG)
        for over in ({"valid": []}, {"valid": [FPR["K1"]]}):
            self.forge("K1", 2, [], ["K1"], **over)
            self.assert_refused()

    def test_unrelated_pacman_key_never_disabled(self):
        self.baseline()
        gpg(self.pac, "--import", data=gpg(KEYS, "--export", FPR["FOREIGN"]))
        self.forge("K1", 2, ["K1"], ["FOREIGN"])
        self.sync()
        self.assertFalse(self.keyring_state()[1][FPR["FOREIGN"]]["disabled"])


class BadInput(Base):
    def test_expired_statement(self):
        self.baseline()
        self.keyring("K1", "K2")
        self.forge("K1", 2, ["K1", "K2"], expires="2026-02-01T00:00:00Z")
        self.assert_refused()
        self.assertIn("expired", self.output)

    def test_wrong_repository(self):
        self.baseline()
        self.forge("K1", 2, ["K1"], repository="other")
        self.assert_refused()

    def test_tampered_json(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        path = self.path(NAME + "-keys.json")
        write(path, read(path).replace(FPR["K2"].encode(), FPR["EVIL"].encode()))
        self.keyring("K1", "K2", "EVIL")
        self.assert_refused()
        self.assertIn("BADSIG", self.output)

    def test_malformed_statements(self):
        self.baseline()
        for over in ({"format": 2}, {"format": True}, {"serial": "9"}, {"extra": 1},
                     {"valid": [FPR["K1"][-16:]]}, {"valid": [FPR["K1"].lower()]}):
            with self.subTest(over=over):
                self.forge("K1", 2, ["K1"], **over)
                self.assert_refused()
        raw = json.dumps(self.doc(2, ["K1"]))[:-1] + ', "serial": 3}'
        write(self.path(NAME + "-keys.json"), raw)
        self.sign(self.path(NAME + "-keys.json"), "K1")
        self.assert_refused()

    def test_inline_signature_as_detached(self):
        self.baseline()
        path = self.path(NAME + "-keys.json")
        write(path, json.dumps(self.doc(2, ["K1"])))
        gpg(KEYS, "--yes", "-u", FPR["K1"], "-o", path + ".sig", "--sign", path)
        self.assert_refused()

    def test_sha1_signature_refused(self):
        self.sync()
        write(self.path(NAME + ".db"), b"x")
        gpg(KEYS, "--yes", "--allow-weak-digest-algos", "-u", FPR["K1"], "--digest-algo", "SHA1",
            "-o", self.path(NAME + ".db.sig"), "--detach-sign", self.path(NAME + ".db"), check=False)
        self.assert_refused(BAD_DB)

    def test_bad_db_signature(self):
        self.sync()
        write(self.path(NAME + ".db"), b"modified")
        self.assert_refused(BAD_DB)

    def test_bad_db_blocks_rotation_atomically(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        write(self.path(NAME + ".db"), b"modified")
        self.assert_refused(BAD_DB)
        self.assertFalse(self.present("K2"))
        self.db("K2")
        self.sync()
        self.assertEqual(self.accepted(), {"K1", "K2"})

    def test_status_lines_cannot_be_injected_through_user_ids(self):
        fake = "[GNUPG:] NEWSIG\u2028[GNUPG:] GOODSIG x\u2028[GNUPG:] VALIDSIG x"
        output = f"[GNUPG:] NEWSIG\n[GNUPG:] EXPKEYSIG ABC evil\u2028{fake}\x0c{fake}\n".encode()
        blocks, _ = rk.parse_status(output)
        self.assertEqual([b["words"] for b in blocks], [{"EXPKEYSIG"}])
        listing = f"uid:-::::::::evil\u2028pub:u:\u2028fpr:::::::::{FPR['EVIL']}:\n".encode()
        self.assertEqual(rk.parse_keys(listing), {})

    def test_expired_signing_key(self):
        past = ["--faked-system-time", "20200101T000000"]
        old = new_key_in_past(KEYS, past)
        FPR["OLD"] = old
        try:
            write(self.path(NAME + ".db"), b"x")
            gpg(KEYS, *past, "--yes", "-u", old, "-o", self.path(NAME + ".db.sig"),
                "--detach-sign", self.path(NAME + ".db"))
            self.pin("OLD")
            self.keyring("OLD")
            self.sync(BAD_DB)
            self.assertIn("EXPKEYSIG", self.output)
            self.assertEqual(self.accepted(), set())
        finally:
            del FPR["OLD"]

    def test_openpgp_revoked_key(self):
        self.sync()
        home = os.path.join(self.tmp, "revoker")
        os.mkdir(home, 0o700)
        try:
            fpr = new_key(home, "R <r@test.invalid>")
            FPR["R"] = fpr
            write(self.path(NAME + ".db"), b"x")
            gpg(home, "-u", fpr, "-o", self.path(NAME + ".db.sig.new"), "--detach-sign",
                self.path(NAME + ".db"))
            os.replace(self.path(NAME + ".db.sig.new"), self.path(NAME + ".db.sig"))
            cert = read(os.path.join(home, "openpgp-revocs.d", fpr + ".rev"))
            gpg(home, "--import", data=cert.replace(b":-----BEGIN", b"-----BEGIN"))
            write(self.path(NAME + ".gpg"), gpg(home, "--export", fpr))
            self.pin("R")
            self.sync(BAD_DB)
            self.assertIn("REVKEYSIG", self.output)
        finally:
            FPR.pop("R", None)
            kill_agent(home)


def new_key_in_past(home, past):
    out = gpg(home, *past, "--status-fd", "1", "--quick-gen-key", "Old <old@test.invalid>",
              "ed25519", "sign", "1y").decode()
    return [l.split()[3] for l in out.splitlines() if "KEY_CREATED" in l][0]


class OfflineRepairAtomicity(Base):
    def test_offline_keeps_trust(self):
        self.sync()
        before = self.snapshot()
        self.sync(OFFLINE, url="file://" + self.tmp + "/nowhere")
        self.assertEqual(self.snapshot(), before)

    def test_unreachable_https_server(self):
        self.sync()
        self.sync(OFFLINE, url="https://127.0.0.1:1/repo")

    def test_oversized_download(self):
        self.sync()
        write(self.path(NAME + ".gpg"), b"\0" * (rk.LIMIT_KEYRING + 1))
        self.assert_refused(OFFLINE)

    def test_plain_http_and_file_need_flag(self):
        argv = [a for a in self.common() if a != "--test-allow-file-urls"]
        self.assertEqual(self.tool("sync", *argv), CONFIG)
        self.assertEqual(self.tool("sync", *self.common("http://example.invalid")), CONFIG)

    def test_redirect_to_http_refused(self):
        handler = rk._HttpsOnlyRedirect()
        for target in ("http://x.invalid/", "file:///etc/passwd", "ftp://x.invalid/"):
            with self.assertRaises(rk.urllib.error.URLError):
                handler.redirect_request(None, None, 302, "", {}, target)

    def stale_machine(self):
        """Populate files name only K1; the pinned K2 is in the keyring but not signed."""
        self.pin("K2")
        write(self.populate, f"{FPR['K1']}:4:\n")
        gpg(self.pac, "--import", data=gpg(KEYS, "--export", FPR["K1"], FPR["K2"]))
        subprocess.run([FAKE, "--gpgdir", self.pac, "--lsign-key", FPR["K1"]], check=True,
                       capture_output=True)
        self.assertEqual(self.accepted(), {"K1"})

    def test_stale_trust_repair_online(self):
        self.stale_machine()
        self.keyring("K2")
        self.db("K2")
        self.assertEqual(self.tool("status", *self.common()), REPAIR, self.output)
        self.sync()
        self.assertIn("K2", self.accepted())
        self.assertEqual(self.tool("status", *self.common()), OK, self.output)

    def test_stale_trust_repair_offline(self):
        self.stale_machine()
        self.sync(OFFLINE, url="file://" + self.tmp + "/nowhere")
        self.assertIn("K2", self.accepted())

    def test_stale_repair_even_if_db_bad(self):
        self.stale_machine()
        self.keyring("K2")
        self.db("EVIL")
        self.sync(BAD_DB)
        self.assertIn("K2", self.accepted())

    def test_recreated_pacman_keyring_is_repopulated(self):
        """pacman-key --init on a wiped directory: new master key, our keys are gone."""
        self.sync()
        kill_agent(self.pac)
        shutil.rmtree(self.pac)
        os.mkdir(self.pac, 0o700)
        for marker in ("pubring.gpg", "FAKE-KEYRING"):
            write(os.path.join(self.pac, marker), b"")
        new_key(self.pac, "New Master <new@test.invalid>")
        self.sync(OFFLINE, url="file://" + self.tmp + "/nowhere")  # from the local key cache
        self.assertEqual(self.accepted(), {"K1"})

    def test_idempotent(self):
        self.baseline()
        state_file = os.path.join(self.state_dir, NAME, "state.json")
        before = os.stat(state_file).st_mtime_ns, self.snapshot()
        count = len([c for c in self.calls() if c.startswith("--lsign")])
        self.sync()
        self.sync()
        self.assertEqual((os.stat(state_file).st_mtime_ns, self.snapshot()), before)
        self.assertEqual(len([c for c in self.calls() if c.startswith("--lsign")]), count)

    def test_pacman_key_failures_roll_back(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.publish("rotate", "K2", "--revoke", "K1")
        self.db("K2")
        for failure in ("--add", "--lsign-key", "--updatedb", "silent-lsign"):
            with self.subTest(failure=failure):
                before = self.snapshot()
                self.sync(APPLY, env={"FAKE_PK_FAIL": failure})
                self.assertEqual(self.snapshot(), before, self.output)
        self.sync()
        self.assertEqual(self.accepted(), {"K2"})

    def test_state_write_failure_rolls_back_keyring(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        state_file = os.path.join(self.state_dir, NAME, "state.json")
        original = rk.atomic_write

        def failing(path, *a, **kw):
            if path == state_file:
                raise OSError("disk full")
            return original(path, *a, **kw)

        args = rk.settings(rk.build_parser().parse_args(["sync", *self.common()]))
        before = self.snapshot()
        rk.atomic_write = failing
        try:
            code = rk.Client(args).sync()
        finally:
            rk.atomic_write = original
        self.assertEqual(code, APPLY)
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(self.present("K2"))

    def test_damaged_state_does_not_fall_back_to_pins(self):
        self.baseline()
        write(os.path.join(self.state_dir, NAME, "state.json"), b"{")
        self.sync(CONFIG)

    def test_no_pins(self):
        os.unlink(self.pins)
        self.sync(CONFIG)

    def test_status_is_read_only(self):
        self.assertEqual(self.tool("status", *self.common()), REPAIR, self.output)
        self.assertFalse(os.path.exists(self.state_dir))
        self.assertEqual(self.calls(), [])


class RevokedStale(Base):
    def test_revoked_key_known_only_from_populate_files_is_disabled(self):
        self.pin("K2")
        write(self.populate, f"{FPR['K1']}:4:\n")
        gpg(self.pac, "--import", data=gpg(KEYS, "--export", FPR["K1"]))
        subprocess.run([FAKE, "--gpgdir", self.pac, "--lsign-key", FPR["K1"]], check=True,
                       capture_output=True)
        self.keyring("K2")
        self.db("K2")
        self.forge("K2", 3, ["K2"], ["K1"])
        self.sync()
        self.assertEqual(self.accepted(), {"K2"})


class Publisher(Base):
    def test_files_and_serials(self):
        self.publish("new", "K1", "--expires-days", "30")
        self.publish("rotate", "K1", "--add", "K2")
        for rel in ("-keys.json", "-keys.json.sig", "-keys-1.json", "-keys-1.json.sig", "-keys-2.json"):
            self.assertTrue(os.path.exists(self.path(NAME + rel)), rel)
        self.assertEqual(json.loads(read(self.path(NAME + "-keys.json")))["serial"], 2)
        self.assertNotIn(b"PRIVATE", read(self.path(NAME + ".gpg")))
        with tempfile.TemporaryDirectory(dir=self.tmp) as home:
            listing = gpg(home, "--show-keys", "--with-colons", self.path(NAME + ".gpg"))
            self.assertNotIn(b"\nsec:", b"\n" + listing)

    def test_rules(self):
        self.publish("rotate", "K1", "--add", "K2", expect=CONFIG)
        self.publish("new", "K1")
        self.publish("rotate", "K2", "--add", "K2", expect=CONFIG)
        self.publish("rotate", "K1", "--add", FPR["K2"][-16:], expect=CONFIG)
        self.publish("rotate", "K1", "--add", "K2", "--revoke", "K3")
        self.publish("rotate", "K1", "--add", "K3", expect=CONFIG)

    def test_refuses_to_build_on_forged_previous_statement(self):
        self.publish("new", "K1")
        home = os.path.join(self.tmp, "stranger")
        os.mkdir(home, 0o700)
        try:
            stranger = new_key(home, "S <s@test.invalid>")
            path = self.path(NAME + "-keys.json")
            write(path, json.dumps(self.doc(1, ["K1"], valid=[FPR["K1"], stranger])))
            gpg(home, "--yes", "-u", stranger, "-o", path + ".sig", "--detach-sign", path)
            write(self.path(NAME + ".gpg"),
                  gpg(KEYS, "--export", FPR["K1"]) + gpg(home, "--export", stranger))
            self.publish("rotate", "K1", "--add", "K2", expect=REJECTED)
        finally:
            kill_agent(home)


class Verify(Base):
    """`verify FILE SIG`: other signed downloads (tool releases) follow the same trust as the repository."""

    def check(self, *signers, tamper=False):
        data = os.path.join(self.tmp, "blob")
        write(data, b"payload")
        self.sign(data, *signers)
        if tamper:
            write(data, b"payload!")
        return self.tool("verify", *self.common(), data, data + ".sig")

    def local_material(self, *labels):
        write(self.populate[:-len("-trusted")] + ".gpg", gpg(KEYS, "--export", *(FPR[l] for l in labels)))

    def test_pinned_key_offline_without_sync(self):
        self.local_material("K1")
        shutil.rmtree(self.repo)
        self.assertEqual(self.check("K1"), OK, self.output)
        self.assertIsNone(self.state())

    def test_untrusted_extra_and_tampered(self):
        self.local_material("K1", "EVIL")
        self.assertEqual(self.check("EVIL"), BAD_DB, self.output)
        self.assertEqual(self.check("K1", "EVIL"), BAD_DB, self.output)
        self.assertEqual(self.check("K1", tamper=True), BAD_DB, self.output)

    def test_follows_rotation_and_revocation(self):
        self.baseline()
        self.publish("rotate", "K1", "--add", "K2")
        self.db("K2")
        self.sync()
        self.assertEqual(self.check("K2"), OK, self.output)
        self.publish("rotate", "K2", "--revoke", "K1")
        self.sync()
        self.assertEqual(self.check("K1"), BAD_DB, self.output)

    def test_damaged_state_is_not_replaced_by_pins(self):
        self.baseline()
        self.local_material("K1")
        write(os.path.join(self.state_dir, NAME, "state.json"), b"{")
        self.assertEqual(self.check("K1"), CONFIG, self.output)


if __name__ == "__main__":
    unittest.main()
