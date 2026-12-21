import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

from rsa_lite import RsaError, decrypt_bytes, encrypt_bytes, generate_keypair, load_key, save_key, sign, verify
from rsa_lite.rsa import main


class TestRsa(unittest.TestCase):
    def test_keygen(self):
        pub, priv = generate_keypair(bits=128)
        self.assertIn("n", pub)
        self.assertIn("e", pub)
        self.assertIn("d", priv)
        self.assertEqual(pub["n"], priv["n"])

    def test_encrypt_decrypt(self):
        pub, priv = generate_keypair(bits=256)
        for data in [b"", b"a", b"hello", b"hello world! " * 5, bytes(range(200))]:
            ct = encrypt_bytes(data, pub)
            pt = decrypt_bytes(ct, priv)
            self.assertEqual(pt, data, msg=f"len={len(data)}")

    def test_sign_verify(self):
        pub, priv = generate_keypair(bits=256)
        data = b"the quick brown fox"
        sig = sign(data, priv)
        self.assertTrue(verify(data, sig, pub))
        self.assertFalse(verify(data + b"x", sig, pub))
        self.assertFalse(verify(data, sig + 1, pub))

    def test_invalid_ciphertext(self):
        pub, priv = generate_keypair(bits=256)
        with self.assertRaises(RsaError):
            decrypt_bytes(b"\x00", priv)
        with self.assertRaises(RsaError):
            decrypt_bytes(b"\x00" * 33, priv)

    def test_persistence(self):
        pub, priv = generate_keypair(bits=256)
        tmp = tempfile.TemporaryDirectory()
        d = tmp.name
        save_key(priv, os.path.join(d, "priv.json"))
        save_key(pub, os.path.join(d, "pub.json"))
        p2 = load_key(os.path.join(d, "pub.json"))
        r2 = load_key(os.path.join(d, "priv.json"))
        data = b"persist test"
        sig = sign(data, r2)
        self.assertTrue(verify(data, sig, p2))
        tmp.cleanup()

    def test_load_invalid(self):
        tmp = tempfile.TemporaryDirectory()
        d = tmp.name
        path = os.path.join(d, "bad.json")
        with open(path, "w") as fh:
            fh.write(json.dumps({"foo": 1}))
        with self.assertRaises(RsaError):
            load_key(path)
        tmp.cleanup()

    def test_cli(self):
        pub_path = None
        priv_path = None
        tmp = tempfile.TemporaryDirectory()
        d = tmp.name
        priv_path = os.path.join(d, "priv.json")
        pub_path = os.path.join(d, "pub.json")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["keygen", "--bits", "128", "--out", priv_path, "--pubout", pub_path])
        self.assertEqual(rc, 0)
        self.assertTrue(os.path.isfile(priv_path))
        # encrypt/decrypt
        inp = os.path.join(d, "msg.txt")
        enc = os.path.join(d, "msg.enc")
        dec = os.path.join(d, "msg.dec")
        with open(inp, "wb") as fh:
            fh.write(b"cli test message")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["encrypt", "--pub", pub_path, "--in", inp, "--out", enc])
        self.assertEqual(rc, 0)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["decrypt", "--priv", priv_path, "--in", enc, "--out", dec])
        self.assertEqual(rc, 0)
        self.assertEqual(open(dec, "rb").read(), open(inp, "rb").read())
        # sign/verify
        sig = os.path.join(d, "msg.sig")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["sign", "--priv", priv_path, "--in", inp, "--out", sig])
        self.assertEqual(rc, 0)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["verify", "--pub", pub_path, "--in", inp, "--sig", sig])
        self.assertEqual(rc, 0)
        # tampered
        with open(inp, "wb") as fh:
            fh.write(b"tampered")
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = main(["verify", "--pub", pub_path, "--in", inp, "--sig", sig])
        self.assertEqual(rc, 1)
        tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
