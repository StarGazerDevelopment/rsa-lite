"""Textbook RSA with Miller-Rabin primes, chunked encryption, SHA-256 signing."""
from __future__ import annotations

import hashlib
import json
import os
import random
import sys


class RsaError(ValueError):
    pass


def _is_prime(n, rounds=12):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    rng = random.SystemRandom()
    for _ in range(rounds):
        a = rng.randrange(2, n - 1)
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True


def _generate_prime(bits):
    if bits < 16:
        raise RsaError("bits must be >= 16")
    rng = random.SystemRandom()
    while True:
        p = rng.getrandbits(bits)
        p |= (1 << (bits - 1)) | 1
        if _is_prime(p):
            return p


def _egcd(a, b):
    if b == 0:
        return (a, 1, 0)
    g, x1, y1 = _egcd(b, a % b)
    return (g, y1, x1 - (a // b) * y1)


def _modinv(a, m):
    g, x, _ = _egcd(a % m, m)
    if g != 1:
        raise RsaError("modular inverse does not exist")
    return x % m


def generate_keypair(bits=512):
    if bits < 64:
        raise RsaError("bits must be >= 64 for a usable key")
    half = bits // 2
    while True:
        p = _generate_prime(half)
        q = _generate_prime(bits - half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        e = 65537
        if phi % e == 0:
            continue
        try:
            d = _modinv(e, phi)
        except RsaError:
            continue
        if n.bit_length() < bits - 2:
            continue
        return {"n": n, "e": e}, {"n": n, "d": d}


def _k(key):
    return (key["n"].bit_length() + 7) // 8


def encrypt_int(m, pubkey):
    n = pubkey["n"]
    e = pubkey["e"]
    if m < 0 or m >= n:
        raise RsaError("message integer out of range")
    return pow(m, e, n)


def decrypt_int(c, privkey):
    n = privkey["n"]
    d = privkey["d"]
    if c < 0 or c >= n:
        raise RsaError("ciphertext out of range")
    return pow(c, d, n)


def encrypt_bytes(data, pubkey):
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data)
    k = _k(pubkey)
    block_size = k - 1
    if block_size < 4:
        raise RsaError("key too small")
    framed = len(data).to_bytes(4, "big") + data
    out = bytearray()
    for i in range(0, len(framed), block_size):
        chunk = framed[i:i + block_size]
        if len(chunk) < block_size:
            chunk = chunk + b"\x00" * (block_size - len(chunk))
        m = int.from_bytes(chunk, "big")
        c = encrypt_int(m, pubkey)
        out += c.to_bytes(k, "big")
    return bytes(out)


def decrypt_bytes(data, privkey):
    data = bytes(data)
    k = _k(privkey)
    if len(data) % k != 0:
        raise RsaError("ciphertext length not a multiple of key size")
    block_size = k - 1
    framed = bytearray()
    for i in range(0, len(data), k):
        c = int.from_bytes(data[i:i + k], "big")
        m = decrypt_int(c, privkey)
        framed += m.to_bytes(block_size, "big")
    if len(framed) < 4:
        raise RsaError("decrypted data too short")
    length = int.from_bytes(framed[:4], "big")
    if length > len(framed) - 4:
        raise RsaError("invalid plaintext length")
    return bytes(framed[4:4 + length])


def sign(data, privkey):
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data)
    digest = hashlib.sha256(data).digest()
    m = int.from_bytes(digest, "big")
    n = privkey["n"]
    if m >= n:
        m = m % n
    return pow(m, privkey["d"], n)


def verify(data, signature, pubkey):
    if isinstance(data, str):
        data = data.encode("utf-8")
    data = bytes(data)
    digest = hashlib.sha256(data).digest()
    m = int.from_bytes(digest, "big")
    n = pubkey["n"]
    if m >= n:
        m = m % n
    recovered = pow(signature, pubkey["e"], n)
    return recovered == m


def save_key(key, path):
    serializable = {k: (hex(v) if isinstance(v, int) else v) for k, v in key.items()}
    serializable["_type"] = "rsa-lite"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(serializable, fh)


def load_key(path):
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if data.get("_type") != "rsa-lite":
        raise RsaError("not an rsa-lite key file")
    key = {}
    for k, v in data.items():
        if k == "_type":
            continue
        if isinstance(v, str) and v.startswith("0x"):
            key[k] = int(v, 16)
        else:
            key[k] = v
    if "n" not in key:
        raise RsaError("key missing 'n'")
    return key


def build_parser():
    import argparse
    parser = argparse.ArgumentParser(prog="rsa-lite", description="RSA tool (educational).")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen", help="Generate a keypair")
    p.add_argument("--bits", type=int, default=512)
    p.add_argument("--out", required=True, help="private key output")
    p.add_argument("--pubout", required=True, help="public key output")
    p = sub.add_parser("encrypt", help="Encrypt a file")
    p.add_argument("--pub", required=True)
    p.add_argument("--in", dest="inp", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("decrypt", help="Decrypt a file")
    p.add_argument("--priv", required=True)
    p.add_argument("--in", dest="inp", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("sign", help="Sign a file")
    p.add_argument("--priv", required=True)
    p.add_argument("--in", dest="inp", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("verify", help="Verify a signature")
    p.add_argument("--pub", required=True)
    p.add_argument("--in", dest="inp", required=True)
    p.add_argument("--sig", required=True)
    return parser


def _read_bytes(path):
    if path == "-":
        return sys.stdin.buffer.read()
    with open(path, "rb") as fh:
        return fh.read()


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            pub, priv = generate_keypair(bits=args.bits)
            save_key(priv, args.out)
            save_key(pub, args.pubout)
            print(f"generated {args.bits}-bit keypair")
            print(f"private: {args.out}")
            print(f"public:  {args.pubout}")
            return 0
        if args.command == "encrypt":
            pub = load_key(args.pub)
            data = _read_bytes(args.inp)
            ct = encrypt_bytes(data, pub)
            with open(args.out, "wb") as fh:
                fh.write(ct)
            print(f"encrypted {len(data)} -> {len(ct)} bytes")
            return 0
        if args.command == "decrypt":
            priv = load_key(args.priv)
            data = _read_bytes(args.inp)
            pt = decrypt_bytes(data, priv)
            with open(args.out, "wb") as fh:
                fh.write(pt)
            print(f"decrypted {len(data)} -> {len(pt)} bytes")
            return 0
        if args.command == "sign":
            priv = load_key(args.priv)
            data = _read_bytes(args.inp)
            sig = sign(data, priv)
            with open(args.out, "wb") as fh:
                fh.write(sig.to_bytes((sig.bit_length() + 7) // 8, "big"))
            print(f"signed {len(data)} bytes")
            return 0
        if args.command == "verify":
            pub = load_key(args.pub)
            data = _read_bytes(args.inp)
            with open(args.sig, "rb") as fh:
                sig_bytes = fh.read()
            sig = int.from_bytes(sig_bytes, "big")
            ok = verify(data, sig, pub)
            print("signature valid" if ok else "signature INVALID")
            return 0 if ok else 1
    except (RsaError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
