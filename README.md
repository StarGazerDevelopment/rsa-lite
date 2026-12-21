# rsa-lite

Zero-dependency **RSA** (Python 3.8+ stdlib only): key generation (Miller-Rabin
primes), textbook RSA encryption/decryption with chunking, SHA-256-based
signing and verification, and JSON key persistence. Educational and
small-key; not for production (no OAEP/PSS padding).

## Usage

```bash
python -m rsa_lite keygen --bits 512 --out private.json --pubout public.json
python -m rsa_lite encrypt --pub public.json --in msg.txt --out msg.enc
python -m rsa_lite decrypt --priv private.json --in msg.enc --out msg.txt
python -m rsa_lite sign --priv private.json --in msg.txt --out msg.sig
python -m rsa_lite verify --pub public.json --in msg.txt --sig msg.sig
```

```python
from rsa_lite import generate_keypair, encrypt_bytes, decrypt_bytes, sign, verify

pub, priv = generate_keypair(bits=512)
ct = encrypt_bytes(b"hello", pub)
pt = decrypt_bytes(ct, priv)
assert pt == b"hello"
sig = sign(b"hello", priv)
assert verify(b"hello", sig, pub)
```

## Honest scope

- **Textbook RSA** (raw modular exponentiation) with no padding: deterministic,
  malleable, and insecure for real-world use. Do not use for production
  cryptography.
- Small default key size (512 bits) for speed in tests; use 2048+ for any
  real purpose (slow to generate in pure Python).
- Key generation uses `random.SystemRandom` and Miller-Rabin (12 rounds).
- Encryption chunks messages into blocks of `k-1` bytes; messages of any
  length are supported.
- Signing hashes with SHA-256 and signs the digest integer (no PSS); verify
  compares the recovered digest.

## Tests

```bash
python -m unittest discover -s tests -v
```

Tests cover key generation, encrypt/decrypt round-trips (short and multi-block),
sign/verify, tampering detection, key persistence round-trip, and the CLI.

## License

MIT
