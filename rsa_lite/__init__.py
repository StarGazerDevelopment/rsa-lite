"""Zero-dependency RSA (stdlib only)."""
from .rsa import (  # noqa: F401
    RsaError,
    decrypt_bytes,
    decrypt_int,
    encrypt_bytes,
    encrypt_int,
    generate_keypair,
    load_key,
    save_key,
    sign,
    verify,
)

__version__ = "1.0.0"
