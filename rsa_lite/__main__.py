"""Entry point for ``python -m rsa_lite``."""
import sys

from .rsa import main

if __name__ == "__main__":
    sys.exit(main() or 0)
