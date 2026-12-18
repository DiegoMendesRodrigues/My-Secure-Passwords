"""Entry point of the packaged application (used by msp.spec)."""

import sys

from my_secure_passwords.main import main

if __name__ == "__main__":
    sys.exit(main())
