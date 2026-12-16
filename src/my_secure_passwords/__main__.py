"""Allow running the application with ``python -m my_secure_passwords``."""

import sys

from my_secure_passwords.main import main

if __name__ == "__main__":
    sys.exit(main())
