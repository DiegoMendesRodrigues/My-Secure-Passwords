"""Entry point of the packaged native messaging host (used by msp.spec).

The host only needs the standard library, so the build leaves out Qt and
everything else; Firefox starts it for every connection.
"""

import sys

from my_secure_passwords.native_host import main

if __name__ == "__main__":
    sys.exit(main())
