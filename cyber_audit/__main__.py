"""Module entrypoint for `python -m cyber_audit`."""

import sys

from cyber_audit.cli import main

if __name__ == "__main__":
    sys.exit(main())
