"""Allow ``python -m certready``."""

import sys

from certready.cli import main

if __name__ == "__main__":
    sys.exit(main())
