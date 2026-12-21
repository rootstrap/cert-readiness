"""Allow ``python -m certready``."""

import sys

from certready.cli import main

sys.exit(main())
