"""`python -m keysteward` runs the same entry as the `keysteward` command."""

import sys

from keysteward.cli import main

sys.exit(main())
