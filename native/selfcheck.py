"""The script `keysteward launcher check` runs under the launcher.

It says it is ready, then waits until its input closes, so the check can read the
launcher's facts while both are alive.
"""

import os
import sys

print(f"ready {os.getpid()}", flush=True)
sys.stdin.read()
