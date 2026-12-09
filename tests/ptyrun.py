"""Run a command with stdin on a pseudo-terminal the child controls.

The start and stop commands refuse to run without a terminal, so tests that
exercise them as real subprocesses must give them one. This module supplies
`run_in_terminal`, which behaves like `subprocess.run` except that stdin is
the slave side of a freshly opened pseudo-terminal and the child makes that
terminal its controlling terminal. stdout and stderr stay exactly what the
caller asks for.
"""

import fcntl
import os
import subprocess
import termios


def run_in_terminal(argv, **kwargs) -> subprocess.CompletedProcess:
    """Run argv with stdin on a new pty that the child owns as its terminal."""
    master, slave = os.openpty()
    try:

        def adopt_terminal():
            os.setsid()
            try:
                fcntl.ioctl(0, termios.TIOCSCTTY, 0)
            except OSError:
                # The child's stdin is dup2-ed onto the slave only after the
                # preexec hook on some interpreters; the still-open slave fd
                # names the same terminal, so take control through it.
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)

        return subprocess.run(argv, stdin=slave, preexec_fn=adopt_terminal, **kwargs)
    finally:
        os.close(slave)
        os.close(master)
