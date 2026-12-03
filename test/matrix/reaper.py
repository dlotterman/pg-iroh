#!/usr/bin/env python3
"""Disposable-container PID 1 for hosts without Podman's optional init binary."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
# Keep a direct child so waitpid blocks between orphan arrivals.
subprocess.Popen(['sleep', 'infinity'])
Path('/run/reaper-ready').touch()
while True:
    try:
        os.waitpid(-1, 0)
    except ChildProcessError:
        time.sleep(.01)
