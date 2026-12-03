"""Run a compiled parent_death_probe on Linux or FreeBSD; no PostgreSQL needed.

Compile: cc -Wall -Wextra -Werror test/lifecycle/parent_death_probe.c -o /tmp/probe
Run: python3 test/lifecycle/test_parent_death.py /tmp/probe
Run the entire compile/runtime under the shared heavy-build lock on shared hosts.
"""
import os
import select
import signal
import subprocess
import sys


def line(proc):
    assert select.select([proc.stdout], [], [], 5)[0], "probe timed out"
    return proc.stdout.readline()


for mode in ("armed", "exec", "race"):
    proc = subprocess.Popen([sys.argv[1], mode], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, bufsize=0, start_new_session=True)
    try:
        assert int(line(proc)) > 0
        if mode == "race":
            assert line(proc) == b"gate_ready\n", "child must finish startup first"
        else:
            assert line(proc) == b"ready\n"
        # Keep the owned group leader unreaped until cleanup: its reserved PID
        # prevents the process-group ID from being reused, even after helper exit.
        os.kill(proc.pid, signal.SIGKILL)
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOWAIT)
        if mode == "race":
            proc.stdin.write(b"x")
            proc.stdin.flush()
            assert line(proc) == b"rejected\n", "orphan must fail the guard"
        assert line(proc) == b"", "helper retained output after worker death"
        print(f"PASS parent death: {mode}")
    finally:
        # All probe descendants stay in this new session/group. Never signal a
        # raw grandchild PID or an already-reaped Popen PID.
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.wait(timeout=5)
        proc.stdin.close()
        proc.stdout.close()
