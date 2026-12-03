#!/usr/bin/env python3
"""Destructive tests ONLY in fresh, unpublished, network-isolated containers."""
import json
import os
from pathlib import Path
import select
import subprocess
import time
import uuid

PODMAN = os.environ.get("PODMAN", "podman")

IMAGE = os.environ.get("PG_IROH_LAB_IMAGE", "localhost/pg-iroh-lab:pg18")
RESULTS = Path(__file__).resolve().parents[2] / "test-results" / "lifecycle"


def run(*args, check=True):
    return subprocess.run(args, text=True, capture_output=True, check=check, timeout=45)


def eventually(fn, timeout=35):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        value = fn()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError("condition did not become true")


class Session:
    def __init__(self, container):
        self.proc = subprocess.Popen(
            [PODMAN, "exec", "-i", container, "psql", "-U", "postgres", "-Atq",
             "-v", "ON_ERROR_STOP=1"], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1)
        self.pid = self.query("select pg_backend_pid()")

    def query(self, sql):
        self.proc.stdin.write(sql + ";\n")
        self.proc.stdin.flush()
        if not select.select([self.proc.stdout], [], [], 15)[0]:
            raise AssertionError("persistent session query timed out")
        line = self.proc.stdout.readline().strip()
        if not line:
            raise AssertionError("persistent SQL session disconnected")
        return line

    def close(self):
        try:
            self.proc.stdin.close()
            self.proc.wait(timeout=5)
        except (BrokenPipeError, subprocess.TimeoutExpired):
            self.proc.kill()
            self.proc.wait()


def experiment(supervise):
    name = "pg-iroh-lab-" + uuid.uuid4().hex[:10]
    mode = "supervisor" if supervise else "embedded"
    observations = {"mode": mode}
    sessions = []

    def sql(query):
        p = run(PODMAN, "exec", name, "psql", "-U", "postgres", "-Atq",
                "-v", "ON_ERROR_STOP=1", "-c", query, check=False)
        return p.stdout.strip() if p.returncode == 0 else ""

    def worker():
        # Workers without an internal DB connection need not appear in
        # pg_stat_activity. Identify only direct children of this postmaster.
        p = run(PODMAN, "exec", name, "sh", "-c",
                'for pid in $(cat /proc/1/task/1/children); do '
                'case "$(tr "\\000" " " < /proc/$pid/cmdline 2>/dev/null)" in '
                '*"postgres: pg_iroh_probe"*) echo "$pid";; esac; done', check=False)
        matches = p.stdout.split()
        return matches[0] if p.returncode == 0 and len(matches) == 1 else ""

    def child(pid):
        p = run(PODMAN, "exec", name, "cat", f"/proc/{pid}/task/{pid}/children", check=False)
        children = p.stdout.split()
        if len(children) != 1:
            return None
        # cmdline changes at exec and is readable without CAP_SYS_PTRACE.
        command = run(PODMAN, "exec", name, "cat", f"/proc/{children[0]}/cmdline", check=False)
        return children[0] if command.stdout.split("\0")[:2] == ["pg-iroh-dummy", "infinity"] else None

    def signal(pid, sig):
        # The slim official image has shell kill, but no standalone kill binary.
        run(PODMAN, "exec", name, "sh", "-c", 'kill -"$1" "$2"', "signal", sig, pid)

    def session():
        s = Session(name)
        sessions.append(s)
        return s

    try:
        started = run(PODMAN, "run", "-d", "--name", name, "--network=none",
            "--shm-size=128m",
            "-e", "POSTGRES_PASSWORD=disposable-lab-only",
            "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
            IMAGE, "postgres", "-c", "shared_preload_libraries=pg_iroh_probe",
            "-c", "pg_iroh_probe.supervise=" + ("on" if supervise else "off"))
        observations["container_start_warnings"] = started.stderr.strip()
        observations["cgroup_mode"] = run(PODMAN, "inspect", "--format",
                                           "{{.HostConfig.CgroupMode}}", name).stdout.strip()
        # Official entrypoint first starts a temporary server; wait for final PID 1.
        eventually(lambda: run(PODMAN, "exec", name, "cat", "/proc/1/comm", check=False).stdout.strip() == "postgres")
        w = eventually(worker)
        observations["postgres_version"] = sql("select version()")
        def tcp_login(password):
            return run(PODMAN, "exec", "-e", "PGPASSWORD=" + password, name,
                       "psql", "-h", "127.0.0.1", "-U", "postgres", "-Atqw",
                       "-c", "select 1", check=False)
        good_login = tcp_login("disposable-lab-only")
        bad_login = tcp_login("wrong-lab-password")
        assert good_login.returncode == 0 and good_login.stdout.strip() == "1"
        assert bad_login.returncode != 0 and "password authentication failed" in bad_login.stderr
        observations["loopback_password_auth"] = {"correct_password_accepted": True,
                                                  "wrong_password_rejected": True}
        sql("create table durable_probe(id int primary key); insert into durable_probe values (42)")
        s = session()
        if supervise:
            h = eventually(lambda: child(w))
            signal(h, "KILL")
            replacement = eventually(lambda: (p if (p := child(w)) and p != h else None))
            assert worker() == w
            assert s.query("select pg_backend_pid()") == s.pid
            observations["helper_sigkill"] = {"session_survived": True, "worker_unchanged": True,
                                               "helper_replaced": replacement != h}

        signal(w, "USR2")  # Probe turns this into a PostgreSQL FATAL on main thread.
        w2 = eventually(lambda: (p if (p := worker()) and p != w else None))
        assert s.query("select pg_backend_pid()") == s.pid
        observations["handled_fatal"] = {"session_survived": True, "worker_replaced": True}

        old_helper = eventually(lambda: child(w2)) if supervise else None
        signal(w2, "KILL")
        w3 = eventually(lambda: (p if (p := worker()) and p != w2 else None))
        try:
            s.query("select pg_backend_pid()")
        except (AssertionError, BrokenPipeError):
            pass
        else:
            raise AssertionError("old SQL session unexpectedly survived worker crash")
        eventually(lambda: s.proc.poll() is not None)
        assert s.proc.returncode != 0
        assert sql("select id from durable_probe") == "42"
        if old_helper:
            def helper_dead():
                p = run(PODMAN, "exec", name, "cat", f"/proc/{old_helper}/status", check=False)
                return p.returncode != 0 or "State:\tZ" in p.stdout
            eventually(helper_dead)
        observations["worker_sigkill"] = {"session_disconnected": True, "worker_replaced": True,
                                          "committed_data_survived": True,
                                          "old_helper_not_running": bool(old_helper) if supervise else None}
        s2 = session()
        signal(w3, "TERM")
        eventually(lambda: worker() == "")
        time.sleep(1.5)  # Longer than bgw_restart_time, check intentional exit behavior.
        assert worker() == ""
        assert s2.query("select pg_backend_pid()") == s2.pid
        observations["worker_sigterm"] = {"session_survived": True, "worker_stays_stopped": True}
        s2.close()
        sessions.remove(s2)
        run(PODMAN, "stop", "--time", "10", name)
        assert run(PODMAN, "inspect", "--format", "{{.State.ExitCode}}", name).stdout.strip() == "0"
        # Restart with persisted data, then stop while worker/helper are live.
        run(PODMAN, "start", name)
        restarted_worker = eventually(worker)
        if supervise:
            eventually(lambda: child(restarted_worker))
        assert sql("select id from durable_probe") == "42"
        run(PODMAN, "stop", "--time", "10", name)
        assert run(PODMAN, "inspect", "--format", "{{.State.ExitCode}}", name).stdout.strip() == "0"
        log_result = run(PODMAN, "logs", name)
        logs = log_result.stdout + log_result.stderr
        assert "terminating any other active server processes" in logs
        assert "database system was interrupted" in logs
        observations["shutdown_exit_code"] = 0
        observations["restart_and_active_worker_shutdown"] = True
        observations["cluster_recovery_logged"] = True
        return observations
    finally:
        for s in sessions:
            s.close()
        logs = run(PODMAN, "logs", name, check=False)
        (RESULTS / f"{mode}.log").write_text(logs.stdout + logs.stderr)
        run(PODMAN, "rm", "-f", "-v", name, check=False)


if __name__ == "__main__":
    assert run(PODMAN, "info", "--format", "{{.Host.Security.Rootless}}").stdout.strip() == "true", "run this lab with rootless Podman"
    results = {"image": IMAGE, "container_engine": PODMAN,
               "storage_driver": run(PODMAN, "info", "--format", "{{.Store.GraphDriverName}}").stdout.strip(),
               "memory_pid_limits_requested": False,
               "image_id": run(PODMAN, "image", "inspect", "--format", "{{.Id}}", IMAGE).stdout.strip(),
               "tested_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "podman_version": run(PODMAN, "version", "--format", "{{.Client.Version}}").stdout.strip(),
               "experiments": []}
    for supervise in (False, True):
        result = experiment(supervise)
        results["experiments"].append(result)
        print(json.dumps(result, indent=2), flush=True)
    RESULTS.mkdir(parents=True, exist_ok=True)
    (RESULTS / "lifecycle.json").write_text(json.dumps(results, indent=2) + "\n")
