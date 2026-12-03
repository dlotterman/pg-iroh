#!/usr/bin/env python3
"""Standalone PostgreSQL protocol checks in one disposable, unpublished namespace."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sys
import subprocess
import time
import tomllib
import uuid

PODMAN = os.environ.get("PODMAN", "podman")

ROOT = Path(__file__).resolve().parents[2]
IMAGE = "localhost/pg-iroh-transport:pg18"
BIN = "/usr/local/bin/pg-iroh"
PASSWORD = "disposable-lab-only"
UDP = "127.0.0.1:7432"
TUNNEL = "6432"
DENIED = "6433"
POOLER = "6434"
RELAYS = ("us-west-1", "us-central-1", "us-east-1")
TRANSPORT = Path(__file__).parent
BASE_DIGEST = (TRANSPORT / "image/Containerfile").read_text().split("@", 1)[1].splitlines()[0]


class Lab:
    def __init__(self, region, supervised=False, default_relay=False, payload_rows=16384):
        if not 1 <= payload_rows <= 16384:
            raise ValueError("payload_rows must be in 1..=16384")
        self.payload_rows = payload_rows
        self.default_relay = default_relay
        self.home_relays = {}
        self.default_map = set()
        self.supervised = supervised
        self.server_key = "/var/lib/postgresql/18/docker/pg-iroh.key" if supervised else "/tmp/server.key"
        self.name = "pg-iroh-transport-" + uuid.uuid4().hex[:10]
        self.logs = ROOT / "test-results" / self.name
        self.logs.mkdir(parents=True)
        self.relay = f"https://iroh-relay.{region}.datumconnect.net/" if region else None
        if default_relay:
            self.relay = "default"
        self.children = []
        self.commands = 0

    def run(self, *args, check=True, **kwargs):
        self.commands += 1
        prefix = self.logs / f"{self.commands:03d}"
        try:
            result = subprocess.run(args, capture_output=True, timeout=kwargs.pop("timeout", 120), **kwargs)
        except subprocess.TimeoutExpired as error:
            prefix.with_suffix(".stdout").write_bytes(error.stdout or b"")
            prefix.with_suffix(".stderr").write_bytes(error.stderr or b"")
            raise
        prefix.with_suffix(".stdout").write_bytes(result.stdout)
        prefix.with_suffix(".stderr").write_bytes(result.stderr)
        if check and result.returncode:
            raise RuntimeError(f"{args[:4]} exited {result.returncode}, see {prefix}.stderr")
        return result

    def helper_options(self):
        return ("--relay-urls", "default" if self.default_relay else self.relay or "direct",
                "--max-connections", "64", "--max-pending-handshakes", "16",
                "--max-connections-per-peer", "8", "--max-streams", "64",
                "--max-streams-per-peer", "8", "--setup-timeout-ms", "10000",
                "--idle-timeout-ms", "10000", "--drain-timeout-ms", "10000",
                "--relay-timeout-ms", "20000", "--keepalive-interval-ms", "1000",
                "--stream-receive-window", "262144", "--receive-window", "262144",
                "--send-window", "262144")

    def configured_args(self, args):
        if BIN in args:
            index = args.index(BIN)
            if len(args) > index + 1 and args[index + 1] in ("serve", "forward", "supervised-v3"):
                args = (*args, *self.helper_options())
        return args

    def inside(self, *args, **kwargs):
        args = self.configured_args(args)
        interactive = ["-i"] if kwargs.get("input") is not None else []
        return self.run(PODMAN, "exec", *interactive, self.name, *args, **kwargs)

    def sql(self, query):
        return self.inside(
            "psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "postgres",
            "-c", query,
        ).stdout.decode().strip()

    def relay_hint(self, endpoint_id):
        # Minimal has no discovery. Read the most recent advertised address for
        # this identity, including after helper/cluster restart or key rotation.
        logs = "\n".join(p.read_text() for p in self.logs.glob("*.log"))
        if self.supervised:
            result = self.run(PODMAN, "logs", self.name)
            logs += "\n" + result.stdout.decode() + result.stderr.decode()
        homes = []
        for line in logs.splitlines():
            if line.startswith("configured_relay mode=Default url="):
                self.default_map.add(line.split(" url=", 1)[1])
            if line.startswith(f"endpoint_online endpoint={endpoint_id} relay="):
                homes.append(line.split(" relay=", 1)[1].split()[0])
        assert homes, f"no advertised relay for {endpoint_id}"
        home = homes[-1]
        assert home in self.default_map, (home, self.default_map)
        self.home_relays[endpoint_id] = home
        return home

    def start(self, label, *args):
        if self.default_relay and "forward" in args:
            index = args.index("forward")
            hint = self.relay_hint(args[index + 3])
            args = (*args, "--remote-relay", hint)
        args = self.configured_args(args)
        pidfile = f"/tmp/{label}.pid"
        logfile = self.logs / f"{label}.log"
        with logfile.open("wb") as out:
            process = subprocess.Popen([
                PODMAN, "exec", self.name, "sh", "-ec",
                'printf "%s" "$$" > "$1"; shift; exec "$@"', label, pidfile, *args,
            ], stdout=out, stderr=subprocess.STDOUT)
        self.children.append(process)
        return process, logfile

    def signal(self, label, sig):
        self.inside("sh", "-ec", 'kill "-$1" "$(cat "$2")"', "signal", sig, f"/tmp/{label}.pid")

    def cleanup(self):
        try:
            self.run(PODMAN, "logs", self.name, check=False)
        finally:
            try:
                self.run(PODMAN, "rm", "-f", "-v", "--ignore", self.name)
            finally:
                for process in self.children:
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=5)

    def wait_for(self, predicate, *children, seconds=25):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            for process in children:
                if process.poll() is not None:
                    raise RuntimeError(f"child exited early ({process.returncode}), see {self.logs}")
            value = predicate()
            if value:
                return value
            time.sleep(0.15)
        raise TimeoutError(f"condition timed out, see {self.logs}")

    def pgargs(self, port=TUNNEL, db="postgres", password=PASSWORD, host="127.0.0.1"):
        ssl = ("sslmode=disable" if port == POOLER else
               "sslmode=verify-full sslrootcert=/tmp/transport/cert.pem channel_binding=require")
        return [
            "env", f"PGPASSWORD={password}", "PGCONNECT_TIMEOUT=5",
        ], f"host={host} hostaddr=127.0.0.1 port={port} user=postgres dbname={db} {ssl}"

    def psql(self, *options, port=TUNNEL, db="postgres", password=PASSWORD, host="127.0.0.1"):
        env, conninfo = self.pgargs(port, db, password, host)
        return [*env, "psql", "-XAtqw", "-v", "ON_ERROR_STOP=1", "-d", conninfo, *options]

    def test(self):
        binary = Path(os.environ.get("PG_IROH_TRANSPORT_BINARY", ROOT / "test-results/transport-build/target/debug/pg-iroh"))
        if not self.supervised and not binary.is_file():
            raise RuntimeError("run test/transport/build.sh first")
        network = ["--network=none"]
        if self.relay:
            network = ["--network=slirp4netns"]
            # The relay host is resolved from the local hosts file.
            for line in Path("/etc/hosts").read_text().splitlines():
                fields = line.split()
                if len(fields) >= 2 and fields[1] == "relay.example.test":
                    network.extend(["--add-host", f"relay.example.test:{fields[0]}"])
                    break
        self.run(
            PODMAN, "run", "-d", "--name", self.name, *network,
            "-e", "LANG=C",
            *([] if self.supervised else ["-v", f"{binary}:{BIN}:ro"]),
            "-e", f"POSTGRES_PASSWORD={PASSWORD}",
            "-e", "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256",
            os.environ.get("PG_IROH_SUPERVISED_IMAGE", "localhost/pg-iroh-supervised:pg18") if self.supervised else os.environ.get("PG_IROH_TRANSPORT_IMAGE", IMAGE), "sh", "-ec", """
                mkdir -p -m 755 /tmp/transport
                openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 2 \
                    -subj /CN=iroh-test.local -addext subjectAltName=IP:127.0.0.1 \
                    -keyout /tmp/transport/key.pem -out /tmp/transport/cert.pem
                chown postgres:postgres /tmp/transport/key.pem
                chmod 600 /tmp/transport/key.pem
                exec docker-entrypoint.sh postgres -c listen_addresses=127.0.0.1 \
                    -c ssl=on -c ssl_cert_file=/tmp/transport/cert.pem \
                    -c ssl_key_file=/tmp/transport/key.pem \
                    -c client_connection_check_interval=200ms \
                    -c log_connections=receipt,authentication,authorization
            """,
        )
        self.wait_for(lambda: self.inside("cat", "/proc/1/comm", check=False).stdout == b"postgres\n", seconds=60)
        self.wait_for(lambda: self.inside("pg_isready", "-q", "-U", "postgres", check=False).returncode == 0)

        keys = {}
        for role in ("server", "allowed", "denied"):
            keys[role] = self.inside(BIN, "keygen", f"/tmp/{role}.key").stdout.decode().strip()
        # A narrow rule must beat broad localhost trust. Ordinary loopback still trusts.
        self.inside("sh", "-ec", 'cat > /tmp/auth.hba; cat /tmp/auth.hba > "$PGDATA/pg_hba.conf"',
                    input=b"local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 127.0.0.2/32 reject\nhost all all 127.0.0.0/8 trust\n")
        self.sql("select pg_reload_conf()")
        self.inside("sh", "-ec", "cat > /tmp/peers; chmod 644 /tmp/peers", input=(keys["allowed"] + "\n").encode())
        if self.supervised:
            self.inside("mv", "/tmp/server.key", self.server_key)
            self.inside("chown", "postgres:postgres", self.server_key)
            for setting, value in {
                "shared_preload_libraries": "pg_iroh_probe",
                "pg_iroh_probe.supervise": "on",
                "pg_iroh_probe.helper_path": BIN,
                "pg_iroh_probe.key_file": self.server_key,
                "pg_iroh_probe.allowed_peer": "/tmp/peers",
                "pg_iroh_probe.backend_source": "127.0.0.2",
                "pg_iroh_probe.relay_urls": "default" if self.default_relay else self.relay or "direct",
            }.items():
                self.sql(f"alter system set {setting} = '{value}'")
            self.run(PODMAN, "restart", "--time", "10", self.name)
            server_log = self.logs / "server.log"
            with server_log.open("wb") as out:
                server = subprocess.Popen([PODMAN, "logs", "-f", self.name],
                                          stdout=out, stderr=subprocess.STDOUT)
            self.children.append(server)
        else:
            server, server_log = self.start(
                "server", BIN, "serve", "/tmp/server.key", UDP, keys["allowed"], "127.0.0.1:5432", "127.0.0.2",
            )
        self.wait_for(lambda: "server_ready" in server_log.read_text(), server)

        if self.default_relay:
            self.relay = self.relay_hint(keys["server"])

        def forward(label, role, port):
            process, logfile = self.start(
                label, BIN, "forward", f"/tmp/{role}.key", f"127.0.0.1:{port}", keys["server"], UDP,
            )
            self.wait_for(lambda: "client_ready" in logfile.read_text(), process, server)
            return process, logfile

        client, client_log = forward("client", "allowed", TUNNEL)
        rejected, rejected_log = forward("unauthorized", "denied", DENIED)
        result = self.inside(*self.psql("-c", "select 1", port=DENIED), check=False)
        assert result.returncode == 2, result
        self.wait_for(lambda: f"denied peer={keys['denied']}" in server_log.read_text(),
                      server, client, rejected)
        self.wait_for(lambda: "peer denied" in rejected_log.read_text(), rejected)
        assert "backend_dial" not in server_log.read_text()

        assert self.sql("select rolpassword like 'SCRAM-SHA-256$%' from pg_authid "
                        "where rolname='postgres'") == "t"
        assert self.inside(*self.psql("-c", "select inet_client_addr()" )).stdout.strip() == b"127.0.0.2"
        # Same role/wrong password succeeds directly under broad trust, fails via tunnel.
        direct_env, direct_info = self.pgargs(port="5432", password="wrong")
        direct_info = direct_info.replace(" channel_binding=require", " channel_binding=disable")
        assert self.inside(*direct_env, "psql", "-XAtqw", "-d", direct_info, "-c", "select 1").stdout.strip() == b"1"
        good = self.inside(*self.psql("-c", "select ssl from pg_stat_ssl where pid=pg_backend_pid()"))
        assert good.stdout.strip() == b"t"
        bad = self.inside(*self.psql("-c", "select 1", password="wrong"), check=False)
        assert bad.returncode == 2 and b"password authentication failed" in bad.stderr
        bad = self.inside(*self.psql("-c", "select 1", host="wrong.invalid"), check=False)
        assert bad.returncode == 2 and b'does not match host name "wrong.invalid"' in bad.stderr

        self.sql("create role tunnel_app login password 'role-lab-only'")
        role_env, role_info = self.pgargs(password="role-lab-only")
        role_info = role_info.replace("user=postgres", "user=tunnel_app")
        assert self.inside(*role_env, "psql", "-XAtqw", "-d", role_info, "-c", "select current_user").stdout.strip() == b"tunnel_app"
        role_info = role_info.replace("user=tunnel_app", "user=absent_role")
        assert self.inside(*role_env, "psql", "-XAtqw", "-d", role_info, "-c", "select 1", check=False).returncode == 2
        no_tls_env, no_tls_info = self.pgargs()
        no_tls_info = no_tls_info.replace("sslmode=verify-full", "sslmode=disable").replace("channel_binding=require", "channel_binding=disable")
        no_tls = self.inside(*no_tls_env, "psql", "-XAtqw", "-d", no_tls_info, "-c", "select 1", check=False)
        assert no_tls.returncode == 2 and b"pg_hba.conf rejects connection" in no_tls.stderr

        if hasattr(self, "fault_tests"):
            return self.fault_tests(keys, server, server_log, client, client_log)

        self.sql("create table payload (id integer primary key, body text not null)")
        self.sql("create database restored")
        data = b"".join(
            f"{i}\t{hashlib.sha256(str(i).encode()).hexdigest() * 16}\n".encode()
            for i in range(self.payload_rows)
        )
        self.inside(*self.psql("-c", "copy payload from stdin"), input=data)
        export = "copy (select * from payload order by id) to stdout"
        assert self.inside(*self.psql("-c", export)).stdout == data

        env, source = self.pgargs()
        self.inside(*env, "pg_dump", "-Fc", "-f", "/tmp/transport.dump", "-d", source)
        env, restored = self.pgargs(db="restored")
        self.inside(*env, "pg_restore", "--exit-on-error", "-d", restored, "/tmp/transport.dump")
        assert self.inside(*self.psql("-c", export, db="restored")).stdout == data

        def backend(query, *children):
            return self.wait_for(lambda: self.sql(
                "select pid from pg_stat_activity where state='active' and query like "
                f"'/* {query} */%' and wait_event='PgSleep'"
            ), *children)

        def backend_logs(prefix):
            # In supervised mode the live logs -f file is asynchronous with the
            # separate SQL observation channel. Snapshot the container log at
            # count barriers so a delayed stream cannot shift the baseline.
            if self.supervised:
                snapshot = self.run(PODMAN, "logs", self.name)
                text = snapshot.stdout.decode() + "\n" + snapshot.stderr.decode()
            else:
                text = server_log.read_text()
            return [line for line in text.splitlines()
                    if line.startswith(f"{prefix} peer={keys['allowed']} ")]

        def backend_dials():
            return backend_logs("backend_dial")

        before_sleep = len(backend_dials())
        before_open = len(backend_logs("backend_open"))
        sleeper, cancel_log = self.start(
            "cancel", *self.psql("-v", "VERBOSITY=verbose", "-c", "/* cancel probe */ select pg_sleep(60)"),
        )
        backend("cancel probe", sleeper, client, server)
        sleep_dials = self.wait_for(lambda: backend_dials()[before_sleep:] or None,
                                    sleeper, client, server)
        assert len(sleep_dials) == 1, sleep_dials
        self.signal("cancel", "INT")
        assert sleeper.wait(timeout=15) == 1
        assert "canceling statement due to user request" in cancel_log.read_text()
        assert "57014" in cancel_log.read_text()
        cancel_dials = self.wait_for(lambda: backend_dials()[before_sleep + 1:] or None,
                                     client, server)
        assert len(cancel_dials) == 1 and cancel_dials[0] != sleep_dials[0], cancel_dials
        sessions = [re.search(r" session=(\d+)(?: |$)", line).group(1)
                    for line in (sleep_dials[0], cancel_dials[0])]
        assert len(set(sessions)) == 2, sessions
        opened = self.wait_for(
            lambda: (lines if len(lines := backend_logs("backend_open")[before_open:]) >= 2 else None),
            client, server)
        assert len(opened) == 2, opened
        sockets = [re.search(r" local=(\S+)", line).group(1) for line in opened]
        assert len(set(sockets)) == 2, opened

        pooler, pool_log = self.pooler()
        self.wait_for(lambda: "process up" in pool_log.read_text(), pooler, client, server)
        self.sql("create table interrupted (id integer); create sequence transaction_attempt")
        transaction, transaction_log = self.start(
            "transaction", *self.psql(
                "-c", "/* disruption probe */ begin; select nextval('transaction_attempt'); "
                "insert into interrupted values (1); select pg_sleep(60)", port=POOLER,
            ),
        )
        original_backend = backend("disruption probe", transaction, pooler, client, server)
        self.signal("client", "TERM")
        assert client.wait(timeout=10) == -signal.SIGTERM or client.returncode == 143
        assert transaction.wait(timeout=15) in (1, 2)
        assert any(message in transaction_log.read_text() for message in (
            "server closed the connection unexpectedly", "server conn crashed",
        ))
        assert pooler.poll() is None
        client, restarted_log = forward("client-restarted", "allowed", TUNNEL)
        connected = self.inside(*self.psql("-c", "select pg_backend_pid()", port=POOLER))
        assert connected.stdout.decode().strip().isdigit()
        assert connected.stdout.decode().strip() != original_backend
        self.wait_for(lambda: self.sql(
            f"select count(*) from pg_stat_activity where pid={int(original_backend)}"
        ) == "0", client, server, pooler, seconds=45)
        assert self.sql("select count(*) from interrupted") == "0"
        assert self.sql("select last_value || ':' || is_called from transaction_attempt") == "1:true"

        paths = [line.split(" path=", 1)[1] for log in (client_log, rejected_log, restarted_log)
                 for line in log.read_text().splitlines() if line.startswith("connected ")]
        expected = f"relay:{self.relay}" if self.relay else f"ip:{UDP}"
        assert paths and set(paths) == {expected}, paths
        assert all(process.poll() is None for process in (server, client, rejected, pooler))

        self.active_forward = ("client-restarted", client)
        self.hint_refreshes = []
        lifecycle = self.lifecycle(keys) if self.supervised else None
        with (ROOT / "transport/Cargo.lock").open("rb") as lockfile:
            versions = {package["name"]: package["version"]
                        for package in tomllib.load(lockfile)["package"]
                        if package["name"] in ("iroh", "iroh-relay", "noq")}
        return {
            "supervised_lifecycle": lifecycle,
            "container_engine": PODMAN,
            "storage_driver": self.run(PODMAN, "info", "--format", "{{.Store.GraphDriverName}}").stdout.decode().strip(),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "base_image_digest": BASE_DIGEST,
            "runtime_image": self.run(PODMAN, "inspect", "--format", "{{.Image}}",
                                      self.name).stdout.decode().strip(),
            "versions": {
                **versions,
                **{binary: self.inside(binary, "--version").stdout.decode().splitlines()[0]
                   for binary in ("postgres", "psql", "pg_dump", "pg_restore", "pgbouncer", BIN)},
                "podman": self.run(PODMAN, "--version").stdout.decode().strip(),
            },
            "fixture": {"payload_rows": self.payload_rows, "payload_bytes": len(data),
                        "default_payload_rows": 16384, "full_size_baseline": self.payload_rows == 16384},
            "path": {
                "observed": expected,
                "connections": len(paths),
                "relay_url": self.relay,
                "mode": "default" if self.default_relay else "custom" if self.relay else "direct",
                "default_map": sorted(self.default_map),
                "advertised_homes": self.home_relays,
                "relay_exercised": bool(self.relay),
            },
            "assertions": {
                "unauthorized_peer_rejected_before_backend_dial": True,
                "scram_correct_password_accepted": True,
                "scram_incorrect_password_rejected": True,
                "peer_and_role_authentication_independent": True,
                "dedicated_source_hba_before_broad_trust": True,
                "plaintext_tunnel_rejected_by_hba": True,
                "tls_verify_full_and_channel_binding": True,
                "tls_wrong_hostname_rejected": True,
                "copy_exact_bytes_each_way": len(data),
                "copy_sha256": hashlib.sha256(data).hexdigest(),
                "dump_restore_exact_data": True,
                "cancel_via_distinct_backend_socket": True,
                "cancel_sqlstate_57014": True,
                "pgbouncer_reconnected": True,
                "interrupted_transaction_rolled_back_without_replay": True,
            },
        }

    def worker_helper(self):
        result = self.inside("sh", "-ec", 'for p in $(cat /proc/1/task/1/children); do '
            'case "$(tr "\\000" " " < /proc/$p/cmdline 2>/dev/null)" in '
            '*"postgres: pg_iroh_probe"*) echo "$p $(cat /proc/$p/task/$p/children)";; esac; done', check=False)
        fields = result.stdout.decode().split()
        return fields if len(fields) == 2 else None

    def refresh_default_forward(self, keys, expect_success=True):
        if not self.default_relay:
            return
        # Call only after the interrupted transaction has failed and fresh
        # server readiness exists. Do not make a client kill prove revocation.
        label, process = self.active_forward
        self.signal(label, "TERM")
        process.wait(timeout=10)
        previous = self.home_relays.get(keys["server"])
        label = f"hint-refresh-{len(self.hint_refreshes) + 1}"
        process, log = self.start(label, BIN, "forward", "/tmp/allowed.key",
                                  "127.0.0.1:6432", keys["server"], UDP)
        self.wait_for(lambda: "client_ready" in log.read_text(), process)
        self.active_forward = (label, process)
        self.hint_refreshes.append({"previous_home": previous,
                                   "advertised_home": self.home_relays[keys["server"]],
                                   "forward_log": log.name, "expect_success": expect_success})

    def lifecycle(self, keys):
        sys.path.insert(0, str(ROOT / "test/lifecycle"))
        from test_lifecycle import Session
        direct = Session(self.name)
        try:
            worker, helper = self.wait_for(self.worker_helper)
            command = self.inside("cat", f"/proc/{helper}/cmdline").stdout.split(b"\0")
            assert command[:2] == [BIN.encode(), b"supervised-v3"]
            auth_lifecycle = self.auth_lifecycle(keys, direct)
            worker, helper = self.wait_for(self.worker_helper)
            before_key = self.inside("sha256sum", self.server_key).stdout
            tx, txlog = self.start("helper-transaction", *self.psql("-c",
                "/* helper kill */ begin; select nextval('transaction_attempt'); "
                "insert into interrupted values (2); select pg_sleep(60)"))
            self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity "
                "where query like '/* helper kill */%' and wait_event='PgSleep'") == "1", tx)
            ready_before_kill = self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready")
            self.inside("sh", "-ec", 'kill -KILL "$1"', "kill", helper)
            assert tx.wait(timeout=25) in (1, 2)
            replacement = self.wait_for(lambda: pair if (pair := self.worker_helper())
                                       and pair[1] != helper else None)
            assert replacement[0] == worker
            assert direct.query("select pg_backend_pid()") == direct.pid
            if self.default_relay:
                self.wait_for(lambda: self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready") > ready_before_kill, seconds=45)
                self.refresh_default_forward(keys)
            self.wait_for(lambda: self.inside(*self.psql("-c", "select 1"), check=False).returncode == 0,
                          seconds=45)
            self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity "
                "where query like '/* helper kill */%' and wait_event='PgSleep'") == "0")
            assert self.sql("select count(*) from interrupted") == "0"
            assert self.sql("select last_value from transaction_attempt") == "2"
            assert self.inside("sha256sum", self.server_key).stdout == before_key
        finally:
            direct.close()
        _, stopping_helper = self.wait_for(self.worker_helper)
        before_stop_logs = self.run(PODMAN, "logs", self.name)
        ready_before_restart = before_stop_logs.stdout.count(b"server_ready")
        before_stop = before_stop_logs.stderr
        self.run(PODMAN, "stop", "--time", "10", self.name)
        assert self.run(PODMAN, "inspect", "--format", "{{.State.ExitCode}}", self.name).stdout.strip() == b"0"
        logs = self.run(PODMAN, "logs", self.name)
        assert f"helper reaped on shutdown pid={stopping_helper}".encode() in logs.stderr[len(before_stop):]
        self.run(PODMAN, "start", self.name)
        self.wait_for(self.worker_helper)
        if self.default_relay:
            self.wait_for(lambda: self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready") > ready_before_restart, seconds=25)
        self.wait_for(lambda: self.inside("pg_isready", "-q", check=False).returncode == 0)
        assert self.inside("sha256sum", self.server_key).stdout == before_key
        client, client_log = self.start("after-pg-restart", BIN, "forward", "/tmp/allowed.key",
                                     "127.0.0.1:6432", keys["server"], UDP)
        self.wait_for(lambda: "client_ready" in client_log.read_text(), client)
        self.active_forward = ("after-pg-restart", client)
        self.wait_for(lambda: self.inside(*self.psql("-c", "select 1"), check=False).returncode == 0,
                      client, seconds=45)
        expected = f"relay:{self.home_relays[keys['server']]}" if self.default_relay else f"relay:{self.relay}" if self.relay else f"ip:{UDP}"
        assert f"path={expected}" in client_log.read_text()
        # Ordinary roles cannot change the launch configuration.
        self.sql("create role ordinary")
        denied = self.inside("psql", "-U", "postgres", "-v", "ON_ERROR_STOP=1", "-c",
                            "set role ordinary", "-c", "alter system set pg_iroh_probe.helper_path='/tmp/nope'", check=False)
        assert denied.returncode != 0 and b"permission denied" in denied.stderr
        # A supervisor crash still belongs to PostgreSQL's cluster crash domain.
        direct = Session(self.name)
        worker, helper = self.wait_for(self.worker_helper)
        ready_before_crash = self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready")
        try:
            self.inside("sh", "-ec", 'kill -KILL "$1"', "kill", worker)
            self.wait_for(lambda: pair if (pair := self.worker_helper()) and pair[0] != worker else None)
            try:
                direct.query("select pg_backend_pid()")
            except (AssertionError, BrokenPipeError):
                pass
            else:
                raise AssertionError("direct session unexpectedly survived supervisor SIGKILL")
            status = self.inside("cat", f"/proc/{helper}/status", check=False)
            assert status.returncode != 0 or b"State:\tZ" in status.stdout
        finally:
            direct.close()
        if self.default_relay:
            self.wait_for(lambda: self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready") > ready_before_crash, seconds=45)
            self.refresh_default_forward(keys)
        self.wait_for(lambda: self.inside(*self.psql("-c", "select 1"), check=False).returncode == 0,
                      seconds=45)
        # A set-ID custom executable must be rejected before exec.
        self.inside("cp", "/bin/false", "/tmp/setid-helper")
        self.inside("chmod", "4755", "/tmp/setid-helper")
        # Check elapsed intervals, not merely advertised delay values.
        backoff_intervals = {}
        for path, expected_message in (
            ("/nonexistent/iroh-lab", b"absolute, administrator-owned executable"),
            ("/bin/false", b"exit_code=1 ready_cleared=true"),
            ("/tmp/setid-helper", b"helper must not have set-ID bits"),
        ):
            self.sql(f"alter system set pg_iroh_probe.helper_path = '{path}'")
            old_logs = self.run(PODMAN, "logs", self.name).stderr
            self.run(PODMAN, "restart", "--time", "10", self.name)
            self.wait_for(lambda: self.inside("pg_isready", "-q", check=False).returncode == 0)
            def failed_logs():
                logs = self.run(PODMAN, "logs", self.name).stderr[len(old_logs):]
                # The old worker can retry between the snapshot and container stop.
                # Measure only the worker launched by this restart/configuration.
                marker = b"pg_iroh_probe started pid="
                if marker not in logs:
                    return None
                logs = logs.rsplit(marker, 1)[1]
                return logs if b"retry in 8 seconds" in logs else None
            logs = self.wait_for(failed_logs, seconds=20)
            assert expected_message in logs
            retries = re.findall(
                rb"(?m)^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+) UTC \[\d+\] LOG:  pg_iroh_probe retry in (\d+) seconds$",
                logs,
            )
            assert [int(delay) for _, delay in retries[:4]] == [1, 2, 4, 8], retries
            times = [datetime.fromisoformat(stamp.decode()) for stamp, _ in retries[:4]]
            intervals = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
            assert all(actual >= expected - 0.1 for actual, expected in zip(intervals, (1, 2, 4))), intervals
            backoff_intervals[path] = intervals
            assert self.sql("select 1") == "1"
        # The helper rejects an unknown launch protocol before networking.
        incompatible = self.inside("gosu", "postgres", BIN, "supervised-v999", self.server_key, UDP,
                                   "/tmp/peers", "127.0.0.1:5432", "127.0.0.2", *self.helper_options(), check=False)
        assert incompatible.returncode != 0
        assert b"unsupported supervisor launch contract supervised-v999; expected supervised-v3" in incompatible.stderr
        for refresh in self.hint_refreshes:
            paths = [line.split(" path=", 1)[1]
                     for line in (self.logs / refresh["forward_log"]).read_text().splitlines()
                     if line.startswith("connected ")]
            if refresh["expect_success"]:
                assert paths, refresh
            assert set(paths) <= {"relay:" + refresh["advertised_home"]}, (refresh, paths)
            refresh["selected_paths"] = sorted(set(paths))
        return {"authentication_lifecycle": auth_lifecycle, "helper_kill_direct_session_survived": True, "worker_unchanged": True,
                "helper_replaced": True, "fresh_tunnel_connected": True,
                "interrupted_transaction_not_replayed": True,
                "clean_shutdown_reaped_helper": True, "restart_identity_preserved": True,
                "restart_authenticated_path": expected, "ordinary_role_setting_rejected": True,
                "supervisor_crash_disconnects_direct_session": True,
                "parent_death_stops_helper": True,
                "observed_retry_intervals_seconds": backoff_intervals,
                "setid_helper_rejected": True,
                "unsupported_launch_protocol_rejected": True,
                "default_forward_hint_refreshes": self.hint_refreshes}

    def auth_lifecycle(self, keys, direct):
        worker, _ = self.wait_for(self.worker_helper)

        def restart():
            previous = self.worker_helper()
            old = previous[1] if previous else None
            ready_before = self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready")
            self.inside("sh", "-ec", 'kill -INT "$1"', "restart", worker)
            self.wait_for(lambda: pair if (pair := self.worker_helper()) and pair[1] != old else None)
            self.wait_for(lambda: self.run(PODMAN, "logs", self.name).stdout.count(b"server_ready") > ready_before, seconds=45)
            assert direct.query("select pg_backend_pid()") == direct.pid

        def query_ok():
            return self.inside(*self.psql("-c", "select 1"), check=False).returncode == 0

        before_client_key = self.inside("sha256sum", "/tmp/allowed.key").stdout
        assert self.inside(BIN, "keygen", "/tmp/allowed.key", check=False).returncode != 0
        assert self.inside("sha256sum", "/tmp/allowed.key").stdout == before_client_key
        # Actual input failures, including unsafe permissions and non-loopback sources.
        self.inside("sh", "-ec", "printf malformed > /tmp/malformed; chmod 600 /tmp/malformed; "
                    "cp /tmp/allowed.key /tmp/public.key; chmod 644 /tmp/public.key; "
                    "printf invalid-policy > /tmp/bad-policy; chmod 644 /tmp/bad-policy; "
                    "ln -s /tmp/allowed.key /tmp/symlink.key; cp /tmp/peers /tmp/public-policy; chmod 666 /tmp/public-policy")
        for key, policy, source in (
            ("/tmp/missing.key", "/tmp/peers", "127.0.0.2"),
            ("/tmp/malformed", "/tmp/peers", "127.0.0.2"),
            ("/tmp/public.key", "/tmp/peers", "127.0.0.2"),
            ("/tmp/allowed.key", "/tmp/bad-policy", "127.0.0.2"),
            ("/tmp/allowed.key", "/tmp/absent-policy", "127.0.0.2"),
            ("/tmp/symlink.key", "/tmp/peers", "127.0.0.2"),
            ("/tmp/allowed.key", "/tmp/public-policy", "127.0.0.2"),
            ("/tmp/allowed.key", "/tmp/peers", "::1"),
            ("/tmp/allowed.key", "/tmp/peers", "192.0.2.1"),
            ("/tmp/allowed.key", "/tmp/peers", "127.0.0.1"),
        ):
            result = self.inside(BIN, "supervised-v3", key, "127.0.0.1:0", policy,
                                 "127.0.0.1:5432", source, check=False)
            assert result.returncode != 0 and b"server_ready" not in result.stdout
            assert b"invalid-policy" not in result.stderr and b"malformed" not in result.stderr
        assert self.inside("test", "-e", "/tmp/missing.key", check=False).returncode != 0
        # Force the actual bind syscall to return EADDRNOTAVAIL after peer admission.
        # If code falls back to ordinary loopback, the wrong password passes broad trust.
        fault_id = self.inside(BIN, "keygen", "/tmp/fault-server.key").stdout.decode().strip()
        fault_peer = self.inside(BIN, "keygen", "/tmp/fault-client.key").stdout.decode().strip()
        self.inside("sh", "-ec", "cat > /tmp/fault-peers; chmod 644 /tmp/fault-peers",
                    input=(fault_peer + "\n").encode())
        fault, fault_log = self.start("bind-fault-server", "env",
            "LD_PRELOAD=/opt/pg-iroh-tests/bind-fault.so", BIN, "supervised-v3",
            "/tmp/fault-server.key", "127.0.0.1:7433", "/tmp/fault-peers", "127.0.0.1:5432", "127.0.0.2")
        self.wait_for(lambda: "server_ready" in fault_log.read_text(), fault)
        fault_client, fault_client_log = self.start("bind-fault-client", BIN, "forward",
            "/tmp/fault-client.key", "127.0.0.1:6436", fault_id, "127.0.0.1:7433")
        self.wait_for(lambda: "client_ready" in fault_client_log.read_text(), fault_client)
        fault_env, fault_info = self.pgargs(port="6436", password="wrong")
        fault_info = fault_info.replace("channel_binding=require", "channel_binding=disable")
        result = self.inside(*fault_env, "psql", "-XAtqw", "-d", fault_info, "-c", "select 1", check=False)
        assert result.returncode == 2
        self.wait_for(lambda: "dedicated backend source bind failed" in fault_log.read_text())
        assert "backend_open" not in fault_log.read_text()
        self.signal("bind-fault-server", "TERM")
        self.signal("bind-fault-client", "TERM")
        fault.wait(timeout=10)
        fault_client.wait(timeout=10)
        # SIGHUP must preserve both helper PID and an established tunnel query.
        worker, helper = self.wait_for(self.worker_helper)
        # Hold the query at an observable barrier instead of racing a short sleep.
        assert direct.query("select pg_try_advisory_lock(8675309)") == "t"
        try:
            reload_session, log = self.start("reload-session", *self.psql("-c",
                "/* reload */ select pg_advisory_lock(8675309); "
                "select pg_advisory_unlock(8675309); select 42"))
            blocked = lambda: self.sql("select count(*) from pg_stat_activity "
                "where query like '/* reload */%' and wait_event_type='Lock' "
                "and wait_event='advisory'") == "1"
            self.wait_for(blocked, reload_session)
            assert self.sql("select pg_reload_conf()") == "t"
            assert blocked() and reload_session.poll() is None
            assert self.worker_helper() == [worker, helper]
        finally:
            assert direct.query("select pg_advisory_unlock(8675309)") == "t"
        assert reload_session.wait(timeout=15) == 0 and "42" in log.read_text()
        # Empty policy means deny all. Restart tears down established transactions.
        tx, txlog = self.start("revoked-session", *self.psql("-c", "/* revoked */ begin; insert into interrupted values (7); select pg_sleep(60)"))
        self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where query like '/* revoked */%' and wait_event='PgSleep'") == "1")
        self.inside("truncate", "-s", "0", "/tmp/peers")
        restart()
        assert tx.wait(timeout=25) in (1, 2)
        self.refresh_default_forward(keys, expect_success=False)
        denied_marker = f"denied peer={keys['allowed']}".encode()
        logs = self.run(PODMAN, "logs", self.name).stdout
        denied_before = logs.count(denied_marker)
        opens_before = logs.count(b"backend_open")
        dials_before = logs.count(b"backend_dial")
        assert not query_ok()
        self.wait_for(lambda: self.run(PODMAN, "logs", self.name).stdout.count(denied_marker) > denied_before)
        after_denial = self.run(PODMAN, "logs", self.name).stdout
        assert after_denial.count(b"backend_open") == opens_before
        assert after_denial.count(b"backend_dial") == dials_before
        self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where client_addr='127.0.0.2'") == "0")
        self.wait_for(lambda: self.sql("select count(*) from pg_stat_activity where query like '/* revoked */%' and wait_event='PgSleep'") == "0")
        assert self.sql("select count(*) from interrupted") == "0"
        self.inside("sh", "-ec", "cat > /tmp/peers", input=(keys["allowed"] + "\n").encode())
        restart()
        self.refresh_default_forward(keys)
        self.wait_for(query_ok, seconds=45)
        # Missing runtime identity fails closed without generating a replacement.
        self.inside("mv", self.server_key, self.server_key + ".offline")
        self.inside("sh", "-ec", 'kill -INT "$1"', "restart", worker)
        self.wait_for(lambda: self.worker_helper() is None)
        assert not query_ok()
        assert self.inside("test", "-e", self.server_key, check=False).returncode != 0
        assert direct.query("select pg_backend_pid()") == direct.pid
        self.inside("mv", self.server_key + ".offline", self.server_key)
        restart()
        self.refresh_default_forward(keys)
        self.wait_for(query_ok, seconds=45)
        # Rotate to a freshly provisioned key. Old pinned endpoint must stop working.
        rotated_peer = self.inside(BIN, "keygen", "/tmp/rotated-client.key").stdout.decode().strip()
        self.inside("sh", "-ec", "cat > /tmp/peers",
                    input=(keys["allowed"] + "\n" + rotated_peer + "\n").encode())
        old_key = self.server_key + ".old"
        self.inside("mv", self.server_key, old_key)
        new_id = self.inside(BIN, "keygen", self.server_key).stdout.decode().strip()
        self.inside("chown", "postgres:postgres", self.server_key)
        restart()
        assert new_id != keys["server"] and not query_ok()
        rotated, rotated_log = self.start("rotated", BIN, "forward", "/tmp/rotated-client.key", "127.0.0.1:6435", new_id, UDP)
        self.wait_for(lambda: "client_ready" in rotated_log.read_text(), rotated)
        self.wait_for(lambda: self.inside(*self.psql("-c", "select inet_client_addr()", port="6435"), check=False).stdout.strip() == b"127.0.0.2", seconds=45)
        expected = f"relay:{self.home_relays[new_id]}" if self.default_relay else f"relay:{self.relay}" if self.relay else f"ip:{UDP}"
        assert f"path={expected}" in rotated_log.read_text()
        # Restore original lab identity for the existing protocol lifecycle suite.
        self.signal("rotated", "TERM")
        rotated.wait(timeout=10)
        self.inside("sh", "-ec", "cat > /tmp/peers", input=(keys["allowed"] + "\n").encode())
        self.inside("mv", old_key, self.server_key)
        restart()
        self.refresh_default_forward(keys)
        self.wait_for(query_ok, seconds=45)
        return {"specific_hba_scram_before_broad_trust": True, "source": "127.0.0.2",
                "bind_syscall_failure_no_fallback": True, "invalid_inputs_rejected": 10, "keygen_refuses_overwrite": True, "missing_key_not_generated": True, "missing_runtime_key_stops_tunnels_preserves_direct": True,
                "reload_preserves_tunnel": True, "revocation_disconnects_existing_transaction": True,
                "revoked_new_session_denied": True, "readmission_succeeds": True,
                "old_endpoint_pin_rejected_after_rotation": True,
                "new_endpoint_pin_verified_path": expected, "direct_session_survived_all_restarts": True}

    def pooler(self):
        self.inside("sh", "-ec", "cat > /tmp/pgbouncer.ini; chown postgres /tmp/pgbouncer.ini",
                    input=f"""[databases]
postgres = host=127.0.0.1 port={TUNNEL} dbname=postgres user=postgres password={PASSWORD}

[pgbouncer]
listen_addr = 127.0.0.1
listen_port = {POOLER}
unix_socket_dir =
auth_type = scram-sha-256
auth_file = /tmp/pgbouncer-users
pool_mode = transaction
server_tls_sslmode = verify-ca
server_tls_ca_file = /tmp/transport/cert.pem
server_login_retry = 1
query_wait_timeout = 10
""".encode())
        self.inside("sh", "-ec", "cat > /tmp/pgbouncer-users; chown postgres /tmp/pgbouncer-users; "
                    "chmod 600 /tmp/pgbouncer-users", input=f'"postgres" "{PASSWORD}"\n'.encode())
        return self.start("pgbouncer", "gosu", "postgres", "pgbouncer", "/tmp/pgbouncer.ini")


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("run this test without Python optimization")
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda signum, _: signal.default_int_handler(signum, None))
    parser = argparse.ArgumentParser(description=__doc__)
    relay_args = parser.add_mutually_exclusive_group()
    relay_args.add_argument("--default-relay", action="store_true", help="force pinned Iroh default relays")
    relay_args.add_argument("--datum-relay", choices=RELAYS, help="force use of a documented Datum relay")
    parser.add_argument("--supervised", action="store_true")
    parser.add_argument("--payload-rows", type=int, default=16384,
                        help="explicit COPY fixture size in 1..=16384; default 16384 (full baseline)")
    args = parser.parse_args()
    if not 1 <= args.payload_rows <= 16384:
        parser.error("--payload-rows must be in 1..=16384")
    lab = Lab(args.datum_relay, args.supervised, args.default_relay, args.payload_rows)
    print(f"Raw logs: {lab.logs}", flush=True)
    try:
        evidence = lab.test()
    finally:
        lab.cleanup()
    (lab.logs / "results.json").write_text(json.dumps(evidence, indent=2) + "\n")
    print(json.dumps(evidence, indent=2))
