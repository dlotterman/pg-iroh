#!/usr/bin/env python3
"""Two disposable container namespaces: mixed IP, SQL verify-full and SCRAM.
Requires existing transport image and built helper. Does not prove NAT traversal.
One ephemeral UDP port is published on host loopback only.
No shared relay/firewall rules are changed.
"""
import json
import os
from pathlib import Path
import subprocess
import time
import uuid

ROOT = Path(__file__).resolve().parents[2]
PODMAN = os.environ.get("PODMAN", "podman")
IMAGE = os.environ.get("PG_IROH_TRANSPORT_IMAGE", "localhost/pg-iroh-transport:pg18")
BINARY = Path(os.environ.get("PG_IROH_TEST_BINARY", str(ROOT / "target/debug/pg-iroh")))
NAME = "mixed-" + uuid.uuid4().hex[:10]
OUT = ROOT / "test-results" / NAME
OUT.mkdir(parents=True)
children = []
containers = []


def run(*args, check=True, **kwargs):
    result = subprocess.run([PODMAN, *args], check=False, capture_output=True,
                            timeout=kwargs.pop("timeout", 30), **kwargs)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed ({result.returncode}): {result.stderr.decode(errors='replace')[:8192]}")
    return result


def inside(host, *args, **kwargs):
    return run("exec", NAME + "-" + host, *args, **kwargs)


def start(host, label, *args):
    output = (OUT / (label + ".log")).open("wb")
    child = subprocess.Popen([PODMAN, "exec", NAME + "-" + host, *args],
                             stdout=output, stderr=subprocess.STDOUT)
    output.close()
    children.append(child)
    return child


def wait(predicate, seconds=60):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if predicate():
            return
        if any(p.poll() is not None for p in children):
            raise RuntimeError("helper exited; see " + str(OUT))
        time.sleep(.2)
    raise TimeoutError(str(OUT))


if not __debug__:
    raise SystemExit("Run without Python optimization; assertions are required")

try:
    hosts = []
    for line in Path("/etc/hosts").read_text().splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "relay.example.test":
            hosts = ["--add-host", "relay.example.test:" + fields[0]]
    for host in ("server", "client"):
        container = NAME + "-" + host
        containers.append(container)
        publish = ["-p", "127.0.0.1::7432/udp"] if host == "server" else []
        run("run", "-d", "--name", container,
            "--network", "slirp4netns:allow_host_loopback=true", *publish, *hosts,
            "-v", str(BINARY) + ":/usr/local/bin/pg-iroh:ro",
            "--entrypoint", "sleep", IMAGE, "infinity", timeout=180)
    inside("server", "sh", "-ec", """
mkdir -p /tmp/db /tmp/tls
chown postgres:postgres /tmp/db
gosu postgres initdb -D /tmp/db --auth-local=trust --auth-host=scram-sha-256 >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=mixed.test \
-addext subjectAltName=DNS:mixed.test -keyout /tmp/tls/key -out /tmp/tls/cert
chown postgres:postgres /tmp/tls/key
chmod 600 /tmp/tls/key
printf 'local all all trust\nhostssl all all 127.0.0.2/32 scram-sha-256\nhost all all 127.0.0.0/8 reject\n' > /tmp/db/pg_hba.conf
gosu postgres pg_ctl -D /tmp/db -l /tmp/db/log -o '-c listen_addresses=127.0.0.1 -c ssl=on -c ssl_cert_file=/tmp/tls/cert -c ssl_key_file=/tmp/tls/key' start
""")
    inside("server", "psql", "-U", "postgres", "-c",
           "ALTER USER postgres PASSWORD 'disposable-mixed-only'")
    run("cp", NAME + "-server:/tmp/tls/cert", str(OUT / "cert"))
    run("cp", str(OUT / "cert"), NAME + "-client:/tmp/cert")
    ids = {}
    for host in ("server", "client"):
        ids[host] = inside(host, "pg-iroh", "keygen", "/tmp/key").stdout.decode().strip()
    relay = os.environ.get("PG_IROH_TEST_RELAY", "https://iroh-relay.us-east-1.datumconnect.net/")
    start("server", "server", "pg-iroh", "serve", "/tmp/key", "0.0.0.0:7432",
          ids["client"], "127.0.0.1:5432", "127.0.0.2", "--relay-urls", "mixed:" + relay)
    wait(lambda: "server_ready" in (OUT / "server.log").read_text())
    port = run("inspect", "--format",
               '{{(index (index .NetworkSettings.Ports "7432/udp") 0).HostPort}}',
               NAME + "-server").stdout.decode().strip()
    start("client", "client", "pg-iroh", "forward", "/tmp/key", "127.0.0.1:6432",
          ids["server"], "10.0.2.2:" + port, "--relay-urls", "mixed:" + relay)
    wait(lambda: "client_ready" in (OUT / "client.log").read_text())
    conn = "host=mixed.test hostaddr=127.0.0.1 port=6432 user=postgres sslmode=verify-full sslrootcert=/tmp/cert connect_timeout=10"
    sql = "select pg_sleep(3); select ssl, version from pg_stat_ssl where pid=pg_backend_pid(); select inet_client_addr();"
    result = inside("client", "env", "PGPASSWORD=disposable-mixed-only", "psql", "-XAt",
                    "-v", "ON_ERROR_STOP=1", conn, "-c", sql)
    assert b"t|TLS" in result.stdout and b"127.0.0.2" in result.stdout, result
    bad = inside("client", "env", "PGPASSWORD=wrong", "psql", "-XAt", conn,
                 "-c", "select 1", check=False)
    assert bad.returncode != 0 and b"password authentication failed" in bad.stderr
    wrong_host = inside("client", "env", "PGPASSWORD=disposable-mixed-only", "psql",
                        "-XAt", conn.replace("host=mixed.test", "host=wrong.test"),
                        "-c", "select 1", check=False)
    assert wrong_host.returncode != 0 and b"does not match host name" in wrong_host.stderr
    plaintext = inside("client", "env", "PGPASSWORD=disposable-mixed-only", "psql",
                       "-XAt", conn.replace("sslmode=verify-full", "sslmode=disable"),
                       "-c", "select 1", check=False)
    assert plaintext.returncode != 0 and b"pg_hba.conf rejects connection" in plaintext.stderr
    logs = (OUT / "client.log").read_text()
    assert "path=direct" in logs, logs
    start("client", "relay-control", "pg-iroh", "forward", "/tmp/key", "127.0.0.1:6433",
          ids["server"], "127.0.0.1:0", "--relay-urls", relay)
    wait(lambda: "client_ready" in (OUT / "relay-control.log").read_text())
    control = inside("client", "env", "PGPASSWORD=disposable-mixed-only", "psql",
                     "-XAt", "-v", "ON_ERROR_STOP=1", conn.replace("port=6432", "port=6433"),
                     "-c", sql)
    assert b"t|TLS" in control.stdout and b"127.0.0.2" in control.stdout
    assert "path=relay" in (OUT / "relay-control.log").read_text()
    # Repeated SQL/TLS failures share one connection; observer time must never
    # restart for another stream, and completed streams must not add observers.
    samples = {}
    for line in (OUT / "client.log").read_text().splitlines():
        if not line.startswith("path_sample "): continue
        fields = dict(part.split("=", 1) for part in line.split()[1:])
        samples.setdefault(fields["connection"], []).append(int(fields["elapsed_ms"]))
    assert len(samples) == 1, samples
    for elapsed in samples.values():
        assert len(elapsed) >= 2 and all(b - a >= 1000 for a, b in zip(elapsed, elapsed[1:])), elapsed
    (OUT / "result.json").write_text(json.dumps({
        "namespaces": 2, "mixed_direct": True, "verify_full": True,
        "scram_wrong_password_rejected": True,
        "wrong_tls_hostname_rejected": True, "plaintext_rejected": True, "backend_source": "127.0.0.2",
        "relay_only_sql_control": True,
        "nat_traversal_proven": False, "fallback_transition_tested": False,
    }, indent=2) + "\n")
    print(OUT)
finally:
    for container in containers:
        run("rm", "-f", "-v", container, check=False)
    for child in children:
        child.wait(timeout=10)
