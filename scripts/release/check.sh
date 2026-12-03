#!/bin/sh
# Run as root in the selected native PG builder/runtime; no build/Cargo/network.
set -eu
artifact=$1
manifest=$2
pg_config=${PG_CONFIG:-pg_config}
bin=$("$pg_config" --bindir)
work=$(mktemp -d)
cluster=$work/cluster
# Optional retained evidence contains only public fixture material and logs.
evidence=${RELEASE_EVIDENCE_DIR:-}
if [ -n "$evidence" ]; then mkdir -p "$evidence"; fi
cleanup() {
    result=$?
    if [ "$result" -ne 0 ] && [ -f "$cluster/log" ]; then cat "$cluster/log"; fi
    su postgres -c "'$bin/pg_ctl' -D $cluster -m immediate stop" >/dev/null 2>&1 || true
    test -z "${forward:-}" || kill "$forward" 2>/dev/null || true
    if [ -n "$evidence" ]; then
        for file in pub.pem sig; do
            test ! -f "$work/$file" || cp "$work/$file" "$evidence/$file"
        done
        test ! -f "$cluster/log" || cp "$cluster/log" "$evidence/postgres.log"
        test ! -f "$work/forward.log" || cp "$work/forward.log" "$evidence/forward.log"
        printf '%s\n' "$result" > "$evidence/exit-code"
    fi
    rm -rf "$work"
    exit "$result"
}
trap cleanup EXIT
# A disposable fixture authority, never a production signing identity.
openssl genpkey -algorithm ED25519 -out "$work/key.pem"
openssl pkey -in "$work/key.pem" -pubout -out "$work/pub.pem"
openssl pkeyutl -sign -inkey "$work/key.pem" -rawin -in "$manifest" -out "$work/sig"
verify() {
    python3 scripts/release/artifact.py verify --archive "$artifact" --manifest "$manifest" --signature "$work/sig" --public-key "$work/pub.pem" --pg-config "$pg_config" "$@"
}
verify
python3 - "$artifact" <<'PYCODE'
import sys, tarfile, json
with tarfile.open(sys.argv[1]) as t:
    bom=json.load(t.extractfile('sbom.cdx.json'))
    assert bom['bomFormat']=='CycloneDX' and bom['specVersion']=='1.5'
    ids={c['bom-ref'] for c in bom['components']}
    assert len(ids)>100
    for node in bom['dependencies']:
        assert node['ref'] in ids and set(node['dependsOn']) <= ids
    registry=[c for c in bom['components'] if c.get('purl')]
    assert all(c.get('hashes') for c in registry)
    print('SBOM components:',len(ids),'registry archive hashes:',len(registry))
PYCODE
openssl genpkey -algorithm ED25519 -out "$work/wrong.pem"
openssl pkey -in "$work/wrong.pem" -pubout -out "$work/wrong.pub"
if python3 scripts/release/artifact.py verify --archive "$artifact" --manifest "$manifest" --signature "$work/sig" --public-key "$work/wrong.pub" --pg-config "$pg_config"; then exit 1; fi
cp "$manifest" "$work/bad-manifest"
printf ' ' >> "$work/bad-manifest"
if python3 scripts/release/artifact.py verify --archive "$artifact" --manifest "$work/bad-manifest" --signature "$work/sig" --public-key "$work/pub.pem" --pg-config "$pg_config"; then exit 1; fi
# Repack a modified payload while retaining the original signed manifest.
python3 - "$artifact" "$work/tampered.tar.gz" <<'PY'
import sys,tarfile,io
with tarfile.open(sys.argv[1]) as src, tarfile.open(sys.argv[2],'w:gz') as dst:
    for m in src:
        b=src.extractfile(m).read()
        if m.name=='bin/pg-iroh': b+=b'tampered'
        m.size=len(b)
        dst.addfile(m,io.BytesIO(b))
PY
if python3 scripts/release/artifact.py verify --archive "$work/tampered.tar.gz" --manifest "$manifest" --signature "$work/sig" --public-key "$work/pub.pem" --pg-config "$pg_config"; then exit 1; fi
# Stage and compare every installed payload before installing into this empty
# disposable runtime. Neither operation compiles or enables a cluster.
verify --install --destdir "$work/stage"
check_installed() {
    python3 - "$manifest" "$pg_config" "$1" <<'PY'
import hashlib, json, pathlib, subprocess, sys
manifest, config, prefix = sys.argv[1:]
dirs = {kind: subprocess.check_output([config, flag], text=True).strip()
        for kind, flag in [('bin', '--bindir'), ('lib', '--pkglibdir'), ('extension', '--sharedir')]}
dirs['extension'] += '/extension'
for name, expected in json.loads(pathlib.Path(manifest).read_text())['files'].items():
    if '/' not in name:
        continue
    kind, leaf = name.split('/')
    path = pathlib.Path(prefix + dirs[kind]) / leaf
    assert hashlib.sha256(path.read_bytes()).hexdigest() == expected, path
    assert path.stat().st_mode & 0o777 == (0o755 if kind == 'bin' else 0o644), path
print('Installed payload hashes and modes match signed manifest:', prefix or 'runtime')
PY
}
check_installed "$work/stage"
# Opt-in clean-prefix prerequisite for a fresh writable container layer. The
# generic fixture can still be repeated in a previously used disposable prefix.
if [ "${RELEASE_REQUIRE_EMPTY_PREFIX:-0}" = 1 ]; then
    python3 - "$manifest" "$pg_config" <<'PY'
import json, pathlib, subprocess, sys
dirs = {kind: subprocess.check_output([sys.argv[2], flag], text=True).strip()
        for kind, flag in [('bin', '--bindir'), ('lib', '--pkglibdir'), ('extension', '--sharedir')]}
dirs['extension'] += '/extension'
for name in json.loads(pathlib.Path(sys.argv[1]).read_text())['files']:
    if '/' in name:
        kind, leaf = name.split('/')
        assert not (pathlib.Path(dirs[kind]) / leaf).exists(), name
print('Clean runtime prefix: no artifact payload already installed')
PY
fi
verify --install
check_installed ''
chmod 755 "$work"
mkdir "$cluster"
chown postgres:postgres "$cluster"
su postgres -c "'$bin/initdb' -D $cluster -A trust --no-locale" >/dev/null
printf '%s\n' 'host postgres postgres 127.0.0.2/32 trust' >> "$cluster/pg_hba.conf"
server=$(su postgres -c "$bin/pg-iroh keygen $cluster/server.key")
client=$(su postgres -c "$bin/pg-iroh keygen $cluster/client.key")
printf '%s\n' "$client" > "$cluster/peers"
chown postgres:postgres "$cluster/peers"
chmod 600 "$cluster/peers"
test "$(stat -c %a "$cluster/server.key")" = 600
test "$(stat -c %a "$cluster/client.key")" = 600
cat >> "$cluster/postgresql.conf" <<CFG
listen_addresses = '127.0.0.1'
port = 25432
unix_socket_directories = '$cluster'
CFG
# SQL installation alone must not start the cluster-wide transport.
su postgres -c "'$bin/pg_ctl' -D $cluster -l $cluster/log start" >/dev/null
export PGHOST=$cluster PGPORT=25432 PGUSER=postgres
case ${RELEASE_UPGRADE_FROM:-} in
    '') "$bin/psql" -Xv ON_ERROR_STOP=1 -c 'CREATE EXTENSION pg_iroh' ;;
    0.1.1) "$bin/psql" -Xv ON_ERROR_STOP=1 \
        -c "CREATE EXTENSION pg_iroh VERSION '0.1.1'" \
        -c 'ALTER EXTENSION pg_iroh UPDATE' ;;
    *) echo 'RELEASE_UPGRADE_FROM must be empty or 0.1.1' >&2; exit 1 ;;
esac
expected_sql=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["sql_version"])' "$manifest")
test "$("$bin/psql" -XAtc "SELECT extversion FROM pg_extension WHERE extname='pg_iroh'")" = "$expected_sql"
test "$("$bin/psql" -XAtc 'SELECT pg_iroh_ready()')" = f
test "$("$bin/psql" -XAtc "SELECT count(*) FROM pg_stat_activity WHERE backend_type='pg_iroh'")" = 0
su postgres -c "'$bin/pg_ctl' -D $cluster -m fast stop" >/dev/null
printf "%s\n" "shared_preload_libraries = 'pg_iroh'" >> "$cluster/postgresql.conf"
su postgres -c "'$bin/pg_ctl' -D $cluster -l $cluster/log start" >/dev/null
test "$("$bin/psql" -XAtc 'SHOW pg_iroh.enabled')" = off
test "$("$bin/psql" -XAtc 'SELECT pg_iroh_ready()')" = f
test "$("$bin/psql" -XAtc "SELECT count(*) FROM pg_stat_activity WHERE backend_type='pg_iroh'")" = 0
! grep -q 'pg_iroh started' "$cluster/log"
su postgres -c "'$bin/pg_ctl' -D $cluster -m fast stop" >/dev/null
echo 'PASS SQL install without preload and preload default-off: no worker, not ready'
cat >> "$cluster/postgresql.conf" <<CFG
shared_preload_libraries = 'pg_iroh'
pg_iroh.enabled = on
pg_iroh.helper_path = '$bin/pg-iroh'
pg_iroh.key_file = '$cluster/server.key'
pg_iroh.peer_policy_file = '$cluster/peers'
pg_iroh.udp_address = '127.0.0.1:25433'
pg_iroh.backend_address = '127.0.0.1:25432'
pg_iroh.relay_urls = 'direct'
pg_iroh.max_connections = 7
pg_iroh.max_pending_handshakes = 5
pg_iroh.max_connections_per_peer = 3
pg_iroh.max_streams = 6
pg_iroh.max_streams_per_peer = 2
pg_iroh.setup_timeout_ms = 4321
pg_iroh.idle_timeout_ms = 9000
pg_iroh.drain_timeout_ms = 8765
pg_iroh.relay_timeout_ms = 21000
pg_iroh.keepalive_interval_ms = 777
pg_iroh.stream_receive_window = 65536
pg_iroh.receive_window = 131072
pg_iroh.send_window = 196608
CFG
su postgres -c "'$bin/pg_ctl' -D $cluster -l $cluster/log start" >/dev/null
i=0
until test "$("$bin/psql" -XAtc 'SELECT pg_iroh_ready()')" = t; do
    i=$((i+1)); test "$i" -lt 50 || { cat "$cluster/log"; exit 1; }; sleep .2
done
for event in child_forked helper_entered endpoint_ready; do
    test "$(grep -c "lifecycle event=$event " "$cluster/log")" = 1
done
for setting in relay_urls max_connections max_pending_handshakes max_connections_per_peer max_streams max_streams_per_peer setup_timeout_ms idle_timeout_ms drain_timeout_ms relay_timeout_ms keepalive_interval_ms; do
    value=$("$bin/psql" -XAtc "SELECT setting FROM pg_settings WHERE name='pg_iroh.$setting'")
    grep 'effective_config mode=supervised-v3 launch=supervised-v3 alpn=pg-iroh/1 ' "$cluster/log" | grep -E " $setting=$value( |$)"
    test "$("$bin/psql" -XAtc "SELECT context='postmaster' FROM pg_settings WHERE name='pg_iroh.$setting'")" = t
done
i=0
until test "$("$bin/psql" -XAtc 'SELECT available AND NOT stale AND endpoint_open FROM pg_iroh_stats()')" = t; do
    i=$((i+1)); test "$i" -lt 50 || exit 1; sleep .2
done
python3 - "$manifest" "$cluster/log" "$work/helper.pid" <<'PY'
import json, pathlib, re, subprocess, sys
pid = re.findall(r'event=child_forked generation=1 pid=(\d+)', pathlib.Path(sys.argv[2]).read_text())[-1]
expected = json.loads(pathlib.Path(sys.argv[1]).read_text())['files']['bin/pg-iroh']
# Read as the owning OS account: container root may lack cross-user ptrace.
observed = subprocess.check_output(['su', 'postgres', '-c', f'sha256sum /proc/{pid}/exe'], text=True).split()[0]
assert observed == expected
argv = subprocess.check_output(['su', 'postgres', '-c', f'cat /proc/{pid}/cmdline']).decode().rstrip('\0').split('\0')
for flag, expected_value in [('--stream-receive-window', '65536'), ('--receive-window', '131072'), ('--send-window', '196608')]:
    assert argv[argv.index(flag) + 1] == expected_value, argv
pathlib.Path(sys.argv[3]).write_text(pid)
print('Running helper executable matches signed manifest:', pid, expected)
print('Running helper received nondefault stream/connection windows: 65536/131072/196608')
PY
"$bin/psql" -Xxv ON_ERROR_STOP=1 -c "SELECT extversion, pg_iroh_version() AS module_version FROM pg_extension WHERE extname='pg_iroh'" \
    -c 'SELECT generation, available, stale, endpoint_open FROM pg_iroh_stats()'
"$bin/psql" -Xv ON_ERROR_STOP=1 -c 'ALTER SYSTEM SET pg_iroh.max_connections = 8' -c 'SELECT pg_reload_conf()'
i=0
until test "$("$bin/psql" -XAtc "SELECT pending_restart FROM pg_settings WHERE name='pg_iroh.max_connections'")" = t; do
    i=$((i+1)); test "$i" -lt 50 || exit 1; sleep .2
done
test "$("$bin/psql" -XAtc 'SHOW pg_iroh.max_connections')" = 7
echo "PASS actual helper hash, SQL $expected_sql statistics, effective configuration and restart-required setting"
su postgres -c "exec '$bin/pg-iroh' forward '$cluster/client.key' 127.0.0.1:25434 '$server' 127.0.0.1:25433 --relay-urls direct" > "$work/forward.log" 2>&1 &
forward=$!
i=0
until PGHOST=127.0.0.1 PGPORT=25434 "$bin/psql" -XAtc 'SELECT 42' > "$work/query" 2>/dev/null; do
    i=$((i+1)); test "$i" -lt 50 || { cat "$work/forward.log" "$cluster/log"; exit 1; }; sleep .2
done
test "$(cat "$work/query")" = 42
printf '%s\n' 'Direct tunnel SELECT 42: 42'
"$bin/psql" -XAtc 'SELECT extversion FROM pg_extension WHERE extname = '\''pg_iroh'\'''
grep 'path=ip:127.0.0.1:25433' "$work/forward.log"
su postgres -c "'$bin/pg_ctl' -D $cluster -m fast stop" >/dev/null
grep 'helper reaped on shutdown' "$cluster/log"
test ! -e "/proc/$(cat "$work/helper.pid")"
echo 'PASS signed artifact verification, tamper rejection, SQL install, supervisor readiness, direct tunnel SELECT 42 and shutdown'
