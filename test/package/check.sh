#!/bin/sh
# Run as root inside test/package/Containerfile with this checkout at /work.
set -eu
cd /work
export PG_CONFIG=${PG_CONFIG:-/usr/lib/postgresql/18/bin/pg_config}
export CARGO_JOBS=${CARGO_JOBS:-1}
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-/work/target}
stage=$(mktemp -d)
cluster=$(mktemp -d)
cleanup() {
    result=$?
    if [ "$result" -ne 0 ] && [ -f "$cluster/log" ]; then
        cat "$cluster/log"
    fi
    su postgres -c "pg_ctl -D $cluster/data -m immediate stop" >/dev/null 2>&1 || true
    rm -rf "$stage" "$cluster"
    exit "$result"
}
trap cleanup EXIT
make with_llvm=no
# Installation must use the prebuilt helper, even with Cargo unavailable.
sentinel="$stage/cargo-must-not-run"
cat > "$sentinel" <<'SH'
#!/bin/sh
echo 'Cargo invoked during install' >&2
exit 97
SH
chmod +x "$sentinel"
make with_llvm=no CARGO="$sentinel" DESTDIR="$stage" install
lib=$($PG_CONFIG --pkglibdir)
bin=$($PG_CONFIG --bindir)
share=$($PG_CONFIG --sharedir)
test -s "$stage$lib/pg_iroh.so"
test -x "$stage$bin/pg-iroh"
cmp "$CARGO_TARGET_DIR/release/pg-iroh" "$stage$bin/pg-iroh"
printf '%s\n' 'Cargo-free staged install: helper bytes match build artifact'
version=$(sed -n "s/^default_version *= *'\(.*\)'.*/\1/p" pg_iroh.control)
test "$("$stage$bin/pg-iroh" --version)" = "pg-iroh $version launch=supervised-v3 alpn=pg-iroh/1"
test -s "$stage$share/extension/pg_iroh.control"
test -s "$stage$share/extension/pg_iroh--0.1.0.sql"
test -s "$stage$share/extension/pg_iroh--0.1.1.sql"
test -s "$stage$share/extension/pg_iroh--0.1.2.sql"
test -s "$stage$share/extension/pg_iroh--0.1.3.sql"
test -s "$stage$share/extension/pg_iroh--0.1.2--0.1.3.sql"
test -s "$stage$share/extension/pg_iroh--0.1.1--0.1.2.sql"
test -s "$stage$share/extension/pg_iroh--0.1.0--0.1.1.sql"
# Packaged binary must exclude both lab fault hooks.
! strings "$stage$lib/pg_iroh.so" | grep -E 'pg-iroh-dummy|requested handled failure|/bin/sleep'
make with_llvm=no DESTDIR="$stage" uninstall
test ! -e "$stage$lib/pg_iroh.so"
test ! -e "$stage$bin/pg-iroh"
test ! -e "$stage$share/extension/pg_iroh.control"
test ! -e "$stage$share/extension/pg_iroh--0.1.0.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.1.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.2.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.3.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.2--0.1.3.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.1--0.1.2.sql"
test ! -e "$stage$share/extension/pg_iroh--0.1.0--0.1.1.sql"
# A missing artifact must fail with build guidance, without trying Cargo.
if make with_llvm=no CARGO="$sentinel" CARGO_TARGET_DIR="$stage/missing-target" \
    DESTDIR="$stage" install > "$stage/missing.log" 2>&1; then
    echo 'missing helper unexpectedly installed' >&2
    exit 1
fi
cat "$stage/missing.log"
grep -F 'Missing prebuilt helper:' "$stage/missing.log"
grep -F 'Run make (as the build user) with the same CARGO_TARGET_DIR' "$stage/missing.log"
! grep -F 'Cargo invoked during install' "$stage/missing.log"
make with_llvm=no CARGO="$sentinel" install
chown postgres:postgres "$cluster"
su postgres -c "initdb -D $cluster/data -A trust --no-locale" >/dev/null
cat >> "$cluster/data/postgresql.conf" <<CFG
listen_addresses = ''
unix_socket_directories = '$cluster'
CFG
su postgres -c "pg_ctl -D $cluster/data -l $cluster/log start" >/dev/null
export PGHOST="$cluster" PGUSER=postgres
# pg_regress writes into the checkout; run it as root against the postgres server.
make with_llvm=no installcheck
# CREATE/DROP without preload must not register a background worker.
test "$(psql -XAtc "SELECT count(*) FROM pg_stat_activity WHERE backend_type='pg_iroh'")" = 0
! grep -q "pg_iroh started" "$cluster/log"
su postgres -c "pg_ctl -D $cluster/data -m fast stop" >/dev/null
printf "shared_preload_libraries = 'pg_iroh'\n" >> "$cluster/data/postgresql.conf"
su postgres -c "pg_ctl -D $cluster/data -l $cluster/log start" >/dev/null
test "$(psql -XAtc 'SHOW pg_iroh.enabled')" = off
test "$(psql -XAtc 'SHOW pg_iroh.relay_urls')" = default
test "$(psql -XAtc "SELECT count(*) FROM pg_stat_activity WHERE backend_type='pg_iroh'")" = 0
! grep -q 'pg_iroh started' "$cluster/log"
psql -X -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION pg_iroh'
test "$(psql -XAtc 'SELECT pg_iroh_ready()')" = f
psql -X -v ON_ERROR_STOP=1 -c 'SELECT pg_iroh_version()' -c 'DROP EXTENSION pg_iroh'
su postgres -c "pg_ctl -D $cluster/data -m fast stop" >/dev/null
# Enablement without an explicit helper never falls back to a dummy executable.
printf "pg_iroh.enabled = on\n" >> "$cluster/data/postgresql.conf"
su postgres -c "pg_ctl -D $cluster/data -l $cluster/log start" >/dev/null
sleep 1
grep 'helper_path must be configured' "$cluster/log"
test "$(psql -XAtc 'SHOW pg_iroh.backend_source')" = 127.0.0.2
su postgres -c "pg_ctl -D $cluster/data -m fast stop" >/dev/null
# Exercise the real installed helper on loopback with an empty deny-all policy.
su postgres -c "'$bin/pg-iroh' keygen '$cluster/key'" >/dev/null
: > "$cluster/peers"
chown postgres:postgres "$cluster/peers"
chmod 600 "$cluster/peers"
cat >> "$cluster/data/postgresql.conf" <<CFG
pg_iroh.helper_path = '$bin/pg-iroh'
pg_iroh.key_file = '$cluster/key'
pg_iroh.peer_policy_file = '$cluster/peers'
pg_iroh.udp_address = '127.0.0.1:0'
pg_iroh.relay_urls = 'direct'
pg_iroh.max_connections = 7
pg_iroh.max_pending_handshakes = 5
pg_iroh.max_connections_per_peer = 3
pg_iroh.max_streams = 6
pg_iroh.max_streams_per_peer = 2
pg_iroh.setup_timeout_ms = 4321
pg_iroh.idle_timeout_ms = '9s'
pg_iroh.drain_timeout_ms = 8765
pg_iroh.relay_timeout_ms = '21s'
pg_iroh.keepalive_interval_ms = 777
CFG
su postgres -c "pg_ctl -D $cluster/data -l $cluster/log start" >/dev/null
sleep 2
grep 'server_ready' "$cluster/log"
grep 'lifecycle event=child_forked' "$cluster/log"
grep 'lifecycle event=helper_entered' "$cluster/log"
grep 'lifecycle event=endpoint_ready' "$cluster/log"
# Compare every raw setting value with the effective helper startup log, using nondefaults.
for setting in relay_urls max_connections max_pending_handshakes max_connections_per_peer max_streams max_streams_per_peer setup_timeout_ms idle_timeout_ms drain_timeout_ms relay_timeout_ms keepalive_interval_ms; do
    value=$(psql -XAtc "SELECT setting FROM pg_settings WHERE name = 'pg_iroh.$setting'")
    grep 'effective_config mode=supervised-v3 launch=supervised-v3 alpn=pg-iroh/1 ' "$cluster/log" | grep -E " $setting=$value( |$)"
    test "$(psql -XAtc "SELECT context = 'postmaster' FROM pg_settings WHERE name = 'pg_iroh.$setting'")" = t
done
# GUC changes require restart: SHOW and running helper keep old values after reload.
psql -Xv ON_ERROR_STOP=1 -c 'ALTER SYSTEM SET pg_iroh.max_connections = 8' -c 'SELECT pg_reload_conf()'
sleep 1
test "$(psql -XAtc 'SHOW pg_iroh.max_connections')" = 7
test "$(psql -XAtc "SELECT pending_restart FROM pg_settings WHERE name='pg_iroh.max_connections'")" = t
# Restricted settings are visible to admins; ordinary roles cannot set them.
psql -Xv ON_ERROR_STOP=1 -c 'CREATE ROLE config_reader'
if psql -Xv ON_ERROR_STOP=1 -c 'SET ROLE config_reader' -c 'SET pg_iroh.max_connections = 99'; then
    exit 1
fi
psql -Xv ON_ERROR_STOP=1 -c 'DROP ROLE config_reader'
# CLI configuration and old launch mismatch checks use the installed executable.
PG_IROH_TEST_BINARY="$bin/pg-iroh" python3 test/transport/test_limit_config.py
psql -X -v ON_ERROR_STOP=1 -c 'CREATE EXTENSION pg_iroh' -c 'DROP EXTENSION pg_iroh'
su postgres -c "pg_ctl -D $cluster/data -m fast stop" >/dev/null
grep 'helper reaped on shutdown' "$cluster/log"
python3 test/package/test_lifecycle.py
python3 test/package/test_stats.py
python3 test/package/test_generation.py
python3 test/package/test_wait_event.py
# Compile the lifecycle worker wrapper against the same canonical C source.
make -C test/lifecycle/worker with_llvm=no
make -C test/lifecycle/worker with_llvm=no clean
# Root clean must preserve test files and evidence, including old build artifacts.
mkdir -p test-results/package17-clean-check
printf 'preserve\n' > test-results/package17-clean-check/marker
mkdir -p "$CARGO_TARGET_DIR"
printf 'preserve shared cache\n' > "$CARGO_TARGET_DIR/unrelated-cache-marker"
make with_llvm=no clean
test ! -e pg_iroh.so
test ! -e "$CARGO_TARGET_DIR/release/pg-iroh"
test -f "$CARGO_TARGET_DIR/unrelated-cache-marker"
rm "$CARGO_TARGET_DIR/unrelated-cache-marker"
test -f test-results/package17-clean-check/marker
test -f transport/Cargo.lock
rm -rf test-results/package17-clean-check
printf '%s\n' 'package stage/uninstall/SQL/no-preload/default-off/preload/helper/clean checks passed' 
