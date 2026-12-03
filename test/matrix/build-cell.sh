#!/bin/sh
# Offline, one-job source build inside the selected real distro container.
set -eu
version=$1
work=$2
prefix="$work/pg"
platform=${3:-ubuntu}
helper_target=/matrix/target-glibc
[ "$platform" != alpine ] || helper_target=/matrix/target-musl
if [ ! -x "$prefix/bin/postgres" ]; then
mkdir -p "$work/source"
tar --no-same-owner -xjf "/matrix/postgresql-$version.tar.bz2" -C "$work/source" --strip-components=1
cd "$work/source"
./configure CFLAGS="-O0 -g0" --prefix="$prefix" --without-readline --without-icu --with-ssl=openssl > "$work/configure.log" 2>&1
make -j1 > "$work/postgres-build.log" 2>&1
make -j1 install > "$work/postgres-install.log" 2>&1
fi
test "$("$prefix/bin/pg_config" --version)" = "PostgreSQL $version"
mkdir -p "$work/extension"
cp -R /matrix/source/Makefile /matrix/source/pg_iroh.control /matrix/source/src /matrix/source/sql "$work/extension/"
cd "$work/extension"
make -j1 PG_CONFIG="$prefix/bin/pg_config" with_llvm=no PG_CPPFLAGS="-Werror=implicit-function-declaration -Werror=incompatible-pointer-types" pg_iroh.so > "$work/shim-build.log" 2>&1
make -j1 PG_CONFIG="$prefix/bin/pg_config" with_llvm=no PG_CPPFLAGS="-Werror=implicit-function-declaration -Werror=incompatible-pointer-types" CARGO_TARGET_DIR="$helper_target" install > "$work/shim-install.log" 2>&1
