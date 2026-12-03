#!/bin/sh
set -eu
for version in 18.7 19.0; do
  prefix=/matrix/ubuntu/$version/pg
  test "$("$prefix/bin/pg_config" --version)" = "PostgreSQL $version"
  work=/matrix/build-$version
  mkdir "$work"
  cp -R /source/Makefile /source/pg_iroh.control /source/src /source/sql "$work/"
  cd "$work"
  make -j1 PG_CONFIG="$prefix/bin/pg_config" with_llvm=no PG_CPPFLAGS='-Werror=implicit-function-declaration -Werror=incompatible-pointer-types' pg_iroh.so > /matrix/shim-$version-build.log 2>&1
  make -j1 PG_CONFIG="$prefix/bin/pg_config" with_llvm=no CARGO_TARGET_DIR=/matrix/target-glibc install > /matrix/shim-$version-install.log 2>&1
  "$prefix/bin/pg_config" > /matrix/pg-config-$version.txt
  cc --version > /matrix/cc-version.txt
  sha256sum /usr/bin/x86_64-linux-gnu-gcc-13 /usr/bin/x86_64-linux-gnu-ld.bfd /usr/bin/make /usr/bin/openssl > /matrix/toolchain-sha256.txt
 done
