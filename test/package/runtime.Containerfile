ARG POSTGRES_IMAGE=docker.io/library/postgres:18-bookworm@sha256:e742a2668255221388004f3a42b6150a2103f5054ab3a4a93ae9e4f01e551c35
FROM docker.io/library/rust:1.91.1-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 AS rust
FROM ${POSTGRES_IMAGE} AS build
COPY --from=rust /usr/local/cargo /usr/local/cargo
COPY --from=rust /usr/local/rustup /usr/local/rustup
ARG CARGO_JOBS=2
ENV PATH=/usr/local/cargo/bin:$PATH RUSTUP_HOME=/usr/local/rustup CARGO_HOME=/usr/local/cargo CARGO_BUILD_JOBS=${CARGO_JOBS}
RUN apt-get update && apt-get install -y --no-install-recommends gcc make libc6-dev pkg-config ca-certificates \
    && cd /tmp && apt-get download "postgresql-server-dev-18=$PG_VERSION" \
    && dpkg-deb --extract postgresql-server-dev-18_*.deb / \
    && rm postgresql-server-dev-18_*.deb && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile pg_iroh.control ./
COPY src/ src/
COPY sql/ sql/
COPY transport/ transport/
RUN make CARGO_JOBS="$CARGO_BUILD_JOBS" PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no \
    && make CARGO_JOBS="$CARGO_BUILD_JOBS" PG_CONFIG=/usr/lib/postgresql/18/bin/pg_config with_llvm=no DESTDIR=/stage install \
    && test -x /stage/usr/lib/postgresql/18/bin/pg-iroh \
    && test -f /stage/usr/lib/postgresql/18/lib/pg_iroh.so \
    && test -f /stage/usr/share/postgresql/18/extension/pg_iroh.control
FROM ${POSTGRES_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /stage/ /
# Official entrypoint remains in charge of initdb and PostgreSQL.
