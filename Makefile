.DEFAULT_GOAL := all
EXTENSION = pg_iroh
MODULE_big = pg_iroh
OBJS = src/pg_iroh.o
DATA = sql/pg_iroh--0.1.3.sql sql/pg_iroh--0.1.2--0.1.3.sql sql/pg_iroh--0.1.2.sql sql/pg_iroh--0.1.1--0.1.2.sql sql/pg_iroh--0.1.0.sql sql/pg_iroh--0.1.1.sql sql/pg_iroh--0.1.0--0.1.1.sql
REGRESS = package
REGRESS_OPTS += --inputdir=$(srcdir)/test/pgxs
PG_CONFIG ?= pg_config
CARGO ?= cargo
CARGO_JOBS ?= 2
CARGO_TARGET_DIR ?= $(CURDIR)/target
TRANSPORT = $(CARGO_TARGET_DIR)/release/pg-iroh
PGXS := $(shell $(PG_CONFIG) --pgxs 2>/dev/null)
ifeq ($(strip $(PGXS)),)
$(error Could not get PGXS from PG_CONFIG='$(PG_CONFIG)'; install PostgreSQL server development files or set PG_CONFIG to the matching pg_config)
endif
ifeq ($(wildcard $(PGXS)),)
$(error PGXS makefile '$(PGXS)' from PG_CONFIG='$(PG_CONFIG)' does not exist; install PostgreSQL server development files)
endif
include $(PGXS)

src/pg_iroh.o src/pg_iroh.bc: $(srcdir)/src/parent_death.h

.PHONY: transport install-transport uninstall-transport clean-transport
# PGXS makes install depend on all; keep Cargo out of that implicit build.
# Default make and explicit make all still let Cargo detect stale Rust inputs.
ifneq ($(filter all transport,$(MAKECMDGOALS)),)
install-transport: transport
all: transport
else ifeq ($(filter install install-transport,$(MAKECMDGOALS)),)
all: transport
endif
transport:
	$(CARGO) build --locked --release --jobs $(CARGO_JOBS) --manifest-path "$(srcdir)/transport/Cargo.toml" --target-dir "$(CARGO_TARGET_DIR)"
install: install-transport
install-transport:
	@test -f '$(TRANSPORT)' || { \
		echo 'Missing prebuilt helper: $(TRANSPORT)' >&2; \
		echo 'Run make (as the build user) with the same CARGO_TARGET_DIR before make install.' >&2; \
		exit 1; \
	}
	$(MKDIR_P) '$(DESTDIR)$(bindir)'
	$(INSTALL_PROGRAM) '$(TRANSPORT)' '$(DESTDIR)$(bindir)/pg-iroh'
uninstall: uninstall-transport
uninstall-transport:
	rm -f '$(DESTDIR)$(bindir)/pg-iroh'
clean: clean-transport
clean-transport:
	$(CARGO) clean --release --package pg-iroh --manifest-path "$(srcdir)/transport/Cargo.toml" --target-dir "$(CARGO_TARGET_DIR)"
