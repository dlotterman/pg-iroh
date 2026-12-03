MODULES = pg_iroh_probe
PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

pg_iroh_probe.o pg_iroh_probe.bc: $(srcdir)/../../../src/pg_iroh.c $(srcdir)/../../../src/parent_death.h
