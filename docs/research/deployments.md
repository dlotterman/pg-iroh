# Cloud deployment experiment

[Research archive](README.md)

> Historical notes, condensed. Results describe one recorded run, not a supported deployment guide.

We ran the installed pg-iroh package with PostgreSQL 18.7 as a small disposable workload on a cloud compute service, reachable only through Iroh relays. It worked in both relay modes, and it showed that endpoint identity and database data have separate lifetimes.

## What we did

Ran the installed package with the official PostgreSQL image entrypoint. The workload exposed no public PostgreSQL listener and no HTTP service; a local psql client reached it only through Iroh. We ran it twice: once with an explicit provider relay and once with the default public relay path. PostgreSQL used TLS (hostname verification, channel binding required) and SCRAM.

## What happened

- Both relay modes passed the small application check: create and query related tables (3 orders, 6 items, 1950 cents total) over TLS 1.3. The default-relay run selected a relay path.
- Negative checks failed as they should: wrong password, wrong certificate hostname, and an unencrypted connection (rejected by `pg_hba.conf`).
- Replacing the workload kept the provisioned endpoint Secret, so the endpoint identity stayed the same, but the ephemeral database was empty.

## What it means / limits

- Ship the extension and helper together in one digest-pinned image.
- Generate private keys outside images; use separate database, endpoint, TLS and registry credentials.
- Copy projected Secret files into regular PostgreSQL-owned files with tight permissions before launch. The helper rejects symlinked key inputs.
- Fence the old instance before reusing its endpoint identity.
- Test application traffic through the tunnel; a query from an admin shell inside the workload does not show the tunnel works.
- Keeping a key is not a backup or a persistence plan.

One small disposable test: not a durable-deployment guide, HA acceptance, throughput benchmark or managed-PostgreSQL integration. For the maintained contract see [server installation](../install.md).
