# Operator-signed discovery

`pg-iroh forward-service KEY TCP BOOTSTRAP STATE [OPTIONS]` uses upstream Iroh
APIs. Existing `forward` raw pins and public relay defaults remain available.
`--relay-urls direct` is offline mode; signed relay hints must belong to the map.

No relay provider is a discovery authority.

Administrator-owned bootstrap (absolute regular file, no group/world write) is
strict LF-terminated ASCII with these lines, in this order:

```
pg-iroh-bootstrap-v1
db.example
OPERATOR_PUBLIC_KEY
MINIMUM_GENERATION
postgres.example
https://manifest.example/service
```

One optional second HTTPS mirror line is permitted. No redirects, credentials or
fragments. Provision service name, key, generation floor and **independent**
PostgreSQL hostname over a trusted administrator channel.

Names are lowercase DNS labels. Keys are canonical Iroh hexadecimal public keys;
integers are canonical unsigned decimal (no leading zeroes). One service per helper
bounds memory below the proposed 64-service ceiling.

Configure libpq with `host=postgres.example hostaddr=127.0.0.1 port=LOCAL
sslmode=verify-full sslrootcert=...` plus appropriate SCRAM/channel binding. The
opaque helper cannot enforce libpq's TLS settings; the manifest cannot change them.
Client grant issuers are unrelated.

Initialize STATE once with `pg-iroh discovery-init BOOTSTRAP STATE`, in a dedicated
owned mode-0700 directory. Initialization refuses an existing file; service mode
refuses missing/corrupt state. Back up and recover the state with the trusted
bootstrap.

Do not delete it to recover availability. `discovery-init` is explicit administrator
bootstrap, not automatic recovery. A generation floor does not prevent replay of a
still-valid unseen higher generation.

A disk snapshot can roll back both clock and state: recovery needs an independently
trusted floor. Signer replacement requires administrator reprovisioning, never
endpoint consent.

Manifest payload is exact fixed-order text (not JSON or RFC8785):

```
pg-iroh-service-v1
db.example
OPERATOR_PUBLIC_KEY
GENERATION
ISSUED_AT
NOT_BEFORE
EXPIRES_AT
ENDPOINT_COUNT
PRIMARY_ENDPOINT_ID
PRIMARY_NOT_BEFORE
PRIMARY_EXPIRES_AT
PRIMARY_HINT
[OVERLAP_ENDPOINT_ID]
[OVERLAP_NOT_BEFORE]
[OVERLAP_EXPIRES_AT]
[OVERLAP_HINT]
```

Brackets denote an optional second four-line entry, not literal syntax. Each hint is
an HTTPS relay URL or IPv4 loopback socket address for direct local operation. The
first entry is primary; second is overlap only, never automatic fallback.

All lines end in LF; spaces, CR, empty/unknown/duplicate fields and alternate orders
are rejected. Payload bounds: 16KiB including the signature line, one or two
distinct endpoints, endpoint intervals within manifest interval, manifest lifetime
at most 300 seconds, issuance no more than 30 seconds ahead. All times are Unix
seconds; not-before has no grace, expiry has no positive grace.

On an offline signing host, use `keygen` to create a protected signing seed and
`pg-iroh manifest-sign SIGNING_KEY PAYLOAD > manifest`. Key files contain exactly 32
bytes and must be private. The signer uses the locked Iroh Ed25519 API and signs
`b"pg-iroh-service-manifest-v1\0" || payload_bytes`.

It appends `signature=` plus 128 lowercase hexadecimal signature characters and LF.
No endpoint/helper authority is implied by hosting or signing key possession on the
fixture. Keep the production signing seed out of clients, helpers, databases and
relay providers.

Production custody/HA publication are external responsibilities.

Refresh is on demand and single-flight, with a five-second total budget and 16 KiB
response cap. Under load, refresh runs at most every 30 seconds; idle clients make
no background requests.

Successful mirror responses are authenticated. Conflicting payloads
at one generation or generations below persisted high-water fail closed.

A network failure can use verified memory cache until earliest primary/manifest
expiry; network failures retry after at most five seconds; no content cache is
restored on restart. Invalid signed content, signature/schema failure or persistence
failure blocks resolution until explicit recovery/restart. No stale/raw-ID fallback.

The process uses both monotonic elapsed lifetime and wall expiry. A process-wide
startup wall/monotonic anchor advances effective time even when wall time
stalls/slows; refreshing identical or newer content cannot renew absolute signed
expiry. It checks backward wall-clock movement and persists accepted effective time.

A trustworthy system clock remains a deployment prerequisite.

Before eligibility, state is written to a mode-0600 create-new temp, fsynced,
renamed over STATE, then its directory is fsynced. A failure poisons this process.
An exclusive nonblocking lifetime flock on the adjacent filename plus `.lock` file
prevents competing writers.

State stores service, signer, generation, exact verified payload identity (rather
than a digest) and wall time; no private key. It is checked against the process copy
before resolution. Crash before rename leaves old state; crash after rename recovers
new high-water state.

Leftover temp files are never used as trusted content; an administrator can
inspect/remove an orphan in the protected directory after verifying no process owns
the lock. Never reset STATE. Directory and state permissions are validated; only the
fixture owns its disposable directory.

A pool of at most two authorized endpoint connections preserves multiplexing. Each
new SQL TCP connection resolves before opening a new stream and rechecks after
dialing and after waiting for stream credit, comparing the entire normalized
endpoint address (identity and hints). Higher generations replace the authorized
set.

Renewing a signed manifest with the same address reuses its pooled connection.
Changing a signed hint for the same identity closes its previous pooled connection,
including sibling sessions: replacement fails cleanly, without migration or replay.
No retired connection pools accumulate.

A removed/expired endpoint cannot get a new stream. Retained sessions may continue
while overlap is valid. SQL bytes and ambiguous transactions are never replayed.

Once a connection fails, the application reconnects and owns transaction outcome
recovery.

Rotation: independently provision B, validate SQL, publish A+B with B first, and
ensure the last A-only expiry is no later than the A retirement deadline. At that
deadline stop and reap A, close its connections, disable all restart/restore paths
and fence every other owner of A/backend access. Publish B-only.

A manifest does not revoke a key; raw pins bypass discovery. A stolen key on an
uncontrolled host cannot be revoked for arbitrary raw-pin clients. Production HA
promotion, signer custody, secret quarantine/backups and distributed fencing are
outside the local fixture.

Do not call publication alone retirement or failover consensus.

Rotation coverage and its limits are recorded in the
[discovery research archive](research/discovery.md).

Service mode currently supports static peer authorization only. It rejects
`--grant-file` explicitly before reading bootstrap/key files or opening an endpoint.
Endpoint-bound signed grants remain supported by raw-pin `forward`; discovery does
not reissue or rewrite grants when the endpoint changes.

Unsigned home observations are diagnostic only. To change a signed route, validate
the new home independently, sign a new generation, and publish it over configured
HTTPS. Raw pins still require trusted hints; relay-map changes do not rewrite them.

[Physical-replication HA acceptance](research/discovery.md) separately exercises
the packaged primary-only helper, WAL-synchronized authentication, external local
fencing and resynchronized failback. It uses static authorization for discovery
and separate raw-pin grant-audience checks; it is not a production HA controller.
