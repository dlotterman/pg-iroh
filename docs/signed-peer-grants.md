# Signed peer grants: security and protocol contract

The grant protocol is opt-in and uses a separate ALPN. It does not provision
production issuers or claim supervised lifecycle, NAT traversal, or automatic relay
recovery. See the [validation archive](research/security.md)
for implementation evidence.

## Trust and authority

A helper administrator configures a bounded issuer-key set and a bounded scope map
in administrator-owned regular files, with the same ownership/symlink rules as
static policy. Issuer signing keys are separate from Iroh endpoint identity keys.
Private issuer keys never enter helper configuration, images, SQL statistics or
logs.

A separately authenticated distribution channel establishes issuer trust; receiving
a public key beside a token does not establish trust.

A scope is an opaque 16-byte identifier. The local administrator maps it to one
dedicated backend source address and matching PostgreSQL HBA policy. A grant cannot
choose an arbitrary source address, database, PostgreSQL role or SQL privilege.

A signed role string cannot enforce a role through opaque end-to-end TLS. PostgreSQL
still requires valid credentials and normal authorization. The HBA rules must reject
other roles from that source, including otherwise valid credentials; permitted roles
must not have unintended SET ROLE paths.

Threats covered: an unauthorized authenticated peer; stolen grant without the
bound peer key; altered/replayed/cross-server grants; unknown or revoked issuer;
expired or future grant; scope escalation; partial/oversized control input;
resource exhaustion by stalled grant senders; policy changes racing backend
dials; active sessions retaining revoked/expired authority.

Out of scope: compromised helper/administrator/issuer private key, a compromised
PostgreSQL server or CA, hostile host kernel, protection of application SQL from
an already authorized compromised agent, and restoring transaction outcomes
after transport loss. Issuer compromise requires administrator key removal and
session invalidation, not a token-format claim of recovery.

## Wire contract

Use a distinct opt-in ALPN `pg-iroh-grant/1`. Existing `pg-iroh/1` static clients
retain their byte-transparent TLS protocol and policy semantics. Never guess a
grant prefix inside a PostgreSQL TLS stream or silently downgrade a failed grant
connection to static authorization.

Each bidirectional grant stream begins with exactly 216 bytes before its
PostgreSQL TLS bytes. It contains this fixed binary representation:

| Offset | Bytes | Field |
| --- | --- | --- |
| 0 | 8 | ASCII `PGIG0001` |
| 8 | 32 | Trusted issuer Ed25519 public key |
| 40 | 32 | Audience: exact server Iroh endpoint ID bytes |
| 72 | 32 | Exact authenticated client Iroh endpoint ID bytes |
| 104 | 16 | Administrator-defined scope ID |
| 120 | 8 | Unsigned big-endian Unix `not_before` seconds |
| 128 | 8 | Unsigned big-endian Unix `not_after` seconds |
| 136 | 16 | Issuer-generated grant ID for explicit revocation |
| 152 | 64 | Ed25519 signature |

The signature covers the exact domain separator `pg-iroh grant` followed by one NUL
byte, then bytes 0 through 151. No JSON canonicalization, variable strings,
algorithm negotiation, ignored suffixes or token-provided signing authority. Use the
reviewed library's strict Ed25519 verification, not handwritten crypto.

Read only this fixed preamble; bytes after offset 215 belong to the TLS stream and
must remain buffered/forwarded in their original order.

A grant is deliberately reusable by its bound authenticated peer until expiry
or revocation, including across pooled streams. Possession does not authorize
another peer or server. It is not a one-time transaction token and does not
provide SQL replay protection; the transport must never replay session bytes.

## Admission, expiry and revocation

Grant ALPN cannot use a static-only handshake hook that rejects every unknown peer
before presentation. Separate transport authentication from authorization: any
endpoint can complete the grant handshake, and endpoint identities cost nothing to
create. A grant connection therefore proves authority on its first stream, within
the same total setup deadline as the handshake and while still holding its
pending-handshake permit.

Only then does it take an authenticated connection permit. A missing, partial, late
or invalid first grant closes the connection, so identities without a valid grant
cannot occupy the authenticated capacity that allowlisted and granted peers share.

Later streams on a proven connection hold global/per-peer stream permits while their
grant is verified under their own setup deadline, before allocating or binding a
backend socket. A rejected later grant resets only its own stream while another
authorized stream is live; otherwise it closes the connection, so lapsed authority
cannot cycle stalled streams to keep a slot. No unbounded control stream, queue,
tasks or identity map.

Invalid, partial or timed-out grants must produce zero backend dials and no
successful setup observation. For grant connections, connection permits count
verified grant admission; grant failure must not be mislabeled as a static-policy
rejection.

Require exact issuer, audience and authenticated peer match; known local scope;
`not_before <= now < not_after`; and `0 < not_after-not_before <= 3600` seconds. The
first implementation permits no clock-skew grace. Clock read failure or out-of-range
conversion fails closed.

At acceptance record both wall time and an expiry bound on the monotonic clock. A
backward wall-clock jump cannot extend an accepted session's original remaining
lifetime. Before backend dial, recheck wall time, issuer/scope presence and deny
lists at the same publication linearization point used by session
registration/connect polling.

Use separate explicit revocation entries for peer IDs, issuer keys and grant IDs.
Deny takes precedence over both a static allow entry and a valid grant; removing an
optional static allow entry alone is not equivalent to adding a peer-wide deny. Do
not silently change legacy static removal semantics.

Grant ALPN has no fallback to static authorization after a bad grant.

On reload, validate the whole new configuration before publishing it; retain the
previous valid configuration on parse failure. Removing an issuer/scope, changing a
scope's source, or adding a matching deny cancels every affected active grant
session and prevents new backend dials. Unchanged sessions survive.

Enforce active expiry by monotonic deadline and periodic wall-time recheck (maximum
one-second wall-clock observation lag), then cancel the stream/backend without
disturbing unrelated authorized streams. Tests must prove that the registration and
connect race cannot poll a revoked dial.

Log bounded rejection categories, never grant bytes, signatures, private keys or
SQL credentials. Keep arbitrary error strings out of metric labels.

## Validation reference

Deterministic protocol, lifecycle, and PostgreSQL TLS/SCRAM results are in the
[research archive](research/security.md). Production
issuance and signing service operations remain deployment responsibilities.

## Runtime configuration

The implementation uses one atomic protected 64 KiB policy file, rather than
independently reloaded issuer/scope files. Legacy endpoint lines retain their
syntax. Additional records are `issuer HEX32`, `scope HEX16 IPV4`, `deny-peer
ENDPOINT_ID`, `deny-issuer HEX32`, and `deny-grant HEX16`.

Hex lengths denote bytes (64 or 32 hexadecimal characters). Duplicate records,
source collisions with static entries, and fallback source reuse are errors. Issuer
keys are separate Ed25519 keys.

No production issuance command is added.

The helper forwarder accepts `--grant-file ABSOLUTE_PATH` to opt into grant ALPN.
The protected binary file must be exactly 216 bytes and is read at startup. Every
pooled stream sends it before TLS; replacement requires forwarder restart.

It never falls back to the legacy ALPN. Grant expiry and reload affect streams
individually. Unfinished bridges explicitly RESET/STOP their own QUIC stream.

No custom client library or SDK is required. A native upstream Iroh application
selects `pg-iroh-grant/1`, opens an upstream bidirectional stream, and writes the
216-byte preamble using the upstream send API before handing that stream to its
ordinary PostgreSQL TLS/driver integration. This application preamble is unavoidable
for grant mode and is not part of PostgreSQL itself.

Static native clients continue to use `pg-iroh/1` without a preamble. The helper CLI
is an optional local TCP adapter for ordinary PostgreSQL tools, not a mandatory SDK.
