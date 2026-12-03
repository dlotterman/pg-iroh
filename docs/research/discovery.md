# Discovery and replication

These notes cover how a client finds a database server by service name, how the server's Iroh key can be rotated without editing client config, and how failover between two physical replicas behaves. The design is operator-signed manifests; the experiments ran on one host with disposable containers, so they do not show production high availability, signer custody or multi-host fencing.

## Design: signed service manifests

**What we looked at.** Iroh's address lookup (DNS and pkarr) takes an endpoint ID you already know and returns addresses. It does not say that a human service name may point at a given ID. Signed pkarr records prove who owns a record, not that a service name was delegated to another key. HTTPS lookup alone trusts the web PKI, plain TXT and trust-on-first-use are not unattended bootstrap, and DNSSEC needs a validating resolver.

**What we chose.** The client is configured, through the same administrator channel that distributes pins today, with a service name, one or more manifest URLs, the operator's signing public key, a minimum generation and the PostgreSQL TLS hostname. The manifest is an Ed25519-signed JSON object in canonical form. It names at most two endpoint IDs with validity windows and one primary, and carries a rising generation number and a short expiry (proposed at most 5 minutes). The client refreshes about every 30 s, rejects lower generations and changed bytes at the same generation, and fails closed on expiry, unwritable state or clock rollback. A new generation replaces the whole set; IDs are never merged with cached ones. Verified state is persisted before a new generation is used.

**Limits and trust.**
- Hosting a manifest authorizes nothing. The signer comes from bootstrap config, never from the manifest. A compromised signer can authorize an attacker for that service.
- A first-time client cannot detect an older still-valid manifest it never saw, so a generation floor must be provisioned. A restored disk snapshot defeats the local high-water mark. There is no instant global revocation.
- A manifest cannot disable a stolen endpoint key on a host you do not control, and raw-pin clients are unaffected. Retiring a key means stopping or fencing every server that could still use it.
- The PostgreSQL hostname stays in bootstrap config, so discovery cannot weaken TLS verification. Discovery issues no SQL roles, client keys or grants.
- Size, timeout and refresh numbers are proposals, not measured guarantees. This design was written before it was built and is not itself a test. The experiments below test the built version.

## Rotation with two helpers

**What we did.** Ran two helpers (A and B) with different keys against the same backend. A client started on A. We published a manifest that preferred B, left A's established session open, stopped and reaped A, published a B-only manifest, and tried the old A pin. Done over direct loopback and over the standard public relay. The test sets `client_connection_check_interval=100ms` so an idle-looking query notices that its client is gone.

**What happened.** New SQL went to A, then to B, with no client config change and each time over the expected path. The established A session survived the overlap; after A stopped it ended with a connection error (no replay), and its backend was gone within the 5 s window, counted from client exit. B-only SQL worked. A fresh connection with the old A pin was refused, including via A's old relay address. With the manifest host stopped, cached SQL worked until the earliest signed expiry, then new SQL was refused. A wrong PostgreSQL hostname, a wrong HTTPS hostname and a correct leaf under an unknown root CA were refused. Channel binding was required throughout.

**What it means / limits.**
- Without the 100 ms setting the client's exit was seen but the backend did not vanish at once. That is a fixture setting, not a claim about cancellation policy.
- The first "unknown CA" test used a CA certificate as a leaf, which proved less (`CaUsedAsEndEntity`). The relay run redid it with a proper leaf under an untrusted root (`UnknownIssuer`). Deleting A's key and showing the restart is refused was also only in the relay run. The direct run showed old-pin refusal, not restart refusal.
- "Retired" means we stopped the one process we owned. It says nothing about copies of the key elsewhere. No role promotion, replication or split-brain prevention was tested.
- Two setup failures came first (a missing image directory, and a missing TLS provider in the HTTP client). Both were fixed before the passing runs.

## Combined acceptance with signed grants

**What we did.** Merged discovery with the signed-grant and flow-control code and re-ran it: discovery over direct and default relay, the full direct protocol suite (16,384 rows, 16,880,794 bytes each way) and scoped-grant SQL with crossed-role negatives. Also 43 default and 44 feature Rust tests, a warnings-as-errors lint and a locked offline build.

**What happened.** All four runs and all checks passed. Each SQL backend was joined to the helper's backend record and the path it used. The same A backend was seen before and after overlap, and new SQL was attributed to B. Name-based discovery rejects a grant file on purpose, and rejects it before any key or bootstrap work. Raw-pin grants still work.

**What it means / limits.**
- The 5 s backend-disappearance window starts at client exit, not at the retirement signal. It is not an end-to-end production guarantee.
- A first combined relay attempt passed rotation but failed while a fresh old-pin client registered with the relay map. The final fixture stops each client before starting another that uses the same key. We did not prove that was the cause, and no relay deadline changed.
- No replication, failback, new full supervised lifecycle, other PostgreSQL versions or ARM were covered. Formatter tooling also failed at first and was fixed with pinned tool versions.

## Physical replication failover and failback

**What we did.** Two PostgreSQL 18 nodes, A and B, each with its own endpoint key outside the data directory, and per-node config (settings, HBA, TLS, keys, peer policy, signer state) provisioned separately, since a base backup copies only database data. B was cloned from A with streaming replication. After B started, we changed a password, revoked a privilege and dropped a login on A, and waited for B to replay past that point. We held an open transaction and a COMMIT stuck in a deferred trigger, stopped A with a clean fast stop until its processes were gone, promoted B, published a new manifest, and repeated the checks. Last we rebuilt A from B, waited for B's marker to reach A, fenced B and promoted A.

**What happened.**
- Before promotion, B had no helper. After promotion the packaged supervisor started it.
- On A, on promoted B and on the rebuilt A, the new password and the allowed read worked. The old password, the dropped login, the revoked read and a wrong hostname failed. TLS was `verify-full` with channel binding required.
- Both interrupted clients exited with a connection error and nothing was replayed. B showed neither marker.
- A raw pin to the stopped A failed. A grant for A's audience was refused at B with no new backend dial, and a separately issued B grant worked.

**What it means / limits.**
- This is a single-host clean stop, not a network partition or STONITH, and not production HA.
- Asynchronous replication can lose password changes, revocations and data that had not replayed. The test waits for replay, so it does not prove zero-loss failover. Logical replication does not carry roles or config.
- Starting the helper on promotion is scheduling, not election or fencing. A client-side `read-write` setting is not fencing.
- The lost-COMMIT case held the transaction before commit. A durable commit whose acknowledgement is lost was not tested.
- Only direct loopback was used, and discovery was static-peer only. The grant checks use separately provisioned peer identities. An earlier same-key grant case ran but lacked server path samples, and no cause was found, so it counts as unvalidated. Seven earlier attempts failed and are not evidence.
