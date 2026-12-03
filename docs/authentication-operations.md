# Authentication and endpoint operations

An admitted Iroh peer still needs a PostgreSQL login and database permissions.

Provision endpoint identities and peer policy during [server installation](install.md).
Keep private keys out of images and source control, with restricted file and
directory permissions. Anyone with a copy of a key can use its endpoint identity.

Use verified PostgreSQL TLS, SCRAM authentication, and least-privilege roles.
Never use a broad loopback `trust` rule for tunneled traffic.

Choose the guide for your task:

- [Peer source policy](peer-source-policy.md): admission, HBA rules, and policy reload.
- [Signed peer grants](signed-peer-grants.md): delegated admission.
- [Service discovery](service-discovery.md): signed endpoint selection.
- [Recovery](operator-recovery.md): failed connections and identity changes.

The PostgreSQL OS account and database superuser remain trusted.
The helper is not a privilege sandbox.
