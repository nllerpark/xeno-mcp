# GCP deployment reference

Use an operator-owned Compute Engine VM with a persistent disk mounted as a local filesystem for the [Node host](../node/README.md) or [Docker example](../docker/README.md). Prerequisites are authorized project infrastructure access, durable storage, supported Node runtime, HTTPS ingress and a private host secret configuration. Run one active SQLite writer process, preserve the disk and storage key, and configure the exact HTTPS origin with validated Host forwarding. Keep the database and WAL files together on the durable disk and follow the [host contract](../../../docs/HOST_CONTRACTS.md) for persistence and rollback.

GCP infrastructure provisioning, storage failure semantics and public ingress are unverified. Cloud Run with ephemeral per-instance storage or independent replicas would require a separately verified state-store and host contract. The Node host needs no GCP service-account key to run XENO.
