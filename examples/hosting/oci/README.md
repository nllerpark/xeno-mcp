# OCI deployment reference

Use an operator-owned OCI Compute instance with a persistent block volume mounted as a local filesystem for the [Node host](../node/README.md) or [Docker example](../docker/README.md). Prerequisites are a permitted tenancy/compartment, instance and attached persistent storage, a supported Node runtime, a private secret configuration and operator-approved HTTPS ingress. Restrict database access to the service identity and maintain one active SQLite writer process. Preserve the storage key, database, volume and owner configuration across upgrades. Validate the exact Host forwarding, TLS and filesystem guarantees described by the [host contract](../../../docs/HOST_CONTRACTS.md).

OCI infrastructure provisioning, persistence under instance failures and public ingress remain unverified. The Node runtime requires no OCI request-signing credentials to host XENO.
