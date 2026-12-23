# Independent hosting examples

The same portable operation/compiler and owner control plane run on two implemented hosts. Each installation owns its own origin, credentials, storage and release authority. Provider API examples are independent of hosting choice.

| Host | Example | Verification |
| --- | --- | --- |
| Cloudflare Workers | [SQLite Durable Object](cloudflare/README.md) | Local workerd conformance and existing staging health |
| Node | [File-backed SQLite](node/README.md) | Local real Node host and SQLite conformance |
| Docker | [Node container](docker/README.md) | Example packaging; container runtime acceptance pending |
| AWS | [EC2 with persistent EBS](aws/README.md) | Deployment reference; cloud provisioning and ingress unverified |
| OCI | [Compute with persistent block volume](oci/README.md) | Deployment reference; cloud provisioning and ingress unverified |
| GCP | [Compute Engine with persistent disk](gcp/README.md) | Deployment reference; cloud provisioning and ingress unverified |
| Akamai, Huawei Cloud, Tencent Cloud | [Candidate platform host contracts](../../docs/HOST_CONTRACTS.md) | Candidate platforms only; provider-specific deployment and host conformance unverified |

See [portable host contracts](../../docs/HOST_CONTRACTS.md), [self-hosting](../../docs/SELF_HOSTING.md) and [lifecycle and signed upgrades](../../docs/PHASE22_LIFECYCLE_AND_UPDATES.md). Choose an operator-owned canonical HTTPS origin for public use. Preserve the storage key, existing owner enrollment, DB/namespace and secrets during upgrades. A single Node SQLite deployment requires durable local filesystem access with the documented serialization and rollback-witness assumptions. Additional serverless and multi-replica platforms require new host conformance evidence.
