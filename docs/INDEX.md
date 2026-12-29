# XENO documentation

## Set up and operate XENO

| Topic | Guide |
| --- | --- |
| Start a Node instance or deploy your own Cloudflare Worker | [Self-hosting](SELF_HOSTING.md) |
| Plan canonical origins, migrate an existing ledger or recover access | [Domain setup and migration](DOMAINS.md) |
| Reconnect an AI app with a fresh XENO grant | [XENO client access](PROVIDER_SETUP_GUIDE.md#reconnect-an-mcp-client-to-xeno) |
| Change the public server icon | [Server branding](SERVER_BRANDING.md) |
| Upgrade a Worker and configure Microsoft or Zotero credentials | [Release and provider setup](RELEASE_AND_PROVIDER_SETUP.md) |
| Follow the dashboard screens for account setup | [Visual provider setup](PROVIDER_SETUP_GUIDE.md) |
| Configure a delegated Graph access token | [Microsoft Graph Access Token](GRAPH_ACCESS_TOKEN.md) |
| Configure Microsoft device-code sign-in | [Microsoft Graph device grant](GRAPH_DEVICE_GRANT.md) |
| Duplicate, export, import or reauthenticate a connection | [Connection lifecycle](CONNECTION_LIFECYCLE.md) |
| Review a replacement API specification or restore a revision | [Connection contracts](CONNECTION_CONTRACTS.md) |
| Run bounded reads or reviewed OpenAPI write plans | [Bounded batches](BOUNDED_BATCHES.md) |
| Compose services with explicit reference and disclosure contracts | [Service ensembles](SERVICE_ENSEMBLES.md) |
| Diagnose a failed dashboard import | [Import diagnostics](IMPORT_DIAGNOSTICS.md) |
| Distinguish deployed MCP authorization, aliases, generations and provider failures | [Read-only connectivity diagnostics](CONNECTIVITY_DIAGNOSTICS.md) |
| Start a generic API contract or use a provider example | [Generic templates](../templates/README.md) and [API examples](../examples/api/README.md) |
| Compare implemented hosts and deployment examples | [Hosting examples](../examples/hosting/README.md) |

## Usage and verification

- [Scholarly tools, usage screenshots and verification](SCHOLARLY_SEARCH.md)
- [Batch and effect verification](BATCH_SAFETY.md)
- [Connectivity formal verification and runtime boundaries](CONNECTIVITY_FORMAL_VERIFICATION.md)

## Design, security and proof boundaries

- [Batch and effect theorem inventory](BATCH_SAFETY.md#theorem-inventory) lists dispatch, receipt, cost and trace results with their assumptions.
- [Security contract](SECURITY.md) covers the threat model, credential handling and host obligations.
- [Host contracts](HOST_CONTRACTS.md) describes the Node and Cloudflare implementations, persistence, DNS-to-connect behavior and conformance evidence.
- [Compiler specification](COMPILER.md) documents the supported OpenAPI and Swagger subset, credentials and rejection rules.
- [Theory](THEORY.md) and [mathematical foundations](MATHEMATICAL_FOUNDATIONS.md) describe the mediation model, its assumptions and the theorem inventory.
- [Refinement coverage](REFINEMENT_COVERAGE_MATRIX.md) and the [effect call-site audit](EFFECT_CALLSITE_AUDIT.md) map Lean models and emitted code to tested runtime paths and external obligations.
- [Reference examples](REFERENCE_EXAMPLES.md) and [extensions](EXTENSIONS.md) record supported profiles and typed provider extensions.
- [Provenance](PROVENANCE.md), and the [Lean source](../formal/) provide project and verification history.
