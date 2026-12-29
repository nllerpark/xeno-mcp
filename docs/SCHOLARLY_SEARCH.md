# Scholarly search and provider usage

Use **Add Academic Search** in Connected Services to enable the managed Academic Search connection. It federates OpenAlex, arXiv, Crossref and Semantic Scholar. Configuration is per connection and keys are optional where providers permit anonymous access. After setup, authorize the client for the connection’s current read scope. Creating or refreshing an OAuth client alone cannot add that scope. [Academic Search setup, limits and live results](ACADEMIC_SEARCH.md)

Use **Add Zenodo public records** to register a separate read-only connection. Authorize the intended MCP client for the resulting `zenodo:read` connection grant. The unified endpoint prefixes tool names with the connection alias. The isolated endpoint uses the names below.

| Tool | Example arguments |
| --- | --- |
| `search_papers` | `{"query":"scientific computing","providers":["crossref","arxiv"],"limit":3}` |
| `get_openalex_paper` | `{"workId":"W2741809807"}` |
| `zenodo_search` | `{"query":"finite element method","page":1,"limit":3}` |
| `zenodo_get_record` | `{"id":"7063245"}` |

Zenodo accepts up to ten records per page and pages 1–10. It uses fixed HTTPS GET routes for public record metadata, returns up to 25 file descriptors per record, and shares a durable cooldown and minimum 2.1-second dispatch interval across callers. It sends no credentials. Links and metadata are untrusted. Record-file links are returned as metadata. XENO does not request files or deposits through this connection. [Zenodo Records API](https://developers.zenodo.org/#records)

The Zotero personal-library profile is read-only. The existing version-conditional Zotero update path requires a write grant and the current item version. Creates use a write token. Refreshing an OAuth client does not broaden its grant, and Zotero independently enforces access to the target library. The test suite uses synthetic provider credentials and fixtures for both writes and conflict handling. [Zotero write API](https://www.zotero.org/support/dev/web_api/v3/write_requests)

## Usage captures

The dashboard and Zotero search show synthetic examples prepared for this public snapshot. Academic Search and Zenodo show published metadata from provider reads. The Microsoft workflow examples use synthetic tasks, notebooks, sections and pages.

| Capture | Evidence |
| --- | --- |
| [Desktop dashboard](../assets/screenshots/xeno-usage/01-admin-dashboard.png) | Current dashboard with sample connections |
| [Mobile dashboard](../assets/screenshots/xeno-usage/02-admin-dashboard-mobile.png) | Current dashboard with sample connections |
| [Zotero library search](../assets/screenshots/xeno-usage/03-zotero-library-search.png) | Synthetic bibliography fixture |
| [Academic Search](../assets/screenshots/xeno-usage/04-academic-search.png) | Published arXiv and Crossref metadata |
| [Zenodo search](../assets/screenshots/xeno-usage/05-zenodo-record-search.png) | Published Zenodo metadata |
| [Microsoft To Do workflow](../assets/screenshots/xeno-usage/06-microsoft-todo-workflow.png) | Illustrative task-list and task reads |
| [OneNote workflow](../assets/screenshots/xeno-usage/07-onenote-workflow.png) | Illustrative notebook, section and page reads |

## Formal and runtime boundaries

`formal/ScholarlyPolicy.lean` proves origin, path, method, redirect, page, item and response-byte constraints in its request model. It proves fusion invariance under provider-reply permutation given at most one reply per provider, descending rank order, stable ties, consistent DOI evidence, and the explicit grant and exact version conditions for a modeled Zotero update. The abstract model includes PubMed and additional lookup paths beyond this runtime’s registered Academic Search tool contract.

These results do not establish TypeScript refinement. The runtime retains M3’s identifier-based metadata merger and the existing compiled Zotero `data` schema. Exact stock OAuth reads may also return a bounded, separately versioned citation sidecar; the managed personal-key read path retains its provider metadata. Bodyless updates expose a response-header observation without claiming a newly verified item version. [Connectivity contracts and proof boundaries](CONNECTIVITY_FORMAL_VERIFICATION.md) Runtime obligations include fixed request construction, streaming bounds, DNS, TLS, cancellation, SQLite transactions, schema checks, actual provider semantics and upstream enforcement of version conditions. Microsoft fixture tests exercise token refresh and the post-DNS authority check. Live Microsoft acceptance requires an authorized account session and a valid renewable grant.

## Diagnose a deployed client

Use [the read-only session diagnostic](CONNECTIVITY_DIAGNOSTICS.md) to check the actual endpoint with an explicitly selected resource and existing grant. The tool inventory, alias, scope generation, serving Worker and provider status are separate observations. The diagnostic makes no refresh, reauthorization, provider write or deployment change. Its offline tests cover both current flat and legacy nested input schemas and preserve unknown HTTP or cooldown origins as unknown.

The historical results below establish local behavior on their stated date. They do not establish the cause of a later ChatGPT connection failure or a deployed source revision.

## Integration verification on December 23, 2026

Build and verification instructions are in the [README](../README.md).

- `npm test` passed 450 tests across 61 files, including Node SQLite and workerd Durable Object SQLite. The tests cover Zotero read and write paths with synthetic credentials, Zenodo scoped search and lookup behavior, Microsoft browser-code and device refresh, and denial when authority changes during resolution.
- `npm run verify:lean` checked 43 files. The generated artifact comparison, build, generic template and branding checks, and the Cloudflare Worker dry-run passed. In `formal/UpstreamAuth.lean`, the modeled post-DNS gate requires the expected active and unlocked snapshot. A rotated credential blocks it. The host mapping and the final transport callback are tested, handwritten boundaries.
- `node scripts/academic-mcp-live-smoke.mjs --live` returned nine public papers through local Node MCP. OpenAlex, arXiv and Crossref each returned HTTP 200 and three results. Semantic Scholar returned HTTP 429. Provider keys were unset.
- `node scripts/academic-mcp-live-smoke.mjs --live-zenodo` returned three public records and independently fetched the exact first record through MCP. Both calls used the public Zenodo API.
- Live Microsoft refresh and live To Do and OneNote captures require a current owner-authorized renewable connection. This integration used no live writes and did not deploy a Worker.
