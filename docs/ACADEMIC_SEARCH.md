# Academic Search

In **Admin → Connected Services**, select **Add Academic Search**. The suggested alias is `academic`. Leave the credential fields blank to start with public access. In your MCP client, authorize the connection’s `academic:read` grant. The unified endpoint exposes `academic__search_papers` and `academic__get_openalex_paper` with the default alias. The connection-specific endpoint uses `search_papers` and `get_openalex_paper`.

Open **Academic Search settings** on the connection card to add or replace an optional value. The page shows whether each value is configured. Leave an edit field blank to preserve it, or select its removal checkbox to clear it. Enter credentials on the HTTPS admin origin. Owners with an enrolled passkey verify it before saving. An actual credential change advances the connection generation. Authorize each MCP client again. A save with no changes preserves existing grants.

| Provider | Optional settings |
| --- | --- |
| OpenAlex | API key sent in the Bearer authorization header. [Authentication and rate limits](https://help.openalex.org/api/authentication/) |
| arXiv | Public Atom API. No API key. [User manual](https://info.arxiv.org/help/api/user-manual.html) · [Terms of use](https://info.arxiv.org/help/api/tou.html) |
| Crossref | Contact email sent as `mailto`. If you already have Metadata Plus, you can supply its key separately. [Access and authentication](https://www.crossref.org/documentation/retrieve-metadata/rest-api/access-and-authentication/) |
| Semantic Scholar | API key sent in the `x-api-key` header. Public access can be throttled. [API tutorial](https://webflow.semanticscholar.org/product/api/tutorial) |

Academic Search is a built-in connection. Use **Add Academic Search** to configure a new instance or another alias. Its managed configuration is unavailable through export, import, duplicate, and API specification editing. Credentials are stored in the existing connection-bound encrypted vault. Enable, disable and delete use the ordinary connection controls.

## Use the tools

`search_papers` accepts up to 240 characters of search text and a per-provider `limit` of 1–10, default 5. It searches all four providers by default. Set `providers` to a nonempty list of values from `openalex`, `arxiv`, `crossref` and `semantic_scholar` to search a subset.

```json
{"query":"scientific computing","providers":["openalex","arxiv"],"limit":5}
```

`get_openalex_paper` accepts an exact OpenAlex work ID such as `{"workId":"W2741809807"}`. It returns the same paper and provider fields as search. The integration covers the first page of each search and exact OpenAlex work details. Citation counts come from provider metadata. There is no citation/reference graph or PDF download tool.

Papers include available titles, author names, publication dates or years, abstracts, DOI and arXiv identifiers, source and canonical links, open-access PDF links, and source records. An exact normalized DOI or arXiv identity can join compatible records. Titles alone never join records. Conflicting IDs stay separate or remain visible in their original source. For each provider, `citationCounts` lists the distinct reported counts. arXiv versions remain attached to their sources. Text and links are untrusted provider data.

UI consumers should preserve provider attribution from `sources` and keep `utm_source=api` on Semantic Scholar source links. Public displays of Semantic Scholar data should include its name and logo. [Semantic Scholar API License Agreement](https://api.semanticscholar.org/license/)

Every provider report includes its status, returned record count, elapsed milliseconds, HTTP status when available, retry delay when known, and whether the provider returned partial data. `partial` at the top level means at least one provider returned a usable response and at least one response was incomplete or failed. OpenAlex can report a partial response inside HTTP 200. `no_results` means the selected providers completed successfully and returned no matches. `all_failed` is an MCP tool error with the individual provider reports. A supplied key stays in use until you edit or remove it. An upstream authentication failure is surfaced to the client.

The transport sends at most one request per selected provider, with an eight-second deadline including DNS on Node and a 512 KiB provider response limit. Requests use pinned HTTPS paths and refuse redirects. The same SQLite ledger limits each provider to one active call across all Academic Search connections on that host. arXiv calls are spaced at least three seconds apart, and other provider calls at least one second apart, including Crossref’s public search. Use one shared host ledger for the integration. Separate deployments and direct API calls have their own state.

XENO honors `Retry-After` and uses a 60-second cooldown for HTTP 429 without a usable hint. An OpenAlex 429 can include an allowlisted `rateLimitReason`. If OpenAlex reports `daily_budget` or zero daily remaining, XENO also considers `X-RateLimit-Reset` as seconds until that caller’s daily refill and uses the longer valid wait. The OpenAlex rate-limit report and shared ledger use the same cooldown deadline. Requests have no automatic retries. [OpenAlex authentication and rate limits](https://help.openalex.org/api/authentication/) · [OpenAlex error handling](https://help.openalex.org/api/errors/)

## Local smoke and deployed-session verification

The [Scholarly Search report](SCHOLARLY_SEARCH.md) records the December 23, 2026 local HTTP MCP smoke and its provider results. That integration did not deploy a Worker. The opt-in `node scripts/academic-mcp-live-smoke.mjs --live` command uses isolated local test authorization with real public provider APIs; it does not use a deployed owner's session.

For an actual client connection problem, use [deployed-session diagnostics](CONNECTIVITY_DIAGNOSTICS.md) to distinguish the serving route, complete `tools/list`, client scopes, aliases, connection generations and provider responses. A historical local HTTP 200 does not prove the deployed client's authorization. Discover the deployed schema before calling a search: older deployments can use nested query arguments while this managed implementation uses the flat contract above.

## Prior live smoke

```sh
npm run build
npm run academic:smoke
```

The opt-in Node smoke uses the adapter’s provider code, SQLite rate state and DNS-pinned HTTPS transport with an in-memory ledger. It uses no account or API key and prints only provider statuses and counts. It exits with an error when every provider fails.

The implementation’s prior keyless run used `scientific computing` on **2026-12-23 from 09:51:35.674 to 09:51:38.830 KST** (00:51:35.674–00:51:38.830 UTC). The result was partial with 15 normalized papers.

| Provider | HTTP | Outcome | Records | Elapsed |
| --- | ---: | --- | ---: | ---: |
| OpenAlex | 200 | OK | 5 | 963 ms |
| arXiv | 200 | OK | 5 | 492 ms |
| Crossref | 200 | OK | 5 | 3,148 ms |
| Semantic Scholar | 429 | Rate limited, 60-second cooldown reported | 0 | 200 ms |

## Review validation

The 2026-12-23 review regression run passed 120 tests across 11 files, including 21 Academic Search unit tests and 3 end-to-end tests. The test name filter excludes one Lean emitter comparison. The first run hit sandbox loopback restrictions. Rerunning the same command with loopback access passed, including Node HTTP and local workerd with Durable Object SQLite. The end-to-end tests use fixtures for provider responses, credential handling, WebAuthn step-up and OpenAlex details. The review left live provider calls and deployed MCP smoke for release validation.

```sh
npm test -- tests/academic-search.test.ts tests/academic-connection-e2e.test.ts \
  tests/connection-lifecycle-security.test.ts tests/connection-alias-migration.test.ts \
  tests/client-reauth.test.ts tests/provider-settings.test.ts \
  tests/integration-onboarding-and-migration.test.ts tests/phase14-multi-service-control-plane.test.ts \
  tests/review.workerd.test.ts tests/bounded-batch-runtime.test.ts tests/node-dns-pinned-sockets.test.ts \
  -t '^(?!.*matches fresh Lean 4 output byte-for-byte).*'
```

| Command | Review result |
| --- | --- |
| `npm test -- tests/academic-search.test.ts` | 21 passed |
| `npm test -- tests/academic-connection-e2e.test.ts -t 'adds keyless'` | Confirmed the sandbox rejected the loopback listener with `EPERM` before the successful rerun above |
| `npm run build` | Passed Node and Worker builds |
| `npm run typecheck` | Passed Node and Worker typechecks |
| `npm run templates:check` | Verified 13 generic API templates |
| `git diff --exit-code HEAD -- src/verified formal` | Passed byte comparison against the worktree’s base for generated contracts and Lean sources |
| `git diff --check` | Passed |
