# Diagnose a deployed MCP session

Use the running instance and the intended client's authorization as separate evidence from a local checkout. A successful public provider request on a development Mac does not establish that ChatGPT can discover or call that deployment's tools.

`scripts/xeno_readonly_diag.py` is a Python 3.9+ standard-library diagnostic for macOS, including M3 Ultra and M4 Max, and other systems with Python and trusted CA certificates. It does not install packages, change a repository, update a deployment, refresh a token, authorize a client, or invoke provider writes. Its output is JSON Lines containing bounded classifications, counts, aliases and permission flags. It does not print credentials, raw responses, account names, bibliography, session IDs or cursors.

## Run discovery first

Choose the exact trusted HTTPS resource explicitly. The script accepts a canonical DNS hostname and `/mcp` or `/mcp/c/conn_<16 hexadecimal digits>`. It refuses credentials in URLs, ports, query strings, fragments and redirects. It does not learn a credential destination from an authorization server or provider response.

```sh
python3 scripts/xeno_readonly_diag.py \
  --resource https://xeno.example/mcp --repo . --no-mcp
```

This reads public resource metadata. It requires no MCP token and cannot test a client's grant. A 401 or 403 at this public endpoint is reported as a public-endpoint denial; it is not evidence that the client's token expired.

For authenticated discovery, omit `--no-mcp` and enter an existing XENO access token at the hidden prompt:

```sh
python3 scripts/xeno_readonly_diag.py \
  --resource https://xeno.example/mcp --repo . --alias academic
```

The token is sent to the explicitly selected resource. The script initializes the MCP session, checks the negotiated protocol, handles JSON or SSE responses, matches JSON-RPC IDs, and follows bounded `tools/list` pagination. It refuses to interpret an incomplete inventory as complete. It does not extract or refresh ChatGPT's credentials. A separately supplied token is not evidence of ChatGPT's exact session; run the corresponding discovered reads in ChatGPT to establish that client's behavior.

The environment variable `XENO_DIAG_ACCESS_TOKEN` is supported when a secure launcher already supplies it. Do not put credentials in command arguments, shell history, screenshots, a public issue, or this repository. The hidden prompt refuses to fall back to visible input.

`--repo` reports the local Git `HEAD` and whether tracked files differ from it, using Git's no-optional-locks mode. It omits filenames and does not inspect untracked files. Neither a clean tracked tree nor a local SHA establishes the deployed source revision.

## Probe only declared reads

After complete discovery, add the optional probes:

```sh
python3 scripts/xeno_readonly_diag.py \
  --resource https://xeno.example/mcp --repo . --alias academic \
  --probe --probe-connections \
  --zotero-alias sample_library \
  --clickup-alias sample_tasks
```

Repeat `--clickup-alias` for another authorized connection, up to four. Default aliases are `academic`, `zotero` and `clickup`; use the aliases from your own tool inventory. Named Zotero and ClickUp probes require the unified endpoint. Academic discovery and its probe also support a connection-specific endpoint.

The script calls only recognized scholarly search, Zotero item search and ClickUp authorized-workspace reads. Each must advertise `readOnlyHint: true` without a contradictory destructive hint. Missing read annotations or an unfamiliar input schema cause a skipped probe. Older XENO deployments may omit these annotations, so discovery can succeed while a probe is skipped until the server is upgraded. These annotations are a declaration by the trusted server, not an independent proof of the implementation's effects.

Academic probes select providers from the discovered schema and make one small query per provider without automatic retries. The script understands the current flat query contract and a legacy nested-query contract. The current managed Academic Search runtime registers OpenAlex, arXiv, Crossref and Semantic Scholar. A legacy deployment may expose a different schema or a provider such as PubMed; the script follows the discovered enum instead of inferring the deployed build from the local source tree. Zotero probes likewise distinguish current personal-library flat arguments from compiled nested query arguments.

## Interpret each layer separately

| Evidence | What it establishes | What it does not establish |
| --- | --- | --- |
| Public resource metadata | The endpoint's advertised resource and scope strings | The bearer token's actual grant, the serving Worker, or deployed source revision |
| Successful MCP initialization | The selected token/resource session can initialize | That a particular connection is authorized or every provider is healthy |
| Complete `tools/list` | Names and schemas visible to this session | An alias's internal connection ID or upstream credential permissions |
| Alias match | A named operation is present under the expected alias | That a similarly named connection belongs to the intended provider account |
| Scope-generation comparison | Whether supplied grant strings are still advertised for the same connection, service and permission | Token introspection or proof that ChatGPT holds those strings |
| MCP HTTP status | The MCP request's transport/authorization outcome | A provider's HTTP status inside a successful MCP envelope |
| Provider report | The adapter's stated status, count and retry delay, when exposed | HTTP 200 inferred from returned records, or a historical provider's status today |
| Optional Cloudflare route read | A conservatively matched route or exact custom-domain binding | The source commit or binary that is currently serving requests |
| Optional Zotero key read | Permission booleans reported for that separately supplied key | XENO read/write grants or successful execution of a write |

`XENO_DIAG_SCOPES` may contain the already-issued scope string from your own authorization record. It is never printed. When provided, the script compares connection ID, service and permission before comparing generations. An old generation is a reauthorization candidate only when that old scope is absent and a newer matching generation is advertised. A newer unrelated connection or permission does not trigger that conclusion. Without issued scopes, the comparison remains unknown.

A failed client authorization and a failed provider credential require different repairs. Authorize the client again when the intended connection's current grant is missing or stale. Use provider reconnection/key rotation when the upstream credential is invalid. The script makes neither change. OAuth refresh alone cannot broaden a client grant.

`provider_http` remains `null` if the adapter did not expose a numeric status. Current structured provider reports can distinguish an adapter cooldown from an upstream 429. For legacy errors that conflate them, `rate_limit_origin` is `upstream_or_adapter_unknown`. Honor the reported retry delay and inspect the applicable provider configuration rather than retrying repeatedly.

## Optional control-plane checks

To check a Cloudflare route, provide the non-secret account and zone identifiers plus the expected Worker service name, and supply an appropriately scoped read token through the hidden prompt or `XENO_DIAG_CF_TOKEN`:

```sh
python3 scripts/xeno_readonly_diag.py \
  --resource https://xeno.example/mcp --no-mcp \
  --cf-account-id ACCOUNT_ID --cf-zone-id ZONE_ID \
  --expected-worker WORKER_NAME
```

The checker reads the zone identity, route inventory and, where needed, paginated custom domains. Ambiguous routes, absent pagination evidence or a conflicting target remain unknown. The expected name alone is never proof. Confirm deployment version and source provenance separately through the operator's ordinary release records.

To inspect a Zotero key without changing any library item:

```sh
python3 scripts/xeno_readonly_diag.py \
  --resource https://xeno.example/mcp --no-mcp \
  --zotero-key-access --zotero-user-id EXPECTED_NUMERIC_USER_ID
```

This sends a separate key only to `GET https://api.zotero.org/keys/current`. It reports `library`, `notes` and `write` only when they are JSON booleans, and optionally a user-ID equality flag. It does not print the key, user ID, username or group list, and it does not read XENO's credential vault. A 403 leaves unknown permission flags as `null`; it does not invent `write: false`. [Zotero key permissions](https://www.zotero.org/support/dev/web_api/v3/basics#other_urls)

## Zotero and ClickUp results

The built-in compiled Zotero OAuth read path may return a separately versioned `citationMetadata` sidecar. The existing `data` contract stays unchanged. The sidecar retains allowlisted creators, identifiers and publication fields within fixed row, creator, string and byte limits. If those constraints fail, the read returns `upstream_response_schema_mismatch`; it does not return a partial citation sidecar or silently truncate an author list. Imported custom contracts do not opt into it based on their names. The managed personal-key read path already returns the provider item metadata and has its own note-access checks.

A successful bodyless Zotero update returns `newVersion: null` and a separately named `responseVersion` when its `Last-Modified-Version` header is a safe nonnegative integer. The header is an observation, not a verified next item-version precondition. Read the item separately, when authorized, before constructing a later conditional update. The receipt code does not perform a hidden read or replay the write. [Zotero write requests](https://www.zotero.org/support/dev/web_api/v3/write_requests)

ClickUp personal API keys use the explicit raw `Authorization` strategy. A provider 200 followed by `upstream_response_schema_mismatch` is distinct from an egress denial or a token failure. Compatibility handling is confined to the exact stock contract; it does not relax unrelated imported response schemas. An unrecognized stored authentication strategy must fail before creating a connection transport or sending a request. [ClickUp authentication](https://developer.clickup.com/docs/authentication)

## Reproduce checks and retain the boundaries

```sh
python3 -m unittest discover -s scripts -p 'test_xeno_readonly_diag.py' -v
node scripts/verify-local.mjs
```

Exit 0 from the diagnostic means discovery completed without a fatal session/transport failure. It does not mean every provider succeeded or that writes were verified. Inspect the individual events. The offline tests use synthetic data; they do not establish live provider availability. The local verification runner records its gates under ignored `docs/verification/` and performs only a Worker dry run.

The December 23, 2026 provider measurements in [Academic Search](ACADEMIC_SEARCH.md) and [Scholarly Search](SCHOLARLY_SEARCH.md) were local adapter/MCP evidence. That integration explicitly did not deploy a Worker. They cannot, by themselves, explain a client connection failure reported on December 25. Retain the session, scope, alias, generation, route and provider distinctions above when comparing the two dates.

See [connectivity formal verification](CONNECTIVITY_FORMAL_VERIFICATION.md) for the precise model claims and the remaining handwritten TypeScript and platform obligations.
