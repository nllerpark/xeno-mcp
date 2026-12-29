# Bounded connection batches

Run `tools/list` on the connection’s MCP resource to find its batch tools and available operation selectors. On unified MCP, single-connection tools retain their `alias__` prefix. Each selector resolves to a method and path in the current approved compiled contract. The batch requires a matching downstream scope, current connection generation and pinned credential. The outbound transport rechecks this authority for every HTTP dispatch, including all subrequests in a Graph envelope.

Managed Microsoft code and device connections use the operation’s compiled delegated scopes for provider approval and credential checks, such as `Tasks.Read`. Client consent uses a generation-bound scope derived from the compiled base scope, such as `ms-todo:read`. Manual Microsoft Access Token connections use the verified read profile and its connection scope. Inspect an authenticated `tools/list` on the intended MCP resource to establish which tools the server exposes for the current grant.

Read-only grants expose no batch write or receipt tools. All names, IDs and responses in this guide are synthetic.

## Read a graph of operations

Pass a `nodes` array to `read_batch`. Node IDs are unique without regard to case. Put prerequisites earlier in the array and list them in `after`. A node runs after all its prerequisites succeed. A typed reference selects the ID of the item at a zero-based index in a Graph collection.

```json
{
  "nodes": [
    { "id": "lists", "operation": "graph_todo_lists" },
    {
      "id": "tasks",
      "operation": "graph_todo_tasks",
      "after": ["lists"],
      "target": { "from": "lists", "field": "id", "index": 0 },
      "top": 10,
      "pages": 2
    }
  ]
}
```

Graph sends independent ready reads together and matches each response by ID. Check each item’s status even when the envelope succeeds. Graph pagination follows exact `@odata.nextLink` values on the same Graph v1.0 collection path. The paging exception permits `$skiptoken`, `$skip`, and the operation’s compiled `$top`. Keep complete pages returned in a partial result. Submit its opaque `continuation` on a new node with the same operation and literal target to resume. Select a smaller supported `top` if the initial page exceeds the output cap. The result reports invalid cursors, cycles and page limits.

Zotero uses one HTTP request per dispatched node, limited to the registered library and approved note access. A collection read returns a bounded first page. If more pages exist or completeness is unknown, the result is partial.

Personal Zotero batches return the saved contract’s bounded projection: `key`, `version` and the declared `data` fields. Items retain `key`, `version`, `itemType` and, when present, `title`, `abstractNote`, authorized `note`, `date`, `url` and `extra`. Collections retain `name` and an optional parent key; the API’s `parentCollection: false` becomes an absent parent field. Provider envelope metadata and other bibliography fields are excluded. Use the ordinary Zotero read tools for full records. This normalization applies only to unchanged stock personal-read response schemas; customized or imported contracts keep strict validation. Missing or mistyped declared fields, mismatched item keys and unapproved notes still fail.

## Combine connections on unified MCP

The unified `/mcp` endpoint adds `unified_read_batch` for eligible reads and `prepare_unified_batch_write`, `execute_unified_batch_write`, and `unified_batch_receipts` for eligible writes. Each node names a connection alias. Use the selectors shown by authenticated `tools/list`. An alias does not grant access. The per-connection endpoint excludes these tools.

For supported existing-document locators, `prepare_reference_batch_write` prepares a reference-only plan using the same approval and durable-receipt flow. Every node must use a registered reference field, an exact reviewed locator string and explicit metadata-disclosure consent. This path does not fetch the source document, change its sharing settings, or request a native integration feature. Source and recipient access remain unverified. See [service ensembles](SERVICE_ENSEMBLES.md) for the accepted locator profile, constraints and proof boundary.

For example, submit this plan to `unified_read_batch` with your own aliases. Graph reads share an envelope only within the same connection. The third node uses the first returned Zotero item's key. An empty result, missing key or partial page prevents that lookup.

```json
{
  "nodes": [
    { "id": "lists", "connection": "my_todo", "operation": "graph_todo_lists" },
    { "id": "books", "connection": "my_library", "operation": "zotero_items" },
    { "id": "book", "connection": "my_library", "operation": "zotero_item",
      "after": ["books"], "target": { "from": "books", "field": "id", "index": 0 } }
  ]
}
```

For other providers, `compiled_read` accepts the local tool name and literal path and query arguments. For example, a node could be `{"id":"record","connection":"catalog","operation":"compiled_read","tool":"get_record","args":{"path":{"record":"one"}}}`. Eligibility requires a vault-backed bearer or API key, an approved read-only GET, a compiled response schema, and no body or trusted extension. This selector excludes the three dedicated origins. It reads one HTTP response. Check provider pagination separately even when that response succeeds. Generic reads cannot supply reference values.

## Declare an OpenAPI write

Only the owner can opt an operation into `compiled_write`. This example is an operation entry in a compiler policy for a fictional HTTPS archive. Its OpenAPI operation accepts a closed JSON object with a string `title` and declares a single 201 JSON response with a required string `id`.

```json
{
  "operationKey": "CreateRecord",
  "toolName": "create_record",
  "effect": "write",
  "explicitWriteApproval": true,
  "batchEffect": {
    "kind": "create",
    "success": 201,
    "replay": "never",
    "transferField": "title"
  }
}
```

Set the enclosing policy's `allowWrite` to true. Use a vault-backed bearer or header API key and a write scope separate from reads. Approve each operation against its method, path, parameters, body, response, scope and intended effect. Review the provider's actual behavior, including how it routes parameters and whether a successful response certifies completion.

| Kind | Compatible method | Additional requirements |
| --- | --- | --- |
| `create` | POST | A JSON acknowledgement with the created ID |
| `update` | PATCH, PUT or POST | Declare `targetParam` naming a string or integer path parameter |
| `delete` | DELETE | Declare `targetParam` and approve destructive access |
| `custom` | POST | Approve destructive access and require a synchronous JSON acknowledgement with an ID |

Destructive access needs both `allowDestructive` and `explicitDestructiveApproval`. Every kind requires `replay: "never"`. A method alone conveys no retry guarantee. An omitted declaration leaves an ordinary operation outside generic batching. Unknown kinds, extra fields, retry overrides, ambiguous routes and incompatible declarations fail compilation. Vendor extensions cannot grant access. Dedicated providers retain their own adapters. Static headers, trusted extensions, uploads, asynchronous jobs and host-only secrets are outside this generic subset.

A portable API configuration carries the same optional `batchEffect` per operation. Import the configuration through the owner dashboard, inspect the operation list and approve the writes and any destructive operations. A fresh vendor specification alone carries no owner declarations. Applying it can restore ordinary tool access, so check the diff. Opted-in operations run only through unified MCP. The standalone compiler wizard rejects these contracts. Each approved replacement advances the contract revision and connection generation and requires fresh client consent.

### Review a transfer

Send this plan to `prepare_unified_batch_write`. The example assumes an earlier read showed the title “Field notes”. Preparation returns the normalized `plan`, generic `effects`, expiry and `approval` without contacting providers.

```json
{
  "nodes": [
    { "id": "book", "connection": "my_library", "operation": "zotero_item", "target": "ABCDEFGH" },
    { "id": "save", "connection": "archive", "operation": "compiled_write", "tool": "create_record",
      "after": ["book"], "intent": "reviewed-record-0001", "body": { "title": "Field notes" },
      "transfer": { "from": "book", "field": "title", "to": "title", "allowCrossProvider": true } }
  ]
}
```

For Microsoft To Do, a source node can instead read `graph_todo_lists` from `my_todo`. Use its node ID in both `after` and `transfer.from`, with `"field": "displayName", "index": 0`. A `graph_todo_tasks` source uses `title` and an index. The complete source must match the exact literal that the reviewer saw. The executor sends the reviewed body. Mismatches, partial pages and missing fields block the write. Only a declared top-level string on a create or update accepts a transfer. No generic output can populate another node's URL, credential, header or body.

An ordering edge in `after` requires success and copies no values. IDs stay on their own connection and must match the catalog resource type. Specify generic path and query arguments literally in `args`. For example, a separate update might use the following node after verifying the actual ID.

```json
{
  "id": "edit", "connection": "archive", "operation": "compiled_write", "tool": "update_record",
  "args": { "path": { "record": "r1" } }, "body": { "title": "Revised field notes" },
  "intent": "reviewed-record-0002"
}
```

## Execute once and reconcile

1. Choose a stable intent for each logical write, using 16–64 ASCII letters, digits, underscores or hyphens. Check every target, literal, transfer, effect and scope in the review. Confirmation is a protocol step. A client that can call both tools must obtain any required human authorization itself.
2. Pass exactly the returned `plan` and `approval` to `execute_unified_batch_write` within five minutes using the same token. The single-use confirmation binds the ordered plan and full compiled contracts to the owner, client, audience, connections, generations, credential versions and revisions. Each item needs current client consent, connection approval and credential scope. The transport checks the item and its transitive dependencies again at final admission.
3. Inspect each result by node ID. Independent nodes may finish when another fails. No transaction spans providers. Revocation stops later admissions but cannot recall requests already admitted.
4. Query `unified_batch_receipts` with `{"approval":"bat_…"}`. Only currently authorized destinations are visible. A changed connection or lost access can hide a receipt. An empty result does not prove absence of effects.

For JSON success, the exact declared 200 or 201, media type, strict schema and a nonempty identifier are required. Identifiers use up to 128 ASCII letters, digits, hyphens or underscores. Updates and deletes must match the reviewed target. These two kinds can instead declare a bodyless 204 and use the reviewed path ID. An acknowledgement records the provider's evidence. Verify persisted fields separately.

After admission, the owner and generic intent remain claimed even across aliases and restarts. The local transaction records the approval digest, binding and in-flight receipt before the transport sends. A crash at this point may leave an unsent write marked uncertain. A lost response, redirect, cancellation, unexpected status, invalid evidence or failed settlement also leaves uncertainty. Reconcile with the destination before any further action. Never assign a fresh intent just to bypass a claim. A confirmed pre-dispatch failure with no claim permits fresh preparation using the same intent. There is no automatic replay.

## Limits and verification

| Limit | Value |
| --- | --- |
| Nodes / normalized plan | 20 / 32 KiB |
| Graph subrequests per envelope | 20 |
| Logical requests including pages / pages per Graph node | 32 / 4 |
| Outbound deadline / individual DNS or HTTP phase | 20 seconds / 5 seconds |
| Generic URL / effect path template | 8192 / 2048 characters |
| Raw provider response / node data and cursor / result or review | 768 KiB / 32 KiB / 128 KiB |
| Generic JSON acknowledgement, measured as a JSON string | 32 KiB |
| Batch reservation per owner and provider account | 40 logical calls per minute |
| Outstanding confirmations / durable write receipts per owner | 32 / 4096 |

XENO shares provider cooldowns with ordinary connection calls. Each batch pins existing credentials. Refresh a managed Microsoft connection through an ordinary call before preparing another plan. Receipt capacity fails closed. Keep the ledger intact across upgrades and reconcile any uncertain work before restoring a backup.

[Proofs, cost assumptions and runtime gaps](BATCH_SAFETY.md) · [Microsoft Graph batching](https://learn.microsoft.com/en-us/graph/json-batching) · [Microsoft Graph paging](https://learn.microsoft.com/en-us/graph/paging)
