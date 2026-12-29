# Service ensembles and reference contracts

A service ensemble composes operations from independently authorized services. A successful connection to each service does not establish that their combination has the intended effect. Source access, destination access, information disclosure, native integration features and uncertain writes need separate contracts.

XENO provides a bounded **reference-only** composition path on the unified MCP resource. It records an existing document locator in a registered destination field using an ordinary authorized API write. It does not invoke a paid native integration feature. The availability of unrelated premium features is not a prerequisite for this path.

## What the reference-only path does

The caller supplies the existing locator, destination connection, stable target ID, literal record fields and a stable intent. XENO validates them and prepares the exact write for review. The user then submits the returned plan and approval through the existing `execute_unified_batch_write` tool. The destination's current grant, generation, contract revision and pinned credential are checked by the batch execution path.

The source document is not fetched. No source API request, shared-link creation, source permission update, content upload or credential delegation is introduced. The destination receives the explicitly reviewed locator and record metadata. This avoids requiring a source-service API credential just to record a locator the user already has.

This is a narrow composition contract. It does not promise that an arbitrary service combination is free, that a provider's API quota is unlimited, or that the recipient can open the source document. The destination provider still enforces its own account, resource and API policies.

## Locator, shared capability and copied content

| Representation | Meaning | Reference-only handling |
| --- | --- | --- |
| Existing canonical file locator | Identifies a file whose source service continues to enforce its access policy | Accepted only by a registered locator profile |
| Shared or signed capability URL | May grant access by possession or include expiring authorization | Rejected by the current locator profile |
| Public-link creation | Changes the source's disclosure state | Not part of this operation |
| Download and upload | Creates a separately governed content copy | Not part of this operation |
| Workspace-wide delegated connection | Makes an authorizing account's capabilities available to additional actors | Not part of this operation |

The initial locator profile accepts the exact ASCII form `https://app.box.com/file/123` or a supported tenant hostname ending in `.app.box.com`, followed by a numeric file ID. The parser checks the original string. It does not normalize a suspicious URL into an acceptable one.

Shared `/s/` URLs, download URLs, query strings, fragments, credentials in URLs, explicit ports, control characters and path-normalization tricks are rejected. A rejected shared URL must not be converted into an apparently private file locator by guessing its file ID. Use a file's existing canonical location supplied by an authorized user.

The source's actual ACL is not queried or changed. An existing source public link, inherited folder permission, or separate integration can still affect access. A source-authenticated locator does not revoke those grants. The target's readers, notifications, previews and integrations may receive the locator and record metadata; that disclosure is explicitly reviewed.

## Discover, prepare, review and execute

1. Discover tools using the intended client's current grant. The preparation tool is available only when the unified resource has an eligible destination writer and a durable batch ledger.
2. Select an eligible operation and its registered reference field from the discovered tool description. Use a stable, literal destination ID. Do not derive a write target from a collection index.
3. Prepare a reference-only plan. Each node includes an `existing_locator` reference and explicit `allowMetadataDisclosure: true`. The destination body field must equal the locator byte for byte; Markdown wrapping, concatenation and trimming do not satisfy equality.
4. Review the entire returned plan, including aliases, target IDs, titles and locators. Source access, recipient access and destination visibility are reported as unverified. The review does not infer a current account plan or silently grant a new permission.
5. Submit the unchanged plan and approval to `execute_unified_batch_write`. The approval digest binds all nodes and reference metadata. Changing a destination, title, locator, field, dependency or node invalidates that approval.
6. Inspect every outcome and durable receipt. A transport timeout after dispatch leaves an uncertain write. Reconcile its actual state before requesting any new work.

The preparation schema is the unified batch schema with reference-only validation. Use the operation selector actually shown by discovery. The following JavaScript object illustrates the fields without assuming a particular destination adapter:

```js
const plan = {
  nodes: [{
    id: "reference1",
    connection: selectedAlias,
    operation: selectedOperation,
    target: selectedStableTarget,
    intent: "reference_intent_0001",
    body: {
      name: "Review document",
      description: "https://app.box.com/file/123"
    },
    reference: {
      kind: "existing_locator",
      url: "https://app.box.com/file/123",
      to: "description",
      allowMetadataDisclosure: true
    }
  }]
};
```

The body is still checked against the selected operation's current approved schema. The initial registered destination profile creates a new record with a reference field. It does not overwrite or append to an existing record's description. Unsupported destination operations remain rejected until an explicit reference contract is added for them.

## Execution boundary

Reference validation runs before approval creation and again on the execution path. The final dispatch check compares the actual request with the reviewed node before a durable intent is claimed. A reference cannot be combined with an upstream data-transfer projection on the same node.

The dedicated preparation tool accepts only reference-only nodes, so its source-API-zero statement applies to the complete approved plan. The generic unified batch tool may contain other reads or writes; a single reference-marked node does not establish that an arbitrary mixed DAG makes no source requests.

All established batch limits, pinned egress, credential isolation and current-authority checks remain in force. A 403 must not be relabeled as a plan restriction without provider evidence. A 429 respects the existing actor-scoped cooldown. Neither result authorizes a public-link fallback or a different credential.

## Partial success and uncertain writes

A multi-node plan is not a distributed transaction. A later failure does not undo an earlier successful write. A failed or uncertain dependency blocks dependent nodes. XENO reports the individual outcomes and preserves durable receipts.

There is no automatic retry with a new intent and no automatic compensation write. The existing intent ledger prevents another send for a claimed intent, including after response loss or a new approval attempt. Creating a different intent is a distinct requested action; the ledger is not a universal semantic duplicate detector.

Compensation, deletion, sharing changes or content copies require their own supported operation, authority and reviewed request. The success of an earlier step does not supply those permissions.

## Formal verification and remaining obligations

`formal/ServiceEnsemble.lean` defines the decision used by the generated `src/verified/proved-reference.ts` guard. Acceptance requires a canonical-locator observation, an allowed catalog field, exact reviewed body equality, metadata-disclosure consent and absence of a simultaneous data transfer. The Lean model includes positive cases and rejection cases for each missing condition. The emitted artifact is registered in `check:verified` and is called by the runtime path.

The strict reference schema, original-string URL parser, operation-catalog construction and actual outbound bytes require TypeScript validation and integration tests. The model does not inspect source or destination ACLs. It does not turn an unverified audience into a safe audience by intersecting sets. The existing batch authority and durable-receipt models supply the separate authorization and replay contracts under their documented host assumptions.

Run the repository's build, tests, full Lean gate, generated-artifact drift check and Worker dry run. Tests use synthetic identities and transports. Local source verification is separate from deployment and live provider verification.

See [bounded batches](BOUNDED_BATCHES.md), [batch safety](BATCH_SAFETY.md), and [connectivity proof boundaries](CONNECTIVITY_FORMAL_VERIFICATION.md).
