# Import diagnostics

The administrator imports a reviewed specification, approves its destination and selected operations, then registers a connection. Registration validates and stores the connection; it does not call the upstream API or verify the operator-supplied provider identity.

## Browser feedback

The page explains why registration is unavailable: no inspected specification, a changed specification, no operations selected, more than 64 operations, an unapproved destination, or missing explicit DELETE approval. An in-flight request disables further submission.

Service IDs and aliases are trimmed before validation. Service IDs contain 2–32 lowercase letters, digits, underscores or hyphens and start with a letter. Aliases contain 2–32 lowercase letters, digits or underscores, start with a letter, and exclude double underscores. Provider account labels must be nonempty, at most 256 characters, and contain no control characters.

Metadata validation happens before submission. A rejected local field leaves the password field and operation approvals intact. A submitted credential is cleared from the password field and removed from the temporary request object when the request completes. Credentials are never written to browser persistent storage. A server rejection retains the selected approvals; the operator must re-enter a credential if it was already submitted.

A 401 response offers a fixed /admin/login link in a separate tab. Sign in as the existing XENO owner, then return to the registration tab. The specification and approvals remain on that page; a submitted credential is still cleared and must be re-entered. Hosting-provider deployment authentication and XENO administrator authentication are separate sessions.

Requests time out after 30 seconds. Network interruptions, non-JSON responses and unreadable JSON receive explicit messages. Registration is never retried automatically. After an interrupted registration, check **Connected Services** first: storage may have succeeded even when the browser did not receive the response.

## Correlation and stages

Each server-side import request gets a new `imp_` reference, returned in JSON and the `X-Xeno-Request-Id` response header. The server ignores a caller-supplied reference. The browser shows a correctly formed server reference alongside errors. It identifies diagnostics and grants no access.

| Stage | Boundary |
| --- | --- |
| `auth` | Method, same-origin request, owner session, CSRF header/body handling, reset lock |
| `inspect` | Specification parsing and the operation/authentication preview |
| `validate` | Import field shapes, destination matching, selected authentication and credential format |
| `store` | Connection admission, including compilation, encrypted credential handling and persistence |
| `complete` | Successful inspection or connection registration |

The `import_request` event records only the reference, operation kind, stage, outcome, HTTP status, operation count and bounded field issue paths/codes. A rejected request is handled and logged once. Field messages use fixed guidance, and no more than 16 issues are returned. Operation indices in diagnostics are limited to the supported 64-operation range.

The trace excludes bodies, specification text, URLs and queries, aliases, provider identifiers, API keys, cookies and exception text. Logging is bounded diagnostic metadata; it is not a request/response dump.

## Watch a Worker registration

Use the existing private configuration for the intended Worker. A live tail requires the operator's current Cloudflare authentication. Persistent Worker log storage is not enabled by these application changes.

The following pipeline disables Wrangler's own disk logs and retains only the allowlisted application event from its envelope. Do not save the raw envelope, which can contain request metadata. The installed Wrangler supports WRANGLER_WRITE_LOGS=false; check this setting when changing CLI versions.

```sh
WRANGLER_WRITE_LOGS=false npx wrangler tail --config wrangler.live.jsonc --format json --search import_request |
jq --unbuffered -c '
  .logs[]?.message[]?
  | select(type == "string")
  | fromjson?
  | select(.event == "import_request")
  | .fields
  | {requestId, operation, stage, outcome, httpStatus, operationCount,
     issues: [.issues[]? | {path, code}]}
'
```

For a staging installation, substitute its existing staging configuration. Open the same administrator page, reproduce the problem once, and match its displayed reference to the filtered events. A rejection at `validate` with a field path identifies an import shape or field issue. A provider token's live validity cannot be inferred from that event because no provider call has occurred.

## Regression coverage and acceptance

`tests/browser-openapi-import.test.ts` drives the production markup and script in Firefox against the Node host and the Worker/SQLite Durable Object through Miniflare. It covers a synthetic contract with 11 reads, two writes and one DELETE, renewed approvals, local metadata rejection, credential retention before submission, stale previews, bounded error handling, interrupted requests, no automatic replay and successful registration. API tests exercise malformed fields independently of browser validation. Node log assertions check correlation, bounded fields and absence of synthetic credentials and identities.

These tests use synthetic credentials and mock upstreams. They do not establish the cause of a previously observed live rejection or prove live provider access. Deployment acceptance additionally requires the new script on the intended origin, preserved enrollment/storage, an authenticated owner registration and an explicitly authorized read from the intended provider account.

See [browser import and compilation](COMPILER.md), [existing deployment upgrades](RELEASE_AND_PROVIDER_SETUP.md), and [generic templates](../templates/README.md).
