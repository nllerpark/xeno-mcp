# Managing connections

Open **Connected Services** in `/admin`. Search by alias, service or account and combine the search with a status filter. **Details & access** shows the immutable ID, generation, tool prefix, MCP path and scopes. Disable, enable, refresh and delete remain separate actions. The dashboard follows the system theme. Tab moves between controls, Enter or Space activates buttons, and Escape closes an idle dialog.

## Choose the action for the account

| Goal | Action | What happens to access |
| --- | --- | --- |
| Add another account with the same tools | **Duplicate** | The original stays intact. XENO creates a new ID with its own credential and requires separate MCP consent. |
| Replace a key or sign in again as the same account | **Reconnect** for Zotero or Microsoft sign-in, **Replace Access Token** for manual Microsoft connections, or **Reauthenticate** for a supported imported API | The alias, ID, approved tools and MCP URL stay the same. Old MCP grants for this connection stop working. Authorize clients again. |
| Move a reviewed configuration to another installation | **Export configuration**, then **Import connection configuration** | The file contains configuration only. The receiving owner reviews it, authenticates and grants access independently. |
| Change the operations or schemas on a supported API connection | **Edit API specification** | Review the changes and authorize MCP clients again after applying. The connection keeps its ID, alias, account and credential. |
| Personalize a connection card | **Add icon** or **Change icon** | The connection keeps the same credential, tools and MCP grants. |

### Choose or restore an icon

After connecting a managed provider or importing an API, the appearance step lets you choose a local PNG, JPEG or static WebP, or skip to **Connected Services**. Preview the center crop and choose **Save icon** or **Cancel preview**. To remove a saved image, use **Change icon** and then **Restore default icon**. The default comes from the connection’s verified provider profile or pinned API origin.

The browser checks the image header before decoding. It accepts files up to 5 MiB with at most 8,192 pixels per side and 16 megapixels total. The browser prepares a 96 × 96 preview, and XENO encodes those pixels as a static PNG. XENO stores the icon separately from connection configuration and provider credentials. A connection export excludes its icon. Deleting the connection removes the icon. Resetting administrator credentials keeps the icon and requires you to regain administrator access before viewing or editing it.

### Edit or restore an API specification

Open **Edit API specification** to inspect a replacement specification, approve its changes and apply it to the existing connection. Use **Version history** to review and restore an earlier specification as a new version. See [Updating an API specification](CONNECTION_CONTRACTS.md) for supported contracts and API requests.

### Duplicate or import

1. Choose **Duplicate** beside the source, or select a XENO JSON export under **Import connection configuration**.
2. Review the exact HTTPS destination, authentication method, tools and effects. Inspect the configuration to see request and response constraints. Only continue if you trust the destination with the new credential. Approve writes and destructive deletes separately.
3. Check the suggested unused alias or enter your own. For generic APIs, enter a fresh account label. This label is for display and cannot establish account ownership.
4. Supply a fresh key or token in the password field, or sign in with the managed provider. Public APIs with no authentication have no credential field. **Back** clears the credential. A review expires after five minutes. Choose **Review again** to recheck the original connection or selected file, then approve the operations and enter the account details again. If your administrator session expires, sign in and restart the action.
5. Choose an optional icon, then check the new ID and authorize your MCP client. A timeout may occur after registration. Check the dashboard before retrying.

For **Export configuration**, choose **Download JSON**. Treat the file as private. URLs, operation IDs, schema property names, enum values and other API literals may reveal business information or embedded secrets outside XENO's credential inventory. Keep secrets out of the specification and review the contents before sharing. Import still requires fresh account setup.

### Reauthenticate

For Microsoft To Do and OneNote, use the original sign-in method. Browser and device sign-in must match the verified issuer, subject, app and selected profile. For a manually supplied Access Token, XENO verifies the account through `/me` and checks read access to the selected profile. For Zotero personal reads, enter a key or use the configured OAuth application. XENO verifies the personal library through `/keys/current` and rechecks note access.

For imported APIs, XENO can verify ClickUp raw Authorization keys through `GET https://api.clickup.com/api/v2/user` and GitHub bearer tokens through `GET https://api.github.com/user`. The existing contract must include that approved, parameterless read. XENO calls it with each credential and requires the same numeric account ID in both responses. A matching account label or a similar operation on another host cannot establish identity. Rotate before revoking the old key. The old key remains with the provider until you revoke it there.

An unknown identity endpoint, an unusable old key or an account mismatch requires an explicit new connection. Use **Duplicate**, verify its access and then decide whether to disable or delete the old connection. Reauthentication cannot enable a disabled connection. Ordinary OAuth refresh remains separate from reauthentication.

## File format and API

The v1 envelope has `format` equal to `xeno-connection`, numeric `version` equal to `1` and a `kind`. Managed files carry one built-in profile, such as

```json
{"format":"xeno-connection","version":1,"kind":"managed","profile":"ms-todo"}
```

The other managed profiles are `ms-onenote` and `zotero`. Host applications, tenant configuration, OAuth scopes and account paths come from local provider setup and verification. A generic `api` file contains the service ID, origin, base path, backoff setting, authentication scheme and reviewed operations. Each operation specifies the method, path, optional operation ID, tool name, effect, required scope, parameters, JSON body and response constraints and fixed DELETE content-type flag. Required scopes describe what a tool needs. They grant nothing.

XENO retains compiled contracts and rebuilds the selected operations through the OpenAPI compiler. Explicit operation IDs retain the exact compiler-normalized string, including internal spaces, punctuation, Unicode and the empty string. The compiler trims outer whitespace. The v1 file omits the ID when it equals the compiler's fallback `METHOD /path`. The operation path is relative to the pinned base path and can be `/`. The file has no separate operation ID length limit.

Generic portability requires a v1-shaped contract within the 512 KiB UTF-8 file limit, OpenAPI tree limits, 1–64 operations and field limits. The file rejects control and bidi formatting characters, isolated surrogates, reserved property names and ambiguous declarations. It allows unauthenticated, bearer, custom API-key header and raw Authorization API-key contracts with JSON bodies where supported. Static headers, trusted extensions, unmanaged OAuth and legacy Zotero owner connections require their original setup flow. Managed files rebuild a built-in profile through provider setup.

Export and Duplicate require the rebuilt contract to match the stored execution contract, including operation IDs, paths, tool names, effects, scopes, JSON constraints, backoff and derived egress. They also check the effective registered response schema, which can differ from the stored schema for legacy imports. Source format provenance and descriptive annotations are dropped. Credentials, account binding and client grants are established on the destination. An incompatible source or incomplete credential check returns `409 configuration_not_portable`. Invalid file admission returns `400 invalid_configuration`, or `413 configuration_too_large` for the file-size limit.

All routes below are same-origin JSON POSTs under `/admin/connections`, require a current owner session and `X-Xeno-Control-Plane: 1`, and return no-store responses. Do not put credentials in a URL.

| Route | Input and result |
| --- | --- |
| `/{id}/export` | Send an empty object. Save just the UTF-8 string in `configuration`. |
| `/{id}/duplicate` | Send an empty object. Receive the configuration, review summary and a temporary review value. |
| `/config/review` | Send the exact file text in `configuration`. Receive the same review fields as Duplicate. |
| `/config/register` | Submit the unmodified configuration and review, new alias and `confirm: true`. Include `approveWrites` and `approveDeletes` for applicable effects. Supply a new `providerSubject` label for generic APIs and a separate `credential` when required. Managed profiles require fresh provider authentication. |
| `/{id}/reauthenticate` | Submit `expectedGeneration`, `expectedVersion` and the authentication fields for the connection. No new account label is accepted. |

Use `credential` for API keys, bearer tokens and Zotero personal keys. Use `accessToken` for a manual Microsoft Graph token. Browser sign-in with `oauth: true` returns a provider location and a browser binding cookie and completes at the verified callback. Microsoft device sign-in with `oauth: true` and `device: true` returns a device challenge and completes after authorization and verification. Keep review values inside the admin session. Never include them in files. See the [security audit](SECURITY.md#connection-lifecycle-audit).
