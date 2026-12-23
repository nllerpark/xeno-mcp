# Existing Worker release and provider registration

For Zotero and Microsoft account setup, start with the [visual setup guide](PROVIDER_SETUP_GUIDE.md).

## Upgrade the existing deployment

The repository's `wrangler.jsonc` is a portable template. It names `xeno-mcp` and contains a placeholder `XENO_PUBLIC_ORIGIN`. Use the following procedure for an upgrade of an already enrolled, user-owned Worker.

1. Sign in to the existing Cloudflare account in a browser or through the installed Wrangler's interactive login. Run `npx wrangler whoami` locally to confirm the account. In [Workers & Pages](https://dash.cloudflare.com/), select the existing `xeno-mcp` Worker and verify its account, production environment, public origin, routes, current version, and namespace bindings. `npx wrangler deployments list --name xeno-mcp` and `npx wrangler secret list --name xeno-mcp` can help confirm the existing deployment and secret names. Account selection must match the existing installation.
2. Record the current version and the public `/health` response. Check that `XENO_LEDGER` points to the existing SQLite `XenoLedgerDO` namespace in that Worker. The source uses the stable object name `xeno-primary`. Confirm that the installed migration history matches the repository's `v1` `new_sqlite_classes` entry. Stop if the namespace, migration history, or environment differs. The Durable Object migration entry stays the same. The release initializes additive tables inside the existing ledger.
3. Prepare an ignored `wrangler.live.jsonc` based on the verified live configuration. Pin the same account and script name, preserve bindings, compatibility settings, routes, and existing migration history, and set `XENO_PUBLIC_ORIGIN` to the exact live HTTPS origin. Match the live owner mode and other variables. Preserve the existing `XENO_STORAGE_KEY`, Zotero credentials, admin OAuth configuration, Access configuration, installer settings, and any existing bootstrap/reset hashes. Keep secrets in Cloudflare's secret store. Never regenerate the storage key for an existing installation or use the repository's placeholder origin.
4. Run `npm run build`, `npm test`, `npm run verify:lean`, and `npm run check:verified`. Review the dry-run binding list with `npx wrangler deploy --config wrangler.live.jsonc --dry-run --outdir .wrangler-dry-run`. Confirm the production dependency audit can complete and inspect the release diff for credentials.
5. After matching the live settings and migration history, deploy with `npx wrangler deploy --config wrangler.live.jsonc --keep-vars`. `--keep-vars` retains dashboard variables omitted from the local configuration. Values explicitly supplied by the local configuration must still match the live settings. Omit any secret uploads. See [Wrangler deployment commands](https://developers.cloudflare.com/workers/wrangler/commands/workers/), [secret handling](https://developers.cloudflare.com/workers/configuration/secrets/), and [migration configuration](https://developers.cloudflare.com/workers/wrangler/configuration/#migrations).
6. Confirm the new production version and that routes and namespace bindings match the recorded settings. Open `/health` on the verified origin and compare the owner mode and enrollment status. An enrolled installation should remain enrolled. Visit `/admin` and `/admin/login` in a private browser window, authenticate with the existing login method (including Cloudflare OAuth and passkey when configured), and verify the prior connections are visible. Avoid bootstrap, reset, or recovery-code rotation during this check.
7. Check `/.well-known/oauth-protected-resource/mcp` and `/.well-known/oauth-authorization-server`. Confirm the returned resource is the exact live origin plus `/mcp`, the authorization server and issuer use that origin, and `S256` is advertised. An unauthenticated MCP initialization request must require authorization. After the owner approves a read-only MCP grant for a registered connection, use MCP discovery (`initialize`, `tools/list`) to verify the selected tools. Leave provider write calls for a separately authorized session.

For a new deployment use [self-hosting](SELF_HOSTING.md). This upgrade procedure applies only to a previously verified existing instance.

## Browser credential handling

Use the verified Worker origin and the established owner login. Open `/admin` and expand **Import specification**. Upload only reviewed credential-free JSON or YAML, or use **Create from template** with the appropriate [generic authentication and dialect](../templates/README.md). Inspect the specification, confirm the destination and explicitly select approved categories or individual operations, and separately confirm any destructive DELETE operations. Use the separate password field for an API key. The server stores it in the existing encrypted connection vault. The provider account identifier is supplied by the operator, so confirm the account before registration. Registration does not call the API provider. Local field validation preserves the password field and approvals without sending a request. After a server submission the password field is cleared; correct any reported field and re-enter the credential if needed. See [import diagnostics](IMPORT_DIAGNOSTICS.md) for request references, stage logs and interrupted-request handling. Aliases use underscores rather than hyphens; the service ID may use either.

Keep keys, OAuth client secrets, access tokens, refresh tokens and recovery codes out of chat, URLs, specifications, source control, screenshots, and shared logs. Start with read-only operations and grant only the resulting connection-specific read scope to MCP clients. Existing downstream grants do not automatically authorize a new connection.

## Zotero personal library

Open **Connect a provider account** in the owner dashboard. Enter a connection alias and a dedicated key from [Zotero API key settings](https://www.zotero.org/settings/keys). Grant personal library read access and, if needed, note access. Leave write and group permissions disabled. XENO verifies the key via `GET https://api.zotero.org/keys/current` with the `Zotero-API-Key` header, requires `access.user.library`, and derives the immutable `zotero:<userID>` subject from Zotero. The key-info response stays on the server.

For OAuth, [save the app pair in Provider settings](PROVIDER_SETUP_GUIDE.md#set-up-zotero-oauth) or configure both `ZOTERO_CONSUMER_KEY` and `ZOTERO_CONSUMER_SECRET` on the host. Either host setting takes precedence over the entire vault pair and disables vault edits. A missing or empty counterpart disables personal OAuth. Removing both host values can reactivate an earlier vault pair. Preserve the host values used for legacy owner sign-in. The vault pair only applies to personal connections.

The settings vault encrypts both values together using the existing storage key, with the owner, provider and revision in the authenticated context. A successful edit consumes the form token and a five-minute, session- and revision-bound passkey grant. Removal clears the ciphertext and advances the revision. The UI never returns either value. The personal connection flow uses the exact HTTPS callback `/admin/connections/zotero/callback` and verifies the issued key the same way. The legacy Zotero owner flow uses its established `/admin/zotero/callback` route and retains its existing permissions.

The personal connection exposes the dedicated adapter’s search, collection, and item tools under its connection-specific read scope. It checks note access separately, sends `Zotero-API-Version: 3`, and provides pagination offsets from verified Link headers with Total-Results. Each page contains at most 100 records. Backoff applies even after HTTP 200. Retry-After on HTTP 429 controls subsequent reads. Zotero documents version 3 as the default and `?v=3` as a fallback. The dedicated legacy adapter retains its versioned write tools. Generic JSON import has a separate dispatch path. [Zotero Web API v3](https://www.zotero.org/support/dev/web_api/v3/basics)

## Multiple connections

Each account uses its own alias and credential. Disabled connections and connections awaiting reauthentication retain their aliases. Deleting a connection clears its stored credential and frees its alias; reusing the alias creates a new connection ID and requires fresh MCP consent. Use **Duplicate** to connect another account and **Reauthenticate** to replace credentials for the same verified account. See [managing connections](CONNECTION_LIFECYCLE.md).

## Managed Microsoft Graph connections

### Connect your Microsoft account

Personal Microsoft accounts (Outlook.com, Hotmail, Live, Xbox and Microsoft 365 Personal) and organizational work or school accounts can use the official XENO public client for device sign-in, subject to Microsoft and tenant policy. A personal user needs only their existing Microsoft account with access to To Do or OneNote. [Microsoft Graph To Do](https://learn.microsoft.com/en-us/graph/api/todo-list-lists?view=graph-rest-1.0) · [Microsoft Graph OneNote](https://learn.microsoft.com/en-us/graph/api/resources/onenote-api-overview?view=graph-rest-1.0)

1. Sign into the XENO owner dashboard and open **Connect a provider account**. Choose Microsoft To Do or OneNote. Select device-code sign-in or use **Access Token** with a delegated token from an authorized client. Browser sign-in is available with a separate redirect configuration. XENO assigns an alias automatically unless you choose one.
2. For device sign-in, open the displayed Microsoft verification link and enter the code shown in XENO. Keep the XENO page open to see the result, or select **Cancel sign-in** to end the request. Select the Microsoft account you want to use and approve the requested read permission. Work or school users may need approval from their organization's administrator.
3. Repeat for the other provider if desired. Approve the connection-specific read scope for each MCP client that needs access. The published MCP origin can differ from the admin and callback origin.

### Manual Access Token

Microsoft Graph uses OAuth access tokens. Obtain a delegated access token for the public Microsoft Graph service from a client authorized for your account and tenant. Request `User.Read` for account verification and `Tasks.Read` for To Do or `Notes.Read` for OneNote. Paste the token value into the password field labeled **Access Token**. Microsoft Graph has no general-purpose API key. This connection method requires no XENO OAuth client ID, client secret, callback or refresh token. [Graph authentication and permissions](https://learn.microsoft.com/en-us/graph/auth/auth-concepts) · [Get the signed-in user](https://learn.microsoft.com/en-us/graph/api/user-get?view=graph-rest-1.0)

XENO allows use for up to one hour from verification. Graph can reject the token sooner based on its own expiry, revocation or account policy. Open **Connected Services → Replace Access Token** and enter a new token for the same Microsoft account. Each successful replacement invalidates old MCP grants for that connection. Use **Duplicate** to connect a different account. Configuration exports contain the selected profile and require a fresh credential when imported. See [manual token verification and trust assumptions](GRAPH_ACCESS_TOKEN.md).

### Device-code sign-in

Node and Cloudflare use official XENO public client `4c3680ef-ab36-461b-95e5-fe463735b115` at the `common` authority for device sign-in. The registration has public client flows enabled and delegated `User.Read`, `Tasks.Read`, `Notes.Read`, `openid`, `offline_access`, and `profile`. XENO requests the selected Graph read permission plus `openid` and `offline_access` for each sign-in. Device sign-in uses no client secret or redirect URI. [Microsoft device grant](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)

To use an authorized Entra application of your own, set `MS_GRAPH_DEVICE_CLIENT_ID` to its Application (client) ID. In **Authentication → Advanced settings**, enable **Allow public client flows**, select the Graph delegated read permissions for the profiles it serves, and choose the intended account audience. Set `MS_GRAPH_DEVICE_TENANT` to override `common` using the authority table below. Access Token connections work independently of these settings. [Microsoft public-client configuration](https://learn.microsoft.com/en-us/entra/identity-platform/scenario-desktop-app-configuration)

An organization can restrict consent or block the device-code authentication flow through Conditional Access. Account support refers to the Microsoft identity platform's accepted account audiences and depends on the deployed registration, tenant policy and Graph service access. Microsoft documents both account types for To Do and OneNote's delegated read access. [Conditional Access authentication flows](https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-authentication-flows) · [To Do permissions](https://learn.microsoft.com/en-us/graph/api/todo-list-lists?view=graph-rest-1.0) · [OneNote permissions](https://learn.microsoft.com/en-us/graph/api/onenote-list-notebooks?view=graph-rest-1.0)

### Authorization-code sign-in

1. In the operator's [Microsoft Entra directory](https://entra.microsoft.com/), [register one application](https://learn.microsoft.com/en-us/entra/identity-platform/quickstart-register-app) for To Do and OneNote. Choose accounts in any organizational directory **and** personal Microsoft accounts. The [manifest audience](https://learn.microsoft.com/en-us/entra/identity-platform/supported-accounts-validation) is `AzureADandPersonalMicrosoftAccount`.
2. Under Microsoft Graph **delegated** permissions, select `Tasks.Read` for To Do and `Notes.Read` for OneNote. Remove unrelated permissions, including the default `User.Read`. Each sign-in requests only the selected [Graph permission](https://learn.microsoft.com/en-us/graph/permissions-reference), plus `openid` for identity and `offline_access` for refresh.
3. Register the exact HTTPS callback `https://<xeno-admin-host>/admin/connections/microsoft/callback` using `XENO_ADMIN_ORIGIN` if set, otherwise `XENO_PUBLIC_ORIGIN`. For **public-client PKCE**, register this URI in **Mobile and desktop applications** under custom redirect URIs (`publicClient.redirectUris`) and leave `MS_GRAPH_CLIENT_SECRET` unset. Confirm that the registration accepts the exact callback before enabling sign-in. XENO redeems codes on the server. [Redirect configuration](https://learn.microsoft.com/en-us/entra/identity-platform/how-to-add-redirect-uri)
4. Set `MS_GRAPH_CLIENT_ID` and `MS_GRAPH_REDIRECT_URI` to the browser app's client ID and the exact registered callback on the host. Existing browser setups must add `MS_GRAPH_REDIRECT_URI` to keep starting and reconnecting browser sign-ins. Existing credentials can still refresh using the same browser app configuration. Node and Cloudflare default to `MS_GRAPH_TENANT=common`. To keep an existing personal-only restriction, set `consumers` explicitly.

**Existing confidential Web apps** require operator credentials for [code redemption](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow). Keep `MS_GRAPH_CLIENT_SECRET` in the host secret store or protected Node environment for a Web redirect. A SPA redirect requires browser redemption and is unsuitable for XENO. Never put secrets in the callback URL, client forms or logs.

Some organizations require [publisher verification](https://learn.microsoft.com/en-us/entra/identity-platform/publisher-verification-overview) or administrator consent. The operator handles publisher verification. Each organization controls its [consent policy](https://learn.microsoft.com/en-us/entra/identity/enterprise-apps/configure-user-consent).

### Authority and account binding

| `MS_GRAPH_DEVICE_TENANT` or `MS_GRAPH_TENANT` | Allowed Microsoft sign-ins |
| --- | --- |
| `common` (default) | Personal and work or school accounts |
| `consumers` | Personal accounts only |
| `organizations` | Work or school accounts only |
| Tenant GUID | Accounts in that tenant only |

Microsoft publishes a tenant placeholder in the issuer for `common` and `organizations`. The personal tenant is `9188040d-6c67-4c5b-b112-36a304b66dad`. XENO uses only the configured discovery and signing-key URLs. It checks the [signing key and issuer](https://learn.microsoft.com/en-us/entra/identity-platform/access-tokens#validate-the-issuer), tenant ID, application audience, token times and nonce. The browser session binds one-time state to an S256 PKCE verifier.

XENO saves the verified issuer and subject and pins refresh and reconnect to the account's authority. Existing consumer and tenant-specific connections can continue under `common` with the same application ID. A narrower host policy still has to allow the saved tenant. Reconnect with the original account after an invalid refresh grant. Changing the account or application ID requires a new connection and fresh MCP consent.

For authorization-code and device-code connections, XENO requires the selected permission and accepts only the bounded read set `Tasks.Read`, `Notes.Read` and `User.Read`. Previously consented read permissions do not expand the connection's MCP authority. Other Graph scopes are rejected.

For browser and device sign-in, XENO stores the sign-in method and uses the configured client ID and verified tenant for reconnect and refresh. Automatic refresh requires a valid refresh token from Microsoft for the configured client. Reconnect requires the original signed Microsoft issuer and subject. Each successful reconnect advances the connection generation, and downstream MCP clients need fresh consent. To use a different sign-in method or Microsoft application ID, register a separate connection. See [device-grant implementation and verification boundaries](GRAPH_DEVICE_GRANT.md).

### Profile-specific verification

| Profile | Delegated Graph scope | Read calls to verify after consent |
| --- | --- | --- |
| Microsoft To Do | `Tasks.Read` | List task lists, list tasks in one list, and read an individual task |
| Microsoft OneNote | `Notes.Read` | List notebooks, list sections in one notebook, and list page metadata in one section |

The Node and Workerd fixtures verify personal and organizational consent, tenant-pinned refresh, and MCP reads. The OAuth contract tests cover both profiles with public-client code redemption and refresh, the supported authority modes and rejection of invalid identity/scope grants. The public discovery documents and signing keys for `common`, `consumers` and `organizations` were checked without account authorization. Live consent and profile-specific reads require the configured Microsoft app and authorized personal or organizational Microsoft accounts. Complete a separate consent and connection-specific MCP grant for each profile you enable. [To Do task reads](https://learn.microsoft.com/en-us/graph/api/todotasklist-list-tasks?view=graph-rest-1.0) · [OneNote metadata reads](https://learn.microsoft.com/en-us/graph/onenote-get-content)
