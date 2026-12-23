# Connect Zotero and Microsoft to XENO

Sign in to your XENO owner dashboard at `/admin` and select **Connect a provider account**. If you have a fresh instance, enroll its owner first. [Self-hosting and owner enrollment](SELF_HOSTING.md)

The examples use `example.invalid`, sample connection aliases, and the inactive code `SAMPLE-00`. Use the credentials and device code from your own sign-in.

## Zotero personal library

<!-- capture:zotero-key -->

![Zotero personal library connection with a sample alias and empty key field](images/provider-setup/zotero-key.png)

<!-- /capture:zotero-key -->

[Open the Zotero key form demo](images/provider-setup/previews/zotero-key.html). The personal-library key field is empty.

1. In the intended Zotero account, create a dedicated key for XENO. Enable **Personal Library** read access and enable note access only if you need note content. Leave writes and group-library permissions off. [Zotero API key settings](https://www.zotero.org/settings/keys) · [Zotero Web API authentication](https://www.zotero.org/support/dev/web_api/v3/basics#authentication)
2. In XENO, find **Zotero personal library**. Enter an alias such as `demo_zotero`, paste the key into **Personal API key** and choose **Verify key and connect**. Keep the key in that password field.
3. Choose an optional icon or select **Skip for now**. Look for the new alias under **Connected Services**. This profile reads items and collections. XENO verifies personal library access and checks note access separately.

### Set up Zotero OAuth

1. Open **Provider settings** under **Connected Services**. Copy the callback URL and register it with your [Zotero OAuth app](https://www.zotero.org/oauth/apps). Use the HTTPS admin origin shown on the page.
2. Register an owner passkey under **Security** if needed. In **Provider settings**, verify with the passkey and enter the app’s client key and client secret in the two password fields. Choose **Save credentials**. XENO checks the app with Zotero when you start a sign-in.
3. Open **Connect provider accounts** and choose **Connect with Zotero OAuth**. A personal API key remains an option without an OAuth app.

To rotate the vault pair, verify again, enter both new values, confirm the replacement and select **Replace credentials**. To remove it, verify, expand **Remove stored credentials** and confirm removal. Each change invalidates unfinished personal-library sign-ins. Existing library credentials and MCP grants stay in place. Revoking access at Zotero is a separate action.

If the host supplies either app field, the owner page is read-only. [Host configuration and legacy sign-in](RELEASE_AND_PROVIDER_SETUP.md#zotero-personal-library)

## Microsoft To Do and OneNote

**Provider settings** shows whether device sign-in uses the official XENO public client, a host override or is unavailable. It also shows the authority and separate browser OAuth status. Device sign-in needs no client secret.

<!-- capture:microsoft-options -->

![Provider setup with Zotero, Microsoft To Do device sign-in, and Microsoft OneNote](images/provider-setup/microsoft-options.png)

<!-- /capture:microsoft-options -->

The To Do card leads with device-code sign-in. The demo shows the expanded **Use an Access Token instead** form with an empty token field. [Microsoft connection options demo](images/provider-setup/previews/microsoft-options.html)

1. Choose **Microsoft To Do** or **Microsoft OneNote**, open **Choose a connection alias (optional)** if you want a name such as `demo_todo`, and select **Connect Microsoft To Do with a device code** or the equivalent OneNote button. To Do reads task lists and tasks with `Tasks.Read`. OneNote reads notebook, section and page metadata with `Notes.Read`. The built-in profiles expose read operations.
2. On the code screen, open Microsoft’s verification page. Enter only the code from the XENO sign-in you just started, sign in to the intended Microsoft account, and review the requested permission. An organization may restrict device sign-in or require administrator approval. [Microsoft device login](https://microsoft.com/devicelogin) · [Microsoft device authorization](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-device-code)
3. Keep the XENO page open until it reports that the account connected. Choose **Cancel sign-in** to end the pending attempt, or start again from XENO if the code expires. Use **Continue to appearance** to choose an optional icon, then verify the alias under **Connected Services**.

<!-- capture:microsoft-device -->

![Microsoft device sign-in showing the verification link and sample code SAMPLE-00](images/provider-setup/microsoft-device.png)

<!-- /capture:microsoft-device -->

[Open the Microsoft device code demo](images/provider-setup/previews/microsoft-device.html). The screen shows the verification link, the waiting status and **Cancel sign-in**.

Sign in with your existing Microsoft account from Microsoft’s verification page. XENO uses its official public client by default. The OAuth connection can refresh its access token while Microsoft permits it; revocation or account policy can require sign-in again. Operators can override the client or authority. Browser authorization-code sign-in is available with a separately configured app and its registered redirect URI. [Microsoft operator setup](RELEASE_AND_PROVIDER_SETUP.md#device-code-sign-in)

### On a phone

<!-- capture:microsoft-device-mobile -->

![Microsoft device sign-in at mobile width in dark mode](images/provider-setup/microsoft-device-mobile.png)

<!-- /capture:microsoft-device-mobile -->

[Open the mobile device code demo](images/provider-setup/previews/microsoft-device-mobile.html). The preview shows the form at up to 390 pixels wide. During sign-in, the Microsoft verification link opens a separate tab. Return to the XENO tab to check the result.

### Manual Access Token

Expand **Use an Access Token instead** when you already have a delegated access token for the public Microsoft Graph API from a client authorized for your account. It needs `User.Read` and either `Tasks.Read` for To Do or `Notes.Read` for OneNote. Paste the token value into the password field and select **Verify and connect with Access Token**. App-only credentials cannot verify a signed-in user. [Microsoft Graph authentication and permissions](https://learn.microsoft.com/en-us/graph/auth/auth-concepts)

XENO uses a manually supplied token for up to one hour from verification. Microsoft can expire or revoke it earlier. The manual connection has no automatic refresh. Use **Replace Access Token** for the same account, then authorize your MCP client again. To switch accounts or sign-in methods, create a separate connection. [Manual Access Token behavior](GRAPH_ACCESS_TOKEN.md)

## Connection icons

Choose a PNG, JPEG or static WebP from your device, up to 5 MiB. Check the square preview, then select **Save icon** or **Cancel preview**. To return later, select **Add icon** or **Change icon** on the connection card. **Restore default icon** removes the custom image and brings back the built-in mark. Icon changes affect appearance only.

<!-- capture:zotero-icon-setup -->

![Optional icon step after connecting the example Zotero library](images/provider-setup/zotero-icon-setup.png)

<!-- /capture:zotero-icon-setup -->

[Open the Zotero appearance step](images/provider-setup/previews/zotero-icon-setup.html).

<!-- capture:microsoft-icon-settings -->

![Example Microsoft To Do connection with a custom image and a Restore default icon button](images/provider-setup/microsoft-icon-settings.png)

<!-- /capture:microsoft-icon-settings -->

[Open the Microsoft icon settings example](images/provider-setup/previews/microsoft-icon-settings.html).

<!-- capture:microsoft-icon-restored -->

![Example Microsoft To Do connection after restoration of its default icon](images/provider-setup/microsoft-icon-restored.png)

<!-- /capture:microsoft-icon-restored -->

[See the restored Microsoft default](images/provider-setup/previews/microsoft-icon-restored.html).

## Domain setup and provider settings

<!-- capture:domain-setup -->

![Domain setup for Cloudflare with or without an account, or self-hosted HTTPS](images/provider-setup/domain-setup.png)

<!-- /capture:domain-setup -->

[Open the domain setup example](images/provider-setup/previews/domain-setup.html). Both installers offer the same planner at `/domains`. Follow the [domain migration checklist](DOMAINS.md) for existing instances.

<!-- capture:domain-preview -->

![Review of the example HTTPS addresses, passkey RP ID, MCP resource and exact provider callbacks](images/provider-setup/domain-preview.png)

<!-- /capture:domain-preview -->

[Review the sample configuration](images/provider-setup/previews/domain-preview.html) before downloading. The installer has no authority to change the live addresses.

<!-- capture:provider-settings -->

![Provider settings with empty Zotero OAuth credentials and Microsoft sign-in options](images/provider-setup/provider-settings.png)

<!-- /capture:provider-settings -->

[Open the provider settings example](images/provider-setup/previews/provider-settings.html). Register the exact admin callback with Zotero. Microsoft device sign-in uses a separate flow.

## Reconnect an MCP client to XENO

<!-- capture:client-access -->

![XENO client access instructions for reconnecting an MCP client and reviewing permissions](images/provider-setup/client-access.png)

<!-- /capture:client-access -->

[Open the client access example](images/provider-setup/previews/client-access.html). Go to **XENO client access** on the dashboard. In the AI app, reconnect to the same resource. After a domain move, replace the endpoint and re-register the client. If the client caches its old registration, remove that saved XENO entry and add it again. Keep a single-connection client on its own endpoint.

Sign in to XENO if asked. For a recently expired approval, choose **Review a new consent request** when offered. Review the resource and scopes again before approving. If the client stopped waiting or the session cookie is gone, start a new request in the client. Check the outcome of any interrupted writes before retrying. Provider credentials belong in the provider setup flow only.

## Connected Services and MCP consent

<!-- capture:connected-services -->

![XENO dashboard with an active Zotero connection and a Microsoft To Do connection that needs sign-in](images/provider-setup/connected-services.png)

<!-- /capture:connected-services -->

Each card’s **Approved scopes** list shows the connection’s approved access. Microsoft connections may show provider scopes such as `Tasks.Read`. These are distinct from the generation-bound scopes granted to MCP clients. [Connected Services demo](images/provider-setup/previews/connected-services.html)

1. In **Connected Services**, open **Details & access** for the alias you want. Configure your MCP client with the per-connection endpoint using your instance’s origin, or use the unified endpoint listed on the dashboard. The client discovers XENO’s downstream scopes through the endpoint’s OAuth metadata.
2. When the MCP client opens XENO’s **Authorize MCP Client** screen, verify the client, target resource and requested scope. Approve the selected connection’s read scope if it matches your intent. Each client grant is bound to the current connection generation. After applying or restoring a connection contract, authorize each MCP client again with fresh consent.
3. Verify access with a read, such as listing Zotero collections, Microsoft To Do lists or OneNote notebooks.

| Action | When to use it |
| --- | --- |
| **Duplicate** | Set up a different account with the same reviewed tools. Use a new alias and grant MCP access separately. |
| **Reconnect** | Sign in again or supply a replacement Zotero key for the same account. The connection and MCP endpoint stay the same. XENO invalidates existing grants for that connection, so authorize your client again. |
| **Refresh credentials** | Renew the provider token on an active OAuth connection. If the connection asks for sign-in, reconnect with the original account and authorize your MCP client again. |
| **Export configuration** | Choose **Download JSON** to save the reviewed configuration. The export omits stored credentials and client grants. Review it before sharing. |
| **Import connection configuration** | Upload a XENO JSON export on the same or another instance. Review the destination, authentication and tools, set a new alias, connect the account, and grant MCP access afresh. |

[Managing connections](CONNECTION_LIFECYCLE.md)


<!-- capture:connection-access-dark -->

![Dark XENO dashboard with scopes, connection activity, and Microsoft refresh credentials](images/provider-setup/connection-access-dark.png)

<!-- /capture:connection-access-dark -->

[Open the connection details example](images/provider-setup/previews/connection-access-dark.html). The activity section lists the most recent recorded update for each connection it shows. Use Ctrl+K or ⌘K to focus search on the live dashboard.

## Scholarly search and usage captures

[Academic Search, Zenodo and sanitized usage screenshots](SCHOLARLY_SEARCH.md)
