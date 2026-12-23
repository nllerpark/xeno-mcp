# Zotero and Microsoft API examples

For account connection steps and screenshots, use the [visual setup guide](../../docs/PROVIDER_SETUP_GUIDE.md).

| Service | Account setup | API reference |
| --- | --- | --- |
| Zotero | Connect a personal-library key, or use a configured Zotero OAuth app | [Declarative adapter reference](zotero/README.md) |
| Microsoft Graph | Use XENO device-code sign-in for To Do or OneNote | [Generic profile read with an existing bearer token](microsoft-graph/README.md) |

The profiles preserve the compiler's explicit origin and operation checks and return bounded untrusted JSON. Local compiler and synthetic-provider tests cover the examples; live access depends on the connected account and its permissions.

## Compile the Microsoft Graph bearer example

The generic compiler example below reads the signed-in user's profile with an already acquired delegated `User.Read` token. For managed To Do or OneNote sign-in and token refresh, follow the visual setup guide above.

From the repository root:

```sh
npm run build
npm run compiler:generate -- --spec examples/api/microsoft-graph/openapi.json --policy examples/api/microsoft-graph/policy.json --out generated/microsoft-graph
```

Alternatively, upload the Microsoft Graph `openapi.json` to the admin **Import specification** form. Inspect the service and HTTPS endpoint, select the profile-read operation, and enter a service ID, unique connection alias and account identifier. Supply the already authorized token in the separate credential field, then approve the connection-specific read grant for the MCP client.

The compiled-host policy uses a host secret reference. Keep token values out of specifications and policy files. Generic bearer import stores and attaches the supplied token; it does not acquire a token, verify the provider identity, or refresh the token automatically.
