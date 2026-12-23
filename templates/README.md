# Generic API templates

Start with the authentication supported by your API and the specification dialect you use. Each directory contains a credential-free `openapi.json` and an explicit read-only `policy.json` for the local compiler. Replace the `example.com` destinations, paths, scopes and secret-reference names with your reviewed API settings. The files are starters using reserved example domains, not endpoints to call.

| Authentication | OpenAPI 3.0 | OpenAPI 3.1 | Swagger 2.0 | Admin browser import |
| --- | --- | --- | --- | --- |
| None | [3.0](api/none/openapi-3.0/) | [3.1](api/none/openapi-3.1/) | [2.0](api/none/swagger-2.0/) | Yes |
| Custom header API key | [3.0](api/api-key-header/openapi-3.0/) | [3.1](api/api-key-header/openapi-3.1/) | [2.0](api/api-key-header/swagger-2.0/) | Yes |
| Raw Authorization API key | [3.0](api/raw-authorization/openapi-3.0/) | [3.1](api/raw-authorization/openapi-3.1/) | [2.0](api/raw-authorization/swagger-2.0/) | Yes |
| HTTP bearer | [3.0](api/bearer/openapi-3.0/) | [3.1](api/bearer/openapi-3.1/) | Unsupported | Yes, externally supplied opaque token |
| OAuth 2.0 authorization code + PKCE | [3.0](api/oauth2-code-pkce/openapi-3.0/) | [3.1](api/oauth2-code-pkce/openapi-3.1/) | Unsupported | Compiled host only |

Use **Import specification** in `/admin` to upload or paste a reviewed specification. **Create from template** generates editable JSON from the selected browser-supported dialect and authentication, a server URL and a GET path. Customize parameter definitions, header name and other details, inspect the specification, approve its destination, and select operations. All approvals start unchecked. Supply the credential separately after inspection. Browser import supports neither interactive upstream OAuth code exchange nor token refresh. For a short-lived bearer token, obtain it through your separately authorized provider workflow and reconnect with a fresh token when needed.

For compiled hosts, review and adapt the paired policy as well as the specification. The policy must pin the same server and exact operation allowlist. Use a service ID containing lowercase letters, digits and hyphens for generated Worker artifacts. OAuth code/PKCE templates require a provider-registered client and exact pinned issuer, authorization/token endpoints, client ID secret reference, optional client secret reference, concrete least-privilege scopes and callback setup. See [compiler documentation](../docs/COMPILER.md) and the [host contract](../docs/HOST_CONTRACTS.md). OAuth 1.0a has a reusable signing engine and Zotero-specific adapter; generic OpenAPI policy and browser import support are reference-only. Query/cookie API keys, Basic, client credentials, service-account JWT creation, request signing and ambiguous schemes are unsupported.

```sh
npm run build
npm run compiler:generate -- --spec templates/api/none/openapi-3.1/openapi.json --policy templates/api/none/openapi-3.1/policy.json --out generated/example
npm run templates:check
```

`npm run templates:generate` regenerates the tracked starters from `src/compiler/templates.ts`, shared with the admin UI. The generated policy explicitly selects one GET for local compiler verification; review the policy before use against any real provider.

Provider profiles live under [API examples](../examples/api/README.md). Deployment instructions live under [hosting examples](../examples/hosting/README.md). The legacy `deploy-to-cloudflare` directory remains available for compatibility with the existing installer workflow.
