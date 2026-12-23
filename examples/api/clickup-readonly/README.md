# ClickUp REST v2 read-only profile

This local, operator-selected OpenAPI profile exposes eleven read tools using personal API token authentication. The API origin is fixed to `https://api.clickup.com`, with base path `/api`.

| Tool | Method and path |
| --- | --- |
| `clickup_get_authorized_user` | `GET /api/v2/user` |
| `clickup_get_authorized_workspaces` | `GET /api/v2/team` |
| `clickup_get_spaces` | `GET /api/v2/team/{team_id}/space` |
| `clickup_get_space` | `GET /api/v2/space/{space_id}` |
| `clickup_get_folders` | `GET /api/v2/space/{space_id}/folder` |
| `clickup_get_folder` | `GET /api/v2/folder/{folder_id}` |
| `clickup_get_lists` | `GET /api/v2/folder/{folder_id}/list` |
| `clickup_get_folderless_lists` | `GET /api/v2/space/{space_id}/list` |
| `clickup_get_list` | `GET /api/v2/list/{list_id}` |
| `clickup_get_tasks` | `GET /api/v2/list/{list_id}/task` |
| `clickup_get_task` | `GET /api/v2/task/{task_id}` |

All tools require `clickup:read`. The policy uses `apiKeyAuthorization`, which binds the named `Authorization_Token` security scheme to `CLICKUP_API_TOKEN` in the host's secret store. The personal API token is the exact outgoing Authorization value. The host validates the value as a nonempty, comma-free, visible ASCII string of at most 4,096 characters. OAuth access tokens with a scheme prefix require a separately supported OAuth or HTTP bearer profile.

Generate the host artifacts locally from the repository root.

```sh
npm run build
npm run compiler:generate -- --spec examples/api/clickup-readonly/openapi.json --policy examples/api/clickup-readonly/policy.json --out generated/clickup
```

The generator emits a credential-free IR plus Node and Worker entrypoints that look up `CLICKUP_API_TOKEN` by name. The control plane can also store a connection-specific API key encrypted with owner/connection/provider/subject-bound AAD using its existing authenticated credential routes. Each connection requires explicit downstream consent.

## Official source and adaptation

Source retrieved 2026-12-22 from the official [ClickUp OpenAPI download page](https://developer.clickup.com/docs/open-api-spec), following its [v2 JSON specification link](https://developer.clickup.com/openapi/clickup-api-v2-reference.json). The downloaded bytes were 529,801 bytes with SHA-256 `1719294ea0236399bad79c8f102ea9a65e88b00c7851fe999bd901e6d63684de`. The document identified itself as OpenAPI 3.1.0, ClickUp API v2 Reference version 2.0, with 138 supported-method operations. Its root security requirement was `[{"Authorization_Token":[]}]`, with `type: apiKey`, `in: header`, `name: Authorization`.

The profile retains eleven documented paths, their operation IDs and the declared auth scheme. The user and workspace responses use explicit closed objects, array limits and string bounds. The user schema accepts both the source schema's `timezeone` spelling and its example's `timezone` spelling. The two authorization responses account for nullable profile and workspace fields, and the workspace response describes member roles, invitation metadata and the optional inviter object. The nine navigation/task reads use bounded identifiers and query arguments and return byte-bounded, untrusted JSON. Synthetic fixtures cover the authorization response variants documented by ClickUp and other integrations. [ClickUp OpenAPI](https://developer.clickup.com/openapi/clickup-api-v2-reference.json), [Airbyte response schemas](https://github.com/airbytehq/airbyte/blob/master/docs/ai-agents/connectors/clickup-api/REFERENCE.md#user), [BlinkOps workspace response example](https://docs.blinkops.com/docs/integrations/clickup/actions/list-authorized-workspaces-teams).

The official [authentication guide](https://developer.clickup.com/docs/authentication) distinguishes personal API tokens sent directly in Authorization from OAuth access tokens sent with a Bearer prefix. The official endpoint references are [Get Authorized User](https://developer.clickup.com/reference/getauthorizeduser) and [Get Authorized Workspaces](https://developer.clickup.com/reference/getauthorizedteams).

## Unsupported parts of the full specification

The full source exceeds XENO's 512 KiB raw document limit. It includes a server `variables` object, references into `#/paths/...`, schema combinators, multi-type arrays including nullable fields, multipart and form-encoded requests, and header parameters. These remain subject to XENO's existing fail-closed compiler rules. The source also describes OAuth using a personal-token header scheme and a separate unauthenticated token acquisition operation. XENO does not infer OAuth authorization-code semantics from that description or expose the token endpoint through this profile.

The bounded user/workspace schemas reject unexpected fields, null values in fields without explicit nullability, out-of-range lengths and oversized arrays. Live compatibility depends on account-specific response variants and token permissions. The personal API token may itself have broader provider privileges than XENO's read-only operation allowlist.

## Browser registration

Open `/admin`, expand **Import specification**, then upload this `openapi.json`. Inspect the destination and select the read operations you need. Enter an account identifier and paste the personal API token into the separate password field. XENO uses the encrypted connection vault and the selected allowlist. A separate [task CRUD profile](../clickup-task-crud/README.md) requires explicit write and DELETE permissions.
