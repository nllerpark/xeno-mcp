# Updating an API specification

Open **Connected Services** in `/admin` and choose **Edit API specification** on the connection. The edit keeps the connection ID, alias, account and current credential. The MCP URL stays the same. Newly approved operations use that credential.

1. Paste or load an OpenAPI 3.0/3.1 or Swagger 2.0 specification in JSON or YAML up to 512 KiB. Include every operation you want to keep, up to 64. Remove other operations from the submitted file and keep credentials out of it.
2. Choose **Inspect changes**. Review added, removed and changed operations, including their HTTP method, path, tool name, effect and required scope. Expand schema comparisons to check changed parameters and request or response constraints. The reviewed configuration shows the complete resulting contract. The editor classifies new GET and HEAD operations as reads. To declare a side-effecting GET or HEAD as a write, use the reviewed XENO v1 configuration API.
3. Confirm the reviewed changes. Approve write operations and destructive DELETE operations separately when present in the reviewed version.
4. Choose **Apply changes**. After XENO confirms the new version, reconnect and authorize each MCP client again. Access granted for earlier versions ends when the edit succeeds.

The editor is available for active connections with supported, portable API contracts. Managed Microsoft and Zotero profiles use their provider setup. The edit must keep the service, HTTPS origin, base path and authentication strategy of the connection. It can only use scopes within the permissions already approved for that connection. A new destination, authentication strategy or broader provider permissions require a separate setup.

## Restore a previous version

Open **Version history** in the editor and choose **Review restoring version** on the version you want. Check the diff against the current version and give fresh approvals. **Restore as new version** copies the earlier API contract into a new version using the current credential. Reconnect and authorize MCP clients again after the restoration. Version history records the version restored and keeps the five newest versions, including the current version.

Reviews expire after five minutes and are tied to the current owner session, connection and exact candidate. Review again after a session, connection or credential change. If a save response is interrupted, close the dialog to refresh the dashboard and check **Version history** before starting a new review.

## Admin API

Send same-origin JSON POSTs to `/admin/connections/{id}` with a current owner session and `X-Xeno-Control-Plane: 1`. The three actions accept fields in the JSON body and return no-store responses.

| Action | Request and result |
| --- | --- |
| `/contract` | Send `{}` to get the current revision, edit availability, configuration when available and version history. |
| `/contract-review` | Send exactly one of `spec` with the OpenAPI text, `configuration` with a supported XENO v1 API configuration, or `rollbackRevision` with the earlier revision number. The response contains a diff, current revision, expiration time, exact `configuration` and temporary `review` value. |
| `/contract-apply` | Send the exact reviewed `configuration` and `review` values, `confirm: true`, and `approveWrites: true` and `approveDeletes: true` when required by the diff. Include the reviewed `rollbackRevision` for a restoration. On success, the response contains the updated connection summary. |

Keep the review value in the current owner session. An expired review or a connection changed by another action requires a new review. A successful edit or restoration advances both the API contract version and the connection generation. It takes fresh MCP consent to authorize tools under that generation.
