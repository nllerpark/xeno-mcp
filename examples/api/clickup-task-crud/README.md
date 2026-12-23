# ClickUp REST v2 task CRUD profile (explicit opt-in)

This separate bounded profile exposes only task reads, creation, update and deletion at `https://api.clickup.com/api`. The [read-only profile](../clickup-readonly/README.md) covers workspace navigation and retains its zero-write configuration.

| Tool | Method and path | Scope |
| --- | --- | --- |
| `clickup_get_tasks` | `GET /v2/list/{list_id}/task` | `clickup:read` |
| `clickup_get_task` | `GET /v2/task/{task_id}` | `clickup:read` |
| `clickup_create_task` | `POST /v2/list/{list_id}/task` | `clickup:write` |
| `clickup_update_task` | `PUT /v2/task/{task_id}` | `clickup:write` |
| `clickup_delete_task` | `DELETE /v2/task/{task_id}` | `clickup:write` |

Create and update accept closed JSON bodies containing a bounded subset of the documented fields (`name`, `description`, `status`, `priority`, `archived`, `due_date`, `start_date`, `time_estimate`, `assignees`). Create requires `name` and also accepts `due_date_time` to preserve an explicit due time. Native task IDs and decimal list identifiers are used. The compiler attaches the exact server-managed `Content-Type: application/json` declared by the DELETE operation. DELETE accepts the documented bodyless HTTP 204. Complex custom fields, nullable clearing, custom task IDs, attachment uploads and additional resource mutations are outside this profile. Response payloads are byte-bounded untrusted JSON because ClickUp's full task schemas contain unsupported heterogeneous and nullable fields.

Create accepts an optional array of up to 100 positive int32 user IDs, such as `"assignees": [12345]`. Update accepts `"assignees": {"add": [12345], "rem": []}` and requires both arrays when the assignment field is present. Read the task back to confirm the result. For an existing connection, register the reviewed contract under a fresh alias. The replacement’s new connection ID requires fresh MCP consent. Existing connections continue to enforce their saved request schemas.

The local policy explicitly opts in to the three write operations and separately approves destructive DELETE. For direct browser registration, upload `openapi.json` in `/admin`, select the intended operations in the Write and Delete categories or advanced individual controls, and explicitly confirm destructive DELETE if selected. The browser submits the required global and per-operation approvals. Subsequent MCP OAuth consent grants read and write scopes independently. The API token is an opaque raw Authorization value. XENO dispatches at most once per tool call and reports a timed-out or disconnected write as an unknown outcome.

To generate local host artifacts using the explicit CRUD policy:

```sh
npm run build
npm run compiler:generate -- --spec examples/api/clickup-task-crud/openapi.json --policy examples/api/clickup-task-crud/policy.json --out generated/clickup-task-crud
```

Source is the same [official v2 reference JSON](https://developer.clickup.com/openapi/clickup-api-v2-reference.json) recorded in the read-only profile. On 2026-12-22, the fetched document was 529,801 bytes with SHA-256 `1719294ea0236399bad79c8f102ea9a65e88b00c7851fe999bd901e6d63684de`. The documented operations are Get Tasks, Get Task, Create Task, Update Task and Delete Task. All CRUD tests use synthetic tokens and mock responses. Live provider acceptance and account-specific constraints remain unverified.
