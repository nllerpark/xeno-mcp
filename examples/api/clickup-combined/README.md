# ClickUp REST v2 combined profile

Register one connection for the eleven workspace navigation/task reads and three task mutation operations from the existing [read-only](../clickup-readonly/README.md) and [task CRUD](../clickup-task-crud/README.md) profiles. The combined specification pins `https://api.clickup.com/api`, uses the same raw `Authorization_Token` API key scheme, and includes the bounded assignment fields from the task CRUD profile.

| Category | Operations |
| --- | --- |
| Read (11) | Get authorized user, workspaces, spaces, space, folders, folder, lists, folderless lists, list, tasks, task |
| Write (2) | Create task, update task |
| Delete (1) | Delete task |

Upload `openapi.json` to your instance's `/admin`. Inspect and approve the exact destination, select the required authentication and operations, and enter the personal API token separately. All categories start unchecked. Use the Read category for read-only registration. Write selection explicitly approves the selected write operations, and DELETE selection requires the separate destructive confirmation. Advanced controls permit individual selections and reclassification of side-effecting reads. New connections require their own downstream OAuth consent.

Use authorized user and workspace reads to find numeric assignee IDs. Create takes an optional array of positive int32 IDs. Update takes an optional closed object with both `add` and `rem` arrays. Each array accepts at most 100 IDs. Verify the result with Get Task. Register the updated contract under a fresh alias if an existing connection needs assignment. The replacement’s new connection ID requires fresh MCP consent. Existing connections continue to enforce their saved request schemas.

The included **explicit full-access example policy** selects all 14 operations and opts in to task creation, update and deletion. Review and narrow it before generating artifacts for an actual account.

```sh
npm run build
npm run compiler:generate -- --spec examples/api/clickup-combined/openapi.json --policy examples/api/clickup-combined/policy.json --out generated/clickup-combined
```

The authorization reads use closed response schemas with explicit nullable fields and bounded workspace membership records. See the [read-only profile sources](../clickup-readonly/README.md#official-source-and-adaptation).

The control plane applies the corrected response validators when dispatching the two original browser-imported authorization reads. It matches the exact legacy schemas and the pinned ClickUp origin, method, path and authentication scheme. The upgrade takes effect on the next call using the existing connection, encrypted credential and OAuth grant. The stored manifest requires no rewrite. To update a standalone generated adapter, rebuild its artifacts from this specification.
