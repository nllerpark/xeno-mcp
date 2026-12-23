# ClickUp hierarchy profile

This opt-in example adds Create Space, Create Folder, Create List and Create Folderless List alongside ClickUp navigation, task creation and task assignment. The fixed provider origin is `https://api.clickup.com/api`. Import `openapi.json` and approve only the operations you need before supplying a ClickUp personal API token. Existing connections gain new operations through an owner-approved contract update or a new registration and fresh MCP consent.

A space requires `name`, `multiple_assignees`, and `features`. Folders and lists require `name`. This example supports top-level folders and optional numeric list owners. Create Task accepts an assignee array. Update Task accepts separate `add` and `rem` arrays. The batch validates IDs against the saved contract before dispatch.

The included `policy.json` explicitly selects the listed write operations for compilation. Review and narrow it to the intended connection. Use [bounded batches](../../../docs/BOUNDED_BATCHES.md) to review a dependent plan and execute it with durable receipts.

```sh
npm run build
npm run compiler:generate -- --spec examples/api/clickup-hierarchy/openapi.json --policy examples/api/clickup-hierarchy/policy.json --out generated/clickup-hierarchy
```

- [Create Space](https://developer.clickup.com/reference/createspace)
- [Create Folder](https://developer.clickup.com/reference/createfolder)
- [Create List](https://developer.clickup.com/reference/createlist)
- [Create Folderless List](https://developer.clickup.com/reference/createfolderlesslist)
