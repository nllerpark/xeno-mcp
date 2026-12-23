import type { CompilerPolicy } from "../../../src/compiler/ir.js";

export const archiveOrigin = "https://archive.example";
const record = { name: "record", in: "path", required: true, schema: { type: "string", maxLength: 32 } };
const content = (field: string) => ({ "application/json": { schema: {
  type: "object", additionalProperties: false, required: [field],
  properties: { [field]: { type: "string", minLength: 1, maxLength: 128 } }
} } });
const requestBody = { required: true, content: content("title") };
const response = { description: "Completed", content: content("id") };
const write = { effect: "write", explicitWriteApproval: true } as const;
export const archive = {
  specInput: {
    openapi: "3.1.0", info: { title: "Archive", version: "1" }, servers: [{ url: archiveOrigin }],
    components: { securitySchemes: { bearer: { type: "http", scheme: "bearer" } } },
    security: [{ bearer: [] }],
    paths: {
      "/records": { post: { operationId: "CreateRecord", requestBody, responses: { "201": response } } },
      "/records/{record}": {
        patch: { operationId: "UpdateRecord", parameters: [record], requestBody, responses: { "200": response } },
        delete: { operationId: "DeleteRecord", parameters: [record], responses: { "204": { description: "Deleted" } } }
      },
      "/publish": { post: { operationId: "Publish", responses: { "200": response } } },
      "/legacy": { put: { operationId: "Legacy", requestBody, responses: { "200": response } } }
    }
  },
  policy: {
    serviceId: "archive", baseOrigin: archiveOrigin, basePath: "",
    auth: { type: "bearer", schemeName: "bearer", secretRef: "ARCHIVE_TOKEN" },
    allowWrite: true, allowDestructive: true, operations: [
      { ...write, operationKey: "CreateRecord", toolName: "create_record",
        batchEffect: { kind: "create", success: 201, replay: "never", transferField: "title" } },
      { ...write, operationKey: "UpdateRecord", toolName: "update_record",
        batchEffect: { kind: "update", success: 200, replay: "never", targetParam: "record" } },
      { ...write, operationKey: "DeleteRecord", toolName: "delete_record", requiredScope: "archive:remove",
        explicitDestructiveApproval: true,
        batchEffect: { kind: "delete", success: 204, replay: "never", targetParam: "record" } },
      { ...write, operationKey: "Publish", toolName: "publish", explicitDestructiveApproval: true,
        batchEffect: { kind: "custom", success: 200, replay: "never" } },
      { ...write, operationKey: "Legacy", toolName: "legacy" }
    ]
  } satisfies CompilerPolicy
};
