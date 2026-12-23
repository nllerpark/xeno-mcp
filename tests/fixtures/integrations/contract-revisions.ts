import { expect } from "vitest";
import { mcpOrigin, origin } from "./host.js";

const firstSecret = "fixture-original-contract-key";
const scope = "clickup:read";
const get = (maxLength: number) => ({
  operationId: "ReadAccount",
  responses: { "200": { description: "Account", content: { "application/json": {
    schema: { type: "object", additionalProperties: false, properties: { name: { type: "string", maxLength } } }
  } } } }
});
const rootOperation = { get: { ...get(20), operationId: undefined } };
const originalPaths = {
  "/": rootOperation,
  "/v2/user": { get: get(20) },
  "/v2/list": { post: { operationId: "CreateList", responses: { "201": { description: "Created" } } } }
};
const changedPaths = {
  "/": rootOperation,
  "/v2/account": { get: get(30) },
  "/v2/list": { delete: { operationId: "DeleteList", responses: { "204": { description: "Deleted" } } } }
};
const specification = (paths: object, server = "https://api.clickup.com/api") => JSON.stringify({
  openapi: "3.1.0", info: { title: "Contract test API", version: "1" }, servers: [{ url: server }],
  components: { securitySchemes: { Authorization_Token: { type: "apiKey", in: "header", name: "Authorization" } } },
  security: [{ Authorization_Token: [] }], paths
});
const selectedOperations = [
  { operationKey: "GET /", effect: "write", explicitWriteApproval: true, explicitDestructiveApproval: false },
  { operationKey: "GET /v2/user", effect: "read", explicitWriteApproval: false, explicitDestructiveApproval: false },
  { operationKey: "POST /v2/list", effect: "write", explicitWriteApproval: true, explicitDestructiveApproval: false }
];
type Review = { review: string; configuration: string; rollbackRevision: number | null };

export async function contractRevisionTrace(dispatch: (request: Request) => Promise<Response>) {
  const command = async (body: object = {}) => (await dispatch(new Request(origin + "/__test", {
    method: "POST", body: JSON.stringify(body)
  }))).json();
  let cookie = (await command()).session;
  const post = (path: string, body: object = {}) => dispatch(new Request(origin + "/admin/connections/" + path, {
    method: "POST", headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1" },
    body: JSON.stringify(body)
  }));
  async function register(alias: string) {
    const response = await post("import", {
      alias, providerSubject: "private-clickup-test-account", serviceId: "clickup", credential: firstSecret,
      spec: specification(originalPaths), baseOrigin: "https://api.clickup.com", basePath: "/api",
      operations: selectedOperations, confirmDestination: true, allowWrite: true, allowDestructive: false
    });
    const data = await response.json();
    expect(response.status, JSON.stringify(data)).toBe(201);
    return data.connection;
  }
  const conn = await register("contract_target");
  const other = await register("contract_other");
  const id: string = conn.connectionId;
  const read = () => post(id + "/contract");
  const preview = (body: object) => post(id + "/contract-review", body);
  const apply = (review: Review, overrides: object = {}, target = id) => post(target + "/contract-apply", {
    review: review.review, configuration: review.configuration, rollbackRevision: review.rollbackRevision,
    confirm: true, approveWrites: true, approveDeletes: true, ...overrides
  });
  const grant = async (generation: number, generations?: number[]) => (await (await dispatch(new Request(origin + "/__grant", {
    method: "POST", body: JSON.stringify({ id, scope, generation, generations })
  }))).json()).token;
  const rpc = async (token: string, method: string, params?: object) => dispatch(new Request(mcpOrigin + "/mcp/c/" + id, {
    method: "POST", headers: { Authorization: "Bearer " + token, "Content-Type": "application/json",
      Accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params })
  }));
  const error = async (pending: Promise<Response>, status: number, code: string) => {
    const response = await pending;
    const text = await response.text();
    expect(response.status, text).toBe(status);
    expect(JSON.parse(text)).toMatchObject({ error: code });
    expect(text).not.toContain(firstSecret);
  };
  const reviewSpec = async (paths: object = changedPaths) => {
    const response = await preview({ spec: specification(paths) });
    const body = await response.json();
    expect(response.status, JSON.stringify(body)).toBe(200);
    expect(JSON.stringify(body)).not.toContain(firstSecret);
    return body;
  };
  const revision1 = await read();
  expect(revision1.headers.get("cache-control")).toBe("no-store");
  const initialContract = await revision1.json();
  expect(initialContract).toMatchObject({ contractRevision: 1, editable: true, history: [{ revision: 1 }] });
  const broaderScope = JSON.parse(initialContract.configuration);
  broaderScope.operations[0].requiredScope = "clickup:unapproved";
  await error(preview({ configuration: JSON.stringify(broaderScope) }), 409, "contract_scope_expansion");
  const otherAuth = JSON.parse(initialContract.configuration);
  otherAuth.auth = { type: "bearer", schemeName: "Authorization_Token" };
  await error(preview({ configuration: JSON.stringify(otherAuth) }), 409, "contract_identity_mismatch");
  const priorToken = await grant(1);
  const originalTools = (await (await rpc(priorToken, "tools/list")).json()).result.tools;
  const readTool = originalTools.find((tool: { name: string }) => tool.name.includes("read_account")).name;
  await error(preview({ spec: specification(changedPaths, "https://other.example/api") }), 409, "contract_identity_mismatch");
  await error(preview({ spec: specification(originalPaths) }), 409, "contract_unchanged");
  const privatePaths = { ...changedPaths, ["/" + firstSecret]: { get: { ...get(20), operationId: "SecretPath" } } };
  await error(preview({ spec: specification(privatePaths) }), 409, "contract_private_configuration");

  let review = await reviewSpec();
  expect(JSON.parse(review.configuration).operations).toContainEqual(expect.objectContaining({
    method: "GET", path: "/", effect: "write", requiredScope: "clickup:write"
  }));
  expect(review.diff).toMatchObject({
    added: [{ operationId: "DeleteList", after: { method: "DELETE", effect: "write", requiredScope: "clickup:write" } }],
    removed: [{ operationId: "CreateList" }],
    modified: [{ operationId: "ReadAccount", changedFields: ["path", "response"] }],
    requiresWrite: true, requiresDelete: true
  });
  await error(apply(review, { configuration: review.configuration + " " }), 409, "invalid_contract_review");
  await error(apply(review, {}, other.connectionId), 403, "invalid_contract_review");
  await error(apply(review, { approveWrites: false }), 400, "contract_approval_required");
  await error(apply(review, { approveDeletes: false }), 400, "contract_approval_required");
  cookie = (await command({ renewSession: true })).session;
  await error(apply(review), 403, "invalid_contract_review");
  review = await reviewSpec();
  await command({ time: 300_000 });
  await error(apply(review), 409, "invalid_contract_review");

  review = await reviewSpec();
  await command({ contractCredentialChange: id });
  await error(apply(review), 409, "stale_connection");
  review = await reviewSpec();
  await command({ mode: "contract-fail-history" });
  await error(apply(review), 500, "fixture_contract_write");
  expect(await (await read()).json()).toMatchObject({ contractRevision: 1, history: [{ revision: 1 }] });
  await command({ mode: "" });

  const beforeCalls = (await command()).stats.clickupReads;
  const mixedToken = await grant(1, [2, 1]);
  await command({ holdContractGrant: mixedToken, holdContractDispatch: id });
  const pendingDispatch = rpc(priorToken, "tools/call", { name: readTool, arguments: {} });
  const mixedDispatch = rpc(mixedToken, "tools/call", { name: readTool, arguments: {} });
  try {
    await expect.poll(async () => (await command()).heldDevice).toEqual(expect.arrayContaining(["contract", "contract-grant"]));
    const contenders = await Promise.all([apply(review), apply(review)]);
    expect(contenders.map(response => response.status).sort()).toEqual([200, 409]);
    const { connection } = await contenders.find(response => response.ok)!.json();
    expect(connection).toMatchObject({
      connectionId: id, alias: conn.alias, providerSubject: conn.providerSubject, providerId: conn.providerId,
      connectionGeneration: 2, contractRevision: 2, credentialVersion: 2, hasCredential: true
    });
  } finally {
    await command({ releaseDevice: "contract" });
    await command({ releaseDevice: "contract-grant" });
  }
  expect(await (await pendingDispatch).text()).toContain("stale_connection");
  expect(await (await mixedDispatch).text()).toContain("connection_generation_revoked");
  expect((await command()).stats.clickupReads).toBe(beforeCalls);
  await error(apply(review), 409, "stale_connection");
  const revisedToken = await grant(2);
  expect((await (await rpc(priorToken, "tools/list")).json()).result.tools).toEqual([]);
  expect((await rpc(revisedToken, "tools/list")).status).toBe(200);

  const history = await (await read()).json();
  expect(history.history).toMatchObject([{ revision: 2, generation: 2 }, { revision: 1, generation: 1 }]);
  const restore = await preview({ rollbackRevision: 1 });
  expect(restore.status).toBe(200);
  const restored = await apply(await restore.json(), { approveDeletes: false });
  expect(restored.status).toBe(200);
  expect((await restored.json()).connection).toMatchObject({
    connectionId: id, contractRevision: 3, connectionGeneration: 3, credentialVersion: 2
  });
  expect((await command({ inspect: id, inspectContractCredential: true })).contractCredentialCurrent).toBe(true);
  expect((await (await rpc(priorToken, "tools/list")).json()).result.tools).toEqual([]);
  expect((await (await rpc(revisedToken, "tools/list")).json()).result.tools).toEqual([]);
  expect((await (await read()).json()).history[0]).toMatchObject({ revision: 3, rollbackOf: 1 });
  for (let n = 4; n <= 8; n++) {
    const updated = await apply(await reviewSpec({
      ...changedPaths, "/v2/account": { get: get(n * 10) }
    }));
    expect(updated.status).toBe(200);
  }
  await command({ restart: true });
  const persisted = await (await read()).text();
  expect(persisted).not.toContain(firstSecret);
  expect(persisted).not.toContain("fixture-rotated-contract-key");
  expect(JSON.parse(persisted).history.map((entry: { revision: number }) => entry.revision)).toEqual([8, 7, 6, 5, 4]);
  await error(preview({ rollbackRevision: 1 }), 409, "contract_revision_not_found");

  const lastReview = await reviewSpec();
  await command({ holdContractDispatch: id });
  const pendingApply = apply(lastReview);
  try {
    await expect.poll(async () => (await command()).heldDevice).toContain("contract");
    cookie = (await command({ contractReset: true })).session;
  } finally {
    await command({ releaseDevice: "contract" });
  }
  expect((await pendingApply).status).toBe(409);
  expect((await apply(lastReview)).status).toBeGreaterThanOrEqual(400);
  await command({ releaseResetLock: true });
  expect((await (await read()).json()).contractRevision).toBe(8);
}
