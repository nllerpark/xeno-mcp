import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import type { HttpFetchRequest } from "../src/core/runtime.js";
import { XenoError } from "../src/core/types.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { executePlan, type Execution } from "../src/services/batch/executor.js";
import { referencePlanSchema, validatePlan, type Node } from "../src/services/batch/plan.js";
import { isCanonicalExistingLocator } from "../src/services/batch/reference.js";
import { batchOrigin, createBatchFixture } from "./fixtures/integrations/batch-host.js";

const locator = "https://app.box.com/file/123456789";
const reference = (url = locator) => ({ kind: "existing_locator", url, to: "description", allowMetadataDisclosure: true });
const record = (id = "record", target = "41", connection = "clickup_tasks") => ({
  id, operation: "clickup_create_task", connection, target, intent: "reviewed-locator-intent-" + id,
  body: { name: "Reviewed destination " + id, description: locator }, reference: reference()
});

async function fixture() {
  const driver = new NodeSqliteDriver(":memory:");
  const send = createBatchFixture(driver);
  const post = (path: string, body: unknown, token?: string) => send(new Request(batchOrigin + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: JSON.stringify(body)
  }));
  const setup = await post("/fixture/setup", {
    spec: JSON.parse(readFileSync("examples/api/clickup-hierarchy/openapi.json", "utf8")),
    policy: JSON.parse(readFileSync("examples/api/clickup-hierarchy/policy.json", "utf8"))
  });
  expect(setup.status).toBe(200);
  const state = async (change: object = {}) => (await post("/fixture/state", change)).json();
  const call = async (name: string, args: unknown, token = "mcp-unified"): Promise<any> => {
    const response = await post("/mcp", {
      jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args }
    }, token);
    const text = await response.text();
    expect(text).not.toMatch(/test-graph-(?:delegated|managed)-token|test-clickup-raw-key|test-zotero-read-key|test-catalog-secret|test-archive-bearer/);
    const rpc = JSON.parse(text);
    if (!rpc.result?.content) return { failure: true, error: rpc.error };
    try { return { failure: !!rpc.result.isError, ...JSON.parse(rpc.result.content[0].text) }; }
    catch { return { failure: true, text: rpc.result.content[0].text }; }
  };
  const tools = async (token = "mcp-unified") => {
    const response = await post("/mcp", { jsonrpc: "2.0", id: 1, method: "tools/list" }, token);
    expect(response.status).toBe(200);
    return (await response.json()).result.tools as { name: string; description: string; inputSchema: any }[];
  };
  await state({ clearWire: true });
  return {
    driver, state, call, tools,
    prepare: (nodes: object[], token?: string) => call("prepare_reference_batch_write", { nodes }, token),
    execute: ({ plan, approval }: any, token?: string) => call("execute_unified_batch_write", { plan, approval }, token),
    receipts: (approval: string) => call("unified_batch_receipts", { approval })
  };
}

it("accepts only exact existing locators without parser normalization or sharing capabilities", () => {
  for (const url of [locator, "https://tenant-a.app.box.com/file/1", "https://a.app.box.com/file/99999999999999999999"]) {
    expect(isCanonicalExistingLocator(url), url).toBe(true);
  }
  for (const url of [
    "http://app.box.com/file/1", "HTTPS://app.box.com/file/1", "https://APP.box.com/file/1",
    " https://app.box.com/file/1", locator + "\n", locator + " ", locator + "?", locator + "#",
    locator + "?download=1", locator + "#preview", "https://app.box.com:443/file/1",
    "https://user@app.box.com/file/1", "https://user:pass@app.box.com/file/1",
    "https://app.box.com./file/1", "https://app.box.com.example/file/1", "https://a.b.app.box.com/file/1",
    "https://-tenant.app.box.com/file/1", "https://tenant_.app.box.com/file/1",
    "https://" + "a".repeat(64) + ".app.box.com/file/1", "https://app.box.com/s/fixture-capability",
    "https://app.box.com/shared/static/fixture.pdf", "https://app.box.com/file/1/download",
    "https://app.box.com/file/1/", "https://app.box.com/file/01", "https://app.box.com/file/0",
    "https://app.box.com/file/123456789012345678901", "https://app.box.com/file/%31",
    "https://app.box.com/other/../file/1", "https://app.box.com/file/../file/1",
    "https://app.box.com/%66ile/1", "https://app.box.com\\file\\1", "https://app.box.com/file/1\u0000"
  ]) expect(isCanonicalExistingLocator(url), url).toBe(false);
});

it("requires strict reference mode, exact catalog field and body, and a literal create destination", () => {
  const node = record();
  expect(validatePlan({ nodes: [node] }, "unified", true).nodes[0]?.reference).toEqual(reference());
  expect(referencePlanSchema.safeParse({ nodes: [] }).success).toBe(false);
  expect(referencePlanSchema.safeParse({ nodes: Array.from({ length: 21 }, (_, i) => record("r" + i)) }).success).toBe(false);
  for (const bad of [
    { ...node, reference: { ...reference(), allowMetadataDisclosure: false } },
    { ...node, reference: { ...reference(), allowMetadataDisclosure: "true" } },
    { ...node, reference: { ...reference(), kind: "copy_contents" } },
    { ...node, reference: { ...reference(), extra: "not-reviewed" } },
    { ...node, reference: { ...reference(), to: "name" } },
    { ...node, body: { ...node.body, description: locator + "\n" } },
    { ...node, body: { ...node.body, description: "See " + locator } },
    { ...node, body: { ...node.body, description: locator + "?download=1" }, reference: reference(locator + "?download=1") },
    { ...node, target: { from: "parent", field: "id" } },
    { ...node, operation: "clickup_update_assignees", target: "task_10", body: { assignees: { add: [1], rem: [] } } },
    { ...node, operation: "compiled_write", connection: "archive", tool: "create_record", target: undefined,
      body: { title: locator }, reference: { ...reference(), to: "title" } },
    { ...node, operation: "clickup_task", target: "task_10", body: undefined, intent: undefined }
  ]) expect(() => validatePlan({ nodes: [bad] }, "unified", true)).toThrow();
  const source = { id: "source", connection: "zotero_items", operation: "zotero_item", target: "ABCDEFGH" };
  expect(() => validatePlan({ nodes: [source, { ...node, after: ["source"],
    transfer: { from: "source", field: "title", to: "name", allowCrossProvider: true }
  }] }, "unified", true)).toThrow();
});

it("prepares through the registered tool with zero provider I/O and executes one reviewed write", async () => {
  const f = await fixture();
  try {
    const tool = (await f.tools()).find(tool => tool.name === "prepare_reference_batch_write");
    expect(tool).toBeDefined();
    expect(tool!.inputSchema.properties.nodes.items.required).toContain("reference");
    expect(tool!.description).toContain("reference.to=description");
    expect(tool!.description).toContain("https://app.box.com/file/<id>");
    expect((await f.tools("mcp-limited")).some(tool => tool.name === "prepare_reference_batch_write")).toBe(false);
    const review = await f.prepare([record()]);
    expect(review).toMatchObject({ failure: false, referenceReview: {
      mode: "reference_only", sourceApiCalls: 0, sourceAcl: "not_inspected", recipientAccess: "not_verified",
      sourceResource: "not_queried", destinationVisibility: "not_verified", accountPlan: "not_queried",
      paidNativeIntegrationRequired: false, publicLinkCreationRequested: false, sourcePermissionMutationRequested: false,
      sourceContentReadRequested: false, copiedData: ["existing_locator", "reviewed_destination_fields"]
    } });
    expect(review.plan.nodes[0].body).toEqual(record().body);
    expect((await f.state()).wire).toEqual([]);
    expect(await f.execute(review)).toMatchObject({ failure: false, complete: true, logicalRequests: 1, httpRequests: 1,
      items: [{ id: "record", state: "ok", resourceId: "task_10" }] });
    expect((await f.state()).wire).toEqual([{
      method: "POST", url: "https://api.clickup.com/api/v2/list/41/task", body: record().body
    }]);
    expect(await f.receipts(review.approval.id)).toMatchObject({ receipts: [
      { node: "record", state: "acknowledged", resourceId: "task_10", status: 200 }
    ] });
  } finally { f.driver.close(); }
});

it("binds the reviewed title, locator, destination, alias and mode to the approval digest", async () => {
  const f = await fixture();
  try {
    const review = await f.prepare([record()]);
    for (const change of [
      (node: any) => { node.body.name = "Changed title"; },
      (node: any) => { node.body.description = node.reference.url = "https://app.box.com/file/222"; },
      (node: any) => { node.target = "999"; },
      (node: any) => { node.connection = "other_clickup"; },
      (node: any) => { delete node.reference; }
    ]) {
      const plan = structuredClone(review.plan);
      change(plan.nodes[0]);
      expect(await f.execute({ ...review, plan })).toMatchObject({ failure: true, error: "batch_plan_changed" });
    }
    const plan = structuredClone(review.plan);
    plan.nodes[0].reference.allowMetadataDisclosure = false;
    expect(await f.execute({ ...review, plan })).toMatchObject({ failure: true });
    expect((await f.state()).wire).toEqual([]);
    expect(await f.execute(review)).toMatchObject({ complete: true, httpRequests: 1 });
  } finally { f.driver.close(); }
});

it("rejects an ungranted destination or unknown alias before provider I/O", async () => {
  const f = await fixture();
  try {
    expect(await f.prepare([record("missing", "41", "missing_destination")]))
      .toMatchObject({ failure: true, error: "batch_authority_denied" });
    expect(await f.prepare([record()], "mcp-limited")).toMatchObject({ failure: true });
    expect((await f.state()).wire).toEqual([]);
  } finally { f.driver.close(); }
});

it("keeps the dedicated preparation reference-only and makes no zero-source-call claim for mixed DAGs", async () => {
  const f = await fixture();
  try {
    const source = { id: "source", connection: "graph_tasks", operation: "graph_todo_lists" };
    expect(await f.prepare([{ ...record(), reference: undefined }])).toMatchObject({ failure: true });
    expect(await f.prepare([source, record()])).toMatchObject({ failure: true });
    const mixed = await f.call("prepare_unified_batch_write", { nodes: [source, record()] });
    expect(mixed.failure).toBe(false);
    expect(mixed.referenceReview).toBeUndefined();
    expect((await f.state()).wire).toEqual([]);
  } finally { f.driver.close(); }
});

it.each([
  ["generation", "connection_generation = connection_generation + 1", "batch_authority_denied"],
  ["credential revision", "credential_version = credential_version + 1", "batch_plan_changed"],
  ["contract revision", "contract_revision = contract_revision + 1", "batch_plan_changed"],
  ["approved write grant", "approved_scopes_json = '[\"clickup:read\"]'", "batch_authority_denied"]
])("refuses a stale %s after review without dispatch", async (_label, assignment, error) => {
  const f = await fixture();
  try {
    const review = await f.prepare([record()]);
    f.driver.run("UPDATE service_connections SET " + assignment + " WHERE alias = ?", ["clickup_tasks"]);
    expect(await f.execute(review)).toMatchObject({ failure: true, error });
    expect((await f.state()).wire).toEqual([]);
  } finally { f.driver.close(); }
});

it.each([
  ["queued acknowledgement", "78", "other_clickup"],
  ["lost response", "999", "clickup_tasks"]
])("retains uncertainty after a %s and never replays the write", async (_label, target, connection) => {
  const f = await fixture();
  try {
    const node = record("uncertain", target, connection);
    const review = await f.prepare([node]);
    expect(await f.execute(review)).toMatchObject({ complete: false, httpRequests: 1, items: [{ state: "uncertain" }] });
    expect(await f.receipts(review.approval.id)).toMatchObject({ receipts: [{ state: "uncertain", resourceId: null }] });
    await f.state({ restart: true });
    expect(await f.execute(review)).toMatchObject({ failure: true, error: "batch_approval_unavailable" });
    const retry = await f.prepare([node]);
    expect(await f.execute(retry)).toMatchObject({ complete: false, httpRequests: 0,
      items: [{ state: "failed", reason: "batch_intent_already_claimed" }] });
    expect((await f.state()).wire).toHaveLength(1);
  } finally { f.driver.close(); }
});

it("preserves the first success after a later failure without compensation or replay", async () => {
  const f = await fixture();
  try {
    const nodes = [record("first"), { ...record("second", "999"), after: ["first"] }];
    const review = await f.prepare(nodes);
    expect((await f.state()).wire).toEqual([]);
    expect(await f.execute(review)).toMatchObject({ complete: false, httpRequests: 2,
      items: [{ id: "first", state: "ok", resourceId: "task_10" }, { id: "second", state: "uncertain" }] });
    const receipts = (await f.receipts(review.approval.id)).receipts;
    expect(receipts).toHaveLength(2);
    expect(receipts).toEqual(expect.arrayContaining([
      expect.objectContaining({ node: "first", state: "acknowledged", resourceId: "task_10" }),
      expect.objectContaining({ node: "second", state: "uncertain", resourceId: null })
    ]));
    expect(await f.execute(review)).toMatchObject({ failure: true, error: "batch_approval_unavailable" });
    expect(await f.execute(await f.prepare(nodes))).toMatchObject({ httpRequests: 0,
      items: [{ state: "failed", reason: "batch_intent_already_claimed" }, { state: "blocked" }] });
    const wire = (await f.state()).wire;
    expect(wire.map((request: any) => request.method)).toEqual(["POST", "POST"]);
    expect(wire.every((request: any) => new URL(request.url).hostname === "api.clickup.com")).toBe(true);
  } finally { f.driver.close(); }
});

function execution(tamper: (node: Node, request: HttpFetchRequest) => void, timeout = false) {
  const plan = validatePlan({ nodes: [record()] }, "unified", true);
  let admitted = 0, sends = 0;
  const settlements: Array<string | undefined> = [];
  const run: Execution = {
    provider: "clickup", clock: { nowMs: () => 1_777_000_000_000 }, bucket: "synthetic-reference",
    prepare: async () => ({
      url: "https://api.clickup.com/api/v2/list/41/task", method: "POST", headers: {},
      secret: "synthetic-reference-test-key", grant: { base: "clickup:write", toolName: "create_task" }, dependencies: [],
      nextLink: () => { throw new Error("No pagination"); }, validateResponse: body => body
    }),
    preflight: () => {}, admit: () => { admitted++; }, setCooldown: () => {},
    settle: (_node, _status, id) => { settlements.push(id); },
    transport: () => ({ send: async request => {
      tamper(plan.nodes[0]!, request);
      request.beforeDispatch?.();
      sends++;
      if (timeout) throw new XenoError("upstream_timeout", "Synthetic timeout after dispatch", 504);
      return { status: 200, headers: new Headers(), bodyText: '{"id":"task_10"}' };
    } })
  };
  return { plan, run, counts: () => ({ admitted, sends, settlements }) };
}

const boundaryChanges: [string, (node: Node, request: HttpFetchRequest) => void][] = [
  ["reviewed title", node => { (node.body as any).name = "Changed at boundary"; }],
  ["locator and matching body", node => {
    node.reference!.url = "https://app.box.com/file/222";
    (node.body as any).description = node.reference!.url;
  }],
  ["removed reference mode", node => { delete node.reference; }],
  ["destination", node => { node.target = "999"; }],
  ["wire body", (_node, request) => { request.body = '{"name":"Other","description":"https://app.box.com/file/222"}'; }],
  ["wire bytes", (node, request) => { request.body = new TextEncoder().encode(JSON.stringify(node.body)); }],
  ["wire stream", (node, request) => {
    request.body = new ReadableStream<Uint8Array>({ start(controller) {
      controller.enqueue(new TextEncoder().encode(JSON.stringify(node.body)));
      controller.close();
    } });
  }],
  ["wire target", (_node, request) => { request.url = "https://api.clickup.com/api/v2/list/999/task"; }],
  ["wire method", (_node, request) => { request.method = "PUT"; }]
];
it.each(boundaryChanges)("rejects a changed %s at beforeDispatch before claiming or sending", async (_label, tamper) => {
  const f = execution(tamper);
  expect(await executePlan(f.plan, new AbortController().signal, () => f.run)).toMatchObject({
    complete: false, httpRequests: 0, items: [{ state: "failed", reason: "invalid_batch_reference" }]
  });
  expect(f.counts()).toEqual({ admitted: 0, sends: 0, settlements: [] });
});

it("settles a post-dispatch timeout as uncertain without an automatic second attempt", async () => {
  const f = execution(() => {}, true);
  expect(await executePlan(f.plan, new AbortController().signal, () => f.run)).toMatchObject({
    complete: false, httpRequests: 1, items: [{ state: "uncertain", reason: "upstream_timeout" }]
  });
  expect(f.counts()).toEqual({ admitted: 1, sends: 1, settlements: [undefined] });
});
