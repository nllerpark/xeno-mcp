import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Log, LogLevel, Miniflare } from "miniflare";
import { expect, it } from "vitest";
import type { CompilerPolicy } from "../src/compiler/ir.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { graphNextLink } from "../src/services/batch/executor.js";
import { validatePlan } from "../src/services/batch/plan.js";
import { batchOrigin, createBatchFixture, next } from "./fixtures/integrations/batch-host.js";

const list = { id: "lists", operation: "graph_todo_lists" };
const tasks = { id: "tasks", operation: "graph_todo_tasks", target: "list=", top: 2 };
const taskPlan = (body: object) => ({ nodes: [{
  id: "task", operation: "clickup_create_task", target: "41", intent: "stable-batch-intent-task", body
}] });

it("rejects wrong origin, path, version, cursors, invalid references and unbounded graphs", () => {
  const original = next.split("?")[0]!;
  expect(graphNextLink(next, original)).toBe(next);
  for (const url of [next.replace("graph.microsoft.com", "wrong.example"), next.replace("v1.0", "beta"),
    next.replace("list%3D", "otherList"), next + "&%24SKIPTOKEN=dup", next + "&$filter=f", next + "#fragment"]) {
    expect(() => graphNextLink(url, original)).toThrow();
  }
  const ref = { ...tasks, after: ["lists"], target: { from: "lists", field: "id", index: 0 } };
  expect(validatePlan({ nodes: [list, ref] }, "graph", false).nodes).toHaveLength(2);
  for (const nodes of [[ref, list], [list, { ...ref, after: [] }], [list, { ...list, id: "LISTS" }],
    Array.from({ length: 21 }, (_, i) => ({ ...list, id: "n" + i })),
    Array.from({ length: 9 }, (_, i) => ({ ...list, id: "n" + i, pages: 4 }))]) {
    expect(() => validatePlan({ nodes }, "graph", false)).toThrow();
  }
});

it("enforces the ClickUp task body bounds and rejects unknown fields", () => {
  const atBounds = {
    name: "n".repeat(256), status: "s".repeat(128), priority: 4,
    due_date: Number.MAX_SAFE_INTEGER, start_date: 0, time_estimate: Number.MAX_SAFE_INTEGER
  };
  expect(validatePlan(taskPlan(atBounds), "clickup", true).nodes[0]?.body).toEqual(atBounds);

  const invalidFields = [
    { recurrence: { interval: 1 } },
    { name: "" }, { name: "n".repeat(257) },
    { description: "d".repeat(16_001) },
    { status: "" }, { status: "s".repeat(129) },
    { priority: 0 }, { priority: 5 }, { priority: 1.5 },
    { archived: 1 }, { due_date_time: "true" },
    ...["due_date", "start_date", "time_estimate"].flatMap((field) =>
      [-1, 0.5, Number.MAX_SAFE_INTEGER + 1].map((value) => ({ [field]: value })))
  ];
  for (const fields of invalidFields) {
    const plan = taskPlan({ name: "Fixture Task", ...fields });
    expect(() => validatePlan(plan, "clickup", true), `Invalid ${Object.keys(fields).join(", ")}`).toThrow();
  }
});

it("measures the 32 KiB ClickUp plan limit in normalized UTF-8 bytes", () => {
  const plan = (description: string) => taskPlan({ name: "Fixture Task", description });
  const limit = 32 * 1024;
  const multibyte = "한".repeat(10_000);
  const empty = validatePlan(plan(""), "clickup", true);
  const padding = limit - Buffer.byteLength(JSON.stringify(empty)) - Buffer.byteLength(multibyte);
  const description = multibyte + "x".repeat(padding);
  const atLimit = validatePlan(plan(description), "clickup", true);
  expect(Buffer.byteLength(JSON.stringify(atLimit))).toBe(limit);

  const oversized = plan(description + "한");
  expect(description.length + 1).toBeLessThanOrEqual(16_000);
  // The omitted after/pages defaults push the normalized plan over the limit.
  expect(Buffer.byteLength(JSON.stringify(oversized))).toBeLessThan(limit);
  expect(() => validatePlan(oversized, "clickup", true)).toThrow();
});

function clickupContract(layout: "/api" | "/api/v2") {
  const spec = JSON.parse(readFileSync("examples/api/clickup-hierarchy/openapi.json", "utf8"));
  const policy = JSON.parse(readFileSync("examples/api/clickup-hierarchy/policy.json", "utf8")) as CompilerPolicy;
  if (layout === "/api/v2") {
    spec.servers = [{ url: policy.baseOrigin + layout }];
    spec.paths = Object.fromEntries(Object.entries(spec.paths).map(([path, operation]) => [path.slice(3), operation]));
  }
  return { spec, policy: { ...policy, basePath: layout as string } };
}

async function batchClient(send: (req: Request) => Promise<Response>, contract = clickupContract("/api")) {
  const post = (path: string, body: unknown, token?: string) => send(new Request(batchOrigin + path, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream",
      ...(token ? { Authorization: "Bearer " + token } : {}) },
    body: JSON.stringify(body)
  }));
  const setup = await post("/fixture/setup", contract);
  expect(setup.status, await setup.clone().text()).toBe(200);
  const paths = await setup.json();
  const state = async (change: object = {}) => (await post("/fixture/state", change)).json();
  const tools = async (provider: string, token = "mcp-" + provider) => {
    const response = await post(paths[provider], { jsonrpc: "2.0", id: 1, method: "tools/list" }, token);
    expect(response.status).toBe(200);
    return (await response.json()).result.tools as { name: string; description: string }[];
  };
  const call = async (provider: string, name: string, args: unknown, token = "mcp-" + provider) => {
    const res = await post(paths[provider], {
      jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args }
    }, token);
    const raw = await res.text();
    expect(raw).not.toMatch(/test-graph-(?:delegated|managed)-token|test-clickup-raw-key|test-zotero-read-key|test-catalog-secret|test-archive-bearer/);
    const rpc = JSON.parse(raw);
    if (!rpc.result?.content) return { failure: true, error: rpc.error };
    try { return { failure: !!rpc.result.isError, ...JSON.parse(rpc.result.content[0].text) }; }
    catch { return { failure: true, text: rpc.result.content[0].text }; }
  };
  return { paths, state, tools, call };
}

async function scenario(send: (req: Request) => Promise<Response>) {
  const { paths, state, tools, call } = await batchClient(send);
  await zoteroResponseScenario({ paths, state, tools, call });
  await state({ mode: "", advance: 60_000, clearWire: true });
  await mixedScenario({ paths, state, tools, call });
  await state({ advance: 301_000, clearWire: true });
  await effectScenario({ paths, state, tools, call });
  await state({ advance: 60_000, clearWire: true });
  const graph = (...nodes: object[]) => call("graph", "read_batch", { nodes });
  const dependent = { ...tasks, after: ["lists"], target: { from: "lists", field: "id", index: 0 } };
  expect(await graph(list, dependent, { ...list, id: "denied" })).toMatchObject({
    complete: false, logicalRequests: 3, httpRequests: 2, items: [
      { id: "lists", state: "ok" },
      { id: "tasks", state: "partial", data: [{ id: "task-1" }], continuation: next, reason: "batch_page_limit" },
      { id: "denied", state: "failed", status: 403 }
    ]
  });
  expect((await state()).wire[0].requests.map((x: { id: string }) => x.id)).toEqual(["lists", "denied"]);
  expect(await graph({ ...tasks, continuation: next })).toMatchObject({
    complete: true, httpRequests: 1, items: [{ data: [{ id: "task-2" }] }]
  });
  expect((await state()).wire.at(-1).requests[0].url).toBe(next.slice("https://graph.microsoft.com/v1.0".length));
  expect(await graph({ ...tasks, pages: 2 })).toMatchObject({
    complete: true, httpRequests: 2, items: [{ pageStatuses: [200, 200], data: [{ id: "task-1" }, { id: "task-2" }] }]
  });
  expect((await state()).wire.at(-1).url).toBe(next);
  await state({ mode: "duplicate" });
  expect(await graph(tasks)).toMatchObject({ items: [{ state: "failed", reason: "batch_invalid_envelope" }] });
  await state({ mode: "", advance: 60_000 });
  expect(await graph({ ...list, id: "throttled" })).toMatchObject({ items: [{ status: 429, state: "failed" }] });
  expect(await graph(tasks)).toMatchObject({ httpRequests: 0, items: [{ reason: "upstream_backoff_active" }] });
  await state({ mode: "cancel", advance: 60_000 });
  expect(await graph(list, dependent)).toMatchObject({ httpRequests: 1,
    items: [{ state: "failed", reason: "batch_cancelled" }, { state: "blocked", reason: "batch_cancelled" }] });
  await state({ mode: "invalidate" });
  expect(await graph(list, dependent)).toMatchObject({ httpRequests: 1,
    items: [{ state: "ok" }, { state: "failed", reason: "batch_authority_changed" }] });
  await state({ mode: "" });
  const write = (id: string, operation: string, target: unknown, body: object, after: string[] = []) =>
    ({ id, operation, target, body, after, intent: "stable-batch-intent-" + id });
  const ref = (from: string) => ({ from, field: "id" });
  const taskBody = {
    name: "Fixture Task",
    description: "d".repeat(16_000),
    assignees: [123456],
    status: "in progress",
    priority: 2,
    archived: false,
    due_date: 1_777_086_400_000,
    due_date_time: true,
    start_date: 1_777_000_000_000,
    time_estimate: 3_600_000
  };
  const hierarchy = { nodes: [
    write("space", "clickup_create_space", "1", { name: "Fixture Space", multiple_assignees: true, features: {
      due_dates: { enabled: false, start_date: false, remap_due_dates: false, remap_closed_due_date: false },
      time_tracking: { enabled: false }, tags: { enabled: false }, time_estimates: { enabled: false },
      checklists: { enabled: false }, custom_fields: { enabled: false }, remap_dependencies: { enabled: false },
      dependency_warning: { enabled: false }, portfolios: { enabled: false }
    } }),
    write("folder", "clickup_create_folder", ref("space"), { name: "Fixture Folder" }, ["space"]),
    write("list", "clickup_create_list", ref("folder"), { name: "Fixture List", assignee: 4294967295 }, ["folder"]),
    write("task", "clickup_create_task", ref("list"), taskBody, ["list"]),
    write("assign", "clickup_update_assignees", ref("task"), { assignees: { add: [765432], rem: [123456] } }, ["task"])
  ] };
  const prepare = (plan: unknown) => call("clickup", "prepare_batch_write", plan);
  const run = (plan: unknown, approval: unknown) => call("clickup", "execute_batch_write", { plan, approval });
  const receipts = (approval: string) => call("clickup", "batch_receipts", { approval });
  expect(await call("clickup", "prepare_batch_write", hierarchy, "mcp-clickup-read")).toMatchObject({ failure: true });
  const beforeWrites = (await state()).wire.length;
  const approved = await prepare(hierarchy);
  expect(approved.approval).toMatchObject({ id: expect.stringMatching(/^bat_/), digest: expect.stringMatching(/^[0-9a-f]{64}$/) });
  expect((await state()).wire).toHaveLength(beforeWrites);
  expect(await run({ nodes: approved.plan.nodes.slice(0, 2) }, approved.approval)).toMatchObject({ error: "batch_plan_changed" });
  const changedMetadata = { nodes: hierarchy.nodes.map((node) => node.id === "task"
    ? { ...node, body: { ...taskBody, due_date_time: false } } : node) };
  expect(await run(changedMetadata, approved.approval)).toMatchObject({ error: "batch_plan_changed" });
  expect((await state()).wire).toHaveLength(beforeWrites);
  expect(await run(approved.plan, approved.approval)).toMatchObject({
    complete: true, logicalRequests: 5, httpRequests: 5, items: [
      { state: "ok", resourceId: "21" }, { state: "ok", resourceId: "30" }, { state: "ok", resourceId: "41" },
      { state: "ok", resourceId: "task_10" }, { state: "ok", resourceId: "task_10" }
    ]
  });
  expect((await state()).wire.slice(beforeWrites)).toContainEqual({
    method: "POST", url: "https://api.clickup.com/api/v2/list/41/task", body: taskBody
  });
  expect((await receipts(approved.approval.id)).receipts.every((r: { state: string }) => r.state === "acknowledged")).toBe(true);
  expect(await run(approved.plan, approved.approval)).toMatchObject({ error: "batch_approval_unavailable" });

  const uncertain = { nodes: [write("lost", "clickup_create_task", "999", { name: "Lost response" }),
    write("child", "clickup_update_assignees", ref("lost"), { assignees: { add: [123], rem: [] } }, ["lost"])] };
  await state({ mode: "preflight" });
  const retryable = await prepare(uncertain);
  expect(await run(retryable.plan, retryable.approval))
    .toMatchObject({ httpRequests: 0, items: [{ state: "failed" }, { state: "blocked" }] });
  expect(await receipts(retryable.approval.id)).toMatchObject({ receipts: [] });
  await state({ mode: "" });
  const loss = await prepare(uncertain);
  expect(await run(loss.plan, loss.approval))
    .toMatchObject({ httpRequests: 1, items: [{ state: "uncertain" }, { state: "blocked" }] });
  expect(await receipts(loss.approval.id)).toMatchObject({ receipts: [{ node: "lost", state: "uncertain" }] });
  const duplicate = await prepare(uncertain);
  expect(await run(duplicate.plan, duplicate.approval))
    .toMatchObject({ httpRequests: 0, items: [{ reason: "batch_intent_already_claimed" }, { state: "blocked" }] });
  expect((await state()).wire.filter((r: { url: string }) => r.url.includes("/999/task"))).toHaveLength(1);

  expect(await call("zotero", "read_batch", { nodes: [{ id: "items", operation: "zotero_items" }] }))
    .toMatchObject({ complete: true, items: [{ state: "ok", data: [{ key: "ABCDEFGH" }] }] });

  expect(paths.managedScopes).toEqual({ approved: ["Tasks.Read"], supported: ["ms-todo:read"],
    grantable: ["conn_0123456789abcdef:g1.ms-todo.read"] });
  const managed = "graph-managed";
  const managedRead = (token?: string) => call(managed, "read_batch", { nodes: [list, tasks] }, token);
  const managedTools = await tools(managed);
  expect(managedTools).toContainEqual(expect.objectContaining({ name: "read_batch",
    description: expect.stringContaining("graph_todo_lists, graph_todo_tasks") }));
  expect(await call(managed, "ms_todo_list_task_lists", {})).toMatchObject({ failure: false });
  expect(await managedRead()).toMatchObject({ httpRequests: 1, logicalRequests: 2,
    items: [{ state: "ok" }, { state: "partial", data: [{ id: "task-1" }] }] });
  const managedWire = (await state()).wire;
  expect(managedWire.at(-1)).toMatchObject({ method: "POST", url: "https://graph.microsoft.com/v1.0/$batch",
    requests: [{ id: "lists", method: "GET", url: "/me/todo/lists" },
      { id: "tasks", method: "GET", url: "/me/todo/lists/list%3D/tasks?%24top=2" }] });
  expect(await tools(managed, "mcp-graph-managed-stale")).toEqual([]);
  expect(await managedRead("mcp-graph-managed-stale")).toMatchObject({ failure: true });

  for (const [mode, token] of [["revoke-managed-grant", "mcp-graph-managed-revocable"],
    ["revoke-managed-approval", "mcp-graph-managed"]]) {
    await state({ mode });
    expect(await managedRead(token)).toMatchObject({ httpRequests: 0, logicalRequests: 0,
      items: [{ reason: "batch_authority_changed" }, { reason: "batch_authority_changed" }] });
  }
  expect(await tools(managed)).not.toContainEqual(expect.objectContaining({ name: "read_batch" }));
  expect(await managedRead()).toMatchObject({ failure: true });
  expect((await state()).wire).toEqual(managedWire);
}

async function withNodeFixture(run: (send: ReturnType<typeof createBatchFixture>) => Promise<void>) {
  const driver = new NodeSqliteDriver(":memory:");
  try { await run(createBatchFixture(driver)); }
  finally { driver.close(); }
}

it("runs the MCP batch trace against Node SQLite", async () => {
  await withNodeFixture(scenario);
});

it("rejects batch task metadata and long descriptions outside the saved ClickUp contract", async () => {
  const contract = clickupContract("/api");
  const schema = contract.spec.paths["/v2/list/{list_id}/task"].post.requestBody.content["application/json"].schema;
  const { name, assignees } = schema.properties;
  schema.properties = { name, assignees, description: { type: "string", maxLength: 4000 } };

  await withNodeFixture(async (send) => {
    const { call, state } = await batchClient(send, contract);
    const prepare = (plan: unknown) => call("clickup", "prepare_batch_write", plan);
    expect(await prepare(taskPlan({ name: "Fixture Task" }))).toMatchObject({ failure: false });
    for (const fields of [{ status: "in progress" }, { description: "d".repeat(4001) }]) {
      const body = { name: "Fixture Task", ...fields };
      const plan = taskPlan(body);
      expect(validatePlan(plan, "clickup", true).nodes[0]?.body).toEqual(body);
      expect(await prepare(plan)).toMatchObject({ failure: true, error: "invalid_batch_plan" });
    }
    expect((await state()).wire).toEqual([]);
  });
});

it.each(["/api", "/api/v2"] as const)("matches compiled ClickUp batch routes with base %s", async (layout) => {
  await withNodeFixture(async (send) => {
    const { tools, call, state } = await batchClient(send, clickupContract(layout));
    const full = (await tools("clickup")).map(({ name }) => name);
    const read = (await tools("clickup", "mcp-clickup-read")).map(({ name }) => name);
    const writes = ["prepare_batch_write", "execute_batch_write", "batch_receipts"];
    expect(full).toEqual(expect.arrayContaining(["read_batch", ...writes]));
    for (const name of writes) expect(read).not.toContain(name);
    expect(read).toContain("read_batch");
    expect(await call("clickup", "clickup_create_task", { path: { list_id: "123" }, body: { name: "Denied" } },
      "mcp-clickup-read")).toMatchObject({ failure: true });
    expect(await call("clickup", "read_batch", { nodes: [
      { id: "workspaces", operation: "clickup_workspaces" },
      { id: "list", operation: "clickup_list", target: "123" }
    ] }, "mcp-clickup-read")).toMatchObject({ complete: true, items: [{ data: { teams: [] } }, { resourceId: "123" }] });
    expect(await call("clickup", "clickup_get_list", { path: { list_id: "123" } }, "mcp-clickup-read"))
      .toMatchObject({ failure: false });
    expect((await state()).wire).toEqual(["team", "list/123", "list/123"].map((path) => ({
      method: "GET", url: "https://api.clickup.com/api/v2/" + path
    })));
  });
});

it.each(["wrong origin", "wrong auth", "doubled path", "other base"])("excludes ClickUp batch tools for %s", async (variant) => {
  const { spec, policy } = clickupContract(variant === "doubled path" ? "/api" : "/api/v2");
  if (variant === "wrong origin") policy.baseOrigin = "https://other.example";
  if (variant === "other base") {
    policy.basePath = "";
    spec.paths = Object.fromEntries(Object.entries(spec.paths).map(([path, operation]) => ["/api/v2" + path, operation]));
  }
  if (variant === "doubled path") policy.basePath = "/api/v2";
  spec.servers = [{ url: policy.baseOrigin + policy.basePath }];
  if (variant === "wrong auth") {
    spec.components.securitySchemes.Authorization_Token.name = "X-API-Key";
    policy.auth = { type: "apiKeyHeader", schemeName: "Authorization_Token", headerName: "X-API-Key",
      secretRef: "CLICKUP_API_TOKEN" };
  }
  await withNodeFixture(async (send) => {
    const { tools, state } = await batchClient(send, { spec, policy });
    const names = (await tools("clickup")).map(({ name }) => name);
    expect(names).toContain("clickup_get_list");
    expect(names.filter((name) => name.includes("batch"))).toEqual([]);
    expect((await state()).wire).toEqual([]);
  });
});

it("runs the same MCP batch trace in workerd Durable Object SQLite", async () => {
  const temp = mkdtempSync(join(tmpdir(), "xeno-batch-workerd-"));
  let mf: Miniflare | undefined;
  try {
    const bundled = await build({
      absWorkingDir: resolve(process.cwd()),
      stdin: { contents: `
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { createBatchFixture } from "./tests/fixtures/integrations/batch-host.ts";
export class BatchDO {
  constructor(state) {
    this.handle = createBatchFixture(new DurableObjectSqlDriver(state.storage));
  }
  fetch(request) { return this.handle(request); }
}
export default { fetch(request, env) { return env.BATCH.get(env.BATCH.idFromName("fixture")).fetch(request); } };
`, resolveDir: resolve(process.cwd()), loader: "js" },
      bundle: true, write: false, format: "esm", platform: "browser", target: "es2022",
      conditions: ["workerd", "worker", "browser"], external: ["node:*", "cloudflare:*"], logLevel: "silent"
    });
    const options = convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false }, log: new Log(LogLevel.ERROR),
      resourcePersistencePath: join(temp, "state"), resourceTmpPath: join(temp, "runtime"),
      workers: [{
        name: "batch-fixture", modules: true, script: bundled.outputFiles[0]!.text,
        compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
        durableObjects: { BATCH: { className: "BatchDO", useSQLite: true } },
        outboundService: () => { throw new Error("Real network disabled in batch fixture"); }
      }]
    });
    options.enableDevRegistry = false;
    mf = new Miniflare(options);
    await mf.ready;
    await scenario((req) => mf!.dispatchFetch(req.url, {
      method: req.method, headers: req.headers, body: req.body, duplex: "half"
    }));
  } finally {
    if (mf) await mf.dispose();
    rmSync(temp, { force: true, recursive: true });
  }
}, 30_000);

async function zoteroResponseScenario({ state, call }: Awaited<ReturnType<typeof batchClient>>) {
  const book = { id: "book", connection: "zotero_items", operation: "zotero_item", target: "ABCDEFGH" };
  const collections = { id: "collections", connection: "zotero_items", operation: "zotero_collections" };
  const read = (...nodes: object[]) => call("unified", "unified_read_batch", { nodes });
  const result = await read(book, collections);
  expect(result).toMatchObject({ complete: true, httpRequests: 2, items: [
    { state: "ok", data: { key: "ABCDEFGH", data: { title: "Fixture" } } },
    { state: "ok", data: [{ key: "BCDEFGHJ", data: { name: "Fixture collection" } }] }
  ] });
  expect(result.items[0].data).toEqual({
    key: "ABCDEFGH", version: 1, data: { key: "ABCDEFGH", version: 1, itemType: "book", title: "Fixture" }
  });
  expect(result.items[1].data).toEqual([{ key: "BCDEFGHJ", version: 1, data: { name: "Fixture collection" } }]);
  for (const mode of ["zotero-missing-key", "zotero-bad-title", "zotero-bad-note", "zotero-wrong-key", "zotero-note", "zotero-echo"]) {
    await state({ mode });
    expect(await read(book)).toMatchObject({ complete: false, httpRequests: 1, items: [{ state: "failed" }] });
  }
  await state({ mode: "zotero-note" });
  expect(await read(collections)).toMatchObject({
    complete: false, items: [{ state: "failed", reason: "batch_response_schema" }]
  });
}

async function mixedScenario({ state, tools, call }: Awaited<ReturnType<typeof batchClient>>) {
  const catalog = { id: "record", connection: "catalog", operation: "compiled_read", tool: "get_record",
    args: { path: { record: "one" } } };
  const library = { id: "books", connection: "zotero_items", operation: "zotero_items" };
  const book = { id: "book", connection: "zotero_items", operation: "zotero_item", after: ["books"],
    target: { from: "books", field: "id", index: 0 } };
  const lists = { ...list, connection: "graph_tasks" };
  const managed = { ...list, id: "managed", connection: "managed_tasks" };
  const click = { id: "click", connection: "clickup_tasks", operation: "clickup_list", target: "123" };
  const read = (nodes: object[], token?: string) => call("unified", "unified_read_batch", { nodes }, token);
  const prepare = (nodes: object[], token?: string) => call("unified", "prepare_unified_batch_write", { nodes }, token);
  const execute = (plan: unknown, approval: unknown, token?: string) =>
    call("unified", "execute_unified_batch_write", { plan, approval }, token);
  const receipts = (approval: string) => call("unified", "unified_batch_receipts", { approval });
  const write = { id: "create", connection: "clickup_tasks", operation: "clickup_create_task", after: ["book"],
    transfer: { from: "book", field: "title", to: "name", allowCrossProvider: true },
    target: "41", body: { name: "Fixture" }, intent: "mixed-create-task-intent" };
  const full = await tools("unified");
  expect(full.map(t => t.name)).toEqual(expect.arrayContaining(["unified_read_batch", "prepare_unified_batch_write",
    "execute_unified_batch_write", "unified_batch_receipts", "graph_tasks__read_batch"]));
  expect(full.find(t => t.name === "unified_read_batch")?.description).toContain("catalog [compiled_read (tool get_record)]");
  expect((await tools("graph")).some(t => t.name.includes("unified"))).toBe(false);
  const limited = await tools("unified", "mcp-limited");
  expect(limited.filter(t => t.name.includes("unified")).map(t => t.name)).toEqual(["unified_read_batch"]);
  expect(limited.find(t => t.name === "unified_read_batch")?.description).not.toContain("zotero");
  expect(await read([lists, library], "mcp-limited")).toMatchObject({ failure: true });
  expect(await read([lists, write])).toMatchObject({ failure: true });
  expect(await prepare([library, book, write], "mcp-limited")).toMatchObject({ failure: true });
  for (const node of [{ ...library, connection: "ungranted" }, { ...library, connection: "graph_tasks" },
    { ...catalog, tool: "delete_record" }, { ...catalog, connection: "clickup_tasks", tool: "clickup_get_list" },
    { ...catalog, args: { path: { record: ".." } } }, { ...catalog, args: { query: { secret: "no" } } },
    { ...tasks, connection: "managed_tasks", after: ["lists"], target: { from: "lists", field: "id", index: 0 } }]) {
    expect(await read([lists, node])).toMatchObject({ failure: true });
  }
  for (const transfer of [{ ...write.transfer, allowCrossProvider: false }, { ...write.transfer, field: "displayName" },
    { ...write.transfer, from: "books" }, { ...write.transfer, to: "target" }, { ...write.transfer, index: 0 }]) {
    expect(await prepare([library, book, { ...write, transfer }])).toMatchObject({ failure: true });
  }
  expect((await state()).wire).toEqual([]);
  const mixed = await read([lists, catalog, managed, library, book, { ...lists, id: "denied" },
    { ...click, after: ["denied"] }]);
  expect(mixed).toMatchObject({ complete: false, logicalRequests: 6, httpRequests: 5, untrustedContent: true,
    items: [{ state: "ok" }, { data: { title: "Record" } }, { state: "ok" }, { state: "ok" },
      { data: { key: "ABCDEFGH" } }, { status: 403, state: "failed" }, { state: "blocked" }] });
  const envelopes = (await state()).wire.filter((w: { requests?: unknown }) => w.requests);
  expect(envelopes.map((r: any) => r.requests.map((x: any) => x.id))).toEqual([["lists", "denied"], ["managed"]]);
  expect(await read(["echo", "bad"].map(record => ({ ...catalog, id: record, args: { path: { record } } }))))
    .toMatchObject({ items: [{ state: "failed", reason: "upstream_credential_echo" }, { state: "failed", reason: "batch_response_schema" }] });

  expect(await read([{ ...catalog, args: { path: { record: "page" } } }, { ...click, after: ["record"] }, lists]))
    .toMatchObject({ complete: false, httpRequests: 2, items: [
      { state: "partial", status: 206, connection: "catalog" }, { state: "blocked" }, { state: "ok" }
    ] });
  const before = (await state()).wire.length;
  const approved = await prepare([library, book, write]);
  expect(approved.failure).toBe(false);
  expect(JSON.stringify(approved)).not.toContain("tokenHash");
  expect(await execute(approved.plan, approved.approval, "mcp-other")).toMatchObject({ error: "batch_approval_unavailable" });
  expect(await execute({ nodes: [library, book, { ...write, transfer: undefined }] }, approved.approval))
    .toMatchObject({ error: "batch_plan_changed" });
  expect((await state()).wire).toHaveLength(before);
  expect(await execute(approved.plan, approved.approval)).toMatchObject({ complete: true, httpRequests: 3,
    items: [{ state: "ok" }, { state: "ok" }, { state: "ok", resourceId: "task_10" }] });
  expect((await state()).wire.at(-1)).toEqual({ url: "https://api.clickup.com/api/v2/list/41/task", method: "POST",
    body: { name: "Fixture" } });
  expect(await receipts(approved.approval.id)).toMatchObject({ receipts: [
    { connection: "clickup_tasks", node: "create", state: "acknowledged" }
  ] });
  expect(await execute(approved.plan, approved.approval)).toMatchObject({ error: "batch_approval_unavailable" });

  const partial = await prepare([{ ...tasks, connection: "graph_tasks" }, { ...write, after: ["tasks"],
    transfer: { ...write.transfer, from: "tasks", index: 0 } }, click]);
  expect(await execute(partial.plan, partial.approval)).toMatchObject({ complete: false, httpRequests: 2,
    items: [{ state: "partial" }, { state: "blocked" }, { state: "ok" }] });
  const changed = await prepare([library, book, { ...write, body: { name: "Unexpected" } }]);
  expect(await execute(changed.plan, changed.approval)).toMatchObject({ httpRequests: 2,
    items: [{ state: "ok" }, { state: "ok" }, { state: "failed", reason: "batch_transfer_mismatch" }] });
  const lost = { ...write, intent: "mixed-unknown-intent", target: "999" };
  for (const expected of ["uncertain", "failed"]) {
    const attempt = await prepare([library, book, lost, { ...click, after: ["create"] }, catalog]);
    expect(await execute(attempt.plan, attempt.approval)).toMatchObject({ complete: false,
      items: [{ state: "ok" }, { state: "ok" }, { state: expected }, { state: "blocked" }, { state: "ok" }] });
    if (expected === "uncertain") expect(await receipts(attempt.approval.id)).toMatchObject({
      receipts: [{ connection: "clickup_tasks", node: "create", state: "uncertain" }]
    });
  }
  expect((await state()).wire.filter((r: any) => r.url.includes("/999/task"))).toHaveLength(1);

  const destinations = await prepare([
    { ...write, id: "queued", connection: "other_clickup", target: "78", intent: "queued-uncertain-intent", after: [], transfer: undefined },
    { ...write, id: "independent", intent: "independent-intent", after: [], transfer: undefined }
  ]);
  expect(await execute(destinations.plan, destinations.approval)).toMatchObject({ complete: false, httpRequests: 2,
    items: [{ state: "uncertain", connection: "other_clickup", status: 202 }, { state: "ok", connection: "clickup_tasks" }] });
  expect((await receipts(destinations.approval.id)).receipts).toEqual(expect.arrayContaining([
    expect.objectContaining({ connection: "other_clickup", state: "uncertain", resourceId: null }),
    expect.objectContaining({ connection: "clickup_tasks", state: "acknowledged", resourceId: "task_10" })
  ]));
  const stale = await prepare([library, book, { ...write, intent: "mixed-stale-intent" }]);
  await state({ mode: "rotate-source" });
  expect(await execute(stale.plan, stale.approval)).toMatchObject({ httpRequests: 2,
    items: [{ state: "ok" }, { state: "ok" }, { state: "failed", reason: "batch_authority_changed" }] });
  expect(await receipts(stale.approval.id)).toMatchObject({ receipts: [] });
}

async function effectScenario({ state, tools, call }: Awaited<ReturnType<typeof batchClient>>) {
  const prepare = (nodes: object[], token?: string) => call("unified", "prepare_unified_batch_write", { nodes }, token);
  const execute = ({ plan, approval }: any, token?: string) =>
    call("unified", "execute_unified_batch_write", { plan, approval }, token);
  const receipts = (approval: string, token?: string) => call("unified", "unified_batch_receipts", { approval }, token);
  const write = (id: string, tool = "create_record") => ({
    id, connection: "archive", operation: "compiled_write", tool, intent: "synthetic-write-" + id
  });
  const create = (id: string) => ({ ...write(id), body: { title: "Fixture" } });
  const args = { path: { record: "r1" } };
  const update = { ...write("edit", "update_record"), args, body: { title: "Changed" } };
  const remove = { ...write("remove", "delete_record"), args };
  const book = { id: "book", connection: "zotero_items", operation: "zotero_item", target: "ABCDEFGH" };
  const transfer = { from: "book", field: "title", to: "title", allowCrossProvider: true };
  const copy = { ...create("copy"), after: ["book"], transfer };
  const limited = await tools("unified", "mcp-partial");
  const selectors = limited.find(t => t.name === "prepare_unified_batch_write")!.description;
  expect(selectors).toContain("compiled_write (tool create_record, create)");
  expect(selectors).not.toMatch(/delete_record|legacy/);
  expect(limited.some(t => t.name === "archive__create_record")).toBe(false);
  expect(limited.some(t => t.name === "archive__legacy")).toBe(true);
  expect(await prepare([create("first"), remove], "mcp-partial")).toMatchObject({ failure: true });
  // Consent alone does not overcome a narrower credential on a later item.
  expect(await prepare([create("first"), { ...remove, connection: "archive_other" }]))
    .toMatchObject({ error: "batch_authority_denied" });
  for (const bad of [
    { ...create("bad"), tool: "legacy" }, { ...create("bad"), body: { title: 0 } },
    { ...update, args: { path: { record: ".." } } }, { ...remove, body: {} },
    { ...create("bad"), args: { headers: {} } }, { ...create("bad"), retry: true },
    { ...create("bad"), operation: "compiled_read" }, { ...create("bad"), intent: undefined },
    { ...copy, transfer: { ...transfer, allowCrossProvider: false } },
    { ...copy, transfer: { ...transfer, to: "other" } }, { ...update, after: ["book"], transfer }
  ]) expect(await prepare([book, bad])).toMatchObject({ failure: true });
  expect(await call("unified", "unified_read_batch", { nodes: [create("bad")] })).toMatchObject({ failure: true });
  const review = await prepare([book, copy, { ...update, after: ["copy"] },
    { ...remove, after: ["edit"] }, write("publish", "publish")]);
  expect(review).toMatchObject({ failure: false, effects: [
    { kind: "create", success: 201, transferField: "title" }, { kind: "update", method: "PATCH" },
    { kind: "delete", scope: "archive:remove", success: 204 }, { kind: "custom", replay: "never" }
  ] });
  expect(await execute({ ...review, plan: { nodes: [update] } })).toMatchObject({ error: "batch_plan_changed" });
  expect(await execute(review, "mcp-other")).toMatchObject({ error: "batch_approval_unavailable" });
  expect((await state()).wire).toEqual([]);
  const concurrent = await Promise.all([execute(review), execute(review)]);
  expect(concurrent.filter(result => result.complete)).toHaveLength(1);
  expect(concurrent.find(result => result.failure)).toMatchObject({ error: "batch_approval_unavailable" });
  expect((await state()).wire.map((w: any) => w.method)).toEqual(["GET", "POST", "PATCH", "DELETE", "POST"]);
  expect((await receipts(review.approval.id)).receipts).toContainEqual(expect.objectContaining({
    node: "remove", state: "acknowledged", resourceId: "r1", digest: review.approval.digest, status: 204
  }));
  expect((await receipts(review.approval.id, "mcp-partial")).receipts).toHaveLength(3);
  const mismatch = await prepare([book, { ...copy, body: { title: "Changed" }, intent: "mismatch-123456789" }]);
  expect(await execute(mismatch)).toMatchObject({ httpRequests: 1, items: [{ state: "ok" }, { reason: "batch_transfer_mismatch" }] });
  const wrongTarget = await prepare([{ ...update, args: { path: { record: "r2" } }, intent: "wrong-target-123456" }]);
  expect(await execute(wrongTarget)).toMatchObject({ items: [{ state: "uncertain" }] });
  // The account labels differ. A provider-specific ledger key alone cannot catch this replay.
  const attempts = await Promise.all([prepare([create("race")]), prepare([{ ...create("race"), connection: "archive_other" }])]);
  const race = await Promise.all(attempts.map(attempt => execute(attempt)));
  expect(race.map(result => result.httpRequests).sort()).toEqual([0, 1]);
  expect(race.find(result => !result.complete).items[0].reason).toBe("batch_intent_already_claimed");

  for (const mode of ["queued", "echo", "redirect", "malformed", "duplicate-id", "escaped-id", "settlement-loss", "lost", "throttle"]) {
    await state({ mode, clearWire: true });
    const plan = [create(mode), { ...create("child"), after: [mode] }];
    const first = await prepare(plan);
    expect(await execute(first)).toMatchObject({ httpRequests: 1, items: [{ state: "uncertain" }, { state: "blocked" }] });
    if (mode === "settlement-loss") await state({ restart: true });
    expect(await receipts(first.approval.id)).toMatchObject({ receipts: [{ node: mode, state: "uncertain", resourceId: null }] });
    if (mode === "throttle") {
      expect(await execute(await prepare([create("cooldown")]))).toMatchObject({ httpRequests: 0,
        items: [{ reason: "upstream_backoff_active" }] });
    }
    await state({ mode: "", advance: mode === "throttle" || mode === "settlement-loss" ? 301_000 : 0 });
    const replay = await prepare([{ ...create(mode), body: { title: "Different" } }]);
    expect(await execute(replay)).toMatchObject({ httpRequests: 0, items: [{ reason: "batch_intent_already_claimed" }] });
    expect((await state()).wire).toHaveLength(1);
  }
  const source = { id: "catalog", operation: "compiled_read", connection: "catalog", tool: "get_record",
    args: { path: { record: "r1" } } };
  const revokeSource = await prepare([source, { ...book, after: ["catalog"] }, { ...copy, intent: "transitive-dependency" }]);
  await state({ mode: "revoke-source" });
  expect(await execute(revokeSource)).toMatchObject({ httpRequests: 2, items: [
    { state: "ok" }, { state: "ok" }, { state: "failed", reason: "batch_authority_changed" }
  ] });
  const expiry = await prepare([create("expired")]);
  await state({ advance: 301_000, clearWire: true });
  expect(await execute(expiry)).toMatchObject({ error: "batch_approval_unavailable" });
  for (const mode of ["revoke-write", "expire", "contract-drift", "revoke-scope"]) {
    const token = mode === "revoke-write" ? "mcp-revocable" : "mcp-unified";
    const attempt = await prepare([create(mode)], token);
    await state({ mode });
    expect(await execute(attempt, token)).toMatchObject({ httpRequests: 0,
      items: [{ state: "failed", reason: mode === "expire" ? "batch_cancelled" : "batch_authority_changed" }] });
  }
  expect((await state({ mode: "", advance: 301_000 })).wire).toEqual([]);
}

it("retains a stranded claim across closing and reopening the file-backed Node ledger", async () => {
  const dir = mkdtempSync(join(tmpdir(), "xeno-claim-reopen-"));
  const file = join(dir, "ledger.sqlite");
  let driver = new NodeSqliteDriver(file);
  try {
    let send = createBatchFixture(driver);
    const { state, call } = await batchClient(request => send(request));
    const prepare = () => call("unified", "prepare_unified_batch_write", { nodes: [{
      id: "save", operation: "compiled_write", connection: "archive", tool: "create_record",
      intent: "same-after-reopen", body: { title: "Receipt" }
    }] });
    const execute = ({ plan, approval }: any) => call("unified", "execute_unified_batch_write", { plan, approval });
    await state({ mode: "settlement-loss" });
    const review = await prepare();
    expect(await execute(review)).toMatchObject({ httpRequests: 1, items: [{ state: "uncertain" }] });
    driver.close();
    driver = new NodeSqliteDriver(file);
    send = createBatchFixture(driver);
    await state({ advance: 301_000 });
    expect(await call("unified", "unified_batch_receipts", { approval: review.approval.id }))
      .toMatchObject({ receipts: [{ node: "save", state: "uncertain", digest: review.approval.digest }] });
    expect(await execute(await prepare())).toMatchObject({ httpRequests: 0, items: [{ reason: "batch_intent_already_claimed" }] });
    expect((await state()).wire).toEqual([]);
  } finally {
    driver.close();
    rmSync(dir, { recursive: true, force: true });
  }
});
