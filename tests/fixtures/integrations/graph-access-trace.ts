import { expect } from "vitest";
import { readFileSync } from "node:fs";
import { GRAPH_ACCESS_MAX_AGE_MS } from "../../../src/verified/proved-graph-access-token.js";
import { mcpOrigin, origin } from "./host.js";

export async function graphAccessTrace(send: (request: Request) => Promise<Response>) {
  const root = "/admin/connections";
  const connect = root + "/microsoft/access-token";
  const request = (path: string, init?: RequestInit) => send(new Request(new URL(path, origin), init));
  const set = async (body: Record<string, unknown> = {}) =>
    (await request("/__test", { method: "POST", body: JSON.stringify(body) })).json();
  const auth = { Cookie: (await set({ manualGraph: true })).session, Origin: origin,
    "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" };
  const post = (path: string, body: unknown, headers = auth) => request(path, { method: "POST", headers, body: JSON.stringify(body) });
  const read = async (res: Response, status = 200) => {
    const body = await res.text();
    expect(res.status, body).toBe(status);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(body).not.toMatch(/fixture-graph-access-|untrusted\.example/);
    return JSON.parse(body);
  };
  const token = (suffix: string) => "fixture-graph-access-" + suffix;
  const input = { profile: "ms-todo", alias: "manual_tasks", accessToken: token("original") };
  const list = async () => (await read(await request(root, { headers: auth }))).connections;

  await read(await post(connect, input, { ...auth, Cookie: "" }), 401);
  await read(await post(connect, input, { ...auth, Origin: "https://untrusted.example" }), 403);
  await read(await post(connect, input, { ...auth, "X-Xeno-Control-Plane": "" }), 403);
  await read(await post(connect + "?token=forbidden", input), 400);
  for (const fields of [{ providerSubject: "caller" }, { clientId: "caller" }, { scope: "Tasks.ReadWrite" },
    { profile: "ms-other" }, { accessToken: 12 }, { accessToken: "Bearer not-a-token" }, { accessToken: "a".repeat(16385) }]) {
    await read(await post(connect, { ...input, ...fields }), 400);
  }
  expect((await set()).stats.accessProbes).toEqual([]);
  for (const [suffix, status, code] of [
    ["app-only", 403, "graph_account_unverified"], ["no-id", 403, "graph_account_unverified"],
    ["redirect", 502, "graph_probe_failed"], ["reflect", 502, "graph_probe_failed"],
    ["no-read", 403, "graph_read_unverified"]
  ] as const) {
    expect((await read(await post(connect, { ...input, accessToken: token(suffix) }), status)).error).toBe(code);
  }
  // A forged JWT-shaped credential makes no local identity or scope assertion.
  const jwt = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJmb3JnZWQiLCJzY3AiOiJUYXNrcy5SZWFkIiwiZXhwIjo5OTk5OTk5OTk5fQ.";
  expect((await read(await post(connect, { ...input, accessToken: jwt }), 403)).error).toBe("graph_account_unverified");
  expect(await list()).toEqual([]);

  const page = await request(root + "/providers", { headers: auth });
  const html = await page.text();
  expect(html).toContain('name="accessToken"');
  expect(html).toContain('name="key"');
  expect(html).toContain("Connect Microsoft To Do with a device code");
  expect(html).not.toContain('action="/admin/connections/microsoft/start"');
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(html)![1]!;
  const formCookie = page.headers.get("set-cookie")!.split(";")[0];
  const formPost = () => request(connect, { method: "POST", headers: { Cookie: auth.Cookie + "; " + formCookie,
    Origin: origin, "Content-Type": "application/x-www-form-urlencoded" }, body: new URLSearchParams({ ...input, csrf_token: csrf }) });
  expect((await formPost()).status).toBe(303);
  expect((await formPost()).status).toBe(403);
  const [todo] = await list();
  expect(todo).toMatchObject({ alias: input.alias, graphGrant: "manual", providerSubject: "graph-me:verified-Graph-user",
    status: "active", credentialVersion: 1, connectionGeneration: 1, toolCount: 3 });
  const { encryptedCredential } = await set({ inspect: todo.connectionId, inspectDevices: true });
  expect(typeof encryptedCredential).toBe("string");
  expect(encryptedCredential).not.toContain(input.accessToken);
  const path = root + "/" + todo.connectionId;
  const dashboard = await (await request("/admin", { headers: auth })).text();
  expect(dashboard).toContain("Replace Access Token");
  expect(dashboard).not.toContain(path + "/refresh");
  await read(await post(path + "/refresh", {}), 400);
  await read(await post(path + "/reconnect", { credential: token("replacement") }), 400);
  const portable = await read(await post(path + "/export", {}));
  expect(JSON.parse(portable.configuration)).toEqual({ format: "xeno-connection", version: 1, kind: "managed", profile: "ms-todo" });
  expect(portable.configuration).not.toContain(todo.providerSubject);
  const { review, configuration } = await read(await post(root + "/config/review", {
    configuration: portable.configuration.replace("ms-todo", "ms-onenote")
  }));
  const { connection: notes } = await read(await post(root + "/config/register", {
    review, configuration, alias: "manual_notes", accessToken: token("notes"), confirm: true
  }), 201);
  expect(notes).toMatchObject({ providerId: "ms-onenote", graphGrant: "manual", toolCount: 3 });
  expect((await set()).stats.accessProbes.slice(-4)).toEqual([
    "/v1.0/me", "/v1.0/me/todo/lists", "/v1.0/me", "/v1.0/me/onenote/pages"
  ]);

  const grant = async (conn: typeof todo) => (await (await post("/__grant", {
    id: conn.connectionId, scope: conn.approvedScopes[0], generation: conn.connectionGeneration
  })).json()).token;
  const mcp = async (conn: typeof todo, bearer: string, name: string) => {
    const response = await request(mcpOrigin + conn.perConnectionMcpPath, {
      method: "POST", headers: { Authorization: `Bearer ${bearer}`, "Content-Type": "application/json",
        Accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: {} } })
    });
    const raw = await response.text();
    expect(raw).not.toContain("fixture-graph-access-");
    const rpc = JSON.parse(raw);
    return rpc.result ? { denied: rpc.result.isError ?? false, text: rpc.result.content[0].text } : { denied: true, text: raw };
  };
  const oldGrant = await grant(todo);
  const readTodo = (conn: typeof todo, bearer: string) => mcp(conn, bearer, "ms_todo_list_task_lists");
  expect((await readTodo(todo, oldGrant)).text).toContain("Synthetic source");
  expect((await mcp(notes, await grant(notes), "ms_onenote_list_notebooks")).text).toContain("Notes fixture");
  expect((await mcp(todo, oldGrant, "ms_todo_create_task")).denied).toBe(true);
  for (const mode of ["access-echo", "access-failure"]) {
    await set({ mode });
    expect((await readTodo(todo, oldGrant)).denied).toBe(true);
  }
  await set({ mode: "" });
  const { connection: clickup } = await read(await post(root, {
    alias: "preview_destination", providerSubject: "destination",
    spec: JSON.parse(readFileSync("examples/api/clickup-combined/openapi.json", "utf8")),
    policy: JSON.parse(readFileSync("examples/api/clickup-combined/policy.json", "utf8")),
    initialCredential: { apiKey: "mock-clickup-key", grantedScopes: ["clickup:read", "clickup:write"] }
  }), 201);
  const previewInput = {
    sourceConnection: todo.connectionId, sourceList: "source=", targetConnection: clickup.connectionId, targetList: "2468",
    decisions: { statuses: { notStarted: "open", inProgress: "working", completed: "done", waitingOnOthers: "blocked", deferred: "later" },
      assignee: null, body: "plain-text", due: "utc-instant", acknowledgeUnmapped: true }
  };
  const preview = await read(await post(root + "/migration/preview", previewInput), 201);
  expect(preview.tasks).toHaveLength(8);

  const replace = (conn: typeof todo, accessToken: string) => post(root + "/" + conn.connectionId + "/reauthenticate", {
    expectedVersion: conn.credentialVersion, expectedGeneration: conn.connectionGeneration, accessToken
  });
  expect((await read(await replace(todo, token("different")), 403)).error).toBe("provider_subject_mismatch");
  expect((await read(await replace(todo, token("ambiguous")), 502)).error).toBe("graph_probe_failed");
  const waitForProbe = async () => {
    for (let i = 0; i < 80; i++) {
      if ((await set()).accessInFlight) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    throw new Error("The fixture did not receive the held capability probe");
  };
  const stale = replace(todo, token("hold"));
  let updated;
  try {
    await waitForProbe();
    updated = (await read(await replace(todo, token("replacement")))).connection;
  } finally {
    await set({ releaseAccessProbe: true });
  }
  await read(await stale, 409);
  expect(updated).toMatchObject({ connectionId: todo.connectionId, credentialVersion: 2, connectionGeneration: 2 });
  expect((await read(await post(root + "/migration/execute", {
    preview: preview.id, digest: preview.digest, task: "task_1"
  }), 409)).error).toBe("migration_authority_changed");
  expect((await readTodo(todo, oldGrant)).denied).toBe(true);
  const newGrant = await grant(updated);
  expect((await readTodo(updated, newGrant)).denied).toBe(false);

  await set({ mode: "access-expired" });
  expect((await readTodo(updated, newGrant)).text).toContain("graph_access_replace_required");
  const rejected = (await list()).find((conn: typeof todo) => conn.connectionId === todo.connectionId);
  expect(rejected).toMatchObject({ status: "needs_reauth", connectionGeneration: 3, hasCredential: false });
  await set({ mode: "", time: GRAPH_ACCESS_MAX_AGE_MS, renewSession: true });
  auth.Cookie = (await set()).session;
  const notesGrant = await grant(notes);
  expect((await mcp(notes, notesGrant, "ms_onenote_list_notebooks")).text).toContain("graph_access_replace_required");
  expect((await read(await replace(rejected, token("restored")))).connection).toMatchObject({ status: "active", connectionGeneration: 4 });

  const stopped = replace((await list()).find((conn: typeof todo) => conn.connectionId === todo.connectionId), token("hold"));
  try {
    await waitForProbe();
    await set({ revoke: true });
  } finally {
    await set({ releaseAccessProbe: true });
  }
  await read(await stopped, 409);
  const { stats, deviceLogs } = await set({ inspectDevices: true });
  expect(stats).toMatchObject({ microsoftWrites: 0, refreshes: 0, deviceRefreshes: 0, codes: 0 });
  expect(JSON.stringify(deviceLogs)).not.toContain("fixture-graph-access-");
}
