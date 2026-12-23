import { expect } from "vitest";
import { origin, orgTenant, testDeviceCode } from "./host.js";

export async function graphDeviceTrace(send: (request: Request) => Promise<Response>) {
  const root = "/admin/connections";
  const device = root + "/microsoft/device";
  const request = (path: string, init?: RequestInit) => send(new Request(new URL(path, origin), init));
  const set = async (body: Record<string, unknown> = {}) =>
    (await request("/__test", { method: "POST", body: JSON.stringify(body) })).json();
  const auth = { Cookie: (await set()).session, Origin: origin, "X-Xeno-Control-Plane": "1", "Content-Type": "application/json" };
  const post = (path: string, body: unknown, headers = auth) => request(path, {
    method: "POST", headers, body: JSON.stringify(body)
  });
  const read = async (response: Response, status = 200) => {
    expect(response.status).toBe(status);
    expect(response.headers.get("cache-control")).toBe("no-store");
    const raw = await response.text();
    expect(raw).not.toMatch(/private-fixture-device-code|opaque-(?:graph|onenote)-token|device-refresh|private diagnostic|untrusted\.example/);
    return JSON.parse(raw);
  };
  const start = (alias = "device_todo", profile = "ms-todo") => post(device + "/start", { alias, profile });
  const flow = async (alias?: string, profile?: string) => read(await start(alias, profile), 201);
  const poll = (handle: string) => post(device + "/poll", { handle });
  const cancel = (handle: string) => post(device + "/cancel", { handle });
  const list = async () => (await read(await request(root, { headers: auth }))).connections;
  const count = async () => (await set()).stats.devicePolls;
  const waitFor = async (key: "deviceInFlight" | "refreshInFlight" | "start" | "decrypt" | "discovery" | "commit") => {
    for (let i = 0; i < 80; i++) {
      const state = await set();
      if (state[key] || state.heldDevice.includes(key)) return;
      await new Promise(resolve => setTimeout(resolve, 10));
    }
    throw new Error("The fixture did not receive the held Microsoft request");
  };
  const ready = { time: 5000, mode: "" };
  const browserPath = root + "/microsoft/start";
  const browserCallback = origin + root + "/microsoft/callback";

  await read(await start(), 503);
  await set({ officialDevice: true, browserRedirect: "" });
  const defaultProviders = await (await request(root + "/providers", { headers: auth })).text();
  expect(defaultProviders).toContain("Connect Microsoft To Do with a device code");
  expect(defaultProviders).toContain('name="accessToken"');
  expect(defaultProviders).not.toContain(`action="${browserPath}"`);
  expect((await read(await post(browserPath, { profile: "ms-todo" }), 503)).error).toBe("graph_oauth_unconfigured");
  await set({ browserRedirect: browserCallback.replace(origin, "https://wrong.example") });
  expect((await read(await post(browserPath, { profile: "ms-todo" }), 503)).error).toBe("graph_oauth_unconfigured");
  const official = await flow("official_default");
  expect((await set()).stats.lastDeviceStart).toEqual({ clientId: "4c3680ef-ab36-461b-95e5-fe463735b115", authority: "common" });
  await set(ready);
  const completedDefault = await read(await poll(official.handle));
  const defaultConnection = completedDefault.connection;
  expect(defaultConnection).toMatchObject({ graphGrant: "device", approvedScopes: ["Tasks.Read"] });
  expect(completedDefault.appearanceUrl).toBe(`${root}/${defaultConnection.connectionId}/appearance?setup=1`);
  await read(await post(root + "/" + defaultConnection.connectionId + "/refresh", {}));
  await read(await post(root + "/" + defaultConnection.connectionId + "/delete", {}));

  await set({ deviceAuthority: "common", confidential: true, browserRedirect: browserCallback });
  const providersPage = await request(root + "/providers", { headers: auth });
  const providers = await providersPage.text();
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(providers)![1]!;
  const formBinding = providersPage.headers.get("Set-Cookie")!.split(";")[0];
  const formStart = () => request(device + "/start", {
    method: "POST",
    headers: { Cookie: auth.Cookie + "; " + formBinding, Origin: origin, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ csrf_token: csrf, profile: "ms-todo", alias: "form_attempt" })
  });
  const formPage = await formStart();
  expect(formPage.status).toBe(200);
  expect(formPage.headers.get("Content-Security-Policy")).toContain("script-src 'self'");
  expect(formPage.headers.get("Referrer-Policy")).toBe("no-referrer");
  const formHtml = await formPage.text();
  expect(formHtml).toContain("ABCD-EF12");
  expect(formHtml).toContain('role="status"');
  expect(formHtml).toContain("/admin/assets/graph-device.js");
  expect(formHtml).not.toMatch(/private-fixture-device-code|untrusted\.example/);
  const formHandle = /gdf_[A-Za-z0-9_-]{43}/.exec(formHtml)![0];
  expect((await formStart()).status).toBe(403);
  expect(await read(await cancel(formHandle))).toEqual({ status: "canceled" });
  expect(providers).toContain("Connect Microsoft To Do with a device code");
  expect(providers).toContain('action="/admin/connections/microsoft/start"');
  expect((await post(device + "/start", {}, { ...auth, Origin: "https://foreign.example" })).status).toBe(403);
  expect((await post(device + "/start", {}, { ...auth, "X-Xeno-Control-Plane": "" })).status).toBe(403);

  const admitted = [];
  for (let i = 0; i < 31; i++) admitted.push(await flow("capacity_" + i));
  await set({ mode: "device-hold-start" });
  const lastStart = start("capacity_last");
  try {
    await waitFor("start");
    const beforeLimit = (await set()).stats.deviceStarts;
    expect((await read(await start("capacity_extra"), 429)).error).toBe("graph_device_limit");
    expect((await set()).stats.deviceStarts).toBe(beforeLimit);
  } finally {
    await set({ mode: "", releaseDevice: "start" });
  }
  admitted.push(await read(await lastStart, 201));
  for (const attempt of admitted) expect(await read(await cancel(attempt.handle))).toEqual({ status: "canceled" });

  const beforeRevokedStart = (await set()).stats.deviceStarts;
  await set({ mode: "device-revoke-before-start" });
  expect((await read(await start(), 409)).error).toBe("graph_device_closed");
  expect((await set()).stats.deviceStarts).toBe(beforeRevokedStart);
  auth.Cookie = (await set({ mode: "", renewSession: true })).session;

  await set({ mode: "device-hold-start" });
  const expiredReservation = start("expired_reservation");
  try {
    await waitFor("start");
    await set({ time: 30_000 });
  } finally {
    await set({ mode: "", releaseDevice: "start" });
  }
  expect((await read(await expiredReservation, 409)).error).toBe("graph_device_closed");
  await set({ expires: 5 });
  expect((await read(await start(), 409)).error).toBe("graph_device_closed");
  await set({ expires: 900 });

  for (const mode of ["device-bad-url", "device-invalid-code", "device-start-redirect"]) {
    await set({ mode });
    await read(await start(), 502);
  }
  await set({ mode: "device-default" });
  const first = await flow();
  expect(first).toMatchObject({ userCode: "ABCD-EF12", retryAfterMs: 5000, verificationUrl: "https://microsoft.com/devicelogin" });
  const rows = (await set({ inspectDevices: true })).deviceRows;
  expect(rows).toHaveLength(1);
  expect(JSON.stringify(rows)).not.toContain(first.handle);
  expect(JSON.stringify(rows)).not.toContain(testDeviceCode);
  const newSession = (await set({ renewSession: true })).session;
  for (const action of ["poll", "cancel"]) {
    expect(await read(await post(device + "/" + action, { handle: first.handle }, { ...auth, Cookie: newSession }))).toEqual({ status: "closed" });
    expect((await post(device + "/" + action + "?value=1", { handle: first.handle })).status).toBe(400);
  }
  const beforePolling = await count();
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 5000 });
  expect(await count()).toBe(beforePolling);
  await set({ mode: "device-pending", time: 4999 });
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 1 });
  await set({ time: 1 });
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 5000 });
  await set({ mode: "device-slow", time: 5000, restart: true });
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 10000 });
  await set({ mode: "device-timeout", time: 10000 });
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 20000 });
  await set({ mode: "", time: 19999 });
  expect(await read(await poll(first.handle))).toEqual({ status: "waiting", retryAfterMs: 1 });
  await set({ time: 1, mode: "device-hold" });
  const approved = poll(first.handle);
  try {
    await waitFor("deviceInFlight");
    expect(await read(await poll(first.handle))).toMatchObject({ status: "waiting" });
    expect(await count()).toBe(beforePolling + 4);
  } finally {
    await set({ mode: "", releasePoll: true });
  }
  const todo = (await read(await approved)).connection;
  expect(todo).toMatchObject({ alias: "device_todo", graphGrant: "device", approvedScopes: ["Tasks.Read"], credentialVersion: 1 });
  expect(todo.providerSubject).toContain("9188040d-6c67-4c5b-b112-36a304b66dad");
  expect(await read(await poll(first.handle))).toEqual({ status: "closed" });
  expect(await read(await cancel(first.handle))).toEqual({ status: "closed" });
  const storage = await set({ inspect: todo.connectionId, inspectDevices: true });
  expect(storage.deviceRows).toEqual([]);
  expect(storage.encryptedCredential).toMatch(/^v2[.:]/);
  expect(storage.encryptedCredential).not.toMatch(/opaque-graph-token|device-refresh/);
  const todoPath = root + "/" + todo.connectionId;
  expect((await read(await post(todoPath + "/refresh", {}))).connection.credentialVersion).toBe(2);
  expect((await set()).stats.deviceRefreshes).toBe(2);
  const beforeConflict = (await set()).stats.deviceStarts;
  expect((await read(await start(), 409)).error).toBe("connection_alias_conflict");
  expect((await set()).stats.deviceStarts).toBe(beforeConflict);

  for (const [mode, status] of [["device-declined", "declined"], ["device-expired", "expired"]]) {
    const attempt = await flow("unused_account");
    await set({ mode, time: 5000 });
    expect(await read(await poll(attempt.handle))).toEqual({ status });
    expect(await read(await poll(attempt.handle))).toEqual({ status: "closed" });
    await set({ mode: "" });
  }
  for (const mode of ["device-redirect", "device-unknown", "device-no-id", "device-bad-signature", "wrong-audience",
    "wrong-issuer", "wrong-key-issuer", "device-forged-discovery", "expanded-scope", "partial-scope", "wrong-profile-scope"]) {
    const attempt = await flow("unused_account");
    await set({ mode, time: 5000 });
    await read(await poll(attempt.handle), 502);
    expect(await read(await poll(attempt.handle))).toEqual({ status: "closed" });
    await set({ mode: "" });
  }

  for (const race of ["cancel", "expire", "session"]) {
    await set({ expires: 16 });
    const attempt = await flow("unused_account");
    await set({ mode: "device-hold", time: 5000 });
    const inFlight = poll(attempt.handle);
    const discoveryBefore = (await set()).stats.graphDiscovery;
    try {
      await waitFor("deviceInFlight");
      if (race === "cancel") expect(await read(await cancel(attempt.handle))).toEqual({ status: "canceled" });
      if (race === "expire") await set({ time: 11000 });
      if (race === "session") await set({ revoke: true });
    } finally {
      await set({ mode: "", releasePoll: true });
    }
    expect((await read(await inFlight, 409)).error).toBe("graph_device_closed");
    expect((await set()).stats.graphDiscovery).toBe(discoveryBefore);
    if (race === "session") auth.Cookie = (await set({ renewSession: true })).session;
    expect(await read(await poll(attempt.handle))).toEqual({ status: "closed" });
  }
  await set({ expires: 900 });
  for (const [stage, stat] of [["decrypt", "devicePolls"], ["discovery", "graphKeys"], ["commit", "deviceStarts"]] as const) {
    const attempt = await flow("cancel_" + stage);
    await set({ ...ready, mode: "device-hold-" + stage });
    const inFlight = poll(attempt.handle);
    try {
      await waitFor(stage);
      const beforeCancel = (await set()).stats[stat];
      expect(await read(await cancel(attempt.handle))).toEqual({ status: "canceled" });
      await set({ mode: "", releaseDevice: stage });
      expect((await read(await inFlight, 409)).error).toBe("graph_device_closed");
      expect((await set()).stats[stat]).toBe(beforeCancel);
    } finally {
      await set({ mode: "", releaseDevice: stage });
    }
  }
  const expiredCredential = await flow("expired_credential");
  await set({ ...ready, mode: "device-expire-at-commit" });
  expect((await read(await poll(expiredCredential.handle), 409)).error).toBe("graph_device_closed");
  await set({ mode: "" });

  const failedCreate = await flow("failed_create");
  await set({ ...ready, mode: "device-fail-commit" });
  expect((await read(await poll(failedCreate.handle), 500)).error).toBe("fixture_device_write");
  expect((await set()).deviceCommitRollback).toEqual({ claimed: 1, connections: [
    { alias: "device_todo", version: 2 }, { alias: "official_default", version: 2 }
  ] });
  await set({ mode: "" });
  expect(await read(await poll(failedCreate.handle))).toEqual({ status: "closed" });
  await set({ interval: 1, expires: 900, mode: "device-pending" });
  const bounded = await flow("unused_account");
  const beforeBounded = await count();
  for (let i = 1; i <= 180; i++) {
    await set({ time: 1000 });
    expect((await read(await poll(bounded.handle))).status).toBe(i === 180 ? "closed" : "waiting");
  }
  expect(await count()).toBe(beforeBounded + 180);
  await set({ interval: 5, mode: "", time: 5000 });
  expect(await read(await poll(bounded.handle))).toEqual({ status: "closed" });
  expect(await count()).toBe(beforeBounded + 180);
  expect(await list()).toHaveLength(1);

  const reconnect = async (version: number, generation = 1) => (await read(await post(todoPath + "/reauthenticate", {
    oauth: true, expectedVersion: version, expectedGeneration: generation
  }))).device;
  const failedReconnect = await reconnect(2);
  await set({ ...ready, mode: "device-fail-commit" });
  expect((await read(await poll(failedReconnect.handle), 500)).error).toBe("fixture_device_write");
  expect((await set()).deviceCommitRollback).toMatchObject({ claimed: 1, connections: [
    { alias: "device_todo", version: 2 }, { alias: "official_default", version: 2 }
  ] });
  await set({ mode: "" });
  const wrongAccount = await reconnect(2);
  await set({ ...ready, mode: "wrong-subject" });
  await read(await poll(wrongAccount.handle), 403);
  await set({ mode: "" });
  const stale = await reconnect(2);
  await read(await post(todoPath + "/refresh", {}));
  await set(ready);
  const previousCount = await count();
  await read(await poll(stale.handle), 409);
  expect(await count()).toBe(previousCount);

  const replacement = await reconnect(3);
  await set({ ...ready, mode: "device-hold-refresh" });
  const racingRefresh = post(todoPath + "/refresh", {});
  try {
    await waitFor("refreshInFlight");
    const replaced = await read(await poll(replacement.handle));
    expect(replaced.connection).toMatchObject({ connectionId: todo.connectionId, credentialVersion: 4, connectionGeneration: 2 });
  } finally {
    await set({ mode: "", releaseRefresh: true });
  }
  await read(await racingRefresh, 409);

  const changed = await flow("unused_account");
  await set({ ...ready, deviceAuthority: "organizations" });
  await read(await poll(changed.handle), 409);
  const personal = await flow("unused_account");
  await set(ready);
  await read(await poll(personal.handle), 502);
  const organization = await flow("organization_notes", "ms-onenote");
  await set(ready);
  const notes = (await read(await poll(organization.handle))).connection;
  expect(notes.providerSubject).toContain(orgTenant);
  expect(notes.approvedScopes).toEqual(["Notes.Read"]);
  await read(await post(root + "/" + notes.connectionId + "/refresh", {}));
  expect(await list()).toHaveLength(2);
  const trace = await set({ inspectDevices: true });
  expect(trace.stats.unexpectedDeviceEgress).toBe(0);
  expect(JSON.stringify(trace.deviceLogs)).not.toMatch(/gdf_|private-fixture-device-code|ABCD-EF12|opaque-(?:graph|onenote)-token|device-refresh|test-confidential-app-value/);
}
