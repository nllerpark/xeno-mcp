import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { buildConnectionCredentialAad, WebCryptoProvider } from "../../../src/core/crypto.js";
import { SqlAtomicStateStore, type SyncSqlDriver } from "../../../src/core/sql-store.js";
import { matchesEgressPath, RecordSecretStore, type HttpFetchRequest, type SecretStore } from "../../../src/core/runtime.js";
import { formatConnectionScopeGrant } from "../../../src/core/control-plane-store.js";
import { XenoError } from "../../../src/core/types.js";
import { queryProvedRows } from "../../../src/core/upload-sessions.js";
import { createXenoApp } from "../../../src/server/app.js";
import { PROVED_GRAPH_DEVICE_SQL } from "../../../src/verified/proved-graph-device.js";

export const origin = "https://integration-admin.example";
export const mcpOrigin = "https://integration-mcp.example";
export const defaultOrigin = "https://integration-public.example";
const clientId = "ac59c811-903e-416e-a141-a55384c53ef2";
// Synthetic identifiers are used only by this intercepted test transport.
const deviceClientId = "11111111-2222-4333-8444-555555555555";
export const testDeviceCode = "private-fixture-device-code";
const tenant = "9188040d-6c67-4c5b-b112-36a304b66dad";
export const orgTenant = "4ed6ecb5-9ac5-4893-a8e3-ae6d67fc555a";
const login = "https://login.microsoftonline.com";
const issuer = (tid: string) => `${login}/${tid}/v2.0`;
const issuerTemplate = `${login}/{tenantid}/v2.0`;
const graph = "https://graph.microsoft.com";
const statuses = ["open", "working", "done", "blocked", "later"];
const noteItem = {
  key: "AB12CD34", version: 9, library: { type: "user", id: 12345, name: "Sample library" },
  links: { self: { href: "https://api.zotero.org/users/12345/items/AB12CD34", type: "application/json" } },
  meta: { numChildren: 0 },
  data: { key: "AB12CD34", version: 9, itemType: "note", note: "<p>Synthetic notes</p>", tags: [] }
};
const collection = {
  key: "CDEF1234", version: 5, library: noteItem.library,
  links: {}, meta: { numCollections: 0, numItems: 1 },
  data: { key: "CDEF1234", version: 5, name: "Root", parentCollection: false, relations: {} }
};
const tasks = [{
  id: "task_1", "@odata.etag": "synthetic-etag", title: "First <script>untrusted</script>", status: "completed",
  body: { contentType: "text", content: "Line one\nLine two" },
  dueDateTime: { dateTime: "2026-12-30T18:00:00.0000000", timeZone: "UTC" },
  importance: "normal"
}, {
  id: "task_2", title: "Second", status: "inProgress", body: null, dueDateTime: null
}, ...[3, 4, 5, 6, 7, 8].map(id => ({ id: `task_${id}`, title: `Task ${id}`, status: "inProgress", body: null, dueDateTime: null }))];
const silentLogger = { info() {}, warn() {}, error() {} };

export function fixtureHost(driver: SyncSqlDriver, wrapSecrets: (base: SecretStore) => SecretStore = base => base) {
  const listDeviceRows = () => queryProvedRows<{ polling: number; attempt: number }>(
    driver, PROVED_GRAPH_DEVICE_SQL.LIST_PENDING, []
  );
  let deviceCommitRollback: { claimed: number; connections: { alias: string; version: number }[] } | undefined;
  let testedCommitWrite = false;
  const testDriver: SyncSqlDriver = {
    backendName: driver.backendName,
    exec: sql => driver.exec(sql),
    get: (sql, params) => driver.get(sql, params),
    all: (sql, params) => driver.all(sql, params),
    run(sql, params) {
      const result = driver.run(sql, params);
      if (mode === "contract-fail-history" && sql.startsWith("INSERT INTO connection_contract_revisions") &&
          params?.[1] === 2) {
        throw new XenoError("fixture_contract_write", "Simulated failure while writing contract history", 500);
      }
      if (mode === "device-fail-commit" && result.changes === 1 &&
          (sql.startsWith("INSERT INTO service_connections") || sql.startsWith("UPDATE service_connections SET encrypted_credential_json"))) {
        testedCommitWrite = true;
        throw new XenoError("fixture_device_write", "Simulated failure after the connection write", 500);
      }
      return result;
    },
    transaction(fn) {
      try {
        return driver.transaction(fn);
      } catch (error) {
        if (testedCommitWrite) {
          testedCommitWrite = false;
          deviceCommitRollback = {
            claimed: listDeviceRows().filter(row => row.polling === 1 && row.attempt > 0).length,
            connections: driver.all("SELECT alias, credential_version AS version FROM service_connections ORDER BY alias")
          };
        }
        throw error;
      }
    }
  };
  let heldContractGrant: { tokenHash: string; remaining: number } | undefined;
  class FixtureStore extends SqlAtomicStateStore {
    override async authenticateAccessToken(...args: Parameters<SqlAtomicStateStore["authenticateAccessToken"]>) {
      const token = await super.authenticateAccessToken(...args);
      if (heldContractGrant?.tokenHash === args[0] && --heldContractGrant.remaining === 0) {
        heldContractGrant = undefined;
        await holdDevice("contract-grant");
      }
      return token;
    }
  }
  let store = new FixtureStore(testDriver);
  let now = Date.now();
  let session = "test_owner_session_for_integration_routes";
  let appSecret: string | undefined;
  let vaultSettings = false;
  let beforeCreate: { kind: string; source: string; target: string; preview: string; startReads: number } | undefined;
  let restoreCredential: { id: string; expiry: number | null; version: number } | undefined;
  const crypto = new class extends WebCryptoProvider {
    override async sha256Hex(value: string): Promise<string> {
      if (value.startsWith("gdf_") && mode === "device-revoke-before-start") {
        await store.revokeAllForOwner(now);
      }
      return super.sha256Hex(value);
    }

    override async encryptSecretWithAad(plaintext: string, key: string, aad: string): Promise<string> {
      if (plaintext.includes('"oauthClientId"')) {
        if (mode === "device-hold-commit") await holdDevice("commit");
        if (mode === "device-expire-at-commit") now += 90_000;
      }
      return super.encryptSecretWithAad(plaintext, key, aad);
    }

    override async decryptSecretWithAad(envelope: string, key: string, aad: string): Promise<string> {
      const plaintext = await super.decryptSecretWithAad(envelope, key, aad);
      if (mode === "device-hold-decrypt" && aad.split("|").includes("graph-device-pending")) await holdDevice("decrypt");
      if (holdContractDispatch && aad.split("|").includes(holdContractDispatch)) {
        holdContractDispatch = undefined;
        await holdDevice("contract");
      }
      const pending = beforeCreate;
      if (!pending || stats.clickupReads < pending.startReads + 2 || !aad.split("|").includes(pending.target)) return plaintext;
      beforeCreate = undefined;
      if (pending.kind === "reset") {
        const hash = await this.sha256Hex("fixture-migration-reset-token");
        await store.ensureAdminResetToken({ tokenHash: hash, createdAtMs: now, expiresAtMs: now + 60_000 });
        await store.resetAdminAuthCredentialsAtomic({
          ownerPrincipal: (await store.getOwner())!.principal, resetTokenHash: hash, nowMs: now,
          newSessionIdHash: await this.sha256Hex("fixture-restricted-migration-reset"), newSessionExpiresAtMs: now + 60_000
        });
      } else if (pending.kind === "session") {
        driver.run("UPDATE owner_sessions SET revoked = 1 WHERE session_id_hash = ?", [await this.sha256Hex(session)]);
      } else if (pending.kind === "preview") {
        driver.run("UPDATE todo_migration_previews SET expires_at = ? WHERE id = ?", [now, pending.preview]);
      } else {
        const id = pending.kind.startsWith("source") ? pending.source : pending.target;
        const row = driver.get<{ expiry: number | null; version: number }>(
          "SELECT credential_expires_at_ms AS expiry, credential_version AS version FROM service_connections WHERE connection_id = ?", [id]
        )!;
        restoreCredential = { id, ...row };
        if (pending.kind.endsWith("expiry")) {
          driver.run("UPDATE service_connections SET credential_expires_at_ms = ? WHERE connection_id = ?", [now, id]);
        } else {
          driver.run("UPDATE service_connections SET credential_version = credential_version + 1 WHERE connection_id = ?", [id]);
        }
      }
      return plaintext;
    }
  }();
  const clock = { nowMs: () => now };
  let keys: ReturnType<typeof generateKeyPair> | undefined;
  let mode = "";
  let holdContractDispatch: string | undefined;
  let oauthNonce = "";
  let scope = "Tasks.Read";
  let currentClientId = clientId;
  let configuredAuthority = "common";
  let deviceAuthority: string | undefined;
  let officialDevice = false;
  let browserRedirect: string | undefined = origin + "/admin/connections/microsoft/callback";
  let manualGraph = false;
  let releaseAccessProbe: (() => void) | undefined;
  let interval = 5;
  let expires = 900;
  let nextDevice = 0;
  const deviceGrants = new Map<string, { scope: string; authority: string }>();
  let releasePoll: (() => void) | undefined;
  let releaseRefresh: (() => void) | undefined;
  const heldDeviceRequests = new Map<string, () => void>();
  const holdDevice = (stage: string) => new Promise<void>(resolve => heldDeviceRequests.set(stage, resolve));
  const deviceLogs: unknown[] = [];
  const recorded = (event: string, fields?: Record<string, unknown>) => deviceLogs.push({ event, fields });
  let pkceChallenge = "";
  let staleConnection = "";
  let activePost = false;
  let failAfterCreate = false;
  const originalContracts = new Map<string, string>();
  const stats = {
    posts: [] as unknown[], updates: [] as unknown[], continuations: [] as string[], microsoftWrites: 0,
    refreshes: 0, codes: 0, keyChecks: 0, clickupReads: 0, deviceStarts: 0, devicePolls: 0, deviceRefreshes: 0, unexpectedDeviceEgress: 0,
    graphDiscovery: 0, graphKeys: 0, lastDeviceStart: null as { clientId: string; authority: string } | null,
    accessProbes: [] as string[]
  };
  const destination: {
    id: string; name: string; description: string; status: { status: string }; due_date: string | null; assignees: number[];
  }[] = [];
  async function send(req: HttpFetchRequest) {
    if (req.url.includes(".zotero.org/")) req.beforeDispatch?.();
    const url = new URL(req.url);
    const headers = new Headers(req.headers);
    const result = (data: unknown, status = 200, headers: HeadersInit = {}) => ({
      status, headers: new Headers(headers), bodyText: JSON.stringify(data)
    });
    if (url.origin === login) {
      const authority = url.pathname.split("/")[1];
      if (!authority || !["common", "consumers", "organizations", tenant, orgTenant].includes(authority)) return result({}, 404);
      const base = login + "/" + authority;
      const expectedDeviceClient = deviceAuthority ? deviceClientId : "4c3680ef-ab36-461b-95e5-fe463735b115";
      if (url.pathname === `/${authority}/oauth2/v2.0/devicecode`) {
        const form = new URLSearchParams(String(req.body));
        const requested = form.get("scope")?.split("/").at(-1);
        if (mode === "device-start-redirect") return result({}, 307, { Location: "https://untrusted.example/" });
        if (req.method !== "POST" || (![deviceAuthority ?? "common", "consumers", tenant, orgTenant].includes(authority)) || url.search ||
            [...form.keys()].sort().join() !== "client_id,scope" || form.get("client_id") !== expectedDeviceClient ||
            !["Tasks.Read", "Notes.Read"].includes(requested ?? "") || form.get("scope") !== `openid offline_access ${graph}/${requested}`) {
          return result({}, 400);
        }
        const deviceCode = testDeviceCode + ++nextDevice;
        deviceGrants.set(deviceCode, { scope: requested!, authority });
        stats.deviceStarts++;
        stats.lastDeviceStart = { clientId: expectedDeviceClient, authority };
        if (mode === "device-hold-start") await holdDevice("start");
        return result({ device_code: deviceCode, user_code: mode === "device-invalid-code" ? "<script>" : "ABCD-EF12",
          verification_uri: mode === "device-bad-url" ? "https://microsoft.com/devicelogin?other=1" : "https://microsoft.com/devicelogin",
          verification_uri_complete: "https://untrusted.example/complete", interval: mode === "device-default" ? undefined : interval,
          expires_in: expires, message: "fixture private diagnostic " + deviceCode });
      }
      if (url.pathname.endsWith("/openid-configuration")) {
        stats.graphDiscovery++;
        if (mode === "device-hold-discovery") await holdDevice("discovery");
        return result({
          issuer: authority === "common" || authority === "organizations" ? issuerTemplate : issuer(authority === "consumers" ? tenant : authority),
          jwks_uri: mode === "device-forged-discovery" ? "https://untrusted.example/keys" : base + "/discovery/v2.0/keys",
          authorization_endpoint: base + "/oauth2/v2.0/authorize",
          token_endpoint: base + "/oauth2/v2.0/token"
        });
      }
      keys ??= generateKeyPair("RS256", { extractable: true });
      const keysForTest = await keys;
      if (url.pathname.endsWith("/keys")) {
        stats.graphKeys++;
        const key = await exportJWK(keysForTest.publicKey);
        return result({ keys: [
          { ...key, kid: "mock-consumer-key", issuer: mode === "wrong-key-issuer" ? issuer(orgTenant) : issuer(tenant) },
          { ...key, kid: "mock-org-key", issuer: mode === "wrong-key-issuer" ? issuer(tenant) : issuerTemplate }
        ] });
      }
      if (url.pathname === `/${authority}/oauth2/v2.0/token` && req.method === "POST") {
        const form = new URLSearchParams(String(req.body));
        const refresh = form.get("grant_type") === "refresh_token";
        const device = form.get("client_id") === expectedDeviceClient;
        const deviceGrant = deviceGrants.get(form.get("device_code") ?? "");
        if (url.search || (device ? form.has("client_secret") : form.get("client_secret") !== (appSecret ?? null) ||
            form.get("client_id") !== currentClientId)) return result({}, 400);
        const granted = device && !refresh ? deviceGrant?.scope
          : refresh && ["mock-refresh-notes", "device-refresh-notes"].includes(form.get("refresh_token") ?? "") ? "Notes.Read"
          : refresh ? "Tasks.Read" : scope;
        if (!granted) return result({}, 400);
        if (device) {
          if (refresh) {
            stats.deviceRefreshes++;
            if ([...form.keys()].sort().join() !== "client_id,grant_type,refresh_token,scope") return result({}, 400);
            if (mode === "device-hold-refresh") await new Promise<void>(resolve => { releaseRefresh = resolve; });
          } else {
            if ([...form.keys()].sort().join() !== "client_id,device_code,grant_type" ||
                form.get("grant_type") !== "urn:ietf:params:oauth:grant-type:device_code" ||
                authority !== deviceGrant?.authority) return result({}, 400);
            stats.devicePolls++;
            const errors: Record<string, string> = {
              "device-pending": "authorization_pending", "device-slow": "slow_down",
              "device-declined": "authorization_declined", "device-expired": "expired_token", "device-unknown": "bad_verification_code"
            };
            if (errors[mode]) return result({ error: errors[mode], error_description: testDeviceCode }, 400);
            if (mode === "device-timeout") throw new XenoError("upstream_timeout", "Test timeout", 504);
            if (mode === "device-redirect") return result({}, 302, { Location: "https://untrusted.example/" });
            if (mode === "device-hold") await new Promise<void>(resolve => { releasePoll = resolve; });
          }
        }
        const accountTenant = granted === "Notes.Read" ? orgTenant : tenant;
        const pinned = accountTenant === tenant ? "consumers" : accountTenant;
        if (refresh) {
          stats.refreshes++;
          if (authority !== pinned || form.get("scope") !== "https://graph.microsoft.com/" + granted ||
              !(device ? ["device-refresh", "device-refresh-notes"] : ["mock-refresh", "mock-refresh-notes"]).includes(form.get("refresh_token") ?? "")) return result({}, 400);
          if (mode === "stale-invalid-grant") {
            await store.disableConnection(staleConnection, (await store.getOwner())!.principal, now);
            return result({ error: "invalid_grant" }, 400);
          }
          if (mode === "revoke-on-refresh") await store.revokeAllForOwner(now);
          if (mode === "transient") return result({}, 503);
          if (mode === "invalid-grant") return result({ error: "invalid_grant" }, 400);
        } else if (!device) {
          stats.codes++;
          if (authority !== "common" && authority !== pinned && authority !== configuredAuthority ||
              form.get("redirect_uri") !== origin + "/admin/connections/microsoft/callback" ||
              await crypto.sha256Base64Url(form.get("code_verifier") ?? "") !== pkceChallenge) return result({}, 400);
        }
        const seconds = Math.floor(now / 1000);
        const tokenTenant = mode === "wrong-tenant" ? accountTenant === tenant ? orgTenant : tenant : accountTenant;
        const token = await new SignJWT({ nonce: mode === "wrong-nonce" ? "other" : oauthNonce, tid: tokenTenant })
          .setProtectedHeader({ alg: "RS256", kid: tokenTenant === tenant ? "mock-consumer-key" : "mock-org-key" })
          .setSubject(mode === "wrong-subject" ? "wrong_subject" : "verified_subject")
          .setIssuer(mode === "wrong-issuer" ? "https://unexpected.example" : issuer(tokenTenant))
          .setAudience(mode === "wrong-audience" ? "wrong_app" : device ? expectedDeviceClient : clientId)
          .setIssuedAt(seconds - 1).setExpirationTime(seconds + (mode === "expired-id" ? -1 : 240))
          .sign(keysForTest.privateKey);
        if (mode === "stale") {
          const owner = (await store.getOwner())!;
          await store.disableConnection(staleConnection, owner.principal, now);
        }
        if (mode === "reset-during-code" && !refresh) {
          const resetHash = await crypto.sha256Hex("fixture-reset-token");
          await store.ensureAdminResetToken({ tokenHash: resetHash, createdAtMs: now, expiresAtMs: now + 60_000 });
          await store.resetAdminAuthCredentialsAtomic({
            ownerPrincipal: (await store.getOwner())!.principal, resetTokenHash: resetHash, nowMs: now,
            newSessionIdHash: await crypto.sha256Hex("fixture-restricted-reset-session"), newSessionExpiresAtMs: now + 60_000
          });
        }
        const otherProfile = granted === "Notes.Read" ? "Tasks.Read" : "Notes.Read";
        const returnedScope = mode === "expanded-scope" ? `${granted} Tasks.ReadWrite`
          : mode === "partial-scope" ? "openid"
          : mode === "wrong-profile-scope" ? `openid https://graph.microsoft.com/${otherProfile}`
          : "openid Tasks.Read Notes.Read User.Read";
        return result({
          access_token: granted === "Notes.Read" ? "opaque-onenote-token" : "opaque-graph-token",
          refresh_token: device ? granted === "Notes.Read" ? "device-refresh-notes" : "device-refresh"
            : granted === "Notes.Read" ? "mock-refresh-notes" : "mock-refresh", token_type: "Bearer",
          scope: returnedScope,
          expires_in: 90, ...(mode === "device-no-id" || (refresh && mode !== "wrong-subject" && mode !== "wrong-tenant")
            ? {} : { id_token: mode === "device-bad-signature" ? token.replace(/\.[^.]+$/, ".AAAA") : token }) });
      }
    }
    if (url.origin === graph) {
      if (req.method !== "GET") stats.microsoftWrites++;
      const bearer = headers.get("authorization")?.slice("Bearer ".length) ?? "";
      const manual = manualGraph && bearer.startsWith("fixture-graph-access-");
      if (manual && req.method === "GET" && (url.pathname === "/v1.0/me" || url.searchParams.get("$select") === "id")) {
        stats.accessProbes.push(url.pathname);
        if (url.pathname === "/v1.0/me") {
          if (bearer.endsWith("app-only")) return result({ message: bearer }, 400);
          if (bearer.endsWith("no-id")) return result({ id: null });
          if (bearer.endsWith("ambiguous")) return { ...result({}), bodyText: '{"id":"other","id":"verified-Graph-user"}' };
          if (bearer.endsWith("reflect")) return result({ id: bearer });
          if (bearer.endsWith("redirect")) return result({}, 307, { Location: "https://untrusted.example/" });
          return result({ id: bearer.endsWith("different") ? "different-user" : "verified-Graph-user" });
        }
        if (bearer.endsWith("hold")) await new Promise<void>(resolve => { releaseAccessProbe = resolve; });
        if (bearer.endsWith("no-read")) return result({ error: bearer }, 403);
        return result({ value: [] });
      }
      if (manual && mode === "access-expired") return result({ error: bearer }, 401);
      if (manual && mode === "access-echo") return result({ value: [{ id: bearer }] });
      if (manual && mode === "access-failure") throw new XenoError("mock_graph", bearer, 502);
      if (url.pathname.startsWith("/v1.0/me/onenote/")) {
        if (!manual && headers.get("authorization") !== "Bearer opaque-onenote-token") return result({}, 401);
        const recordsByPath = {
          "/v1.0/me/onenote/notebooks": [{ id: "fixture-notebook!1", displayName: "Notes fixture", isDefault: true }],
          "/v1.0/me/onenote/notebooks/fixture-notebook!1/sections": [{ id: "fixture-section!2", displayName: "Section fixture" }],
          "/v1.0/me/onenote/sections/fixture-section!2/pages": [{ id: "fixture-page!3", title: "Page metadata fixture" }]
        };
        const records = recordsByPath[url.pathname as keyof typeof recordsByPath];
        return records ? result({ "@odata.context": "context", value: records }) : result({}, 404);
      }
      if (!manual && headers.get("authorization") !== "Bearer opaque-graph-token") return result({}, 401);
      if (url.pathname === "/v1.0/me/todo/lists") {
        return result({ "@odata.context": "context", value: [{ id: "source=", displayName: "Synthetic source", isOwner: true }] });
      }
      if (/^\/v1\.0\/me\/todo\/lists\/source(?:=|%3D)\/tasks\/task_1$/.test(url.pathname)) return result(tasks[0]);
      if (/^\/v1\.0\/me\/todo\/lists\/source(?:=|%3D)\/tasks$/.test(url.pathname)) {
        if (url.searchParams.has("$skiptoken")) {
          stats.continuations.push(req.url);
          return result({ value: mode === "cycle" ? [] : tasks.slice(1),
            ...(mode === "cycle" ? { "@odata.nextLink": req.url } : {}) });
        }
        const malicious = mode === "foreign-link" ? "https://elsewhere.example/v1.0/me/todo/lists/source=/tasks?$skiptoken=x"
          : mode === "other-list" ? graph + "/v1.0/me/todo/lists/other/tasks?$skiptoken=x"
          : mode === "encoded-separator" ? graph + "/v1.0/me/todo/lists/source%3D%2Fother/tasks?$skiptoken=x"
          : mode === "normalized-path" ? graph + "/v1.0/me/todo/lists/other/../source=/tasks?$skiptoken=x" : null;
        return result({ "@odata.context": "context", value: mode === "unmapped" ?
          [{ id: "task_1", title: "Needs review", status: "completed", dueDateTime: { dateTime: "2026-12-01", timeZone: "Eastern Standard Time" },
            body: { contentType: "html", content: "<p>a</p>" } }] : [tasks[0]],
          "@odata.nextLink": malicious ?? `${graph}/v1.0/me/todo/lists/${mode === "raw-equals" ? "source=" : "source%3D"}/tasks?$skiptoken=raw%2Btoken%3D&$top=50` });
      }
    }
    if (req.url === "https://api.github.com/user" && req.method === "GET") {
      const key = headers.get("authorization");
      if (key === "Bearer mock-gh" || key === "Bearer rotated-gh") return result({ id: 371 });
      if (key === "Bearer another-gh") return result({ id: 172 });
      if (key === "Bearer malformed-gh") return result({ id: "371" });
      if (key === "Bearer ambiguous-gh") return { ...result({}), bodyText: '{"id":172,"id":371}' };
      return result({}, 401);
    }
    if (url.origin === "https://api.clickup.com" && url.pathname === "/api/v2/user" && req.method === "GET") {
      const key = headers.get("authorization");
      if (key === "foreign-clickup-key") return result({ user: { id: 999 } });
      if (key === "mock-clickup-key" || key === "rotated-clickup-key") return result({ user: { id: 371 } });
      return result({}, 401);
    }
    if (url.origin === "https://api.clickup.com" && headers.get("authorization") === "mock-clickup-key") {
      if (url.pathname === "/api/v2/list/2468") {
        return result({ id: "2468", statuses: statuses.map(status => ({ status })) });
      }
      if (url.pathname === "/api/v2/list/2468/task" && req.method === "GET") {
        stats.clickupReads++;
        if (mode === "readback-fails-after-create" && failAfterCreate) return result({}, 503);
        if (mode === "revoke-during-readback") {
          driver.run("UPDATE owner_sessions SET revoked = 1 WHERE session_id_hash = ?", [await crypto.sha256Hex(session)]);
        }
        const visible = url.searchParams.get("archived") === "true" || mode === "hidden-receipt" ? [] : destination;
        const last = visible.at(-1);
        const observed = mode === "ambiguous-receipt" && last ? [...visible, { ...last, id: "duplicate_marker" }]
          : mode === "wrong-readback-id" && last ? [...visible.slice(0, -1), { ...last, id: "different_task" }]
          : mode === "incomplete-fields" && last ? [...visible.slice(0, -1), { id: last.id, description: last.description }] : visible;
        return result({ tasks: observed, ...(mode === "incomplete-pagination" ? {} : { last_page: true }) });
      }
      if (url.pathname === "/api/v2/list/2468/task" && req.method === "POST") {
        const body = JSON.parse(String(req.body));
        stats.posts.push(body);
        if (mode === "post-5xx") return result({}, 503);
        const changed = mode === "invalid-success";
        const task = {
          id: `click_${stats.posts.length}`, name: changed ? "Changed by ClickUp" : body.name,
          description: changed ? "Changed by ClickUp\n\n" + body.description : body.description ?? "",
          status: { status: changed ? "open" : body.status ?? "open" },
          due_date: changed ? String(now) : body.due_date === undefined ? null : String(body.due_date),
          assignees: changed ? [] : body.assignees ?? []
        };
        if (mode === "post-echo-only") {
          destination.push({ ...task, status: { status: "open" }, due_date: String(now), assignees: [] });
        } else {
          destination.push(task);
        }
        if (mode === "readback-fails-after-create") failAfterCreate = true;
        if (mode === "missing-id") return result({ description: task.description });
        if (mode === "revoke-during-post") await store.revokeAllForOwner(now);
        if (mode === "unknown-post") throw new Error("Simulated loss of provider response");
        if (mode === "invalid-success") return result({ id: task.id, description: "Missing migration marker" });
        if (!activePost && mode === "concurrent") {
          activePost = true;
          await new Promise(resolve => setTimeout(resolve, 30));
        }
        return result(task);
      }
      if (url.pathname.startsWith("/api/v2/task/")) {
        const item = destination.find(t => url.pathname.endsWith("/" + t.id));
        if (!item) return result({}, 404);
        if (req.method === "PUT") {
          const body = JSON.parse(String(req.body));
          stats.updates.push(body);
          const changes = body.assignees;
          if (changes) item.assignees = [...item.assignees.filter(id => !changes.rem.includes(id)), ...changes.add];
        }
        return result({ ...item, name: "Fixture task", assignees: item.assignees.map(id => ({ id, username: "Fixture member" })) });
      }
    }
    if (url.origin === "https://api.zotero.org") {
      if (headers.get("zotero-api-version") !== "3" || url.searchParams.has("key")) return result({}, 400);
      const key = headers.get("zotero-api-key");
      if (url.pathname === "/keys/current") {
        stats.keyChecks++;
        if (key === "ambiguous_user") return { ...result({}), bodyText: '{"userID":12346,"userID":12345,"access":{"user":{"library":true}}}' };
        return result({ key, userID: key === "other_user" ? 12346 : 12345,
          access: { user: { library: key !== "missing_library", notes: key === "with_notes" } } });
      }
      if (key !== "with_notes" && key !== "without_notes") return result({}, 401);
      if (url.pathname === "/users/12345/collections") {
        const next = new URL(url);
        next.searchParams.set("start", "50");
        return result([collection], 200, { "Total-Results": "51", Link: `<${next}>; rel="next"`,
          ...(mode === "zotero-backoff" ? { Backoff: "15" } : {}) });
      }
      if (mode === "zotero-rate-limit") return result({}, 429, { "Retry-After": "25" });
      if (url.pathname === "/users/12345/items/AB12CD34") return result(noteItem);
    }
    if (url.origin === "https://www.zotero.org" && url.pathname === "/oauth/request" && headers.has("Authorization")) {
      const token = mode === "vault-complete" ? "mock_vault_id" : "mock_request_id";
      return { ...result({}), bodyText: "oauth_token=" + token + "&oauth_token_secret=mock_request_secret&oauth_callback_confirmed=true" };
    }
    if (url.origin === "https://www.zotero.org" && url.pathname === "/oauth/access" && headers.has("Authorization")) {
      return { ...result({}), bodyText: "oauth_token=mock_access_id&oauth_token_secret=with_notes&userID=12345&username=test_user" };
    }
    return result({}, 404);
  }

  const build = () => createXenoApp({
    hostName: driver.backendName, publicOrigin: defaultOrigin, adminOrigin: origin, mcpOrigin, ownerAuthMode: "independent",
    microsoftGraphOAuth: manualGraph ? undefined : {
      clientId: currentClientId, tenant: configuredAuthority, redirectUri: browserRedirect, clientSecret: appSecret
    },
    microsoftGraphDevice: deviceAuthority ? { clientId: deviceClientId, tenant: deviceAuthority } : undefined,
    connectionHttp: deviceAuthority || manualGraph || officialDevice ? rules => ({ send: async req => {
      const url = new URL(req.url);
      if (deviceAuthority && ![login, graph].includes(url.origin)) stats.unexpectedDeviceEgress++;
      if (!rules.some(rule => rule.origin === url.origin && matchesEgressPath(url.pathname, rule))) {
        throw new XenoError("egress_blocked", "Fixture denied egress", 500);
      }
      const response = await send(req);
      if (response.status >= 300 && response.status < 400) throw new XenoError("upstream_redirect_blocked", "Fixture refused redirect", 502);
      return response;
    } }) : undefined,
    store, secrets: wrapSecrets(new RecordSecretStore({
      XENO_STORAGE_KEY: "51".repeat(32),
      ...(!vaultSettings && { ZOTERO_CONSUMER_KEY: "mock_oauth_key", ZOTERO_CONSUMER_SECRET: "mock_oauth_secret" })
    })), http: { send }, logger: deviceAuthority || manualGraph ? { info: recorded, warn: recorded, error: recorded } : silentLogger, crypto, clock
  });
  let app = build();
  return async (request: Request) => {
    const url = new URL(request.url);
    if (url.pathname === "/__test") {
      const command = request.method === "POST" ? await request.json() as Record<string, unknown> : {};
      if (command.mode !== undefined) mode = String(command.mode);
      if (typeof command.deviceAuthority === "string") { deviceAuthority = command.deviceAuthority || undefined; app = build(); }
      if (command.officialDevice) { officialDevice = true; app = build(); }
      if (typeof command.browserRedirect === "string") { browserRedirect = command.browserRedirect || undefined; app = build(); }
      if (command.manualGraph) { manualGraph = true; app = build(); }
      if (typeof command.interval === "number") interval = command.interval;
      if (typeof command.expires === "number") expires = command.expires;
      if (command.releasePoll) { releasePoll?.(); releasePoll = undefined; }
      if (command.releaseRefresh) { releaseRefresh?.(); releaseRefresh = undefined; }
      if (command.releaseAccessProbe) { releaseAccessProbe?.(); releaseAccessProbe = undefined; }
      if (typeof command.releaseDevice === "string") {
        heldDeviceRequests.get(command.releaseDevice)?.();
        heldDeviceRequests.delete(command.releaseDevice);
      }
      if (typeof command.holdContractDispatch === "string") holdContractDispatch = command.holdContractDispatch;
      if (command.time) now += Number(command.time);
      if (command.nonce) oauthNonce = String(command.nonce);
      if (command.challenge) pkceChallenge = String(command.challenge);
      if (command.stale) staleConnection = String(command.stale);
      if (command.scope) scope = String(command.scope);
      if (command.confidential !== undefined) { appSecret = command.confidential ? "test-confidential-app-value" : undefined; app = build(); }
      if (command.rotateSecret) { appSecret = "test-rotated-app-secret"; app = build(); }
      if (command.rotateClient) { currentClientId = "f31557ce-d859-41eb-8c51-fa02c3f8686a"; app = build(); }
      if (command.restoreClient) { currentClientId = clientId; app = build(); }
      if (typeof command.graphAuthority === "string") { configuredAuthority = command.graphAuthority; app = build(); }
      if (command.abandonClaim) driver.run("UPDATE todo_migration_receipts SET state = 'inflight' WHERE state = 'unknown' AND target_id IS NULL");
      if (typeof command.beforeCreate === "string") {
        beforeCreate = { kind: command.beforeCreate, source: String(command.source), target: String(command.target),
          preview: String(command.preview), startReads: stats.clickupReads };
      }
      if (command.restoreCredential && restoreCredential) {
        driver.run("UPDATE service_connections SET credential_expires_at_ms = ?, credential_version = ? WHERE connection_id = ?",
          [restoreCredential.expiry, restoreCredential.version, restoreCredential.id]);
        restoreCredential = undefined;
      }
      if (command.releaseResetLock) driver.run("UPDATE owner_auth_state SET require_passkey_enrollment = 0");
      if (command.revoke) await store.revokeAllForOwner(now);
      if (command.restart) { store = new FixtureStore(testDriver); app = build(); }
      if (typeof command.holdContractGrant === "string") {
        heldContractGrant = { tokenHash: await crypto.sha256Hex(command.holdContractGrant), remaining: 2 };
      }
      if (!(await store.getOwner())) {
        await store.bindOperatorOwner({ service: "xeno", accountId: "integration-owner", displayName: "Test",
          resourceScopeId: "xeno:default", sessionIdHash: await crypto.sha256Hex(session), sessionExpiresAtMs: now + 3600_000, nowMs: now });
      }
      if (typeof command.publicKeyJwkJson === "string") {
        await store.saveOwnerPasskey({ ownerPrincipal: (await store.getOwner())!.principal, credentialId: String(command.credentialId),
          label: "fixture", coseAlg: -7, publicKeyJwkJson: command.publicKeyJwkJson, signCount: 0, createdAtMs: now, lastUsedAtMs: null });
        vaultSettings = true;
        app = build();
      }
      if (typeof command.sourceContract === "string") {
        const conn = (await store.getConnection(command.sourceContract))!;
        originalContracts.set(conn.connectionId, JSON.stringify(conn.compiledIr));
        const ir = { ...conn.compiledIr,
          operations: conn.compiledIr.operations.filter(op => op.operationId !== "listTasks")
        };
        driver.run("UPDATE service_connections SET compiled_ir_json = ? WHERE connection_id = ?",
          [JSON.stringify(ir), conn.connectionId]);
      }
      if (typeof command.restoreContract === "string") {
        driver.run("UPDATE service_connections SET compiled_ir_json = ? WHERE connection_id = ?",
          [originalContracts.get(command.restoreContract)!, command.restoreContract]);
      }
      if (typeof command.contractCredentialChange === "string") {
        const conn = (await store.getConnection(command.contractCredentialChange))!;
        const next = JSON.stringify({ apiKey: "fixture-rotated-contract-key", grantedScopes: conn.approvedScopes });
        const rotation = await store.commitConnectionRefreshCas({
          connectionId: conn.connectionId, expectedGeneration: conn.connectionGeneration,
          expectedVersion: conn.credentialVersion, presentedSubject: conn.providerSubject,
          presentedScopes: conn.approvedScopes,
          encryptedCredentialJson: await crypto.encryptSecretWithAad(next, "51".repeat(32), buildConnectionCredentialAad(conn)),
          credentialExpiresAtMs: now + 3600_000, nowMs: now
        });
        if (!rotation.ok) throw new Error("Fixture credential update failed");
      }
      if (command.contractReset) {
        const owner = (await store.getOwner())!;
        const tokenHash = await crypto.sha256Hex("test-contract-reset");
        await store.ensureAdminResetToken({ tokenHash, createdAtMs: now, expiresAtMs: now + 60_000 });
        const newSession = "test-contract-reset-session";
        await store.resetAdminAuthCredentialsAtomic({
          ownerPrincipal: owner.principal, resetTokenHash: tokenHash, nowMs: now,
          newSessionIdHash: await crypto.sha256Hex(newSession), newSessionExpiresAtMs: now + 60_000
        });
        session = newSession;
      }
      if (command.renewSession) {
        session = crypto.randomToken("fixture_owner_", 24);
        await store.createOwnerSessionForExistingOwner({ expectedService: "xeno",
          sessionIdHash: await crypto.sha256Hex(session), nowMs: now, sessionExpiresAtMs: now + 3600_000 });
      }
      const inspected = typeof command.inspect === "string" ? await store.getConnection(command.inspect) : null;
      return Response.json({ session: "xeno_owner_session=" + session, stats, tasks,
        heldDevice: [...heldDeviceRequests.keys()], deviceCommitRollback,
        deviceInFlight: Boolean(releasePoll), refreshInFlight: Boolean(releaseRefresh), accessInFlight: Boolean(releaseAccessProbe),
        deviceLogs: command.inspectDevices ? deviceLogs : undefined,
        deviceRows: command.inspectDevices ? listDeviceRows() : undefined,
        encryptedCredential: command.inspectDevices ? inspected?.encryptedCredentialJson : undefined,
        contractCredentialCurrent: command.inspectContractCredential && inspected?.encryptedCredentialJson
          ? (JSON.parse(await crypto.decryptSecretWithAad(inspected.encryptedCredentialJson, "51".repeat(32),
              buildConnectionCredentialAad(inspected))).apiKey === "fixture-rotated-contract-key") : undefined,
        connection: inspected ? { credentialVersion: inspected.credentialVersion } : null });
    }
    if (url.pathname === "/__grant") {
      const { id, scope, generation = 1, generations } = await request.json() as {
        id: string; scope: string; generation?: number; generations?: number[];
      };
      const owner = (await store.getOwner())!;
      const token = crypto.randomToken("fixture_", 24);
      const codeHash = await crypto.sha256Hex(token + "code");
      const challenge = await crypto.sha256Base64Url("a".repeat(45));
      const resource = mcpOrigin + "/mcp/c/" + id;
      await store.saveAuthorizationCode({ codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId,
        libraryId: owner.libraryId, clientId: "fixture-client", redirectUri: "https://client.example/cb", resource,
        scopes: (generations ?? [generation]).map(epoch => formatConnectionScopeGrant(id, epoch, scope)),
        codeChallenge: challenge, codeChallengeMethod: "S256",
        revocationGeneration: owner.revocationGeneration, createdAtMs: now, expiresAtMs: now + 30_000, spent: false });
      await store.consumeCodeAndMintTokens({ codeHash, clientId: "fixture-client", redirectUri: "https://client.example/cb", resource,
        presentedChallenge: challenge, nowMs: now, familyId: token + "family",
        newAccessToken: { tokenHash: await crypto.sha256Hex(token), createdAtMs: now, expiresAtMs: now + 3600_000 },
        newRefreshToken: { tokenHash: await crypto.sha256Hex(token + "refresh"), createdAtMs: now, expiresAtMs: now + 7200_000 } });
      return Response.json({ token });
    }
    const headers = new Headers(request.headers);
    headers.set("Host", url.host);
    return app.fetch(new Request(request, { headers }));
  };
}
