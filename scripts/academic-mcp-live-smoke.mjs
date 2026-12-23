// Opt-in, one-shot live smoke after npm run build. Uses only fresh in-memory test state.
// This is local Node HTTP MCP plus real public APIs, never a deployed owner's authorization.
import { request as httpRequest } from "node:http";
import { randomBytes } from "node:crypto";
import { WebCryptoProvider } from "../dist/core/crypto.js";
import { RecordSecretStore, RedactingLogger } from "../dist/core/runtime.js";
import { SqlAtomicStateStore } from "../dist/core/sql-store.js";
import { formatConnectionScopeGrant } from "../dist/core/control-plane-store.js";
import { NodeSqliteDriver } from "../dist/hosts/node/sqlite-driver.js";
import { NodeDnsPinnedHttpTransport } from "../dist/hosts/node/dns-pinned-fetch.js";
import { startNodeXenoHost } from "../dist/hosts/node/server.js";
import { ACADEMIC_SCOPE } from "../dist/services/academic/contract.js";
import { ZENODO_SCOPE } from "../dist/services/zenodo/public-records.js";

if (process.argv.length !== 3 || !["--live", "--live-zenodo"].includes(process.argv[2])) {
  console.error("Opt in once: node scripts/academic-mcp-live-smoke.mjs --live or --live-zenodo");
  process.exit(2);
}
const zenodo = process.argv[2] === "--live-zenodo";
const mode = "isolated local Node HTTP MCP + real keyless public provider APIs";
const startedAt = new Date().toISOString();
const crypto = new WebCryptoProvider();
const driver = new NodeSqliteDriver(":memory:");
const store = new SqlAtomicStateStore(driver);
const origin = "http://127.0.0.1:8787"; // Logical Host only; the socket uses host.listenUrl's random port.
const storageKey = randomBytes(32).toString("hex");
const ownerSession = crypto.randomToken("smoke_owner_", 24);
const clientId = crypto.randomToken("smoke_client_", 18);
const access = crypto.randomToken("smoke_access_", 32);
const redirectUri = "http://127.0.0.1:8787/local-smoke-callback";
const ownerCookie = "xeno_owner_session=" + ownerSession;
let host, stage = "start isolated local host", rpcId = 0, protocol = "2025-11-25";
const ensure = (ok) => { if (!ok) throw new Error("Smoke check failed"); };

function send(path, method = "GET", headers = {}, body) {
  return new Promise((resolve, reject) => {
    const req = httpRequest(host.listenUrl + path, {
      method, headers: { Host: new URL(origin).host, Connection: "close", ...headers },
      signal: AbortSignal.timeout(20_000)
    }, res => {
      const chunks = [];
      let size = 0;
      res.on("data", chunk => {
        size += chunk.length;
        if (size > 2 * 1024 * 1024) req.destroy(new Error("Local response limit"));
        else chunks.push(chunk);
      });
      res.on("error", reject);
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("error", reject);
    req.end(body);
  });
}
async function rpc(method, params = {}, authorized = true, notification = false) {
  const response = await send("/mcp", "POST", {
    "Content-Type": "application/json", Accept: "application/json, text/event-stream",
    "MCP-Protocol-Version": protocol, ...(authorized ? { Authorization: "Bearer " + access } : {})
  }, JSON.stringify({ jsonrpc: "2.0", ...(notification ? {} : { id: ++rpcId }), method, params }));
  return { ...response, json: response.text ? JSON.parse(response.text) : null };
}
try {
  host = await startNodeXenoHost({
    publicOrigin: origin, dbPath: ":memory:", driver, store, host: "127.0.0.1", port: 0,
    ownerAuthMode: "independent", secrets: new RecordSecretStore({ XENO_STORAGE_KEY: storageKey }),
    logger: new RedactingLogger(() => {}),
    connectionHttp: rules => new NodeDnsPinnedHttpTransport({ rules })
  });
  stage = "seed ephemeral local owner and client";
  const now = Date.now();
  await store.bindOperatorOwner({
    service: "control-plane", accountId: clientId, displayName: "Local smoke only", resourceScopeId: clientId,
    sessionIdHash: await crypto.sha256Hex(ownerSession), nowMs: now, sessionExpiresAtMs: now + 300_000
  });
  await store.createClient({
    clientId, clientName: "Local academic live smoke", redirectUris: [redirectUri],
    grantTypes: ["authorization_code", "refresh_token"], responseTypes: ["code"],
    tokenEndpointAuthMethod: "none", clientSecretHash: null, createdAtMs: now
  });
  stage = "normal administrator registration";
  let connectionId;
  if (zenodo) {
    const added = await send("/admin/connections/scholarly", "POST", {
      Cookie: ownerCookie, Origin: origin, "Content-Type": "application/json", "X-Xeno-Control-Plane": "1"
    }, JSON.stringify({ catalog: "zenodo" }));
    ensure(added.status === 201);
    connectionId = JSON.parse(added.text).connection?.connectionId;
  } else {
    const page = await send("/admin/connections/academic", "GET", { Cookie: ownerCookie });
    ensure(page.status === 200);
    const csrf = /name="csrf_token" value="([^"]+)"/.exec(page.text)?.[1];
    const cookies = page.headers["set-cookie"] ?? [];
    ensure(csrf && cookies.length);
    const added = await send("/admin/connections/academic", "POST", {
      Cookie: ownerCookie + "; " + cookies.map(value => value.split(";")[0]).join("; "),
      Origin: origin, "Content-Type": "application/x-www-form-urlencoded"
    }, new URLSearchParams({ csrf_token: csrf, alias: "academic" }).toString());
    ensure(added.status === 303);
    connectionId = /\/(conn_[0-9a-f]{16})(?:\?|$)/.exec(added.headers.location ?? "")?.[1];
  }
  ensure(connectionId);
  const connection = await store.getConnection(connectionId);
  const owner = await store.getOwner();
  ensure(connection?.status === "active" && owner);
  stage = "mint scoped ephemeral local test authorization";
  const codeHash = await crypto.sha256Hex(crypto.randomToken("smoke_code_", 24));
  const challenge = await crypto.sha256Base64Url(crypto.randomToken("", 48));
  const resource = origin + "/mcp";
  await store.saveAuthorizationCode({
    codeHash, ownerPrincipal: owner.principal, zoteroUserId: owner.zoteroUserId, libraryId: owner.libraryId,
    clientId, redirectUri, resource, scopes: [formatConnectionScopeGrant(connectionId, connection.connectionGeneration, zenodo ? ZENODO_SCOPE : ACADEMIC_SCOPE)],
    codeChallenge: challenge, codeChallengeMethod: "S256", revocationGeneration: owner.revocationGeneration,
    createdAtMs: now, expiresAtMs: now + 120_000, spent: false
  });
  const minted = await store.consumeCodeAndMintTokens({
    codeHash, clientId, redirectUri, resource, presentedChallenge: challenge, nowMs: Date.now(),
    familyId: crypto.randomToken("smoke_family_", 18),
    newAccessToken: { tokenHash: await crypto.sha256Hex(access), createdAtMs: now, expiresAtMs: now + 300_000 },
    newRefreshToken: { tokenHash: await crypto.sha256Hex(crypto.randomToken("smoke_refresh_", 32)), createdAtMs: now, expiresAtMs: now + 300_000 }
  });
  ensure(minted.ok);
  stage = "unauthenticated MCP rejection";
  ensure((await rpc("tools/list", {}, false)).status === 401);
  stage = "MCP initialize";
  const initialized = await rpc("initialize", { protocolVersion: protocol, capabilities: {}, clientInfo: { name: "local-academic-smoke", version: "1" } });
  ensure(initialized.status === 200 && initialized.json?.result?.protocolVersion);
  protocol = initialized.json.result.protocolVersion;
  ensure((await rpc("notifications/initialized", {}, true, true)).status === 202);
  stage = "MCP tools/list and read-only annotations";
  const listed = await rpc("tools/list");
  const tools = listed.json?.result?.tools;
  ensure(listed.status === 200 && Array.isArray(tools));
  const expectedTools = zenodo ? ["zenodo_public__zenodo_search", "zenodo_public__zenodo_get_record"]
    : ["academic__search_papers", "academic__get_openalex_paper"];
  for (const name of expectedTools) {
    const tool = tools.find(item => item.name === name);
    ensure(tool?.annotations?.readOnlyHint === true && tool.annotations.idempotentHint === true && tool.annotations.openWorldHint === true);
  }
  if (zenodo) {
    stage = "MCP tools/call for public Zenodo search";
    const called = await rpc("tools/call", { name: expectedTools[0], arguments: { query: "scientific computing", limit: 3 } });
    const data = JSON.parse(called.json?.result?.content?.[0]?.text ?? "{}");
    ensure(called.status === 200 && !called.json.result.isError && data.records?.length > 0);
    const first = data.records[0];
    await new Promise(resolve => setTimeout(resolve, 2200));
    stage = "MCP tools/call for exact public Zenodo record";
    const detail = await rpc("tools/call", { name: expectedTools[1], arguments: { id: first.id } });
    const exact = JSON.parse(detail.json?.result?.content?.[0]?.text ?? "{}");
    ensure(detail.status === 200 && !detail.json.result.isError && exact.records?.[0]?.id === first.id);
    console.log(JSON.stringify({ mode, startedAt, completedAt: new Date().toISOString(),
      provider: "zenodo", searchRecords: data.records.length, recordLookup: "verified", publicRecordId: first.id }, null, 2));
  } else {
    stage = "MCP tools/call with real public providers";
    const called = await rpc("tools/call", { name: "academic__search_papers", arguments: { query: "scientific computing", limit: 3 } });
    ensure(called.status === 200 && called.json?.result?.content?.[0]?.type === "text");
    const data = JSON.parse(called.json.result.content[0].text);
    ensure(Array.isArray(data.providers) && data.providers.length === 4 && Array.isArray(data.papers));
    const report = JSON.stringify({
      mode, deployedOwnerValidated: false, startedAt, completedAt: new Date().toISOString(),
      query: "scientific computing", limitPerProvider: 3, unauthenticatedStatus: 401, protocolVersion: protocol,
      tools: tools.map(tool => ({ name: tool.name, annotations: tool.annotations })),
      status: data.status, partial: data.partial, allFailed: data.allFailed, paperCount: data.papers.length, providers: data.providers,
      samples: data.papers.slice(0, 2).map(paper => ({ title: String(paper.title).slice(0, 240),
        dois: paper.dois, arxivIds: paper.arxivIds, sources: paper.sources?.map(source => ({ provider: source.provider, sourceId: source.sourceId })) }))
    }, null, 2);
    ensure(![storageKey, ownerSession, clientId, access].some(secret => report.includes(secret)));
    console.log(report);
    if (data.allFailed || called.json.result.isError) process.exitCode = 1;
  }
} catch {
  console.error(JSON.stringify({ mode, deployedOwnerValidated: false, startedAt, failedStage: stage }));
  process.exitCode = 1;
} finally {
  if (host) await host.close();
  else driver.close();
}
