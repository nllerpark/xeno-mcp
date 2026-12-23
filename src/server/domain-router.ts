import { isControlPlaneStore } from "../core/control-plane-store.js";
import { MultiServiceControlPlane } from "./control-plane.js";
import { ZoteroProviderSettings, ZOTERO_PERSONAL_CALLBACK } from "./provider-settings.js";
import type { HostEnvironment, XenoApp } from "../core/host.js";
import { bytesToBase64Url } from "../core/crypto.js";
import { domainOrigins, effectiveDomains, parseDomainConfig, type DomainConfig } from "../core/domains.js";
import { DOMAIN_COMMIT, DOMAIN_PROBE, proofForOrigin, verifyDomainApproval } from "../core/domain-migration.js";
import { readBoundedBodyText } from "../core/validation.js";
import { INDEPENDENT_OWNER_SERVICE_ID } from "../verified/proved-phase20-independent.js";

function result(status: number, body: object) {
  return Response.json(body, { status, headers: { "cache-control": "no-store", "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff" } });
}

/** One single-writer router per DO or exclusive Node ledger. While staged,
 * only route probes and a health tombstone exist outside the active app. */
export function domainRouter(env: HostEnvironment, build: (env: HostEnvironment) => XenoApp): XenoApp {
  const base = effectiveDomains(env);
  const stage = env.domainStage;
  const store = env.store;
  if (!store.pinDomains) {
    if (env.explicitDomainConfig || stage) throw new Error("Domain pinning unsupported by this store");
    return build(env);
  }
  const baseApp = build({ ...env, ...base });
  const target = stage && parseDomainConfig(JSON.stringify(stage.target));
  if (stage && (env.adminCloudflareOAuth || env.cloudflareAccess || env.serviceAdapter ||
      env.ownerAuthMode === "zotero_oauth1" || !store.commitDomains || !env.singleWriterMigration)) {
    throw new Error("This host or owner policy does not support domain migration");
  }
  const pin = store.pinDomains(JSON.stringify(base), !!env.explicitDomainConfig,
    bytesToBase64Url(env.crypto.randomBytes(32)), target && JSON.stringify(target));
  if (!stage || !target) return baseApp;
  parseDomainConfig(JSON.stringify(base));
  if (JSON.stringify(base) === JSON.stringify(target)) throw new Error("Unchanged migration target");
  const retired = new Set(domainOrigins(base).filter(origin => !domainOrigins(target).includes(origin)));
  const targetApp = build({ ...env, ...target, explicitDomainConfig: true,
    // A legacy explicit default must never give the old host browser access.
    allowedMcpOrigins: env.allowedMcpOrigins?.map(origin => origin === base.mcpOrigin ? target.mcpOrigin : origin)
      .filter(origin => !retired.has(origin))
  });
  let current = pin.config === JSON.stringify(base) ? base : target;
  const active = () => current === base ? baseApp : targetApp;
  const routes = new Set([...domainOrigins(base), ...domainOrigins(target)]);
  let busy = 0;
  let draining = false;

  async function migrate(request: Request, url: URL, source: DomainConfig) {
    const host = request.headers.get("host");
    if (!routes.has(url.origin) || (host !== null && host.toLowerCase() !== url.host)) {
      return result(421, { error: "invalid_host" });
    }
    const owner = await store.getOwner();
    if (!owner || owner.service !== INDEPENDENT_OWNER_SERVICE_ID) return result(409, { error: "unsupported_owner" });
    const review = { source, target: source === base ? target! : base, nonce: pin.nonce, epoch: owner.revocationGeneration };
    if (url.pathname === DOMAIN_PROBE) {
      const challenge = url.searchParams.get("challenge") ?? "";
      if (request.method !== "GET" || !/^[a-f0-9]{64}$/.test(challenge) || url.search !== "?challenge=" + challenge) {
        return result(400, { error: "invalid_probe" });
      }
      return result(200, await proofForOrigin(env.crypto, review, url.origin, challenge));
    }
    if (url.origin !== source.adminOrigin || url.search || request.method !== "POST" ||
        request.headers.has("origin") || request.headers.has("cookie") || request.headers.has("sec-fetch-site") ||
        request.headers.get("content-type") !== "application/json") return result(403, { error: "operator_only" });
    const reset = (await env.secrets.get("XENO_ADMIN_RESET_TOKEN_HASH"))?.toLowerCase();
    if (!reset || !(await env.secrets.get("XENO_STORAGE_KEY")) ||
        reset === (await env.secrets.get("XENO_BOOTSTRAP_TOKEN_HASH"))?.toLowerCase()) {
      return result(409, { error: "deployment_recovery_unavailable" });
    }
    const body = await readBoundedBodyText(request, 2048, 5000);
    const approval = await verifyDomainApproval(env.crypto, review, stage!.verifierKey, reset, body);
    if (busy || draining || source !== current || !isControlPlaneStore(store)) return result(409, { error: "drain_required" });
    draining = true;
    try {
      // Refuse to switch if the host lost the storage key or a sealed value fails
      // authentication. No upstream request and no vault re-encryption.
      const cp = new MultiServiceControlPlane(env);
      const connections = await store.listConnections(owner.principal);
      for (const connection of connections) {
        if (connection.encryptedCredentialJson) await cp.decryptPayloadForConnection(connection);
      }
      const settings = new ZoteroProviderSettings(env, store, cp);
      const status = await settings.status();
      if (status.environment === "incomplete") throw new Error("Incomplete provider settings");
      if (status.stored || status.environment === "configured") {
        await settings.resolve(owner.principal, review.target.adminOrigin + ZOTERO_PERSONAL_CALLBACK);
      }
      // No await between the final drain check, SQLite CAS and routing switch.
      const epoch = store.commitDomains!(approval, env.clock.nowMs(), busy === 0);
      current = review.target;
      return result(200, { epoch, adminOrigin: current.adminOrigin, mcpOrigin: current.mcpOrigin,
        rpChanged: source.webAuthnRpId !== current.webAuthnRpId, connections: connections.length });
    } finally { draining = false; }
  }

  return {
    get canonicalResource() { return active().canonicalResource; },
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === DOMAIN_PROBE || url.pathname === DOMAIN_COMMIT) {
        try { return await migrate(request, url, current); }
        catch { return result(403, { error: "migration_rejected" }); }
      }
      if (url.pathname === "/health" && request.method === "GET" && routes.has(url.origin) &&
          !domainOrigins(current).includes(url.origin) &&
          (request.headers.get("host") ?? url.host).toLowerCase() === url.host) {
        return result(200, { status: "standby" });
      }
      if (draining) return result(503, { error: "migration_in_progress" });
      busy++;
      try { return await active().fetch(request); }
      finally { busy--; }
    }
  };
}
