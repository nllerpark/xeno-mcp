import { IMPORT_VAULT_SECRET_REF } from "../../compiler/compile.js";
import type { CompiledOperationIR, CompilerPolicy } from "../../compiler/ir.js";
import { isRecord, parseSpecDocument } from "../../compiler/spec.js";
import type { ServiceConnectionRecord } from "../../core/control-plane-store.js";
import type { HostEnvironment } from "../../core/host.js";
import { applyOutboundCredentialHeader, assertNoRawAuthorizationEcho } from "../../core/outbound-credentials.js";
import { XenoError } from "../../core/types.js";
import { MS_GRAPH_BASE_PATH, MS_GRAPH_ORIGIN } from "../../examples/reference-examples.js";
import { GRAPH_ACCESS_MAX_AGE_MS, graphAccessMayReadProved, graphAccessVerifiedProved } from "../../verified/proved-graph-access-token.js";
import { GRAPH_PROFILES, graphReadSpec, isGraphProfileId, type GraphProfileId } from "./graph-oauth.js";

export const GRAPH_ACCESS_TOKEN_MAX_LENGTH = 16384;
const GRAPH_ACCOUNT_ID = /^[A-Za-z0-9_-]{1,128}$/;
const GRAPH_ACCOUNT_PREFIX = "graph-me:";
const probePaths: Record<GraphProfileId, string> = {
  "ms-todo": "/me/todo/lists",
  "ms-onenote": "/me/onenote/pages"
};

export function isGraphAccessToken(value: unknown): value is string {
  return typeof value === "string" && value.length <= GRAPH_ACCESS_TOKEN_MAX_LENGTH && /^[A-Za-z0-9._~+/-]+=*$/.test(value);
}

export function graphAccessProfile(profile: GraphProfileId) {
  const { spec, paths } = graphReadSpec(profile);
  spec.paths = Object.fromEntries(Object.entries(paths).flatMap(([path, { get }]) => {
    if (!get || !graphAccessMayReadProved(profile, MS_GRAPH_ORIGIN, MS_GRAPH_BASE_PATH, "GET", path, "read")) return [];
    return [[path, { get: { ...get, security: [{ graphBearer: [] }] } }]];
  }));
  spec.components = { securitySchemes: { graphBearer: { type: "http", scheme: "bearer" } } };
  const policy: CompilerPolicy = {
    ...GRAPH_PROFILES[profile].policy(),
    auth: { type: "bearer", schemeName: "graphBearer", secretRef: IMPORT_VAULT_SECRET_REF }
  };
  return { spec, policy };
}

export function isGraphAccessConnection(conn: ServiceConnectionRecord): boolean {
  const ir = conn.compiledIr;
  return conn.authMode === "oauth2_graph_managed" && ir.graphGrant === "manual" &&
    isGraphProfileId(conn.providerId) && ir.serviceId === conn.providerId &&
    ir.auth.type === "bearer" && ir.auth.secretRef === IMPORT_VAULT_SECRET_REF &&
    conn.providerSubject.startsWith(GRAPH_ACCOUNT_PREFIX) &&
    GRAPH_ACCOUNT_ID.test(conn.providerSubject.slice(GRAPH_ACCOUNT_PREFIX.length));
}

export function graphAccessOperationAllowed(conn: ServiceConnectionRecord, op: CompiledOperationIR): boolean {
  const { baseOrigin, basePath } = conn.compiledIr;
  return isGraphProfileId(conn.providerId) && isGraphAccessConnection(conn) &&
    op.pathTemplate.startsWith(basePath + "/") &&
    graphAccessMayReadProved(conn.providerId, baseOrigin, basePath, op.method, op.pathTemplate.slice(basePath.length), op.effect) &&
    op.requestBody === null && !op.trustedExtension && conn.approvedScopes.includes(op.requiredScope);
}

export async function verifyGraphAccessToken(env: HostEnvironment, profile: GraphProfileId, token: string) {
  if (!isGraphAccessToken(token)) {
    throw new XenoError("invalid_graph_access_token", "Enter a Microsoft Graph delegated Access Token", 400);
  }
  const expiresAtMs = env.clock.nowMs() + GRAPH_ACCESS_MAX_AGE_MS;
  const identityPath = MS_GRAPH_BASE_PATH + "/me";
  const capabilityPath = MS_GRAPH_BASE_PATH + probePaths[profile];
  const transport = env.connectionHttp?.([{ origin: MS_GRAPH_ORIGIN, exactPaths: [identityPath, capabilityPath] }]);
  if (!transport) throw new XenoError("graph_transport_required", "Microsoft Graph requires a pinned host transport", 503);
  const headers: Record<string, string> = { Accept: "application/json" };
  applyOutboundCredentialHeader(headers, { type: "bearer", token });
  const probe = async (path: string, query: string): Promise<unknown> => {
    try {
      const res = await transport.send({ url: MS_GRAPH_ORIGIN + path + query, method: "GET", headers, timeoutMs: 10000 });
      if (res.status >= 500 || res.status === 429) throw new Error();
      if (res.status !== 200) return null;
      const data = parseSpecDocument(res.bodyText, "json");
      assertNoRawAuthorizationEcho(data, token);
      return data;
    } catch {
      throw new XenoError("graph_probe_failed", "Microsoft Graph verification could not be completed. Try again.", 502);
    }
  };
  const account = await probe(identityPath, "?$select=id");
  const id = isRecord(account) && typeof account.id === "string" && GRAPH_ACCOUNT_ID.test(account.id) ? account.id : null;
  if (id === null) {
    throw new XenoError("graph_account_unverified", "Microsoft Graph could not verify a signed-in account. Use a valid delegated token with User.Read.", 403);
  }
  const capability = await probe(capabilityPath, "?$top=1&$select=id");
  if (!graphAccessVerifiedProved(id !== null, isRecord(capability) && Array.isArray(capability.value))) {
    throw new XenoError("graph_read_unverified", "Microsoft Graph could not verify read access for the selected profile.", 403);
  }
  return { subject: GRAPH_ACCOUNT_PREFIX + id, expiresAtMs };
}
