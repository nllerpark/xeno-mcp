import type { CompiledAuthStrategy } from "../compiler/ir.js";
import { isRecord, parseSpecDocument } from "../compiler/spec.js";
import type { ServiceConnectionRecord, StoredConnectionCredentialPayload } from "../core/control-plane-store.js";
import type { HostEnvironment } from "../core/host.js";
import { applyOutboundCredentialHeader } from "../core/outbound-credentials.js";
import { assertValidSecretRefName, type SecretStore } from "../core/runtime.js";
import { XenoError } from "../core/types.js";
import { isRawAuthorizationCredentialProved } from "../verified/proved-phase9-codecs.js";

type HostCredentialAuth = Extract<CompiledAuthStrategy, { secretRef: string }>;

/** Use the same host-binding lookup mode for dispatch and configuration release. */
export function readConnectionHostCredential(secrets: SecretStore, auth: HostCredentialAuth): Promise<string | undefined> {
  const ref = assertValidSecretRefName(auth.secretRef);
  return auth.type === "apiKeyAuthorization" ? secrets.get(ref, { raw: true }) : secrets.get(ref);
}

export function freshCredential(auth: CompiledAuthStrategy, key: string | undefined,
  grantedScopes: readonly string[]): StoredConnectionCredentialPayload | undefined {
  if (auth.type === "none") {
    if (key !== undefined) throw new XenoError("unexpected_credential", "Unauthenticated operations require no credential", 400);
    return;
  }
  if (auth.type === "oauth2AuthorizationCode" || !isRawAuthorizationCredentialProved(key)) {
    throw new XenoError("invalid_import_credential", "Provide a single nonempty opaque credential", 400);
  }
  try {
    applyOutboundCredentialHeader({}, auth.type === "bearer" ? { type: "bearer", token: key }
      : auth.type === "apiKeyHeader" ? { type: "apiKeyHeader", headerName: auth.headerName, apiKey: key }
      : { type: "apiKeyAuthorization", apiKey: key });
  } catch {
    throw new XenoError("invalid_import_credential", "Credential failed outbound header validation", 400);
  }
  return { grantedScopes, ...(auth.type === "bearer" ? { accessToken: key } : { apiKey: key }) };
}

export function newConnectionRequired(): never {
  throw new XenoError("new_connection_required",
    "Cannot verify the original account. Use Duplicate and register a new connection.", 409);
}

// Identity semantics come from trusted provider contracts. An uploaded spec cannot
// designate a URL, a constant response field, a tenant or a workspace as proof.
export function identityProbe(conn: ServiceConnectionRecord) {
  const { baseOrigin, auth, operations } = conn.compiledIr;
  const path = baseOrigin === "https://api.clickup.com" && auth.type === "apiKeyAuthorization" &&
    conn.authMode === "api_key_authorization" ? "/api/v2/user"
    : baseOrigin === "https://api.github.com" && auth.type === "bearer" &&
      conn.authMode === "bearer_secret" ? "/user" : undefined;
  if (!path || Object.keys(conn.compiledIr.staticHeaders).length) return;
  const read = operations.find(op => op.method === "GET" && op.effect === "read" && op.pathTemplate === path &&
    !op.pathParams.length && !op.queryParams.length && !op.requestBody && !op.trustedExtension);
  if (!read || !conn.approvedScopes.includes(read.requiredScope)) return;
  return { origin: baseOrigin, path, scope: read.requiredScope };
}

export async function verifySameAccount(env: HostEnvironment, conn: ServiceConnectionRecord,
  previous: StoredConnectionCredentialPayload, next: StoredConnectionCredentialPayload): Promise<void> {
  const probe = identityProbe(conn);
  if (!probe || !previous.grantedScopes.includes(probe.scope)) return newConnectionRequired();
  const { origin, path } = probe;
  const transport = env.connectionHttp?.([{ origin, exactPaths: [path] }]) ?? env.http;
  const identify = async (credential: StoredConnectionCredentialPayload) => {
    const headers = { Accept: "application/json", "User-Agent": "XENO" };
    if (conn.compiledIr.auth.type === "bearer") {
      applyOutboundCredentialHeader(headers, { type: "bearer", token: credential.accessToken ?? "" });
    } else {
      applyOutboundCredentialHeader(headers, { type: "apiKeyAuthorization", apiKey: credential.apiKey ?? "" });
    }
    const res = await transport.send({ url: origin + path, headers, method: "GET" });
    if (res.status !== 200 || res.bodyText.length > 65536) throw new Error();
    // Reject duplicate identity fields, coercions and missing or unsafe IDs.
    const body = parseSpecDocument(res.bodyText, "json");
    const account = path === "/user" ? body : body.user;
    const id = isRecord(account) ? account.id : undefined;
    if (typeof id !== "number" || !Number.isSafeInteger(id) || id <= 0) throw new Error();
    return id;
  };
  let same: boolean;
  try {
    same = await identify(previous) === await identify(next);
  } catch {
    // Never propagate provider or transport diagnostics from a credential probe.
    return newConnectionRequired();
  }
  if (!same) throw new XenoError("provider_subject_mismatch", "Different account. Register a new connection using Duplicate.", 403);
}
