import { z } from "zod";
import { IMPORT_VAULT_SECRET_REF } from "../compiler/compile.js";
import type { ControlPlaneStore, ServiceConnectionRecord } from "../core/control-plane-store.js";
import type { HostEnvironment } from "../core/host.js";
import { XenoError, type OwnerBinding, type OwnerSessionRecord } from "../core/types.js";
import { formatCookie } from "../core/validation.js";
import { GRAPH_CALLBACK, GRAPH_PROFILES } from "../services/microsoft/graph-oauth.js";
import { GRAPH_ACCESS_TOKEN_MAX_LENGTH } from "../services/microsoft/graph-access-token.js";
import { createZoteroDeclarativeReadPolicy } from "../services/zotero/declarative-spec.js";
import { isValidConnectionAliasProved } from "../verified/proved-control-plane.js";
import { collectPortableCredentialsProved, type PortableCredentialSource } from "../verified/proved-connection-portability.js";
import { configurationIsClear, configurationNotPortable, prepareConfiguration, readConfiguration } from "./connection-config.js";
import { freshCredential, readConnectionHostCredential } from "./connection-credentials.js";
import { ConnectionOnboarding, CONNECTION_FLOW_SECONDS, ZOTERO_PERSONAL_CALLBACK } from "./connection-onboarding.js";
import type { MultiServiceControlPlane } from "./control-plane.js";

const reviewInput = z.strictObject({ configuration: z.string() });
const authentication = {
  credential: z.string().min(1).max(4096).optional(),
  accessToken: z.string().min(1).max(GRAPH_ACCESS_TOKEN_MAX_LENGTH).optional(),
  oauth: z.literal(true).optional(),
  device: z.literal(true).optional()
};
const registerInput = reviewInput.extend({
  review: z.string().min(1).max(2048),
  alias: z.string().refine(isValidConnectionAliasProved),
  providerSubject: z.string().trim().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/).optional(),
  confirm: z.literal(true), approveWrites: z.boolean().optional(), approveDeletes: z.boolean().optional(),
  ...authentication
});
const rotateInput = z.strictObject({
  expectedGeneration: z.int().positive(), expectedVersion: z.int().nonnegative(), ...authentication
});
const vaultLiterals = z.object({
  accessToken: z.string().optional(), apiKey: z.string().optional(), refreshToken: z.string().nullish()
});

// HTTP header implementations may remove surrounding spaces from a custom API key header.
const headerValue = (key: string | undefined) => key?.replace(/^ +| +$/g, "") ?? "";

function invalid(): never {
  throw new XenoError("invalid_lifecycle_request", "Check the new alias, account and authentication fields and confirm the review.", 400);
}

function preview(parsed: ReturnType<typeof readConfiguration>) {
  if (parsed.kind === "managed") {
    const zotero = parsed.profile === "zotero";
    const graph = parsed.profile === "zotero" ? null : GRAPH_PROFILES[parsed.profile];
    const policy = graph ? graph.policy() : createZoteroDeclarativeReadPolicy("1");
    return {
      kind: parsed.kind, service: graph?.name ?? "Zotero personal library",
      destination: policy.baseOrigin + (zotero ? "/users/{verified user}" : policy.basePath),
      authentication: graph ? "Microsoft sign-in or Access Token · " + graph.scope : "Zotero personal key or OAuth",
      operations: policy.operations.map(op => op.effect + " · " + op.operationKey),
      writes: false, deletes: false, key: zotero, oauth: true, graph: !zotero
    };
  }
  const { ir, policy } = parsed;
  return {
    kind: parsed.kind, service: ir.serviceId, destination: ir.baseOrigin + ir.basePath,
    authentication: ir.auth.type === "apiKeyHeader" ? "API key in " + ir.auth.headerName : ir.auth.type,
    operations: ir.operations.map(op => `${op.method} ${op.pathTemplate} · ${op.toolName} · ${op.effect} (${op.requiredScope})` +
      (op.batchEffect ? " · Batch " + JSON.stringify(op.batchEffect) : "")),
    writes: policy.allowWrite, deletes: policy.allowDestructive, key: ir.auth.type !== "none", oauth: false
  };
}

type Result = { status: number; body: Record<string, unknown>; cookie?: string };
type Review = { expires: number; digest: string; sourceAlias?: string };

export async function readPortableCredentialSources(
  env: HostEnvironment, cp: MultiServiceControlPlane, conn: ServiceConnectionRecord
): Promise<PortableCredentialSource[]> {
  const auth = conn.compiledIr.auth;
  const required = "secretRef" in auth && auth.secretRef === IMPORT_VAULT_SECRET_REF;
  const sources: PortableCredentialSource[] = [];
  if (conn.encryptedCredentialJson !== null) {
    const { apiKey, accessToken, refreshToken } = vaultLiterals.parse(await cp.decryptPayloadForConnection(conn));
    const effective = auth.type === "bearer" ? accessToken : "secretRef" in auth ? apiKey : undefined;
    sources.push("secretRef" in auth && !effective ? { status: "unavailable", required }
      : { status: "read", required, values: [apiKey ?? "", accessToken ?? "", refreshToken ?? "",
        auth.type === "apiKeyHeader" ? headerValue(apiKey) : ""] });
  } else {
    sources.push({ status: "absent", required });
  }
  if ("secretRef" in auth && !required) {
    const effective = await readConnectionHostCredential(env.secrets, auth);
    const raw = auth.type === "apiKeyAuthorization" ? effective : await env.secrets.get(auth.secretRef, { raw: true });
    const bindingRequired = conn.encryptedCredentialJson === null;
    if ((effective !== undefined && typeof effective !== "string") || (raw !== undefined && typeof raw !== "string")) {
      sources.push({ status: "unavailable", required: bindingRequired });
    } else if ((bindingRequired && !effective) || (effective === undefined && raw === undefined)) {
      sources.push({ status: "absent", required: bindingRequired });
    } else {
      sources.push({ status: "read", required: bindingRequired, values: [effective ?? "", raw ?? "",
        auth.type === "apiKeyHeader" ? headerValue(effective) : ""] });
    }
  }
  return sources;
}

export class ConnectionLifecycle {
  private readonly onboarding: ConnectionOnboarding;

  constructor(private readonly env: HostEnvironment, private readonly cp: MultiServiceControlPlane,
    private readonly store: ControlPlaneStore, private readonly owner: OwnerBinding,
    private readonly session: OwnerSessionRecord, private readonly origin: string) {
    this.onboarding = new ConnectionOnboarding(env, store, cp);
  }

  private reviewBinding() {
    // Outside the conn_<hex> namespace: neither vault nor OAuth ciphertext can be used as a review.
    return { ownerPrincipal: this.owner.principal, connectionId: "config-review-v1",
      providerId: String(this.owner.revocationGeneration), providerSubject: this.session.sessionIdHash };
  }

  private async review(configuration: string, summary: ReturnType<typeof preview>, sourceAlias?: string): Promise<Result> {
    const review = await this.cp.sealConnectionData(this.reviewBinding(), {
      digest: await this.env.crypto.sha256Hex(configuration), sourceAlias, expires: this.env.clock.nowMs() + 300_000
    });
    return { status: 200, body: { configuration, summary, review } };
  }

  private async authorizeReview(data: z.infer<typeof registerInput>) {
    let review: Review;
    try {
      review = await this.cp.openConnectionData<Review>(this.reviewBinding(), data.review);
    } catch {
      throw new XenoError("invalid_review", "Review the configuration again in this session.", 403);
    }
    if (review.expires <= this.env.clock.nowMs() || review.digest !== await this.env.crypto.sha256Hex(data.configuration)) {
      throw new XenoError("invalid_review", "The file changed or the review expired. Review it again.", 409);
    }
    if (data.alias === review.sourceAlias || (await this.store.listConnections(this.owner.principal)).some(c => c.alias === data.alias)) {
      throw new XenoError("connection_alias_conflict", "Choose a new, unused alias.", 409);
    }
  }

  private async startOAuth(profile: string, alias: string, expected?: ServiceConnectionRecord, device = false): Promise<Result> {
    const zotero = profile === "zotero";
    if (device) {
      if (zotero) return invalid();
      const flow = await this.onboarding.startGraphDevice(this.owner, this.session, alias, profile, expected?.connectionId, expected);
      return { status: 200, body: { device: flow } };
    }
    const flow = zotero
      ? await this.onboarding.startZotero(this.owner, this.session, alias, this.origin, expected)
      : await this.onboarding.startGraph(this.owner, this.session, alias, profile, expected?.connectionId, expected);
    const cookie = formatCookie(zotero ? "xeno_zotero_personal_bind" : "xeno_graph_bind", flow.binding, {
      path: zotero ? ZOTERO_PERSONAL_CALLBACK : GRAPH_CALLBACK, maxAgeSeconds: CONNECTION_FLOW_SECONDS,
      httpOnly: true, secure: true, sameSite: "Lax"
    });
    return { status: 200, body: { location: flow.location }, cookie };
  }

  private async register(body: unknown): Promise<Result> {
    const input = registerInput.safeParse(body);
    if (!input.success) return invalid();
    const data = input.data;
    await this.authorizeReview(data);
    const { alias, credential, providerSubject, accessToken } = data;
    const parsed = readConfiguration(data.configuration);
    if (credential && !configurationIsClear([data.configuration, JSON.stringify({ alias, providerSubject })], [credential])) return invalid();
    const sessionHash = this.session.sessionIdHash;
    if (parsed.kind === "managed") {
      if (providerSubject || data.approveWrites || data.approveDeletes) return invalid();
      if (accessToken) {
        if (parsed.profile === "zotero" || credential || data.oauth || data.device ||
            !configurationIsClear([data.configuration], [accessToken])) return invalid();
        const connection = await this.cp.connectGraphAccessToken(this.owner, sessionHash, alias, parsed.profile, accessToken);
        return { status: 201, body: { connection } };
      }
      if (data.oauth && !credential) return this.startOAuth(parsed.profile, alias, undefined, data.device);
      if (parsed.profile !== "zotero" || data.oauth || data.device || !credential) return invalid();
      const connection = await this.cp.connectZotero(this.owner, sessionHash, alias, credential);
      return { status: 201, body: { connection } };
    }
    const { specInput, policy, ir } = parsed;
    if (accessToken || data.oauth || data.device || !providerSubject || Boolean(data.approveWrites) !== policy.allowWrite ||
        Boolean(data.approveDeletes) !== policy.allowDestructive) return invalid();
    const connection = await this.cp.addConnection({
      ownerPrincipal: this.owner.principal, expectedOwnerGeneration: this.owner.revocationGeneration,
      expectedOwnerSessionHash: sessionHash, alias, providerSubject, specInput, policy,
      initialCredential: freshCredential(ir.auth, credential, ir.supportedScopes)
    });
    return { status: 201, body: { connection } };
  }

  private async reauthenticate(conn: ServiceConnectionRecord, body: unknown): Promise<Result> {
    const input = rotateInput.safeParse(body);
    if (!input.success) return invalid();
    const { expectedVersion, expectedGeneration, credential, accessToken, oauth, device } = input.data;
    if (conn.status === "disabled" || conn.credentialVersion !== expectedVersion || conn.connectionGeneration !== expectedGeneration) {
      throw new XenoError("stale_connection", "Enable the connection or reload the dashboard before reauthenticating.", 409);
    }
    const zotero = conn.authMode === "zotero_personal_read";
    if (conn.compiledIr.graphGrant === "manual") {
      if (!accessToken || credential || oauth || device) return invalid();
      const connection = await this.cp.connectGraphAccessToken(this.owner, this.session.sessionIdHash, conn.alias, conn.providerId, accessToken, conn);
      return { status: 200, body: { connection } };
    }
    if (accessToken) return invalid();
    if (oauth && !credential && (zotero || conn.authMode === "oauth2_graph_managed")) {
      return this.startOAuth(conn.providerId, conn.alias, conn, device ?? (conn.compiledIr.graphGrant === "device"));
    }
    if (oauth || device || !credential || conn.authMode === "oauth2_graph_managed") return invalid();
    const connection = zotero
      ? await this.cp.connectZotero(this.owner, this.session.sessionIdHash, conn.alias, credential, undefined, conn)
      : await this.cp.rotateKey(this.owner, this.session.sessionIdHash, conn, credential);
    return { status: 200, body: { connection } };
  }

  private async release(conn: ServiceConnectionRecord, action: "export" | "duplicate"): Promise<Result> {
    try {
      const { configuration, parsed } = prepareConfiguration(conn);
      const summary = preview(parsed);
      if (parsed.kind === "api") {
        const credentials = collectPortableCredentialsProved(await readPortableCredentialSources(this.env, this.cp, conn));
        if (credentials === null || !configurationIsClear([configuration, JSON.stringify(summary)],
          [...credentials, conn.connectionId, conn.ownerPrincipal, conn.providerSubject])) return configurationNotPortable();
      }
      if (conn.compiledIr.graphGrant === "manual" && conn.encryptedCredentialJson !== null) {
        const credentials = collectPortableCredentialsProved(await readPortableCredentialSources(this.env, this.cp, conn));
        if (credentials === null || !configurationIsClear([configuration, JSON.stringify(summary)], credentials)) {
          return configurationNotPortable();
        }
      }
      const result: Result = action === "duplicate" ? await this.review(configuration, summary, conn.alias)
        : { status: 200, body: { configuration } };
      const current = await this.store.getConnection(conn.connectionId);
      if (!current || current.ownerPrincipal !== conn.ownerPrincipal || current.status !== conn.status ||
          current.connectionGeneration !== conn.connectionGeneration || current.credentialVersion !== conn.credentialVersion) {
        return configurationNotPortable();
      }
      return result;
    } catch {
      // Compiler, vault and host binding exceptions can contain private input.
      return configurationNotPortable();
    }
  }

  async handle(action: string, body: Record<string, unknown>, id?: string): Promise<Result> {
    if (action === "review") {
      const input = reviewInput.safeParse(body);
      if (!input.success) return invalid();
      const { configuration } = input.data;
      return this.review(configuration, preview(readConfiguration(configuration)));
    }
    if (action === "register") return this.register(body);
    const releases = action === "export" || action === "duplicate";
    const conn = id && await this.store.getConnection(id).catch(error => {
      if (releases) return configurationNotPortable();
      throw error;
    });
    if (!conn || conn.ownerPrincipal !== this.owner.principal || conn.status === "deleted") {
      throw new XenoError("connection_not_found", "Connection not found.", 404);
    }
    if (conn.authMode === "zenodo_public") {
      throw new XenoError("zenodo_managed_connection", "Manage the public Zenodo connection in Connected Services.", 409);
    }
    if (conn.authMode === "academic_search") {
      throw new XenoError("academic_managed_connection",
        "Use Academic Search settings to edit credentials. To set up another connection, add Academic Search again.", 409);
    }
    if (action === "reauthenticate") return this.reauthenticate(conn, body);
    if (!releases || Object.keys(body).length) return invalid();
    return this.release(conn, action);
  }
}
