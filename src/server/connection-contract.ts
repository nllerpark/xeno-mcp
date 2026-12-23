/** Reviewed operation replacement for credential-preserving, portable API connections. */
import { z } from "zod";
import { compileOpenApiToIR, inspectOpenApiForImport } from "../compiler/compile.js";
import type { CompiledAuthStrategy, CompiledOperationIR, CompiledServiceIR } from "../compiler/ir.js";
import { sanitizeConnectionForDisplay, type ControlPlaneStore, type ServiceConnectionRecord } from "../core/control-plane-store.js";
import type { HostEnvironment } from "../core/host.js";
import { XenoError, type OwnerBinding, type OwnerSessionRecord } from "../core/types.js";
import { isScopeSubset } from "../core/validation.js";
import { collectPortableCredentialsProved } from "../verified/proved-connection-portability.js";
import { configurationIsClear, portableOperationExecution, prepareConfiguration, preparePortableApiConfiguration,
  readConfiguration } from "./connection-config.js";
import { readPortableCredentialSources } from "./connection-lifecycle.js";
import type { MultiServiceControlPlane } from "./control-plane.js";

const REVIEW_TTL_MS = 5 * 60_000;
const revision = z.int().positive();
const previewInput = z.union([
  z.strictObject({ configuration: z.string() }),
  z.strictObject({ spec: z.string() }),
  z.strictObject({ rollbackRevision: revision })
]);
const applyInput = z.strictObject({
  configuration: z.string(), rollbackRevision: revision.nullish(), review: z.string().min(1).max(2048),
  confirm: z.literal(true), approveWrites: z.boolean().optional(), approveDeletes: z.boolean().optional()
});
const sealedReview = z.strictObject({
  revision, generation: revision, credentialVersion: z.int().nonnegative(),
  rollbackRevision: revision.nullable(), expiresAtMs: z.int().positive(), digest: z.string().regex(/^[0-9a-f]{64}$/)
});

function invalidRequest(): never {
  throw new XenoError("invalid_contract_request", "Provide a candidate specification or choose a revision, then confirm the review.", 400);
}

function notEditable(): never {
  throw new XenoError("contract_not_editable", "This connection's contract cannot be edited.", 409);
}

function staleReview(): never {
  throw new XenoError("invalid_contract_review", "The candidate changed or the review expired. Review it again.", 409);
}

function identityMismatch(): never {
  throw new XenoError("contract_identity_mismatch", "Keep the connection's service, HTTPS destination and authentication unchanged.", 409);
}

function canonical(value: unknown): string {
  return JSON.stringify(value, (_, item) => item && typeof item === "object" && !Array.isArray(item)
    ? Object.fromEntries(Object.keys(item).sort().map(key => [key, item[key]])) : item);
}

function authShape(auth: CompiledAuthStrategy) {
  if ("secretRef" in auth) {
    const { secretRef, ...strategy } = auth;
    return strategy;
  }
  return auth;
}

function operationSummary(op: CompiledOperationIR) {
  return { method: op.method, path: op.pathTemplate, toolName: op.toolName, effect: op.effect, requiredScope: op.requiredScope, batchEffect: op.batchEffect };
}

function describeOperationChanges(before: CompiledServiceIR, after: CompiledServiceIR) {
  const added = [];
  const removed = [];
  const modified = [];
  const oldOperations = new Map(before.operations.map(op => [op.operationId, op]));
  for (const op of after.operations) {
    const previous = oldOperations.get(op.operationId);
    if (!previous) {
      added.push({ operationId: op.operationId, after: operationSummary(op) });
      continue;
    }
    oldOperations.delete(op.operationId);
    const oldContract = portableOperationExecution(before, previous);
    const newContract = portableOperationExecution(after, op);
    const oldFields = {
      ...operationSummary(previous), parameters: [oldContract.pathParams, oldContract.queryParams],
      body: oldContract.requestBody, response: [oldContract.responseSchema, oldContract.effectiveResponse],
      fixedDeleteJsonContentType: oldContract.fixedDeleteJsonContentType
    };
    const newFields = {
      ...operationSummary(op), parameters: [newContract.pathParams, newContract.queryParams],
      body: newContract.requestBody, response: [newContract.responseSchema, newContract.effectiveResponse],
      fixedDeleteJsonContentType: newContract.fixedDeleteJsonContentType
    };
    const changedFields = (Object.keys(oldFields) as (keyof typeof oldFields)[])
      .filter(field => canonical(oldFields[field]) !== canonical(newFields[field]));
    if (changedFields.length) modified.push({
      operationId: op.operationId, before: operationSummary(previous), after: operationSummary(op), changedFields
    });
  }
  for (const op of oldOperations.values()) {
    removed.push({ operationId: op.operationId, before: operationSummary(op) });
  }
  return {
    added, removed, modified,
    addedScopes: after.supportedScopes.filter(scope => !before.supportedScopes.includes(scope)),
    removedScopes: before.supportedScopes.filter(scope => !after.supportedScopes.includes(scope)),
    requiresWrite: after.operations.some(op => op.effect === "write"),
    requiresDelete: after.operations.some(op => op.method === "DELETE" || op.batchEffect?.kind === "custom")
  };
}

function compileSpecification(spec: string, current: CompiledServiceIR): string {
  try {
    const preview = inspectOpenApiForImport(spec);
    if (preview.baseOrigin !== current.baseOrigin || preview.basePath !== current.basePath ||
        preview.operations.some(op => op.auth && canonical(authShape(op.auth)) !== canonical(authShape(current.auth)))) {
      return identityMismatch();
    }
    if (!preview.operations.length || preview.operations.length > 64 || preview.operations.some(op => op.auth === null)) {
      throw new Error();
    }
    const operations = preview.operations.map(op => {
      // The compiler joins a root operation to a nonempty base path without a trailing slash.
      const pathTemplate = op.path === "/" && current.basePath ? current.basePath : current.basePath + op.path;
      const previous = current.operations.find(existing => op.operationId !== null
        ? existing.operationId === op.operationId
        : existing.method === op.method && existing.pathTemplate === pathTemplate);
      const effect = previous?.method === op.method && previous.effect === "write" ? "write" : op.effect;
      return {
        operationKey: op.operationKey, effect, toolName: previous?.toolName,
        requiredScope: previous?.effect === effect ? previous.requiredScope : undefined,
        explicitWriteApproval: effect === "write", explicitDestructiveApproval: op.destructive
      };
    });
    const ir = compileOpenApiToIR(spec, {
      serviceId: current.serviceId, baseOrigin: current.baseOrigin, basePath: current.basePath,
      auth: current.auth, respectBackoffHeaders: current.respectBackoffHeaders,
      allowWrite: operations.some(op => op.explicitWriteApproval),
      allowDestructive: operations.some(op => op.explicitDestructiveApproval), operations
    });
    return preparePortableApiConfiguration(ir).configuration;
  } catch (error) {
    if (error instanceof XenoError && error.code === "contract_identity_mismatch") throw error;
    throw new XenoError("invalid_contract_specification", "Provide a supported OpenAPI specification with 1–64 compatible operations.", 400);
  }
}

function candidateContract(current: ServiceConnectionRecord, configuration: string) {
  const parsed = readConfiguration(configuration);
  if (parsed.kind !== "api") return identityMismatch();
  const before = current.compiledIr;
  const ir = parsed.ir;
  if (before.serviceId !== ir.serviceId || current.providerId !== ir.serviceId ||
      before.baseOrigin !== ir.baseOrigin || before.basePath !== ir.basePath ||
      before.respectBackoffHeaders !== ir.respectBackoffHeaders ||
      canonical(authShape(before.auth)) !== canonical(authShape(ir.auth))) return identityMismatch();
  if (!isScopeSubset(ir.supportedScopes, current.approvedScopes)) {
    throw new XenoError("contract_scope_expansion", "The contract requires scope labels outside this connection's approved scopes.", 409);
  }
  // Keep the deployed authentication binding, including its host secret reference.
  const compiledIr = { ...ir, auth: before.auth };
  const portable = preparePortableApiConfiguration(compiledIr);
  return { compiledIr, configuration: portable.configuration, diff: describeOperationChanges(before, compiledIr) };
}

export class ConnectionContract {
  constructor(private readonly env: HostEnvironment, private readonly cp: MultiServiceControlPlane,
    private readonly store: ControlPlaneStore, private readonly owner: OwnerBinding,
    private readonly session: OwnerSessionRecord) {}

  private binding(connectionId: string) {
    return {
      ownerPrincipal: this.owner.principal, connectionId: "contract-review-v1:" + connectionId,
      providerId: String(this.owner.revocationGeneration), providerSubject: this.session.sessionIdHash
    };
  }

  private authority(connection: ServiceConnectionRecord) {
    return {
      connection, expectedOwnerGeneration: this.owner.revocationGeneration,
      expectedOwnerSessionHash: this.session.sessionIdHash, nowMs: this.env.clock.nowMs()
    };
  }

  private configuration(conn: ServiceConnectionRecord) {
    if (conn.status !== "active") return notEditable();
    const prepared = prepareConfiguration(conn);
    if (prepared.parsed.kind !== "api") return notEditable();
    return prepared.configuration;
  }

  private async assertClear(conn: ServiceConnectionRecord, documents: readonly string[]) {
    try {
      const credentials = collectPortableCredentialsProved(await readPortableCredentialSources(this.env, this.cp, conn));
      if (credentials !== null && configurationIsClear(documents,
        [...credentials, conn.connectionId, conn.ownerPrincipal, conn.providerSubject])) return;
    } catch {
      // Vault and host binding failures can contain private data.
    }
    throw new XenoError("contract_private_configuration", "The configuration contains private data or could not be checked safely.", 409);
  }

  private async read(conn: ServiceConnectionRecord) {
    let configuration: string | null = null;
    try {
      configuration = this.configuration(conn);
      await this.assertClear(conn, [configuration]);
    } catch {
      configuration = null;
    }
    if (configuration !== null) this.store.assertConnectionContractAuthority(this.authority(conn));
    const history = this.store.listConnectionContractHistory(conn.connectionId, conn.ownerPrincipal);
    if (!history.length && conn.contractRevision === 1) history.push({
      revision: 1, generation: conn.connectionGeneration, changedAtMs: conn.createdAtMs, rollbackOf: null
    });
    return { status: 200, body: { contractRevision: conn.contractRevision, editable: configuration !== null, configuration, history } };
  }

  private async preview(conn: ServiceConnectionRecord, body: unknown) {
    const input = previewInput.safeParse(body);
    if (!input.success) return invalidRequest();
    const previous = this.configuration(conn);
    let configuration: string;
    const rollbackRevision = "rollbackRevision" in input.data ? input.data.rollbackRevision : null;
    if ("configuration" in input.data) configuration = input.data.configuration;
    else if ("spec" in input.data) configuration = compileSpecification(input.data.spec, conn.compiledIr);
    else {
      const saved = input.data.rollbackRevision < conn.contractRevision
        ? this.store.readConnectionContractRevision(conn.connectionId, conn.ownerPrincipal, input.data.rollbackRevision) : null;
      if (saved === null) throw new XenoError("contract_revision_not_found", "That contract revision is unavailable.", 409);
      configuration = saved;
    }
    const candidate = candidateContract(conn, configuration);
    const { diff } = candidate;
    if (rollbackRevision === null && !diff.added.length && !diff.removed.length && !diff.modified.length) {
      throw new XenoError("contract_unchanged", "The candidate matches the current operation contract.", 409);
    }
    await this.assertClear(conn, [previous, configuration, candidate.configuration, JSON.stringify(diff)]);
    const digest = await this.env.crypto.sha256Hex(configuration);
    const expiresAtMs = this.env.clock.nowMs() + REVIEW_TTL_MS;
    const review = await this.cp.sealConnectionData(this.binding(conn.connectionId), {
      revision: conn.contractRevision, generation: conn.connectionGeneration, credentialVersion: conn.credentialVersion,
      digest, rollbackRevision, expiresAtMs
    });
    this.store.assertConnectionContractAuthority(this.authority(conn));
    return { status: 200, body: {
      configuration, review, expiresAtMs, rollbackRevision, diff,
      contractRevision: conn.contractRevision, connectionGeneration: conn.connectionGeneration
    } };
  }

  private async apply(conn: ServiceConnectionRecord, body: unknown) {
    const input = applyInput.safeParse(body);
    if (!input.success) return invalidRequest();
    let review: z.infer<typeof sealedReview>;
    try {
      review = sealedReview.parse(await this.cp.openConnectionData(this.binding(conn.connectionId), input.data.review));
    } catch {
      throw new XenoError("invalid_contract_review", "Review this connection's candidate again in this session.", 403);
    }
    const { configuration, rollbackRevision, approveWrites, approveDeletes } = input.data;
    if (review.expiresAtMs <= this.env.clock.nowMs() || (rollbackRevision ?? null) !== review.rollbackRevision ||
        await this.env.crypto.sha256Hex(configuration) !== review.digest) return staleReview();
    if (conn.contractRevision !== review.revision || conn.connectionGeneration !== review.generation ||
        conn.credentialVersion !== review.credentialVersion) {
      throw new XenoError("stale_connection", "The connection changed. Review the contract again.", 409);
    }
    const previousConfiguration = this.configuration(conn);
    const candidate = candidateContract(conn, configuration);
    if (Boolean(approveWrites) !== candidate.diff.requiresWrite || Boolean(approveDeletes) !== candidate.diff.requiresDelete) {
      throw new XenoError("contract_approval_required", "Confirm the write and delete permissions shown in the review.", 400);
    }
    await this.assertClear(conn, [previousConfiguration, configuration, candidate.configuration, JSON.stringify(candidate.diff)]);
    const updated = this.store.replaceConnectionContract({
      ...this.authority(conn), expiresAtMs: review.expiresAtMs, previousConfiguration, configuration: candidate.configuration,
      compiledIr: candidate.compiledIr, rollbackOf: review.rollbackRevision
    });
    return { status: 200, body: { connection: sanitizeConnectionForDisplay(updated) } };
  }

  async handle(action: "contract" | "contract-review" | "contract-apply", body: Record<string, unknown>, id: string) {
    const conn = await this.store.getConnection(id);
    if (!conn || conn.ownerPrincipal !== this.owner.principal || conn.status === "deleted") {
      throw new XenoError("connection_not_found", "Connection not found.", 404);
    }
    if (action === "contract-review") return this.preview(conn, body);
    if (action === "contract-apply") return this.apply(conn, body);
    if (Object.keys(body).length) return invalidRequest();
    return this.read(conn);
  }
}
