import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult } from "@modelcontextprotocol/sdk/types.js";
import { eligibleEffect } from "../../compiler/batch-effect.js";
import { buildPinnedOperationUrl } from "../../compiler/runtime-adapter.js";
import { buildOperationInputShape, compiledSchemaToZod } from "../../compiler/schema.js";
import { isRecord } from "../../compiler/spec.js";
import type { CompiledOperationIR } from "../../compiler/ir.js";
import { batchScopesCover, type BatchAccess, type BatchApproval, type BatchAuthority, type BatchGrant } from "../../core/batch-store.js";
import { formatConnectionScopeGrant } from "../../core/control-plane-store.js";
import type { ControlPlaneStore, ServiceConnectionRecord } from "../../core/control-plane-store.js";
import type { HostEnvironment } from "../../core/host.js";
import { applyOutboundCredentialHeader, assertNoRawAuthorizationEcho } from "../../core/outbound-credentials.js";
import { XenoError } from "../../core/types.js";
import type { AuthenticatedTokenContext, OwnerBinding } from "../../core/types.js";
import type { MultiServiceControlPlane } from "../../server/control-plane.js";
import { validateRawAuthorizationConnectionCredential } from "../../server/control-plane.js";
import { registeredClickUpResponseSchema } from "../clickup/response-contracts.js";
import { personalZoteroBatchProjection } from "../zotero/batch-response.js";
import { isGraphProfileId } from "../microsoft/graph-oauth.js";
import { graphAccessOperationAllowed, isGraphAccessConnection } from "../microsoft/graph-access-token.js";
import { executePlan, graphNextLink, providerCooldownUntil } from "./executor.js";
import type { Execution, Prepared } from "./executor.js";
import { batchPlanSchema, invalidPlan, jsonBytes, MAX_RESULT_BYTES, operationFor, operations, referencePlanSchema, unifiedPlanSchema, validatePlan } from "./plan.js";
import type { BatchPlan, Node, Provider } from "./plan.js";
import { assertReferenceWrite, referenceOnlyReview } from "./reference.js";

const origins = {
  clickup: "https://api.clickup.com",
  graph: "https://graph.microsoft.com",
  zotero: "https://api.zotero.org"
};
const approvalId = z.string().regex(/^bat_[0-9a-f]{32}$/);
const approvalSchema = z.strictObject({ id: approvalId, digest: z.string().regex(/^[0-9a-f]{64}$/) });

function batchProvider(conn: ServiceConnectionRecord): Provider | undefined {
  const ir = conn.compiledIr;
  if (ir.baseOrigin === origins.graph && ir.basePath === "/v1.0" &&
      conn.authMode === "oauth2_graph_managed" && isGraphProfileId(conn.providerId) &&
      (ir.auth.type === "oauth2AuthorizationCode" || isGraphAccessConnection(conn))) return "graph";
  if (ir.baseOrigin === origins.clickup && (ir.basePath === "/api" || ir.basePath === "/api/v2") &&
      conn.authMode === "api_key_authorization" && ir.auth.type === "apiKeyAuthorization") return "clickup";
  if (ir.baseOrigin === origins.zotero && /^zotero:[1-9][0-9]{0,19}$/.test(conn.providerSubject) &&
      ir.basePath === "/users/" + conn.providerSubject.slice(7) && ir.auth.type === "apiKeyHeader" &&
      ir.auth.headerName.toLowerCase() === "zotero-api-key" &&
      (conn.authMode === "zotero_personal_read" || conn.authMode === "api_key_header")) return "zotero";
}

// Only the unified surface admits generic compiled operations. Never use this path
// to relax the dedicated adapters' origin, grant, response or paging rules.
function compiledProvider(conn: ServiceConnectionRecord): Provider | undefined {
  const ir = conn.compiledIr;
  if (!conn.encryptedCredentialJson || Object.values(origins).includes(ir.baseOrigin)) return;
  if ((conn.authMode === "bearer_secret" && ir.auth.type === "bearer") ||
      (conn.authMode === "api_key_header" && ir.auth.type === "apiKeyHeader") ||
      (conn.authMode === "api_key_authorization" && ir.auth.type === "apiKeyAuthorization")) return "compiled";
}

function compiledRead(conn: ServiceConnectionRecord, op: CompiledOperationIR) {
  return op.batchEffect === undefined && op.method === "GET" && op.effect === "read" && !op.requestBody && !op.trustedExtension &&
    Boolean(op.responseSchema) && batchScopesCover(conn, op, conn.approvedScopes);
}

function batchBucket(conn: ServiceConnectionRecord, provider: Provider): string {
  return JSON.stringify([provider === "compiled" ? conn.compiledIr.baseOrigin : provider, conn.ownerPrincipal, conn.providerSubject]);
}

export function connectionBatchCooldown(store: ControlPlaneStore, conn: ServiceConnectionRecord, now: () => number) {
  const provider = batchProvider(conn) ?? compiledProvider(conn);
  const ledger = store.batches;
  if (!provider || !ledger) return;
  const bucket = batchBucket(conn, provider);
  return {
    check: () => ledger.assertCooldown(bucket, now()),
    observe: (status: number, headers: Headers) => {
      const until = providerCooldownUntil(provider, status, headers, now());
      if (until !== null) ledger.cooldown(bucket, until);
    }
  };
}

function denied(): never {
  throw new XenoError("batch_authority_denied", "Operation is outside the active batch connection authority", 403);
}

function invalidResponse(): never {
  throw new XenoError("batch_response_schema", "Batch response failed the operation schema", 502);
}

function boundOperation(conn: ServiceConnectionRecord, provider: Provider, spec: ReturnType<typeof operationFor>) {
  const path = provider === "zotero" ? conn.compiledIr.basePath + spec.path : spec.path;
  const op = conn.compiledIr.operations.find((candidate) => candidate.pathTemplate === path && candidate.method === spec.method);
  if (!op || !batchScopesCover(conn, op, conn.approvedScopes) || op.trustedExtension ||
      op.pathParams.length !== (spec.target ? 1 : 0) ||
      (spec.target && op.pathParams[0]?.name !== spec.target[0]) ||
      (spec.method === "GET" ? op.effect !== "read" || op.requestBody !== null
        : op.effect !== "write" || !op.noAutoReplay || op.requestBody?.contentType !== "application/json") ||
      (provider === "graph" && conn.compiledIr.graphGrant === "manual" && !graphAccessOperationAllowed(conn, op))) return;
  return op;
}

function inputFor(conn: ServiceConnectionRecord, op: CompiledOperationIR, node: Node, target?: string) {
  if (operationFor(node).provider === "compiled") {
    const args = { ...node.args, ...(node.body === undefined ? {} : { body: node.body }) };
    const effect = op.batchEffect;
    if (node.transfer && (effect?.transferField !== node.transfer.to || !isRecord(node.body) ||
        typeof node.body[node.transfer.to] !== "string")) return invalidPlan();
    if (effect?.targetParam && !/^[A-Za-z0-9_-]{1,128}$/.test(String(args.path?.[effect.targetParam] ?? ""))) return invalidPlan();
    if (!z.strictObject(buildOperationInputShape(op)).safeParse(args).success) return invalidPlan();
    return { path: args.path ?? {}, query: args.query ?? {} };
  }
  const param = op.pathParams[0];
  const path = param && target !== undefined ? {
    [param.name]: ["number", "integer"].includes(param.schema.kind) ? Number(target) : target
  } : {};
  // Numeric compiled parameters cannot silently round or canonicalize a provider ID.
  if (param && typeof path[param.name] === "number" &&
      (!Number.isSafeInteger(path[param.name]) || String(path[param.name]) !== target)) return invalidPlan();
  const query = conn.compiledIr.baseOrigin === origins.zotero && !param && op.queryParams.some((p) => p.name === "limit")
    ? { limit: 20 } : node.top === undefined ? {} : { "$top": node.top };
  const schema = buildOperationInputShape(op);
  // For a typed reference, validate the rest of the arguments before any side effect.
  // Validate against the full compiled input when the actual ID becomes available.
  if (param && target === undefined) delete schema.path;
  const args = { ...(param && target !== undefined ? { path } : {}),
    ...(Object.keys(query).length ? { query } : {}), ...(node.body === undefined ? {} : { body: node.body }) };
  if (!z.strictObject(schema).safeParse(args).success) return invalidPlan();
  return { path, query };
}

type Approval = z.infer<typeof approvalSchema>;
type BoundNode = { op: CompiledOperationIR; grant: BatchGrant; dependencies: BatchAccess[] };
type Ledger = NonNullable<ControlPlaneStore["batches"]>;

function operationGrant(op: CompiledOperationIR): BatchGrant {
  return { base: op.requiredScope, toolName: op.toolName, ...(op.batchEffect ? { effect: op.batchEffect.kind } : {}) };
}

class ConnectionBatch {
  readonly authority: BatchAuthority;

  constructor(
    private readonly env: HostEnvironment,
    private readonly ledger: Ledger,
    private readonly cp: MultiServiceControlPlane,
    readonly conn: ServiceConnectionRecord,
    readonly provider: Provider,
    private readonly token: AuthenticatedTokenContext,
    owner: OwnerBinding
  ) {
    if (conn.ownerPrincipal !== owner.principal) denied();
    this.authority = {
      ownerPrincipal: owner.principal, ownerGeneration: owner.revocationGeneration,
      tokenHash: token.tokenHash, clientId: token.clientId, resource: token.resource,
      connectionId: conn.connectionId, connectionGeneration: conn.connectionGeneration,
      credentialVersion: conn.credentialVersion, contractRevision: conn.contractRevision, providerId: conn.providerId, providerSubject: conn.providerSubject,
      authMode: conn.authMode, alias: conn.alias, contractJson: JSON.stringify(conn.compiledIr)
    };
  }

  hasConsent(op: CompiledOperationIR): boolean {
    return this.token.scopes.includes(formatConnectionScopeGrant(
      this.conn.connectionId, this.conn.connectionGeneration, op.requiredScope));
  }

  available() {
    if (this.provider === "compiled") {
      return this.conn.compiledIr.operations.flatMap(op => {
        if (!this.hasConsent(op) || !batchScopesCover(this.conn, op, this.conn.approvedScopes)) return [];
        if (compiledRead(this.conn, op)) return [{ key: "compiled_read (tool " + op.toolName + ")", op }];
        const effect = eligibleEffect(this.conn.compiledIr, op);
        return effect ? [{ key: "compiled_write (tool " + op.toolName + ", " + effect.kind + ")", op }] : [];
      });
    }
    return Object.entries(operations).flatMap(([key, spec]) => {
      if (spec.provider !== this.provider) return [];
      const op = boundOperation(this.conn, this.provider, spec);
      return op && this.hasConsent(op) ? [{ key, op }] : [];
    });
  }

  bind(node: Node, dependencies: BatchAccess[]): BoundNode {
    const { conn, provider } = this;
    const spec = operationFor(node);
    assertReferenceWrite(node, spec);
    if (spec.provider !== provider) return denied();
    const op = provider === "compiled"
      ? conn.compiledIr.operations.find(o => o.toolName === node.tool && (node.operation === "compiled_read"
          ? compiledRead(conn, o) : eligibleEffect(conn.compiledIr, o) && batchScopesCover(conn, o, conn.approvedScopes)))
      : boundOperation(conn, provider, spec);
    if (!op || !this.hasConsent(op)) return denied();
    const { path, query } = inputFor(conn, op, node, typeof node.target === "string" ? node.target : undefined);
    if (typeof node.target !== "object") {
      const url = buildPinnedOperationUrl(conn.compiledIr, op, path, query);
      if (provider === "compiled" && url.length > 8192) return invalidPlan();
    }
    return { op, grant: { ...operationGrant(op),
      ...(node.intent ? { claim: { node: node.id, intent: node.intent } } : {}) }, dependencies };
  }

  // A ConnectionBatch belongs to one MCP request. Never refresh a pinned lease.
  private pinned?: ReturnType<ConnectionBatch["lease"]>;

  async checkCredential(grants: readonly BatchGrant[], review: unknown) {
    const credential = await (this.pinned ??= this.lease());
    assertNoRawAuthorizationEcho(review, credential.secret);
    for (const grant of grants) {
      const op = this.conn.compiledIr.operations.find(candidate => candidate.toolName === grant.toolName);
      if (!op || !batchScopesCover(this.conn, op, credential.scopes)) return denied();
    }
  }

  private async lease() {
    const { conn, provider } = this;
    if (provider === "graph") {
      const lease = await this.cp.graphCredential(conn, this.authority.ownerGeneration, false);
      return { secret: lease.token, scopes: lease.grantedScopes, notesAccess: false };
    }
    const credential = await this.cp.decryptPayloadForConnection(conn);
    const secret = conn.compiledIr.auth.type === "bearer" ? credential?.accessToken : credential?.apiKey;
    if (!credential || typeof secret !== "string" || !secret || secret.trim() !== secret ||
        !Array.isArray(credential.grantedScopes)) return denied();
    if (conn.compiledIr.auth.type === "apiKeyAuthorization") {
      validateRawAuthorizationConnectionCredential(credential, conn.approvedScopes);
    }
    return { secret, scopes: credential.grantedScopes, notesAccess: credential.notesAccess === true };
  }

  execution(bindings: Map<string, BoundNode>, approval?: BatchApproval): Execution {
    const { conn, provider, ledger, authority } = this;
    const sources = (requests: readonly Prepared[]): BatchAccess[] => {
      const grouped = new Map<BatchAuthority, Set<BatchGrant>>();
      for (const { dependencies } of requests) {
        for (const { authority, grants } of dependencies) {
          const required = grouped.get(authority) ?? new Set();
          for (const grant of grants) required.add(grant);
          grouped.set(authority, required);
        }
      }
      return [...grouped].map(([authority, grants]) => ({ authority, grants: [...grants] }));
    };
    return {
      provider, clock: this.env.clock,
      transport: (raw) => {
        const url = new URL(raw);
        if (url.origin !== conn.compiledIr.baseOrigin || url.hash || url.username || url.password) return denied();
        const rules = provider === "compiled" ? conn.compiledIr.egressRules : [{ origin: url.origin, exactPaths: [url.pathname] }];
        const transport = this.env.connectionHttp?.(rules);
        if (!transport) throw new XenoError("batch_transport_required", "Pinned batch transport required", 503);
        return transport;
      },
      prepare: async (node, target) => {
        const { op, grant, dependencies } = bindings.get(node.id)!;
        const credential = await (this.pinned ??= this.lease());
        if (!batchScopesCover(conn, op, credential.scopes)) return denied();
        return this.prepare(node, target, op, grant, credential.secret, credential.notesAccess, dependencies);
      },
      preflight: (nodes, bucket) =>
        ledger.preflight(authority, nodes.map(({ grant }) => grant), () => this.env.clock.nowMs(), bucket, approval, sources(nodes)),
      admit: (nodes, bucket, write, clock) => ledger.admit(authority, nodes.map(({ grant }) => grant),
        clock, bucket, nodes.length, approval, write, sources(nodes)),
      setCooldown: (bucket, until) => ledger.cooldown(bucket, until),
      bucket: batchBucket(conn, provider),
      ...(approval ? { settle: (node, status, target) =>
        ledger.settle(authority, { approval, node: node.id, intent: node.intent! }, status, target) } : {})
    };
  }

  private prepare(node: Node, target: string | undefined, op: CompiledOperationIR, grant: BatchGrant,
    secret: string, notesAccess: boolean, dependencies: BatchAccess[]): Prepared {
    const { conn, provider } = this;
    const { path, query } = inputFor(conn, op, node, target);
    const headers: Record<string, string> = { Accept: "application/json", ...conn.compiledIr.staticHeaders };
    const auth = conn.compiledIr.auth;
    if (provider === "graph" || auth.type === "bearer") applyOutboundCredentialHeader(headers, { type: "bearer", token: secret });
    else if (auth.type === "apiKeyAuthorization") applyOutboundCredentialHeader(headers, { type: "apiKeyAuthorization", apiKey: secret });
    else if (auth.type === "apiKeyHeader") applyOutboundCredentialHeader(headers, { type: "apiKeyHeader", headerName: auth.headerName, apiKey: secret });
    else return denied();
    if (op.requestBody || op.fixedDeleteJsonContentType) headers["Content-Type"] = "application/json";
    const url = buildPinnedOperationUrl(conn.compiledIr, op, path, query);
    const schema = registeredClickUpResponseSchema(conn.compiledIr, op);
    const validator = schema ? compiledSchemaToZod(schema) : undefined;
    const projectZotero = provider === "zotero" ? personalZoteroBatchProjection(conn, op) : undefined;
    const spec = operationFor(node);
    return {
      url, method: op.method, headers, secret, grant, dependencies, effect: op.batchEffect,
      nextLink: (raw) => {
        const link = graphNextLink(raw, url);
        const top = [...new URL(link).searchParams].find(([key]) => key.toLowerCase() === "$top")?.[1];
        if (top !== undefined) inputFor(conn, op, { ...node, top: Number(top) }, target);
        return link;
      },
      validateResponse: (body) => {
        const rawItems = spec.target ? [body] : body;
        if (provider === "zotero" && conn.authMode === "zotero_personal_read" && !notesAccess &&
            Array.isArray(rawItems) && rawItems.some(item => isRecord(item) && isRecord(item.data) &&
              (item.data.itemType === "note" || typeof item.data.note === "string"))) return invalidResponse();
        const parsed = validator?.safeParse(projectZotero ? projectZotero(body) : body);
        if (parsed && !parsed.success) return invalidResponse();
        const value = parsed?.data ?? body;
        if (spec.collection && (!isRecord(value) || !Array.isArray(value[spec.collection]))) return invalidResponse();
        if (provider === "zotero") {
          const items = spec.target ? [value] : value;
          if (!Array.isArray(items) || !items.every((item) => isRecord(item) && typeof item.key === "string" &&
              isRecord(item.data) && (conn.authMode !== "zotero_personal_read" || notesAccess ||
              (item.data.itemType !== "note" && typeof item.data.note !== "string")))) return invalidResponse();
          if (spec.target && (items[0] as { key: string }).key !== target) return invalidResponse();
        }
        return value;
      }
    };
  }

  receipts(approval: string, grants: readonly BatchGrant[]) {
    return { approval, receipts: this.ledger.receipts(this.authority, grants, approval, () => this.env.clock.nowMs()) };
  }
}

type Registration = {
  server: McpServer;
  env: HostEnvironment;
  store: ControlPlaneStore;
  controlPlane: MultiServiceControlPlane;
  owner: OwnerBinding;
  token: AuthenticatedTokenContext;
  requestSignal?: AbortSignal;
};

async function runBatch(env: HostEnvironment, ledger: Ledger, plan: BatchPlan,
  resolve: (node: Node) => ConnectionBatch, signal: AbortSignal, writes: boolean, approval?: Approval) {
  const bindings = new Map<string, BoundNode>();
  const dependencies = new Map<string, BatchAccess[]>();
  const groups = new Map<ConnectionBatch, BatchGrant[]>();
  // Validate every selector, consent and literal input before any provider I/O.
  for (const node of plan.nodes) {
    const batch = resolve(node);
    const sources = [...new Set(node.after.flatMap(id => dependencies.get(id)!))];
    const bound = batch.bind(node, sources);
    bindings.set(node.id, bound);
    const grants = groups.get(batch) ?? [];
    grants.push(bound.grant);
    groups.set(batch, grants);
    dependencies.set(node.id, [...sources, { authority: batch.authority, grants: [bound.grant] }]);
  }

  let confirmed: BatchApproval | undefined;
  if (writes) {
    const members = [...groups].map(([batch, grants]) => ({ authority: batch.authority, grants }));
    const contracts = await Promise.all(members.map(async ({ authority: a }) => [
      a.connectionId, a.connectionGeneration, a.credentialVersion, a.contractRevision,
      await env.crypto.sha256Hex(a.contractJson)
    ]));
    const effects = plan.nodes.flatMap(node => {
      const { op } = bindings.get(node.id)!;
      if (!op.batchEffect) return [];
      const { conn } = resolve(node);
      return [{ node: node.id, connection: conn.alias, revision: conn.contractRevision,
        origin: conn.compiledIr.baseOrigin, method: op.method, path: op.pathTemplate,
        tool: op.toolName, scope: op.requiredScope, ...op.batchEffect }];
    });
    const digest = await env.crypto.sha256Hex(JSON.stringify(["batch-v3", contracts, plan, effects]));
    const referenceReview = referenceOnlyReview(plan.nodes);
    const review = { plan, effects, ...(referenceReview ? { referenceReview } : {}) };
    signal.throwIfAborted();
    // A late missing credential scope must never follow an earlier side effect.
    for (const [batch, grants] of groups) await batch.checkCredential(grants, review);
    signal.throwIfAborted();
    if (!approval) {
      const id = "bat_" + Array.from(env.crypto.randomBytes(16), (n) => n.toString(16).padStart(2, "0")).join("");
      if (jsonBytes({ approval: { id, digest }, expiresAtMs: Number.MAX_SAFE_INTEGER, ...review }) > MAX_RESULT_BYTES) {
        return invalidPlan();
      }
      const expiresAtMs = ledger.approve({ id, digest, members }, () => env.clock.nowMs());
      return { approval: { id, digest }, expiresAtMs, ...review };
    }
    if (digest !== approval.digest) throw new XenoError("batch_plan_changed", "Batch plan differs from confirmation", 409);
    confirmed = { ...approval, members };
    ledger.start(confirmed, () => env.clock.nowMs());
  }
  const runs = new Map([...groups.keys()].map(batch => [batch, batch.execution(bindings, confirmed)]));
  const result = await executePlan(plan, signal, node => runs.get(resolve(node))!);
  return { ...(approval ? { approval: approval.id } : {}), ...result };
}

function registerTool(input: Registration, name: (local: string) => string, reserved: Set<string>) {
  return (localName: string, description: string, inputSchema: z.ZodObject,
    run: (args: unknown, signal: AbortSignal) => unknown) => {
    if (reserved.has(localName)) return;
    input.server.registerTool(name(localName), { description, inputSchema }, async (args, extra): Promise<CallToolResult> => {
      try {
        const signal = input.requestSignal ? AbortSignal.any([input.requestSignal, extra.signal]) : extra.signal;
        const result = await run(args, signal);
        return { content: [{ type: "text", text: JSON.stringify(result) }] };
      } catch (error) {
        const code = error instanceof XenoError ? error.code : "batch_operation_failed";
        return { isError: true, content: [{ type: "text", text: JSON.stringify({ error: code }) }] };
      }
    });
  };
}

export function registerConnectionBatchTools(input: Registration & {
  conn: ServiceConnectionRecord; name: (localName: string) => string;
}): void {
  const { env, store, controlPlane, conn, owner, token, name } = input;
  const provider = batchProvider(conn);
  const ledger = store.batches;
  if (!provider || !ledger || !env.connectionHttp) return;
  const batch = new ConnectionBatch(env, ledger, controlPlane, conn, provider, token, owner);
  const available = batch.available();
  const reads = available.filter(({ op }) => op.effect === "read");
  const writes = available.filter(({ op }) => op.effect === "write");
  const tool = registerTool(input, name, new Set(conn.compiledIr.operations.map(op => op.toolName)));
  const run = (args: unknown, signal: AbortSignal, write: boolean, approval?: Approval) =>
    runBatch(env, ledger, validatePlan(args, provider, write), () => batch, signal, write, approval);
  if (reads.length) tool("read_batch", "Run a bounded read-only DAG. Approved operations are " +
    reads.map(({ key }) => key).join(", ") + ".", batchPlanSchema, (args, signal) => run(args, signal, false));
  if (!writes.length) return;
  tool("prepare_batch_write", "Prepare confirmation for an exact ClickUp DAG using approved operations " +
    available.map(({ key }) => key).join(", ") + ". Each write requires a stable intent ID.", batchPlanSchema,
    (args, signal) => run(args, signal, true));
  const executeSchema = z.strictObject({ plan: batchPlanSchema, approval: approvalSchema });
  tool("execute_batch_write", "Execute the exact ClickUp DAG after reviewing the returned plan and confirmation digest.",
    executeSchema, (args, signal) => {
      const parsed = executeSchema.parse(args);
      return run(parsed.plan, signal, true, parsed.approval);
    });
  const receiptsSchema = z.strictObject({ approval: approvalId });
  tool("batch_receipts", "Read durable acknowledgement and uncertainty receipts for a batch confirmation.",
    receiptsSchema, (args) => batch.receipts(receiptsSchema.parse(args).approval, writes.map(({ op }) => operationGrant(op))));
}

export function registerUnifiedBatchTools(input: Registration & { connections: ServiceConnectionRecord[] }): void {
  const { env, store, controlPlane, owner, token } = input;
  const ledger = store.batches;
  if (!ledger || !env.connectionHttp) return;
  const batches = new Map<string, ConnectionBatch>();
  const reads: string[] = [], available: string[] = [], references: string[] = [];
  const writers = new Map<ConnectionBatch, BatchGrant[]>();
  for (const conn of input.connections) {
    const provider = batchProvider(conn) ?? compiledProvider(conn);
    if (!provider) continue;
    const batch = new ConnectionBatch(env, ledger, controlPlane, conn, provider, token, owner);
    const allowed = batch.available();
    if (!allowed.length) continue;
    batches.set(conn.alias, batch);
    const describe = (items: typeof allowed) => conn.alias + " [" + items.map(item => item.key).join(", ") + "]";
    available.push(describe(allowed));
    const read = allowed.filter(({ op }) => op.effect === "read");
    if (read.length) reads.push(describe(read));
    const write = allowed.filter(({ op }) => op.effect === "write");
    if (write.length) writers.set(batch, write.map(({ op }) => operationGrant(op)));
    const reference = write.filter(({ key }) => operations[key]?.referenceField !== undefined);
    if (reference.length) references.push(conn.alias + " [" + reference.map(({ key }) =>
      key + " (reference.to=" + operations[key]!.referenceField + ")").join(", ") + "]");
  }
  const tool = registerTool(input, name => name, new Set());
  const run = (args: unknown, signal: AbortSignal, write: boolean, approval?: Approval) =>
    runBatch(env, ledger, validatePlan(args, "unified", write), node => batches.get(node.connection!) ?? denied(),
      signal, write, approval);
  const guide = " Specify connection alias and operation per node. Put dependencies first and list them in after. " +
    "ID references stay on one connection. For compiled_read specify tool and literal args. Allowed selectors by connection ";
  if (reads.length) tool("unified_read_batch", "Run a bounded read DAG across granted connections." + guide +
    reads.join(", "), unifiedPlanSchema, (args, signal) => run(args, signal, false));
  if (!writers.size) return;
  if (references.length) tool("prepare_reference_batch_write",
    "Review new destination records containing existing canonical file locators. Every node requires an explicit reference and matching literal body field. " +
    "No source API call, content read or sharing change is requested. Source permissions and recipient access are not inspected. " +
    "No paid native integration is required by this API path. Execute the reviewed plan once with execute_unified_batch_write." +
    " Locator syntax: https://app.box.com/file/<id> or https://<tenant>.app.box.com/file/<id>, exact lowercase hostname, " +
    "a positive 1-20 digit ID without leading zeros, and no query, fragment, userinfo or port. " +
    "Specify connection alias, literal target and stable intent per node. Allowed reference selectors " +
    references.join(", "), referencePlanSchema,
    (args, signal) => run(referencePlanSchema.parse(args), signal, true));
  tool("prepare_unified_batch_write", "Review a non-atomic DAG with stable intent IDs. For compiled_write specify tool, literal args and JSON body when required. " +
    "Explicit transfers require a matching reviewed body field and a complete source read." +
    guide + available.join(", "), unifiedPlanSchema, (args, signal) => run(args, signal, true));
  const execute = z.strictObject({ plan: unifiedPlanSchema, approval: approvalSchema });
  tool("execute_unified_batch_write", "Submit a reviewed DAG once. Inspect per-node results and reconcile uncertain writes.",
    execute, (args, signal) => {
      const parsed = execute.parse(args);
      return run(parsed.plan, signal, true, parsed.approval);
    });
  const receipts = z.strictObject({ approval: approvalId });
  tool("unified_batch_receipts", "Read write receipts for authorized destinations on this unified resource.", receipts,
    (args) => {
      const { approval } = receipts.parse(args);
      return { approval, receipts: [...writers].flatMap(([batch, grants]) =>
        batch.receipts(approval, grants).receipts.map(r => ({ connection: batch.conn.alias, ...r }))) };
    });
}
