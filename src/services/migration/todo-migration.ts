import { z } from "zod";
import { buildOperationInputShape } from "../../compiler/schema.js";
import { buildPinnedOperationUrl } from "../../compiler/runtime-adapter.js";
import type { CompiledOperationIR } from "../../compiler/ir.js";
import { matchesEgressPath } from "../../core/runtime.js";
import { isRecord } from "../../compiler/spec.js";
import {
  sanitizeConnectionForDisplay, type ControlPlaneStore, type ServiceConnectionRecord
} from "../../core/control-plane-store.js";
import type { HostEnvironment } from "../../core/host.js";
import { applyOutboundCredentialHeader, assertNoRawAuthorizationEcho } from "../../core/outbound-credentials.js";
import type {
  MigrationAuthority, MigrationField, MigrationFieldVerification, MigrationReceipt, MigrationSession,
  SavedMigration, SqlTodoMigrationStore
} from "../../core/todo-migration-store.js";
import { XenoError, type OwnerBinding } from "../../core/types.js";
import { MS_GRAPH_ORIGIN } from "../../examples/reference-examples.js";
import { DispatchCapabilityMachine } from "../../verified/effect-runtime.js";
import { validateRawAuthorizationConnectionCredential, type MultiServiceControlPlane } from "../../server/control-plane.js";
import { graphAccessOperationAllowed, isGraphAccessConnection } from "../microsoft/graph-access-token.js";
import { mapTodo, migrationInput, TODO_ID, type MigrationInput, type TaskDraft } from "./todo-mapping.js";

const CLICKUP = "https://api.clickup.com";
const TODO_LIST_TASKS = "/v1.0/me/todo/lists/{todoTaskListId}/tasks";
const CLICKUP_LIST = "/api/v2/list/{list_id}";
const CLICKUP_LIST_TASKS = CLICKUP_LIST + "/task";
const PREVIEW_TTL = 24 * 60 * 60 * 1000;
const MAX_TASKS = 100;
const MAX_PAGES = 12;
const MAX_BYTES = 256 * 1024;
const taskId = (value: unknown): value is string => typeof value === "string" && /^[A-Za-z0-9_-]{1,64}$/.test(value);
const markerFor = (identity: string) => `[XENO Microsoft To Do migration ${identity}]`;
const hasMarker = (description: unknown, marker: string) =>
  typeof description === "string" && description.split(/\r?\n/).at(-1) === marker;

interface Draft {
  id: string;
  identity: string;
  marker?: string;
  title: string;
  findings: string[];
  body: TaskDraft | null;
}
interface PreviewData {
  input: MigrationInput;
  drafts: Draft[];
}

interface AppliedDraft {
  body: TaskDraft;
  digest: string;
}

function readbackInteger(value: unknown): number | undefined {
  const numeric = typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
  return typeof numeric === "number" && Number.isSafeInteger(numeric) && numeric >= 0 ? numeric : undefined;
}

function verifyAppliedFields(task: Record<string, unknown>, body: TaskDraft): MigrationFieldVerification {
  const name = typeof task.name === "string" ? task.name : undefined;
  const description = typeof task.description === "string" ? task.description.replace(/\r\n/g, "\n") : undefined;
  const status = isRecord(task.status) ? task.status.status : task.status;
  const due = task.due_date === null ? null : readbackInteger(task.due_date);
  const assignees: (number | undefined)[] | undefined = Array.isArray(task.assignees)
    ? task.assignees.map((user: unknown) => readbackInteger(isRecord(user) ? user.id : user))
    : undefined;
  const observedAssignees = assignees?.every((id) => id !== undefined)
    ? JSON.stringify(assignees.slice().sort((a, b) => a - b))
    : undefined;
  const fields: [MigrationField, string | number | null | undefined, string | number | null][] = [
    ["name", name, body.name],
    ["description", description, body.description.replace(/\r\n/g, "\n")],
    ["status", typeof status === "string" ? status : undefined, body.status],
    ["dueDate", body.due_date_time && task.due_date_time === false && due !== undefined ? "date-only" : due, body.due_date ?? null],
    ["assignees", observedAssignees, JSON.stringify(body.assignees.slice().sort((a, b) => a - b))]
  ];
  const unavailable = fields.filter(([, actual]) => actual === undefined).map(([field]) => field);
  const mismatched = fields.filter(([, actual, expected]) => actual !== undefined && actual !== expected).map(([field]) => field);
  return { state: mismatched.length ? "mismatch" : unavailable.length ? "unverified" : "verified", mismatched, unavailable };
}

function invalidContract(): XenoError {
  return new XenoError("migration_destination_contract", "Register the current ClickUp combined example with task reads and create approved", 409);
}

function operationUrl(
  conn: ServiceConnectionRecord, op: CompiledOperationIR, args: {
    path: Record<string, string>; query?: Record<string, boolean | number>; body?: TaskDraft;
  }, origin: string, expectedPath: string, invalid: () => XenoError
): string {
  if (!z.strictObject(buildOperationInputShape(op)).safeParse(args).success) throw invalid();
  const raw = buildPinnedOperationUrl(conn.compiledIr, op, args.path, args.query ?? {});
  const url = new URL(raw);
  if (url.origin !== origin || decodeURIComponent(url.pathname) !== expectedPath ||
      !conn.compiledIr.egressRules.some(rule => rule.origin === origin && matchesEgressPath(url.pathname, rule))) {
    throw invalid();
  }
  return raw;
}

function parseProviderJson(body: string): unknown {
  try {
    return JSON.parse(body);
  } catch {
    throw new XenoError("migration_invalid_json", "Provider returned invalid JSON", 502);
  }
}

function validateNextLink(raw: unknown, path: string): string {
  const error = new XenoError("graph_continuation_rejected", "Graph continuation left the selected task list", 502);
  if (typeof raw !== "string" || raw.length > 8192 || !raw.startsWith(MS_GRAPH_ORIGIN + "/") ||
      /[\x00-\x20\x7f\\#]/.test(raw)) throw error;
  const queryIndex = raw.indexOf("?");
  if (queryIndex < 0) throw error;
  // Compare the raw path before URL normalization. The opaque query is forwarded verbatim.
  const rawPath = raw.slice(MS_GRAPH_ORIGIN.length, queryIndex);
  const match = /^\/v1\.0\/me\/todo\/lists\/([A-Za-z0-9_=%-]+)\/tasks$/.exec(rawPath);
  if (!match) throw error;
  let id: string;
  try {
    id = decodeURIComponent(match[1]!);
  } catch {
    throw error;
  }
  if (!TODO_ID.test(id) || `/v1.0/me/todo/lists/${id}/tasks` !== path) throw error;
  return raw;
}

export class TodoMigration {
  readonly ledger: SqlTodoMigrationStore;

  constructor(
    private readonly env: HostEnvironment, private readonly store: ControlPlaneStore,
    private readonly cp: MultiServiceControlPlane, private readonly sessionIdHash: string
  ) {
    if (!store.todoMigrations) throw new XenoError("migration_store_missing", "Host has no migration ledger", 501);
    this.ledger = store.todoMigrations;
  }

  async candidates(owner: OwnerBinding) {
    const connections = await this.store.listConnections(owner.principal);
    return connections.filter((conn) => {
      if (conn.status !== "active") return false;
      if (conn.authMode === "oauth2_graph_managed") {
        return conn.providerId === "ms-todo" && (conn.compiledIr.graphGrant === "manual"
          ? isGraphAccessConnection(conn) : conn.approvedScopes.includes("Tasks.Read"));
      }
      try {
        this.clickupOperation(conn, "GET", CLICKUP_LIST);
        this.clickupOperation(conn, "GET", CLICKUP_LIST_TASKS);
        this.clickupOperation(conn, "POST", CLICKUP_LIST_TASKS);
        return true;
      } catch (error) {
        if (error instanceof XenoError && error.code === "migration_destination_contract") return false;
        throw error;
      }
    }).map(sanitizeConnectionForDisplay);
  }

  private session() {
    return { idHash: this.sessionIdHash, nowMs: this.env.clock.nowMs() };
  }

  private async connection(id: string, owner: OwnerBinding): Promise<ServiceConnectionRecord> {
    const conn = await this.store.getConnection(id);
    if (!conn || conn.ownerPrincipal !== owner.principal || conn.status !== "active") {
      throw new XenoError("migration_connection_inactive", "Select an active owner connection", 409);
    }
    return conn;
  }

  private async sourceConnection(id: string, owner: OwnerBinding, listId: string) {
    const source = await this.connection(id, owner);
    const invalid = () => new XenoError("migration_todo_required",
      "Select a verified Microsoft To Do connection with an approved task-list read", 409);
    const ir = source.compiledIr;
    const op = ir.operations.find((candidate) => candidate.method === "GET" && candidate.pathTemplate === TODO_LIST_TASKS);
    if (source.authMode !== "oauth2_graph_managed" || ir.baseOrigin !== MS_GRAPH_ORIGIN || ir.basePath !== "/v1.0" ||
        !op || op.effect !== "read" || op.trustedExtension || op.requestBody !== null) {
      throw invalid();
    }
    if (ir.graphGrant === "manual") {
      if (!graphAccessOperationAllowed(source, op)) throw invalid();
    } else {
      if (ir.auth.type !== "oauth2AuthorizationCode" || op.upstreamRequiredScopes.length !== 1 ||
          op.upstreamRequiredScopes[0] !== "Tasks.Read") throw invalid();
      const graph = this.cp.graphForConnection(source);
      if (graph.scope !== "Tasks.Read" || !source.providerSubject.startsWith(graph.issuer + "|")) throw invalid();
    }
    const path = TODO_LIST_TASKS.replace("{todoTaskListId}", listId);
    const firstPage = operationUrl(source, op, { path: { todoTaskListId: listId }, query: { "$top": 50 } },
      MS_GRAPH_ORIGIN, path, invalid);
    return { source, path, firstPage };
  }

  private clickupOperation(conn: ServiceConnectionRecord, method: "GET" | "POST", path: string) {
    const op = conn.compiledIr.operations.find((candidate) => candidate.method === method && candidate.pathTemplate === path);
    if (conn.compiledIr.baseOrigin !== CLICKUP || conn.compiledIr.basePath !== "/api" ||
        conn.authMode !== "api_key_authorization" || conn.compiledIr.auth.type !== "apiKeyAuthorization" ||
        !op || op.trustedExtension || op.upstreamRequiredScopes.length !== 0 ||
        (method === "GET"
          ? op.effect !== "read" || op.requestBody !== null
          : op.effect !== "write" || op.noAutoReplay !== true || op.requestBody?.contentType !== "application/json") ||
        !conn.approvedScopes.includes(op.requiredScope)) throw invalidContract();
    return op;
  }

  private async clickupRequest(
    conn: ServiceConnectionRecord, authority: MigrationAuthority, listId: string,
    action: "list" | "read" | "create", query: Record<string, boolean | number> = {}, body?: TaskDraft,
    claim?: (session: MigrationSession) => boolean
  ) {
    const method = action === "create" ? "POST" : "GET";
    const path = action === "list" ? CLICKUP_LIST : CLICKUP_LIST_TASKS;
    const op = this.clickupOperation(conn, method, path);
    const args = { path: { list_id: listId }, ...(action === "read" ? { query } : {}), ...(body ? { body } : {}) };
    const url = operationUrl(conn, op, args, CLICKUP, path.replace("{list_id}", listId), invalidContract);
    const credential = await this.cp.decryptPayloadForConnection(conn);
    if (!credential?.apiKey || !credential.grantedScopes.includes(op.requiredScope)) throw invalidContract();
    validateRawAuthorizationConnectionCredential(credential, conn.approvedScopes);
    const headers: Record<string, string> = { Accept: "application/json" };
    applyOutboundCredentialHeader(headers, { type: "apiKeyAuthorization", apiKey: credential.apiKey });
    if (body) headers["Content-Type"] = "application/json";
    const transport = this.env.connectionHttp?.([{ origin: CLICKUP, exactPaths: [new URL(url).pathname] }]) ?? this.env.http;
    const cap = new DispatchCapabilityMachine();
    const now = this.env.clock.nowMs();
    if (conn.credentialExpiresAtMs !== null && conn.credentialExpiresAtMs <= now) {
      throw new XenoError("migration_credential_expired", "The ClickUp credential expired. Review the connection before trying again.", 409);
    }
    if (!cap.authorize({
      compiledAdmissible: true, downstreamAuthorized: true, inputSchemaValid: true, backoffActive: false,
      upstreamCredActive: true, upstreamIssuerMatch: true, upstreamNowMs: now,
      upstreamExpiresAtMs: conn.credentialExpiresAtMs ?? Number.MAX_SAFE_INTEGER,
      upstreamScopeOk: true, isWrite: method === "POST"
    })) throw invalidContract();
    const bodyText = body ? JSON.stringify(body) : undefined;
    const session = this.session();
    if (claim) {
      if (!claim(session)) return undefined;
    } else {
      this.ledger.check(authority, session, { target: conn.credentialVersion });
    }
    // There is no asynchronous work between the last live authority check and transport dispatch.
    const res = await cap.dispatchOnce(() => transport.send({
      url, method, headers, ...(bodyText === undefined ? {} : { body: bodyText })
    }));
    cap.finalize({ transportTimedOut: false, httpStatus: res.status, responseSchemaValid: true });
    if (res.status < 200 || res.status >= 300 || new TextEncoder().encode(res.bodyText).byteLength > MAX_BYTES * 4) {
      throw new XenoError("clickup_migration_response", "ClickUp returned an unsuccessful or oversized response", 502);
    }
    const data = parseProviderJson(res.bodyText);
    assertNoRawAuthorizationEcho(data, credential.apiKey);
    if (!isRecord(data)) throw new XenoError("clickup_migration_response", "ClickUp returned unexpected data", 502);
    return data;
  }

  async preview(owner: OwnerBinding, raw: unknown) {
    const parsed = migrationInput.safeParse(raw);
    if (!parsed.success) throw new XenoError("invalid_migration_mapping", "Specify both lists, all five status mappings, assignment, body and due-date decisions", 400);
    const input = parsed.data;
    const [{ source, path, firstPage }, target] = await Promise.all([
      this.sourceConnection(input.sourceConnection, owner, input.sourceList), this.connection(input.targetConnection, owner)
    ]);
    const authority: MigrationAuthority = {
      ownerPrincipal: owner.principal, ownerGeneration: owner.revocationGeneration,
      sourceConnection: source.connectionId, sourceGeneration: source.connectionGeneration,
      targetConnection: target.connectionId, targetGeneration: target.connectionGeneration
    };
    const create = this.clickupOperation(target, "POST", CLICKUP_LIST_TASKS);
    const read = this.clickupOperation(target, "GET", CLICKUP_LIST_TASKS);
    if (["archived", "page", "subtasks", "include_closed", "include_timl"].some((name) =>
      !read.queryParams.some((param) => param.name === name))) throw invalidContract();
    const lease = await this.cp.graphCredential(source, authority.ownerGeneration);
    const manual = source.compiledIr.graphGrant === "manual";
    const list = await this.clickupRequest(target, authority, input.targetList, "list");
    if (String(list?.id) !== input.targetList || !Array.isArray(list?.statuses)) {
      throw new XenoError("clickup_list_unverified", "ClickUp did not verify the destination list and its statuses", 502);
    }
    const statuses = new Set(list.statuses.filter(isRecord).map((s) => s.status));
    if (Object.values(input.decisions.statuses).some((status) => !statuses.has(status))) {
      throw new XenoError("clickup_status_unverified", "Use the exact status names from the destination list", 400);
    }
    const visited = new Set<string>();
    const ids = new Set<string>();
    const drafts: Draft[] = [];
    let url: string | null = firstPage;
    let bytes = 0;
    while (url !== null) {
      if (visited.has(url) || visited.size >= MAX_PAGES) throw new XenoError("graph_paging_bound", "Graph pagination exceeded bounds or repeated a page", 502);
      visited.add(url);
      const pinned = this.env.connectionHttp?.([{ origin: MS_GRAPH_ORIGIN, exactPaths: [new URL(url).pathname] }]);
      if (manual && !pinned) throw new XenoError("graph_transport_required", "Microsoft Graph requires a pinned host transport", 503);
      const transport = pinned ?? this.env.http;
      this.ledger.check(authority, this.session(), { source: lease.conn.credentialVersion });
      const res = await transport.send({ url, method: "GET", headers: { Authorization: `Bearer ${lease.token}`, Accept: "application/json" } })
        .catch(() => { throw new XenoError("graph_preview_response", "Graph task response could not be read", 502); });
      if (manual && res.status === 401) await this.cp.rejectGraphAccessToken(lease.conn, authority.ownerGeneration);
      bytes += new TextEncoder().encode(res.bodyText).byteLength;
      if (res.status !== 200 || bytes > MAX_BYTES) throw new XenoError("graph_preview_response", "Graph task response exceeded bounds or failed", 502);
      const data = parseProviderJson(res.bodyText);
      assertNoRawAuthorizationEcho(data, lease.token);
      if (!isRecord(data) || !Array.isArray(data.value) || drafts.length + data.value.length > MAX_TASKS) {
        throw new XenoError("graph_preview_response", "Graph returned too many tasks or an unexpected page", 502);
      }
      for (const row of data.value) {
        if (!isRecord(row) || typeof row.id !== "string" || !TODO_ID.test(row.id) || ids.has(row.id)) {
          throw new XenoError("graph_task_identity", "Graph returned an invalid or duplicate task ID", 502);
        }
        ids.add(row.id);
        const identity = await this.env.crypto.sha256Hex(JSON.stringify([
          "xeno-todo-v1", source.providerSubject, input.sourceList, row.id, input.targetList
        ]));
        const marker = markerFor(await this.env.crypto.sha256Hex(JSON.stringify([owner.principal, identity])));
        const mapped = mapTodo(row, input.decisions, marker);
        if (mapped.body && !z.strictObject(buildOperationInputShape(create)).safeParse({
          path: { list_id: input.targetList }, body: mapped.body
        }).success) throw invalidContract();
        drafts.push({ id: row.id, identity, marker, ...mapped });
      }
      url = data["@odata.nextLink"] == null ? null : validateNextLink(data["@odata.nextLink"], path);
    }
    const payload = { input, drafts };
    const id = this.env.crypto.randomToken("tm_", 18);
    const digest = await this.env.crypto.sha256Hex(JSON.stringify([authority, payload]));
    const ciphertext = await this.cp.sealConnectionData(this.aad(id, authority), payload);
    const session = this.session();
    this.ledger.save({ id, authority, digest, ciphertext, expiresAtMs: session.nowMs + PREVIEW_TTL }, session);
    return this.view(owner, id);
  }

  private aad(id: string, authority: MigrationAuthority) {
    return { ownerPrincipal: authority.ownerPrincipal, connectionId: authority.sourceConnection,
      providerId: "todo-migration", providerSubject: id };
  }

  private async load(owner: OwnerBinding, id: string): Promise<{ saved: SavedMigration; data: PreviewData }> {
    const saved = this.ledger.get(owner.principal, id, this.env.clock.nowMs());
    const data = await this.cp.openConnectionData<PreviewData>(this.aad(id, saved.authority), saved.ciphertext);
    if (saved.digest !== await this.env.crypto.sha256Hex(JSON.stringify([saved.authority, data]))) {
      throw new XenoError("migration_preview_changed", "Migration preview failed its binding check", 409);
    }
    return { saved, data };
  }

  private receiptAad(ownerPrincipal: string, identity: string) {
    return { ownerPrincipal, connectionId: "todo-migration-receipt", providerId: "todo-migration", providerSubject: identity };
  }

  private async appliedDraft(ownerPrincipal: string, identity: string, ciphertext: string): Promise<AppliedDraft> {
    const draft = await this.cp.openConnectionData<AppliedDraft>(this.receiptAad(ownerPrincipal, identity), ciphertext);
    if (draft.digest !== await this.env.crypto.sha256Hex(JSON.stringify(draft.body))) {
      throw new XenoError("migration_receipt_changed", "Stored migration draft failed its binding check", 409);
    }
    return draft;
  }

  private async receiptView(ownerPrincipal: string, draft: Draft, receipt?: MigrationReceipt) {
    if (!receipt) return null;
    const original = receipt.appliedCiphertext
      ? await this.appliedDraft(ownerPrincipal, draft.identity, receipt.appliedCiphertext)
      : null;
    return {
      state: receipt.state, targetId: receipt.targetId,
      verification: receipt.verification ?? (receipt.state === "confirmed" && original ? {
        state: "unverified" as const, mismatched: [], unavailable: ["name", "description", "status", "dueDate", "assignees"]
      } : null),
      originalDraft: original?.body ?? null,
      draftChanged: original !== null && JSON.stringify(original.body) !== JSON.stringify(draft.body)
    };
  }

  async view(owner: OwnerBinding, id: string) {
    const { saved, data } = await this.load(owner, id);
    return {
      id, digest: saved.digest, expiresAtMs: saved.expiresAtMs, authority: saved.authority, input: data.input,
      tasks: await Promise.all(data.drafts.map(async (draft) => ({
        id: draft.id, title: draft.title, findings: draft.findings, body: draft.body,
        receipt: await this.receiptView(owner.principal, draft, this.ledger.receipt(owner.principal, draft.identity))
      })))
    };
  }

  private async findMarker(target: ServiceConnectionRecord, authority: MigrationAuthority, listId: string, marker: string) {
    const matches = new Map<string, Record<string, unknown> & { id: string }>();
    for (const archived of [false, true]) {
      let finished = false;
      const seen = new Set<string>();
      for (let page = 0; page < MAX_PAGES; page++) {
        const data = await this.clickupRequest(target, authority, listId, "read", { archived, page, subtasks: true, include_closed: true, include_timl: true });
        if (!Array.isArray(data?.tasks) || data.tasks.length > 100 || typeof data.last_page !== "boolean") break;
        for (const task of data.tasks) {
          if (!isRecord(task) || !taskId(task.id) || seen.has(task.id) || typeof task.description !== "string") {
            throw new XenoError("migration_readback_incomplete", "ClickUp readback could not verify every task description", 409);
          }
          seen.add(task.id);
          if (hasMarker(task.description, marker)) matches.set(task.id, { ...task, id: task.id });
        }
        if (data.last_page) {
          finished = true;
          break;
        }
      }
      if (!finished) throw new XenoError("migration_readback_incomplete", "ClickUp readback exceeded bounds or could not verify pagination", 409);
    }
    if (matches.size > 1) throw new XenoError("migration_marker_ambiguous", "Multiple ClickUp tasks carry the same migration marker", 409);
    return matches.values().next().value;
  }

  private async readLocatedTask(
    target: ServiceConnectionRecord, authority: MigrationAuthority, listId: string, marker: string, sourceVersion: number
  ) {
    let found: Awaited<ReturnType<TodoMigration["findMarker"]>>;
    try {
      found = await this.findMarker(target, authority, listId, marker);
    } catch (error) {
      if (error instanceof XenoError && (error.code === "migration_authority_changed" ||
          error.code === "migration_credential_changed" || error.code === "migration_credential_expired")) throw error;
      // The task was already acknowledged. A provider read failure cannot undo the receipt or permit another POST.
    }
    this.ledger.check(authority, this.session(), { source: sourceVersion, target: target.credentialVersion });
    return found;
  }

  async execute(owner: OwnerBinding, id: string, digest: string, sourceTask: string) {
    const { saved, data } = await this.load(owner, id);
    const authority = saved.authority;
    this.ledger.check(authority, this.session());
    const draft = data.drafts.find((task) => task.id === sourceTask);
    if (saved.digest !== digest || !draft) {
      throw new XenoError("migration_review_required", "Review the bound preview and select a supported task", 409);
    }
    const existing = this.ledger.receipt(owner.principal, draft.identity);
    if (!draft.body && !existing) {
      throw new XenoError("migration_review_required", "Review the bound preview and select a supported task", 409);
    }
    if (existing?.state === "confirmed" && (!existing.appliedCiphertext || existing.verification?.state === "verified")) {
      return this.receiptView(owner.principal, draft, existing);
    }
    const target = await this.connection(authority.targetConnection, owner);
    const { source } = await this.sourceConnection(authority.sourceConnection, owner, data.input.sourceList);
    const lease = await this.cp.graphCredential(source, authority.ownerGeneration);
    if (!draft.marker) {
      throw new XenoError("migration_review_required", "Create a fresh preview to use the owner-bound migration marker", 409);
    }
    const marker = draft.marker;
    const listId = data.input.targetList;
    const sourceVersion = lease.conn.credentialVersion;
    const found = existing?.targetId
      ? await this.readLocatedTask(target, authority, listId, marker, sourceVersion)
      : await this.findMarker(target, authority, listId, marker);
    if (found && (!existing?.targetId || found.id === existing.targetId)) {
      const ciphertext = this.ledger.receipt(owner.principal, draft.identity)?.appliedCiphertext;
      const original = ciphertext ? await this.appliedDraft(owner.principal, draft.identity, ciphertext) : null;
      const evidence = original && ciphertext ? { ciphertext, verification: verifyAppliedFields(found, original.body) } : undefined;
      this.ledger.confirm(authority, draft.identity, found.id, this.session(), evidence);
    } else if (!existing && draft.body) {
      const body = draft.body;
      const applied: AppliedDraft = { body, digest: await this.env.crypto.sha256Hex(JSON.stringify(body)) };
      const ciphertext = await this.cp.sealConnectionData(this.receiptAad(owner.principal, draft.identity), applied);
      let claimed = false;
      let result: Awaited<ReturnType<TodoMigration["clickupRequest"]>> = undefined;
      try {
        result = await this.clickupRequest(target, authority, listId, "create", {}, body,
          (session) => claimed = this.ledger.claim(saved, draft.identity, ciphertext, session, {
            source: sourceVersion, target: target.credentialVersion
          }));
      } catch (err) {
        if (!claimed) throw err;
      }
      if (result && taskId(result.id) && hasMarker(result.description, marker)) {
        const targetId = result.id;
        this.ledger.confirm(authority, draft.identity, targetId, this.session());
        const persisted = await this.readLocatedTask(target, authority, listId, marker, sourceVersion);
        if (persisted?.id === targetId) {
          this.ledger.confirm(authority, draft.identity, targetId, this.session(), {
            ciphertext, verification: verifyAppliedFields(persisted, body)
          });
        }
      } else if (claimed) {
        this.ledger.unknown(authority, draft.identity, this.session());
      }
    }
    return this.receiptView(owner.principal, draft, this.ledger.receipt(owner.principal, draft.identity));
  }
}
