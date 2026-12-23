import type { CompiledOperationIR } from "../compiler/ir.js";
import { PROVED_BATCH_SQL as SQL } from "../verified/proved-batch.js";
import { bindProvedSql, type ProvedSqlParamValue, type ProvedSqlSpec } from "../verified/proved-sql.js";
import type { ServiceConnectionRecord } from "./control-plane-store.js";
import type { SyncSqlDriver } from "./sql-store.js";
import { XenoError } from "./types.js";
import { isScopeSubset } from "./validation.js";

const APPROVAL_MS = 5 * 60_000;

export interface BatchAuthority {
  ownerPrincipal: string;
  ownerGeneration: number;
  tokenHash: string;
  clientId: string;
  resource: string;
  connectionId: string;
  connectionGeneration: number;
  credentialVersion: number;
  contractRevision: number;
  providerId: string;
  providerSubject: string;
  contractJson: string;
  authMode: string;
  alias: string;
}

type Claim = { node: string; intent: string };
export type BatchGrant = { base: string; toolName: string; effect?: string; claim?: Claim };
export type BatchAccess = { authority: BatchAuthority; grants: readonly BatchGrant[] };
// Members are bound by the server from the validated plan. Only id and digest go over MCP.
export type BatchApproval = { id: string; digest: string; members: readonly BatchAccess[] };
type WriteClaim = Claim & { approval: BatchApproval };

export function batchScopesCover(conn: ServiceConnectionRecord, op: CompiledOperationIR, scopes: readonly string[]): boolean {
  const ir = conn.compiledIr;
  // Managed code grants omit graphGrant. Device grants set it to "device".
  const required = conn.authMode === "oauth2_graph_managed" && ir.graphGrant !== "manual" &&
    ir.auth.type === "oauth2AuthorizationCode" ? op.upstreamRequiredScopes : [op.requiredScope];
  return required.length > 0 && isScopeSubset(required, scopes);
}

// Keep generic intents unique across aliases, credential rotations and owner-supplied
// account labels. Receipt visibility stays narrower than the replay exclusion key.
function effectBinding(a: BatchAuthority, grant: BatchGrant): string {
  return JSON.stringify([a.ownerGeneration, a.connectionId, a.connectionGeneration, a.credentialVersion,
    a.contractRevision, a.providerId, a.providerSubject, a.authMode, a.alias, grant.toolName, grant.base, grant.effect]);
}

export class SqlBatchStore {
  constructor(
    private readonly db: SyncSqlDriver,
    private readonly verify: (authority: BatchAuthority, grants: readonly BatchGrant[], now: number) => void
  ) {}

  private run(statement: ProvedSqlSpec, params: readonly ProvedSqlParamValue[]) {
    const bound = bindProvedSql(statement, params);
    return this.db.run(bound.sql, bound.params);
  }

  private get<T extends Record<string, unknown>>(statement: ProvedSqlSpec, params: readonly ProvedSqlParamValue[]) {
    const bound = bindProvedSql(statement, params);
    return this.db.get<T>(bound.sql, bound.params);
  }

  private approvalParams(approval: BatchApproval, now: number) {
    const first = approval.members[0]!.authority;
    const binding = JSON.stringify(approval.members.map(({ authority: a, grants }) => [
      a.tokenHash, a.clientId, a.resource, a.ownerGeneration, a.connectionId, a.connectionGeneration,
      a.credentialVersion, a.contractRevision, a.providerId, a.providerSubject, a.authMode, a.alias, grants
    ]));
    return [first.ownerPrincipal, approval.id, binding, approval.digest, now] as const;
  }

  private verifyMembers(approval: BatchApproval, now: number) {
    const first = approval.members[0]!.authority;
    for (const { authority, grants } of approval.members) {
      if (authority.tokenHash !== first.tokenHash || authority.ownerPrincipal !== first.ownerPrincipal ||
          authority.resource !== first.resource || authority.clientId !== first.clientId) {
        throw new XenoError("batch_authority_changed", "Batch confirmation requires one token", 409);
      }
      this.verify(authority, grants, now);
    }
    return first;
  }

  private reserve(bucket: string, now: number, cost: number): void {
    const row = this.get<{ window: number; used: number; cooldown: number }>(SQL.SELECT_RATE, [bucket]);
    const window = Math.floor(now / 60_000);
    const used = row?.window === window ? row.used : 0;
    if ((row && (row.cooldown > now || row.window > window)) || used + cost > 40) {
      throw new XenoError("batch_rate_limit", "Batch provider cooldown or request budget reached", 429);
    }
    this.run(SQL.CONSUME_RATE, [bucket, window, used + cost]);
  }

  assertCooldown(bucket: string, now: number): void {
    const row = this.get<{ cooldown: number }>(SQL.SELECT_RATE, [bucket]);
    if (row && row.cooldown > now) throw new XenoError("upstream_backoff_active", "Provider cooldown is active", 429);
  }

  cooldown(bucket: string, until: number): void {
    this.run(SQL.SET_COOLDOWN, [bucket, until]);
  }

  private verifyDispatch(authority: BatchAuthority, grants: readonly BatchGrant[], now: number,
    approval: BatchApproval | undefined, dependencies: readonly BatchAccess[]): void {
    this.verify(authority, grants, now);
    for (const source of dependencies) this.verify(source.authority, source.grants, now);
    if (!approval) return;
    const member = approval.members.find((m) => m.authority === authority);
    if (!member || !grants.every((g) => member.grants.includes(g)) ||
        !this.get(SQL.CHECK_APPROVAL, this.approvalParams(approval, now))) {
      throw new XenoError("batch_approval_unavailable", "Batch confirmation expired or changed", 409);
    }
  }

  preflight(authority: BatchAuthority, grants: readonly BatchGrant[], clock: () => number, bucket: string,
    approval?: BatchApproval, dependencies: readonly BatchAccess[] = []): void {
    this.db.transaction(() => {
      const now = clock();
      this.verifyDispatch(authority, grants, now, approval, dependencies);
      this.assertCooldown(bucket, now);
    });
  }

  admit(authority: BatchAuthority, grants: readonly BatchGrant[], clock: () => number, bucket: string, cost: number,
    approval?: BatchApproval, write?: Claim, dependencies: readonly BatchAccess[] = []): void {
    this.db.transaction(() => {
      const now = clock();
      this.verifyDispatch(authority, grants, now, approval, dependencies);
      const expected = grants[0]?.claim;
      if (cost !== grants.length || (write ? grants.length !== 1 || expected?.node !== write.node ||
          expected.intent !== write.intent : grants.some(g => g.claim || g.effect))) {
        throw new XenoError("batch_claim_mismatch", "Dispatch differs from the approved item", 409);
      }
      this.reserve(bucket, now, cost);
      if (!write) return;
      if (!approval) throw new XenoError("batch_approval_required", "Batch write confirmation required", 403);
      const count = this.get<{ n: number }>(SQL.COUNT_RECEIPTS, [authority.ownerPrincipal]);
      if ((count?.n ?? 0) >= 4096) throw new XenoError("batch_receipt_limit", "Batch receipt capacity reached", 429);
      const grant = grants[0]!;
      if (grant.effect && this.run(SQL.BIND_EFFECT, [
        authority.ownerPrincipal, write.intent, approval.id, write.node, effectBinding(authority, grant), approval.digest
      ]).changes !== 1) throw new XenoError("batch_intent_already_claimed", "This intent already has an effect receipt", 409);
      const claimed = this.run(SQL.INSERT_RECEIPT, [
        authority.ownerPrincipal, authority.providerId, authority.providerSubject, write.intent, approval.id,
        authority.connectionId, authority.clientId, authority.resource, grants[0]!.base, write.node
      ]).changes;
      if (claimed !== 1) throw new XenoError("batch_intent_already_claimed", "This write intent already has a durable receipt", 409);
    });
  }

  approve(approval: BatchApproval, clock: () => number): number {
    return this.db.transaction(() => {
      const now = clock();
      const authority = this.verifyMembers(approval, now);
      this.run(SQL.DELETE_EXPIRED_APPROVALS, [now]);
      const count = this.get<{ n: number }>(SQL.COUNT_APPROVALS, [authority.ownerPrincipal]);
      if ((count?.n ?? 0) >= 32) throw new XenoError("batch_approval_limit", "Batch confirmation limit reached", 429);
      const expires = now + APPROVAL_MS;
      this.run(SQL.INSERT_APPROVAL, this.approvalParams(approval, expires));
      return expires;
    });
  }

  start(approval: BatchApproval, clock: () => number): void {
    this.db.transaction(() => {
      const now = clock();
      this.verifyMembers(approval, now);
      if (this.run(SQL.START_APPROVAL, this.approvalParams(approval, now)).changes !== 1) {
        throw new XenoError("batch_approval_unavailable", "Exact unused batch confirmation required", 409);
      }
    });
  }

  settle(authority: BatchAuthority, claim: WriteClaim, status?: number, target?: string): void {
    const changed = this.run(SQL.SETTLE_RECEIPT, [
      target ? "acknowledged" : "uncertain", status ?? 0, target ?? null, authority.ownerPrincipal,
      authority.providerId, authority.providerSubject, claim.intent, claim.approval.id
    ]).changes;
    if (changed !== 1) throw new XenoError("batch_receipt_unavailable", "Batch write receipt unavailable", 503);
  }

  receipts(authority: BatchAuthority, grants: readonly BatchGrant[], approval: string, clock: () => number) {
    return this.db.transaction(() => {
      const now = clock();
      this.verify(authority, grants, now);
      const bound = bindProvedSql(SQL.LIST_RECEIPTS, [
        authority.ownerPrincipal, authority.connectionId, authority.clientId, authority.resource, approval
      ]);
      return this.db.all<{ node: string; state: string; target: string | null; status: number;
        scope: string; binding: string | null; digest: string | null }>(bound.sql, bound.params)
        .filter(({ scope, binding }) => grants.some(g => g.base === scope &&
          (g.effect ? binding === effectBinding(authority, g) : binding === null)))
        .map(({ node, state, target, status, digest }) => ({
          ...(digest ? { digest } : {}),
          node, state: state === "acknowledged" ? "acknowledged" : "uncertain",
          resourceId: target, status: status || null
        }));
    });
  }
}
