/**
 * XENO / XENOMORPH — Fail-closed typed bridge over the Phase 5 proved-syntax pure decision core.
 *
 * Consumes `./proved-core.js` (emitted directly by `formal/VerifiedSyntax.lean` using the
 * mechanically proved `parseModuleLines_renderModuleLines` + `parseJsString_renderJsString`
 * roundtrip syntax constructor).
 *
 * Notice: Lean itself now emits the exact closed string-tag decisions (`reason`, `action`, `outcome`),
 * eliminating handwritten numeric status-code `switch` mirrors. Any unrecognized tag throws fail-closed.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import {
  verifyAuthorizeAccess,
  verifyBindOwner,
  verifyCompileAdmissible,
  verifyConsumeCode,
  verifyConsumeConsent,
  verifyConsumeFormCsrf,
  verifyConsumeOAuth1Pending,
  verifyMcpRequestGate,
  verifyMediatedDispatch,
  verifyPendingCapacity,
  verifyRevocationGenAdvance,
  verifyRotateRefresh,
  verifySchemaBounds,
  verifySetupPolicy,
  verifyTokenFreshWithSkew,
  verifyUpstreamCallback,
  verifyUpstreamRefreshCas,
  verifyWizardBundlePolicy,
  type verifyAuthorizeAccessInput,
  type verifyBindOwnerInput,
  type verifyCompileAdmissibleInput,
  type verifyConsumeCodeInput,
  type verifyConsumeConsentInput,
  type verifyConsumeFormCsrfInput,
  type verifyConsumeOAuth1PendingInput,
  type verifyMcpRequestGateInput,
  type verifyMediatedDispatchInput,
  type verifyPendingCapacityInput,
  type verifyRevocationGenAdvanceInput,
  type verifyRotateRefreshInput,
  type verifySchemaBoundsInput,
  type verifySetupPolicyInput,
  type verifyTokenFreshWithSkewInput,
  type verifyUpstreamCallbackInput,
  type verifyUpstreamRefreshCasInput,
  type verifyWizardBundlePolicyInput
} from "./proved-core.js";

/**
 * Explicit effect request / result vocabulary separating the pure Lean-lowered
 * decision core from effectful host adapters (SQLite/DO, Web Crypto, PinnedEgressTransport).
 */
export type VerifiedEffectRequest =
  | { readonly kind: "sql_consume_code_and_mint"; readonly codeHash: string }
  | { readonly kind: "sql_rotate_refresh"; readonly refreshTokenHash: string; readonly familyId: string }
  | { readonly kind: "sql_revoke_family"; readonly familyId: string }
  | { readonly kind: "sql_consume_consent"; readonly txId: string }
  | { readonly kind: "sql_consume_oauth1_pending"; readonly oauthToken: string }
  | { readonly kind: "sql_consume_form_csrf"; readonly csrfTokenHash: string }
  | { readonly kind: "sql_consume_upstream_oauth2_pending"; readonly stateHash: string }
  | { readonly kind: "sql_commit_upstream_refresh_cas"; readonly providerId: string; readonly expectedVersion: number }
  | { readonly kind: "sql_invalidate_upstream_credential"; readonly providerId: string; readonly expectedVersion: number }
  | { readonly kind: "http_single_dispatch"; readonly method: string; readonly url: string };

export type VerifiedEffectResult =
  | { readonly kind: "sql_changes"; readonly changes: number }
  | { readonly kind: "http_response"; readonly status: number; readonly responseSchemaValid: boolean }
  | { readonly kind: "http_timeout_or_disconnect" };

function assertClosedTag<T extends string>(tag: string, allowed: ReadonlySet<string>, kernel: string): T {
  if (!allowed.has(tag)) {
    throw new Error(`Fail-closed: unexpected tag '${tag}' returned by verified kernel '${kernel}'`);
  }
  return tag as T;
}

export type ConsumeCodeRejectReason =
  | "owner_missing"
  | "not_found"
  | "already_spent"
  | "expired"
  | "generation_revoked"
  | "client_mismatch"
  | "redirect_mismatch"
  | "resource_mismatch"
  | "pkce_mismatch";

const CONSUME_CODE_REASONS = new Set<string>([
  "owner_missing", "not_found", "already_spent", "expired",
  "generation_revoked", "client_mismatch", "redirect_mismatch",
  "resource_mismatch", "pkce_mismatch"
]);

export type ConsumeCodeDecision =
  | { readonly accept: true; readonly markSpent: true }
  | { readonly accept: false; readonly markSpent: false; readonly reason: ConsumeCodeRejectReason };

export function decideConsumeCode(input: verifyConsumeCodeInput): ConsumeCodeDecision {
  const out = verifyConsumeCode(input);
  if (out.accept) {
    if (out.reason !== "ok" || !out.markSpent) {
      throw new Error(`Verified core invariant violation in verifyConsumeCode: reason=${out.reason}`);
    }
    return { accept: true, markSpent: true };
  }
  if (out.markSpent) {
    throw new Error("Verified core invariant violation: rejected code requested markSpent");
  }
  return {
    accept: false,
    markSpent: false,
    reason: assertClosedTag<ConsumeCodeRejectReason>(out.reason, CONSUME_CODE_REASONS, "verifyConsumeCode")
  };
}

export type RotateRefreshRejectReason =
  | "owner_missing"
  | "not_found"
  | "client_mismatch"
  | "resource_mismatch"
  | "replayed"
  | "revoked"
  | "expired"
  | "generation_revoked"
  | "scope_escalation";

const ROTATE_REFRESH_REASONS = new Set<string>([
  "owner_missing", "not_found", "client_mismatch", "resource_mismatch",
  "replayed", "revoked", "expired", "generation_revoked", "scope_escalation"
]);

export type RotateRefreshDecision =
  | {
      readonly accept: true;
      readonly revokeFamily: false;
      readonly effectiveAccessExpiresAtMs: number;
      readonly effectiveRefreshExpiresAtMs: number;
    }
  | {
      readonly accept: false;
      readonly revokeFamily: boolean;
      readonly reason: RotateRefreshRejectReason;
    };

export function decideRotateRefresh(input: verifyRotateRefreshInput): RotateRefreshDecision {
  const out = verifyRotateRefresh(input);
  if (out.accept) {
    if (out.reason !== "ok" || out.revokeFamily) {
      throw new Error(`Verified core invariant violation in verifyRotateRefresh: reason=${out.reason}`);
    }
    return {
      accept: true,
      revokeFamily: false,
      effectiveAccessExpiresAtMs: out.effectiveAccessExpiresAtMs,
      effectiveRefreshExpiresAtMs: out.effectiveRefreshExpiresAtMs
    };
  }
  const reason = assertClosedTag<RotateRefreshRejectReason>(
    out.reason,
    ROTATE_REFRESH_REASONS,
    "verifyRotateRefresh"
  );
  if ((reason === "client_mismatch" || reason === "resource_mismatch") && out.revokeFamily) {
    throw new Error("Verified core invariant violation: wrong client/resource triggered family revoke");
  }
  if (reason === "replayed" && !out.revokeFamily) {
    throw new Error("Verified core invariant violation: replay did not trigger family revoke");
  }
  return { accept: false, revokeFamily: out.revokeFamily, reason };
}

export function decideAuthorizeAccess(input: verifyAuthorizeAccessInput): boolean {
  return verifyAuthorizeAccess(input).accept;
}

export type CompileRejectReason =
  | "unapproved_operation"
  | "origin_not_pinned"
  | "unsupported_schema"
  | "remote_ref_rejected"
  | "unsupported_auth"
  | "effect_method_mismatch"
  | "write_not_approved"
  | "trusted_extension_rejected";

const COMPILE_REASONS = new Set<string>([
  "unapproved_operation", "origin_not_pinned", "unsupported_schema",
  "remote_ref_rejected", "unsupported_auth", "effect_method_mismatch",
  "write_not_approved", "trusted_extension_rejected"
]);

export type CompileAdmissibleDecision =
  | { readonly admissible: true }
  | { readonly admissible: false; readonly reason: CompileRejectReason };

export function decideCompileAdmissible(
  input: verifyCompileAdmissibleInput
): CompileAdmissibleDecision {
  const out = verifyCompileAdmissible(input);
  if (out.admissible) {
    if (out.reason !== "ok") {
      throw new Error(`Verified core invariant violation in verifyCompileAdmissible: reason=${out.reason}`);
    }
    return { admissible: true };
  }
  return {
    admissible: false,
    reason: assertClosedTag<CompileRejectReason>(out.reason, COMPILE_REASONS, "verifyCompileAdmissible")
  };
}

export type UpstreamCallbackRejectReason =
  | "not_found"
  | "already_spent"
  | "expired"
  | "provider_mismatch"
  | "issuer_mismatch"
  | "cookie_mismatch"
  | "generation_revoked"
  | "issuer_param_mismatch"
  | "scope_escalation";

const UPSTREAM_CB_REASONS = new Set<string>([
  "not_found", "already_spent", "expired", "provider_mismatch",
  "issuer_mismatch", "cookie_mismatch", "generation_revoked",
  "issuer_param_mismatch", "scope_escalation"
]);

export type UpstreamCallbackDecision =
  | { readonly accept: true; readonly markSpent: true }
  | { readonly accept: false; readonly markSpent: false; readonly reason: UpstreamCallbackRejectReason };

export function decideUpstreamCallback(
  input: verifyUpstreamCallbackInput
): UpstreamCallbackDecision {
  const out = verifyUpstreamCallback(input);
  if (out.accept) {
    if (out.reason !== "ok" || !out.markSpent) {
      throw new Error(`Verified core invariant violation in verifyUpstreamCallback: reason=${out.reason}`);
    }
    return { accept: true, markSpent: true };
  }
  if (out.markSpent) {
    throw new Error("Verified core invariant violation: rejected callback requested markSpent");
  }
  return {
    accept: false,
    markSpent: false,
    reason: assertClosedTag<UpstreamCallbackRejectReason>(
      out.reason,
      UPSTREAM_CB_REASONS,
      "verifyUpstreamCallback"
    )
  };
}

export type UpstreamRefreshCasAction =
  | "commit_cas"
  | "adopt_latest"
  | "invalidate_and_fail"
  | "fail_closed_no_mutation";

const UPSTREAM_CAS_ACTIONS = new Set<string>([
  "commit_cas", "adopt_latest", "invalidate_and_fail", "fail_closed_no_mutation"
]);

export function decideUpstreamRefreshCas(
  input: verifyUpstreamRefreshCasInput
): UpstreamRefreshCasAction {
  const out = verifyUpstreamRefreshCas(input);
  const action = assertClosedTag<UpstreamRefreshCasAction>(
    out.action,
    UPSTREAM_CAS_ACTIONS,
    "verifyUpstreamRefreshCas"
  );
  if (action === "commit_cas" && (!out.commitCas || out.adoptLatest || out.shouldInvalidate)) {
    throw new Error("Verified core invariant violation in verifyUpstreamRefreshCas(commit_cas)");
  }
  if (action === "adopt_latest" && (out.commitCas || !out.adoptLatest || out.shouldInvalidate)) {
    throw new Error("Verified core invariant violation in verifyUpstreamRefreshCas(adopt_latest)");
  }
  if (action === "invalidate_and_fail" && (out.commitCas || out.adoptLatest || !out.shouldInvalidate)) {
    throw new Error("Verified core invariant violation in verifyUpstreamRefreshCas(invalidate_and_fail)");
  }
  return action;
}

export type MediatedDispatchOutcome =
  | "rejected_before_dispatch"
  | "ok_normalized"
  | "write_outcome_unknown"
  | "upstream_conflict_412"
  | "upstream_locked_409"
  | "response_schema_mismatch"
  | "upstream_error";

const DISPATCH_OUTCOMES = new Set<string>([
  "rejected_before_dispatch", "ok_normalized", "write_outcome_unknown",
  "upstream_conflict_412", "upstream_locked_409", "response_schema_mismatch", "upstream_error"
]);

export interface MediatedDispatchDecision {
  readonly preDispatchPermit: boolean;
  readonly dispatchCount: 0 | 1;
  readonly outcome: MediatedDispatchOutcome;
}

export function decideMediatedDispatch(
  input: verifyMediatedDispatchInput
): MediatedDispatchDecision {
  const out = verifyMediatedDispatch(input);
  if (out.dispatchCount !== 0 && out.dispatchCount !== 1) {
    throw new Error(`Verified core invariant violation: dispatchCount=${out.dispatchCount}`);
  }
  if (!out.preDispatchPermit && out.dispatchCount !== 0) {
    throw new Error("Verified core invariant violation: rejected dispatch had nonzero count");
  }
  return {
    preDispatchPermit: out.preDispatchPermit,
    dispatchCount: out.dispatchCount,
    outcome: assertClosedTag<MediatedDispatchOutcome>(
      out.outcome,
      DISPATCH_OUTCOMES,
      "verifyMediatedDispatch"
    )
  };
}

// --- Phase 5 Migrated Store, MCP Ingress, Schema & Installer Decisions ---

export type ConsumeConsentRejectReason =
  | "owner_missing"
  | "session_mismatch"
  | "not_found"
  | "already_spent"
  | "expired"
  | "generation_revoked"
  | "csrf_mismatch";

const CONSUME_CONSENT_REASONS = new Set<string>([
  "owner_missing", "session_mismatch", "not_found", "already_spent",
  "expired", "generation_revoked", "csrf_mismatch"
]);

export type ConsumeConsentDecision =
  | { readonly accept: true; readonly markSpent: true }
  | { readonly accept: false; readonly markSpent: false; readonly reason: ConsumeConsentRejectReason };

export function decideConsumeConsent(input: verifyConsumeConsentInput): ConsumeConsentDecision {
  const out = verifyConsumeConsent(input);
  if (out.accept) {
    if (out.reason !== "ok" || !out.markSpent) {
      throw new Error(`Verified core invariant violation in verifyConsumeConsent: ${out.reason}`);
    }
    return { accept: true, markSpent: true };
  }
  return {
    accept: false,
    markSpent: false,
    reason: assertClosedTag<ConsumeConsentRejectReason>(
      out.reason,
      CONSUME_CONSENT_REASONS,
      "verifyConsumeConsent"
    )
  };
}

export type ConsumeOAuth1RejectReason = "not_found" | "already_spent" | "expired" | "cookie_mismatch";
const CONSUME_OAUTH1_REASONS = new Set<string>(["not_found", "already_spent", "expired", "cookie_mismatch"]);

export function decideConsumeOAuth1Pending(
  input: verifyConsumeOAuth1PendingInput
): { readonly accept: true; readonly markSpent: true } | { readonly accept: false; readonly markSpent: false; readonly reason: ConsumeOAuth1RejectReason } {
  const out = verifyConsumeOAuth1Pending(input);
  if (out.accept) return { accept: true, markSpent: true };
  return {
    accept: false,
    markSpent: false,
    reason: assertClosedTag<ConsumeOAuth1RejectReason>(out.reason, CONSUME_OAUTH1_REASONS, "verifyConsumeOAuth1Pending")
  };
}

export type ConsumeFormCsrfRejectReason =
  | "not_found"
  | "already_spent"
  | "expired"
  | "purpose_mismatch"
  | "cookie_mismatch";
const CONSUME_CSRF_REASONS = new Set<string>([
  "not_found", "already_spent", "expired", "purpose_mismatch", "cookie_mismatch"
]);

export function decideConsumeFormCsrf(
  input: verifyConsumeFormCsrfInput
): { readonly accept: true; readonly markSpent: true } | { readonly accept: false; readonly markSpent: false; readonly reason: ConsumeFormCsrfRejectReason } {
  const out = verifyConsumeFormCsrf(input);
  if (out.accept) return { accept: true, markSpent: true };
  return {
    accept: false,
    markSpent: false,
    reason: assertClosedTag<ConsumeFormCsrfRejectReason>(out.reason, CONSUME_CSRF_REASONS, "verifyConsumeFormCsrf")
  };
}

export type BindOwnerRejectReason =
  | "already_enrolled"
  | "owner_missing"
  | "owner_mismatch"
  | "generation_revoked";
const BIND_OWNER_REASONS = new Set<string>([
  "already_enrolled", "owner_missing", "owner_mismatch", "generation_revoked"
]);

export function decideBindOwner(
  input: verifyBindOwnerInput
): { readonly accept: true } | { readonly accept: false; readonly reason: BindOwnerRejectReason } {
  const out = verifyBindOwner(input);
  if (out.accept) return { accept: true };
  return {
    accept: false,
    reason: assertClosedTag<BindOwnerRejectReason>(out.reason, BIND_OWNER_REASONS, "verifyBindOwner")
  };
}

export function decideRevocationGenAdvance(input: verifyRevocationGenAdvanceInput) {
  return verifyRevocationGenAdvance(input);
}

export function decidePendingCapacity(input: verifyPendingCapacityInput): boolean {
  return verifyPendingCapacity(input).allow;
}

export function decideTokenFreshWithSkew(input: verifyTokenFreshWithSkewInput) {
  return verifyTokenFreshWithSkew(input);
}

export type McpIngressRejectReason =
  | "query_secret_forbidden"
  | "forbidden_origin"
  | "method_not_allowed"
  | "unauthorized"
  | "invalid_token";
const MCP_INGRESS_REASONS = new Set<string>([
  "query_secret_forbidden", "forbidden_origin", "method_not_allowed", "unauthorized", "invalid_token"
]);

export function decideMcpRequestGate(
  input: verifyMcpRequestGateInput
): { readonly accept: true } | { readonly accept: false; readonly reason: McpIngressRejectReason } {
  const out = verifyMcpRequestGate(input);
  if (out.accept) return { accept: true };
  return {
    accept: false,
    reason: assertClosedTag<McpIngressRejectReason>(out.reason, MCP_INGRESS_REASONS, "verifyMcpRequestGate")
  };
}

export function decideSchemaBounds(input: verifySchemaBoundsInput) {
  return verifySchemaBounds(input);
}

export function decideSetupPolicy(input: verifySetupPolicyInput) {
  return verifySetupPolicy(input);
}

export function decideWizardBundlePolicy(input: verifyWizardBundlePolicyInput) {
  return verifyWizardBundlePolicy(input);
}
