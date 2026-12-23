/**
 * GENERATED FROM LEAN 4 (`formal/VerifiedPhase18OAuthAndPinning.lean`) — DO NOT EDIT BY HAND.
 * Phase 18: Current Cloudflare OAuth Scope/Callback Integrity & Public Installer Server-Side
 * Account/Target Pinning Against Confused-Deputy and First-Owner Takeover.
 * Regenerate via: npm run emit:verified
 * Verify zero drift via: npm run check:verified
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

export interface CfOAuthCallbackDecisionInput {
  readonly providerErrorPresent: boolean;
  readonly hasCode: boolean;
  readonly hasState: boolean;
  readonly hasBindingCookie: boolean;
  readonly cookieDecrypted: boolean;
  readonly notExpired: boolean;
  readonly stateMatches: boolean;
}

export type CfOAuthCallbackVerdict =
  | "accept_exchange"
  | "reject_provider_error"
  | "reject_missing_code"
  | "reject_missing_state"
  | "reject_missing_cookie"
  | "reject_invalid_cookie"
  | "reject_expired"
  | "reject_state_mismatch";

export function verifyCfOAuthCallbackDecisionProved(c: CfOAuthCallbackDecisionInput): CfOAuthCallbackVerdict {
  if (c.providerErrorPresent) return "reject_provider_error";
  if (!c.hasBindingCookie) return "reject_missing_cookie";
  if (!c.cookieDecrypted) return "reject_invalid_cookie";
  if (!c.notExpired) return "reject_expired";
  if (!c.hasState) return "reject_missing_state";
  if (!c.stateMatches) return "reject_state_mismatch";
  if (!c.hasCode) return "reject_missing_code";
  return "accept_exchange";
}

export interface CfOAuthScopePolicyInput {
  readonly scopesNonEmpty: boolean;
  readonly noLegacyColonDelimiter: boolean;
  readonly allScopesSyntaxValid: boolean;
  readonly responseModeIsQuery: boolean;
  readonly requestsAccessScope: boolean;
  readonly allowAccessScope: boolean;
}

export function verifyCfOAuthScopePolicyProved(s: CfOAuthScopePolicyInput): boolean {
  return (s.scopesNonEmpty && (s.noLegacyColonDelimiter && (s.allScopesSyntaxValid && (s.responseModeIsQuery && ((!s.requestsAccessScope) || s.allowAccessScope)))));
}

export interface PinnedInstallerExecutionInput {
  readonly serverTargetPinned: boolean;
  readonly requestedAccountMatchesPinned: boolean;
  readonly requestedScriptMatchesPinned: boolean;
  readonly requestedOriginMatchesPinned: boolean;
  readonly authorizedAccountMatchesPinned: boolean;
  readonly targetWorkerVerifiedInAccount: boolean;
  readonly subdomainMatchesTargetOrigin: boolean;
  readonly targetNotYetEnrolled: boolean;
  readonly oauthConfigured: boolean;
  readonly usingApiTokenFallback: boolean;
  readonly apiTokenFallbackAllowed: boolean;
  readonly tokenExposedInHtmlDom: boolean;
  readonly preservesStorageAndProviderSecrets: boolean;
  readonly usesZeroTrustAccess: boolean;
}

export function verifyPinnedInstallerExecutionProved(p: PinnedInstallerExecutionInput): boolean {
  return (p.serverTargetPinned && (p.requestedAccountMatchesPinned && (p.requestedScriptMatchesPinned && (p.requestedOriginMatchesPinned && (p.authorizedAccountMatchesPinned && (p.targetWorkerVerifiedInAccount && (p.subdomainMatchesTargetOrigin && (p.targetNotYetEnrolled && ((((!p.oauthConfigured) || (!p.usingApiTokenFallback)) || p.apiTokenFallbackAllowed) && ((!p.tokenExposedInHtmlDom) && (p.preservesStorageAndProviderSecrets && (!p.usesZeroTrustAccess))))))))))));
}
