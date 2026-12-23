/**
 * GENERATED FROM LEAN 4 (`formal/VerifiedPhase16AccessAndMobile.lean`) — DO NOT EDIT BY HAND.
 * Phase 16: iPhone Safari HTTPS Installer, Cloudflare Management OAuth PKCE vs Access Identity
 * Separation, Access JWT Verification Policy, and Admin-Only Path Compatibility Guards.
 * Regenerate via: npm run emit:verified
 * Verify zero drift via: npm run check:verified
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

export type XenoAuthDomain =
  | "cf_management_oauth"
  | "cf_access_identity"
  | "downstream_mcp_oauth";

export function verifyAuthDomainDisjointProved(
  issuerDomain: XenoAuthDomain,
  targetDomain: XenoAuthDomain
): boolean {
  return issuerDomain === targetDomain;
}

export interface CfManagementOAuthConfigInput {
  readonly hasRegisteredClientId: boolean;
  readonly isWranglerClientId: boolean;
  readonly embedsClientSecret: boolean;
  readonly usesPkceS256: boolean;
  readonly redirectUriIsHttps: boolean;
  readonly redirectUriIsLocalhost: boolean;
  readonly authOriginIsDashCloudflare: boolean;
}

export function verifyCfManagementOAuthConfigProved(c: CfManagementOAuthConfigInput): boolean {
  return (c.hasRegisteredClientId && ((!c.isWranglerClientId) && ((!c.embedsClientSecret) && (c.usesPkceS256 && (c.redirectUriIsHttps && ((!c.redirectUriIsLocalhost) && c.authOriginIsDashCloudflare))))));
}

export interface CfAccessJwtDecisionInput {
  readonly accessEnabled: boolean;
  readonly hasJwtAssertion: boolean;
  readonly algIsRs256: boolean;
  readonly signatureValid: boolean;
  readonly issMatchesTeamDomain: boolean;
  readonly audMatchesApp: boolean;
  readonly notExpired: boolean;
  readonly notBeforeValid: boolean;
  readonly emailPresent: boolean;
  readonly emailInAllowlist: boolean;
}

export type CfAccessJwtVerdict =
  | "bypass_disabled"
  | "accept_owner"
  | "reject_missing_jwt"
  | "reject_invalid_alg"
  | "reject_invalid_signature"
  | "reject_invalid_issuer"
  | "reject_invalid_audience"
  | "reject_time_window"
  | "reject_unauthorized_email";

export function verifyCfAccessJwtDecisionProved(x: CfAccessJwtDecisionInput): CfAccessJwtVerdict {
  if (!x.accessEnabled) return "bypass_disabled";
  if (!x.hasJwtAssertion) return "reject_missing_jwt";
  if (!x.algIsRs256) return "reject_invalid_alg";
  if (!x.signatureValid) return "reject_invalid_signature";
  if (!x.issMatchesTeamDomain) return "reject_invalid_issuer";
  if (!x.audMatchesApp) return "reject_invalid_audience";
  if (!(x.notExpired && x.notBeforeValid)) return "reject_time_window";
  if (!(x.emailPresent && x.emailInAllowlist)) return "reject_unauthorized_email";
  return "accept_owner";
}

export interface CfAccessPathPolicyInput {
  readonly protectsAdminRoot: boolean;
  readonly protectsAdminSubpaths: boolean;
  readonly hasOwnerEmailAllowRule: boolean;
  readonly blocksMcpEndpoint: boolean;
  readonly blocksMcpConnectionEndpoint: boolean;
  readonly blocksOAuthToken: boolean;
  readonly blocksOAuthRegister: boolean;
  readonly blocksOAuthRevoke: boolean;
  readonly blocksWellKnown: boolean;
  readonly blocksHealth: boolean;
}

export function verifyCfAccessPathPolicyProved(p: CfAccessPathPolicyInput): boolean {
  return (p.protectsAdminRoot && (p.protectsAdminSubpaths && (p.hasOwnerEmailAllowRule && ((!p.blocksMcpEndpoint) && ((!p.blocksMcpConnectionEndpoint) && ((!p.blocksOAuthToken) && ((!p.blocksOAuthRegister) && ((!p.blocksOAuthRevoke) && ((!p.blocksWellKnown) && (!p.blocksHealth))))))))));
}

export interface HttpsMobileInstallerPlanInput {
  readonly installerOriginIsHttps: boolean;
  readonly installerOriginIsLocalhost: boolean;
  readonly targetWorkerOriginIsHttps: boolean;
  readonly confirmedAccount: boolean;
  readonly confirmedTarget: boolean;
  readonly confirmedPermissions: boolean;
  readonly usesWranglerOauthClient: boolean;
  readonly embedsClientSecret: boolean;
  readonly retainsCentralCredentials: boolean;
  readonly hasKvBinding: boolean;
  readonly usesSqliteDo: boolean;
  readonly allowWrite: boolean;
  readonly explicitWriteApproval: boolean;
  readonly isExistingWorkerMigration: boolean;
  readonly preservesStorageKey: boolean;
  readonly preservesProviderSecrets: boolean;
  readonly preservesDoState: boolean;
  readonly secretInUrl: boolean;
  readonly accessRequested: boolean;
  readonly accessConfigValid: boolean;
}

export function verifyHttpsMobileInstallerPlanProved(p: HttpsMobileInstallerPlanInput): boolean {
  return (p.installerOriginIsHttps && ((!p.installerOriginIsLocalhost) && (p.targetWorkerOriginIsHttps && (p.confirmedAccount && (p.confirmedTarget && (p.confirmedPermissions && ((!p.usesWranglerOauthClient) && ((!p.embedsClientSecret) && ((!p.retainsCentralCredentials) && ((!p.hasKvBinding) && (p.usesSqliteDo && (((!p.allowWrite) || p.explicitWriteApproval) && (((!p.isExistingWorkerMigration) || (p.preservesStorageKey && (p.preservesProviderSecrets && p.preservesDoState))) && ((!p.secretInUrl) && ((!p.accessRequested) || p.accessConfigValid)))))))))))))));
}
