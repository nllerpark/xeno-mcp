import { validatePublicOrigin } from "./validation.js";

/** Public identity only. No hosting account, route, allowlist, secret or verifier. */
export interface DomainConfig {
  readonly version: 1;
  readonly publicOrigin: string;
  readonly adminOrigin: string;
  readonly mcpOrigin: string;
  readonly webAuthnRpId: string;
}

type Origins = Pick<DomainConfig, "publicOrigin"> & Partial<Omit<DomainConfig, "version" | "publicOrigin">>;
export interface DomainBindings {
  XENO_DOMAIN_CONFIG?: string;
  XENO_PUBLIC_ORIGIN?: string;
  XENO_ADMIN_ORIGIN?: string;
  XENO_MCP_ORIGIN?: string;
  XENO_WEBAUTHN_RP_ID?: string;
  XENO_DOMAIN_TARGET?: string;
  XENO_DOMAIN_VERIFIER_KEY?: string;
}

export function effectiveDomains(input: Origins): DomainConfig {
  const publicOrigin = validatePublicOrigin(input.publicOrigin);
  const adminOrigin = validatePublicOrigin(input.adminOrigin ?? publicOrigin);
  const mcpOrigin = validatePublicOrigin(input.mcpOrigin ?? adminOrigin);
  const webAuthnRpId = new URL(adminOrigin).hostname;
  if (input.webAuthnRpId !== undefined && webAuthnRpId !== input.webAuthnRpId) {
    throw new Error("WebAuthn RP ID must equal the canonical admin hostname");
  }
  return Object.freeze({ version: 1, publicOrigin, adminOrigin, mcpOrigin, webAuthnRpId });
}

export function domainOrigins(d: DomainConfig): string[] {
  return [...new Set([d.publicOrigin, d.adminOrigin, d.mcpOrigin])];
}

export function dnsName(host: string): boolean {
  return host.length <= 253 && /^[a-z0-9.-]+$/.test(host) && host.includes(".") &&
    !/\.(?:local|localhost|internal|lan|corp|intranet|home\.arpa|localdomain|[0-9]+)$/.test(host) &&
    host.split(".").every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
}

/** v1 is flat, with exactly five members. Count member tokens before accepting
 * JSON.parse's last-wins semantics (including escaped duplicate keys). */
export function parseDomainConfig(text: string): DomainConfig {
  try {
    if (typeof text !== "string" || text.length > 4096) throw new Error();
    const raw = JSON.parse(text);
    if (!raw || raw.version !== 1 || Object.keys(raw).sort().join() !==
        "adminOrigin,mcpOrigin,publicOrigin,version,webAuthnRpId" ||
        (text.match(/"(?:[^"\\]|\\.)*"\s*:/g) ?? []).length !== 5 ||
        [raw.publicOrigin, raw.adminOrigin, raw.mcpOrigin, raw.webAuthnRpId].some(v => typeof v !== "string")) {
      throw new Error();
    }
    const domains = effectiveDomains(raw);
    for (const origin of domainOrigins(domains)) {
      const url = new URL(origin);
      if (url.protocol !== "https:" || !dnsName(url.hostname) || url.port === "0") throw new Error();
    }
    return domains;
  } catch {
    // URL and JSON parse errors can quote untrusted input, including pasted secrets.
    throw new Error("Expected a v1 domain file with exact HTTPS DNS origins and the admin hostname as RP ID");
  }
}

export function resolveDomains(env: DomainBindings, fallback?: string) {
  const file = env.XENO_DOMAIN_CONFIG === undefined ? undefined : parseDomainConfig(env.XENO_DOMAIN_CONFIG);
  const config = effectiveDomains({
    publicOrigin: env.XENO_PUBLIC_ORIGIN ?? file?.publicOrigin ?? fallback ?? "",
    adminOrigin: env.XENO_ADMIN_ORIGIN ?? file?.adminOrigin,
    mcpOrigin: env.XENO_MCP_ORIGIN ?? file?.mcpOrigin,
    webAuthnRpId: env.XENO_WEBAUTHN_RP_ID ?? file?.webAuthnRpId
  });
  if (file && JSON.stringify(config) !== JSON.stringify(file)) throw new Error("Conflicting domain and legacy origin settings");
  const key = env.XENO_DOMAIN_VERIFIER_KEY;
  const raw = env.XENO_DOMAIN_TARGET;
  if (raw === undefined && key === undefined) return { ...config, explicitDomainConfig: !!file };
  if (!raw || !key || !/^[A-Za-z0-9_-]{122}$/.test(key)) throw new Error("Domain staging needs a target and P-256 verifier");
  const target = parseDomainConfig(raw);
  const base = parseDomainConfig(JSON.stringify(config));
  if (JSON.stringify(target) === JSON.stringify(base)) throw new Error("Unchanged migration target");
  return { ...config, explicitDomainConfig: !!file, domainStage: { target, verifierKey: key } };
}

function endpoints(d: DomainConfig) {
  return {
    ...d, issuer: d.adminOrigin, resource: d.mcpOrigin + "/mcp",
    connectionResource: d.mcpOrigin + "/mcp/c/{connectionId}",
    callbacks: ["/admin/connections/zotero/callback", "/admin/connections/microsoft/callback",
      "/admin/connections/{connectionId}/callback", "/admin/zotero/callback",
      "/admin/upstream/callback", "/admin/oauth/callback"].map(path => d.adminOrigin + path)
  };
}

export function previewDomains(source: DomainConfig, target: DomainConfig) {
  return {
    kind: "xeno-domain-migration-v1", source: endpoints(source), target: endpoints(target),
    changeRp: source.webAuthnRpId !== target.webAuthnRpId,
    origins: [...new Set([...domainOrigins(source), ...domainOrigins(target)])],
    invalidate: ["owner sessions", "WebAuthn challenges", "recovery codes", "OAuth clients, codes and consents",
      "MCP access and refresh tokens", "pending OAuth and device grants", "batch approvals", "open uploads"],
    preserve: ["owner", "storage key", "connections and encrypted credentials", "provider settings", "write receipts"],
    approval: "Confirm DNS and TLS routing to this ledger, exact provider callbacks, backup and reverse route. Rotate recovery and reauthorize clients."
  };
}
