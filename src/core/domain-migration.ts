import { base64UrlToBytes, bytesToHex, bytesToBase64Url, type CryptoProvider } from "./crypto.js";
import { previewDomains, type DomainConfig } from "./domains.js";

export const DOMAIN_PROBE = "/.well-known/xeno-domain-migration";
export const DOMAIN_COMMIT = "/admin/domain-migration";
export const DOMAIN_WINDOW = 300_000;

export interface DomainStage {
  target: DomainConfig;
  verifierKey: string;
}

export interface MigrationReview {
  source: DomainConfig;
  target: DomainConfig;
  epoch: number;
  nonce: string; // ledger-private, never included in a public response
}

export function planText(source: DomainConfig, target: DomainConfig) {
  return JSON.stringify(previewDomains(source, target));
}

export async function proofForOrigin(provider: CryptoProvider, review: MigrationReview, origin: string, challenge: string) {
  const plan = await provider.sha256Hex(planText(review.source, review.target));
  const epoch = review.epoch;
  const key = await crypto.subtle.importKey("raw", decode(review.nonce, 32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const message = JSON.stringify(["xeno-route-v1", plan, epoch, origin, challenge]);
  const proof = bytesToHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message))));
  return { plan, epoch, origin, challenge, proof };
}

export function approvalText(plan: string, epoch: number, challenge: string, issued: number,
  proofs: string[], resetHash: string, recoveryHash: string) {
  // The pinned operator attests DNS/TLS probes, reviewed callbacks, preserved
  // source route and private recovery-file creation for this exact transition.
  return JSON.stringify(["xeno-approve-domain-v1", plan, epoch, challenge, issued, proofs, resetHash, recoveryHash]);
}

function decode(s: string, size: number) {
  if (typeof s !== "string" || s.length > 128) throw new Error("Bad encoding");
  const bytes = Uint8Array.from(base64UrlToBytes(s));
  if (bytes.length !== size || bytesToBase64Url(bytes) !== s) throw new Error("Bad encoding");
  return bytes;
}

export interface VerifiedMigration {
  review: MigrationReview;
  issued: number;
  resetHash: string;
  recoveryHash: string;
}

// Only the verifier can mint evidence. No boolean or nested object from
// request JSON reaches the admission predicate.
const verified = new WeakSet<VerifiedMigration>();
export function takeMigrationEvidence(proof: VerifiedMigration) {
  return verified.delete(proof);
}

export async function verifyDomainApproval(provider: CryptoProvider, review: MigrationReview,
  verifierKey: string, resetHash: string, body: string): Promise<VerifiedMigration> {
  const input = JSON.parse(body);
  if (!input || Object.keys(input).sort().join() !== "challenge,issued,recoveryHash,resetToken,signature" ||
      typeof input.challenge !== "string" || !/^[a-f0-9]{64}$/.test(input.challenge) ||
      !Number.isSafeInteger(input.issued) || input.issued <= 0 ||
      typeof input.recoveryHash !== "string" || !/^[a-f0-9]{64}$/.test(input.recoveryHash) ||
      !/^[a-f0-9]{64}$/.test(resetHash) || input.recoveryHash === resetHash ||
      typeof input.resetToken !== "string" || input.resetToken.length < 16 || input.resetToken.length > 256 ||
      !provider.timingSafeEqual(await provider.sha256Hex(input.resetToken), resetHash)) throw new Error("Invalid approval");
  const plan = previewDomains(review.source, review.target);
  const observations = await Promise.all(plan.origins.map(origin => proofForOrigin(provider, review, origin, input.challenge)));
  const message = approvalText(observations[0]!.plan, review.epoch, input.challenge, input.issued,
    observations.map(o => o.proof), resetHash, input.recoveryHash);
  const key = await crypto.subtle.importKey("spki", decode(verifierKey, 91),
    { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, decode(input.signature, 64),
    new TextEncoder().encode(message))) throw new Error("Invalid approval");
  const approval = Object.freeze({ review: Object.freeze(review), issued: input.issued, resetHash, recoveryHash: input.recoveryHash });
  verified.add(approval);
  return approval;
}
