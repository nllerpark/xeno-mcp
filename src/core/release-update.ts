/** Signed, host-specific releases. Trust is provisioned by the instance operator. */
import { XenoError } from "./types.js";

export const RELEASE_VERSION = "0.2.0";
export const RELEASE_SEQUENCE = 3;
export const RELEASE_SCHEMA = 1;
export const MAX_RELEASE_BYTES = 6 * 1024 * 1024;
export const MAX_RELEASE_ENVELOPE_BYTES = 9 * 1024 * 1024;
export type ReleaseTarget = "node" | "cloudflare" | "static";
export interface ReleaseManifest {
  format: 1;
  kind: "install" | "update";
  target: ReleaseTarget;
  version: string;
  sequence: number;
  schema: number;
  keyId: string;
  bytes: number;
  sha256: string;
}
export interface SignedRelease {
  manifest: string;
  signature: string;
  asset: string;
}
export interface VerifiedRelease {
  manifest: ReleaseManifest;
  reviewId: string;
  asset: Uint8Array<ArrayBuffer>;
  envelope: SignedRelease;
}
export interface ReleasePolicy {
  target: ReleaseTarget;
  roots: Readonly<Record<string, string>>; // base64url P-256 SPKI public keys
  currentSequence: number;
  currentVersion: string;
  kind: "install" | "update";
}
export interface HostReleaseUpdate {
  readonly policy: ReleasePolicy;
  readonly mode: "manual" | "local-stage";
  readonly checkMirror?: () => Promise<unknown>;
  readonly stage?: (release: VerifiedRelease) => Promise<void>;
}

function reject(message: string): never {
  throw new XenoError("release_rejected", message, 400);
}
function decode(value: unknown, limit: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || value.length > Math.ceil(limit * 4 / 3) || !/^[A-Za-z0-9_-]+$/.test(value) || value.length % 4 === 1) reject("Invalid or oversized release encoding");
  const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  if (raw.length > limit) reject("Release exceeds size limit");
  const bytes = Uint8Array.from(raw, char => char.charCodeAt(0));
  // Refuse alternate encodings of the same bytes.
  if (btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") !== value) reject("Non-canonical release encoding");
  return bytes;
}
function hex(data: ArrayBuffer): string {
  return Array.from(new Uint8Array(data), byte => byte.toString(16).padStart(2, "0")).join("");
}
function versionParts(value: unknown): number[] {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})\.(0|[1-9][0-9]{0,7})$/.test(value)) reject("Invalid release version");
  return value.split(".").map(Number);
}
export function newerVersion(candidate: string, current: string): boolean {
  const a = versionParts(candidate);
  const b = versionParts(current);
  for (let i = 0; i < 3; i++) {
    if (a[i] !== b[i]) return a[i]! > b[i]!;
  }
  return false;
}
export function releaseRoots(raw: string | undefined): Readonly<Record<string, string>> {
  if (!raw) return Object.freeze({});
  const parsed: unknown = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || Object.keys(parsed).length > 8) reject("Invalid release trust roots");
  const result: Record<string, string> = Object.create(null);
  for (const [id, value] of Object.entries(parsed)) {
    if (!/^[a-zA-Z0-9_-]{1,64}$/.test(id) || typeof value !== "string") reject("Invalid release trust root");
    decode(value, 256);
    result[id] = value;
  }
  return Object.freeze(result);
}
export async function verifySignedRelease(input: unknown, policy: ReleasePolicy): Promise<VerifiedRelease> {
  if (!input || typeof input !== "object" || Array.isArray(input)) reject("Signed release object required");
  const envelope = input as SignedRelease;
  if (Object.keys(envelope).sort().join() !== "asset,manifest,signature" || typeof envelope.manifest !== "string" || envelope.manifest.length > 4096) reject("Invalid signed release envelope");
  let manifest: ReleaseManifest;
  try { manifest = JSON.parse(envelope.manifest); } catch { return reject("Invalid release manifest"); }
  if (!manifest || typeof manifest !== "object" || Object.keys(manifest).sort().join() !== "bytes,format,keyId,kind,schema,sequence,sha256,target,version") reject("Invalid release manifest fields");
  if (manifest.format !== 1 || manifest.kind !== policy.kind || manifest.target !== policy.target || manifest.schema !== RELEASE_SCHEMA ||
      !Number.isSafeInteger(manifest.sequence) || manifest.sequence <= policy.currentSequence || !newerVersion(manifest.version, policy.currentVersion) ||
      !Number.isSafeInteger(manifest.bytes) || manifest.bytes < 1 || manifest.bytes > MAX_RELEASE_BYTES ||
      typeof manifest.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.sha256) || typeof manifest.keyId !== "string" || !Object.hasOwn(policy.roots, manifest.keyId)) reject("Release target, trust, version or schema is incompatible");
  const signature = decode(envelope.signature, 64);
  if (signature.length !== 64) reject("Invalid release signature length");
  const manifestBytes = new TextEncoder().encode(envelope.manifest);
  try {
    const key = await crypto.subtle.importKey("spki", decode(policy.roots[manifest.keyId], 256), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (!await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, manifestBytes)) reject("Release signature verification failed");
  } catch { return reject("Release signature verification failed"); }
  const asset = decode(envelope.asset, MAX_RELEASE_BYTES);
  if (asset.length !== manifest.bytes || hex(await crypto.subtle.digest("SHA-256", asset)) !== manifest.sha256) reject("Release asset digest or length mismatch");
  return { manifest, reviewId: hex(await crypto.subtle.digest("SHA-256", manifestBytes)), asset, envelope };
}
