/**
 * XENO — Optional WebAuthn Level 2 Passkey Verification (Face ID / Touch ID on iPhone Safari).
 *
 * Security Contract:
 *   - Strictly OPTIONAL & additive to XENO's primary owner authentication (Zotero OAuth 1.0a or
 *     host_secret_ref admin recovery) — Zotero OAuth 1.0a ALWAYS remains available as an
 *     independent recovery path if a device/passkey is lost.
 *   - Enrollment requires an already-authenticated owner session + same-origin CSRF + single-use
 *     challenge bound to the owner + exact `origin` + exact `rpIdHash` + `UP ∧ UV` flags.
 *   - Assertion verifies single-use challenge, exact `origin` & `rpIdHash`, `UP ∧ UV`,
 *     cryptographic ES256 (P-256) or RS256 signature via Web Crypto API, and monotonic
 *     authenticator `signCount` (anti-clone guard).
 *   - Zero third-party WebAuthn/CBOR dependencies: runs identically on Node and Cloudflare Workers.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { XenoError } from "./types.js";
import {
  isWebAuthnSignCountMonotonicProved,
  verifyPasskeyAssertProved,
  verifyPasskeyRegisterProved
} from "../verified/proved-phase17-passkey.js";

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_RS256 = -257;

export interface StoredPasskeyPublicJwk {
  readonly kty: "EC" | "RSA";
  readonly crv?: "P-256";
  readonly x?: string;
  readonly y?: string;
  readonly n?: string;
  readonly e?: string;
}

export interface ParsedAuthenticatorData {
  readonly rpIdHash: Uint8Array;
  readonly flags: number;
  readonly userPresent: boolean;
  readonly userVerified: boolean;
  readonly attestedCredentialDataIncluded: boolean;
  readonly signCount: number;
  readonly credentialId?: string;
  readonly coseAlg?: number;
  readonly publicKeyJwk?: StoredPasskeyPublicJwk;
}

function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function base64UrlToBytes(input: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(input)) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

/**
 * Bounded fail-closed CBOR subset decoder sufficient for COSE public keys (RFC 8949 / RFC 8152)
 * and WebAuthn attestationObject maps. Rejects indefinite lengths, floats, tags, and excessive depth.
 */
function decodeCborValue(
  buf: Uint8Array,
  offset: number,
  depth = 0
): { value: unknown; nextOffset: number } {
  if (depth > 8 || offset >= buf.length) {
    throw new XenoError("invalid_cbor", "Malformed or excessively nested CBOR data", 400);
  }
  const initial = buf[offset]!;
  const major = initial >> 5;
  const addl = initial & 0x1f;
  let pos = offset + 1;

  const readUint = (): number => {
    if (addl < 24) return addl;
    if (addl === 24) {
      if (pos + 1 > buf.length) throw new XenoError("invalid_cbor", "Truncated CBOR uint8", 400);
      const v = buf[pos]!;
      pos += 1;
      return v;
    }
    if (addl === 25) {
      if (pos + 2 > buf.length) throw new XenoError("invalid_cbor", "Truncated CBOR uint16", 400);
      const v = (buf[pos]! << 8) | buf[pos + 1]!;
      pos += 2;
      return v;
    }
    if (addl === 26) {
      if (pos + 4 > buf.length) throw new XenoError("invalid_cbor", "Truncated CBOR uint32", 400);
      const v =
        ((buf[pos]! << 24) >>> 0) +
        (buf[pos + 1]! << 16) +
        (buf[pos + 2]! << 8) +
        buf[pos + 3]!;
      pos += 4;
      return v;
    }
    throw new XenoError("invalid_cbor", "Unsupported CBOR length encoding", 400);
  };

  if (major === 0) {
    return { value: readUint(), nextOffset: pos };
  }
  if (major === 1) {
    return { value: -1 - readUint(), nextOffset: pos };
  }
  if (major === 2) {
    const len = readUint();
    if (len > 16384 || pos + len > buf.length) {
      throw new XenoError("invalid_cbor", "CBOR byte string out of bounds", 400);
    }
    return { value: buf.slice(pos, pos + len), nextOffset: pos + len };
  }
  if (major === 3) {
    const len = readUint();
    if (len > 16384 || pos + len > buf.length) {
      throw new XenoError("invalid_cbor", "CBOR text string out of bounds", 400);
    }
    return {
      value: new TextDecoder().decode(buf.slice(pos, pos + len)),
      nextOffset: pos + len
    };
  }
  if (major === 4) {
    const len = readUint();
    if (len > 64) throw new XenoError("invalid_cbor", "CBOR array too large", 400);
    const arr: unknown[] = [];
    for (let i = 0; i < len; i++) {
      const item = decodeCborValue(buf, pos, depth + 1);
      arr.push(item.value);
      pos = item.nextOffset;
    }
    return { value: arr, nextOffset: pos };
  }
  if (major === 5) {
    const len = readUint();
    if (len > 64) throw new XenoError("invalid_cbor", "CBOR map too large", 400);
    const map = new Map<string | number, unknown>();
    for (let i = 0; i < len; i++) {
      const k = decodeCborValue(buf, pos, depth + 1);
      pos = k.nextOffset;
      const v = decodeCborValue(buf, pos, depth + 1);
      pos = v.nextOffset;
      if (typeof k.value !== "string" && typeof k.value !== "number") {
        throw new XenoError("invalid_cbor", "Unsupported CBOR map key type", 400);
      }
      map.set(k.value, v.value);
    }
    return { value: map, nextOffset: pos };
  }
  if (major === 7) {
    if (addl === 20) return { value: false, nextOffset: pos };
    if (addl === 21) return { value: true, nextOffset: pos };
    if (addl === 22) return { value: null, nextOffset: pos };
  }
  throw new XenoError("invalid_cbor", "Unsupported CBOR major type", 400);
}

/**
 * Encode a simple CBOR COSE ES256 or RS256 public key map (helper for tests and deterministic builders).
 */
export function encodeCoseKeyFromJwk(jwk: StoredPasskeyPublicJwk): Uint8Array {
  const pushBytes = (out: number[], major: number, len: number) => {
    if (len < 24) out.push((major << 5) | len);
    else if (len < 256) out.push((major << 5) | 24, len);
    else out.push((major << 5) | 25, (len >> 8) & 0xff, len & 0xff);
  };
  const pushNeg = (out: number[], negVal: number) => {
    const n = -1 - negVal;
    pushBytes(out, 1, n);
  };
  const pushByteStr = (out: number[], bytes: Uint8Array) => {
    pushBytes(out, 2, bytes.length);
    for (let i = 0; i < bytes.length; i++) out.push(bytes[i]!);
  };
  const out: number[] = [];
  if (jwk.kty === "EC" && jwk.crv === "P-256" && jwk.x && jwk.y) {
    const x = base64UrlToBytes(jwk.x)!;
    const y = base64UrlToBytes(jwk.y)!;
    // Map of 5 entries: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
    pushBytes(out, 5, 5);
    pushBytes(out, 0, 1); pushBytes(out, 0, 2);
    pushBytes(out, 0, 3); pushNeg(out, COSE_ALG_ES256);
    pushNeg(out, -1); pushBytes(out, 0, 1);
    pushNeg(out, -2); pushByteStr(out, x);
    pushNeg(out, -3); pushByteStr(out, y);
    return new Uint8Array(out);
  }
  if (jwk.kty === "RSA" && jwk.n && jwk.e) {
    const n = base64UrlToBytes(jwk.n)!;
    const e = base64UrlToBytes(jwk.e)!;
    // Map of 4 entries: {1: 3 (RSA), 3: -257 (RS256), -1: n, -2: e}
    pushBytes(out, 5, 4);
    pushBytes(out, 0, 1); pushBytes(out, 0, 3);
    pushBytes(out, 0, 3); pushNeg(out, COSE_ALG_RS256);
    pushNeg(out, -1); pushByteStr(out, n);
    pushNeg(out, -2); pushByteStr(out, e);
    return new Uint8Array(out);
  }
  throw new XenoError("unsupported_cose_key", "Unsupported JWK for COSE encoding", 400);
}

function coseMapToJwk(coseMap: Map<string | number, unknown>): {
  coseAlg: number;
  jwk: StoredPasskeyPublicJwk;
} {
  const kty = coseMap.get(1);
  const alg = coseMap.get(3);
  if (kty === 2 && alg === COSE_ALG_ES256) {
    const crv = coseMap.get(-1);
    const x = coseMap.get(-2);
    const y = coseMap.get(-3);
    if (crv !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new XenoError("invalid_cose_key", "ES256 COSE key must be P-256 with 32-byte x and y", 400);
    }
    return {
      coseAlg: COSE_ALG_ES256,
      jwk: {
        kty: "EC",
        crv: "P-256",
        x: bytesToBase64Url(x),
        y: bytesToBase64Url(y)
      }
    };
  }
  if (kty === 3 && alg === COSE_ALG_RS256) {
    const n = coseMap.get(-1);
    const e = coseMap.get(-2);
    if (!(n instanceof Uint8Array) || !(e instanceof Uint8Array) || n.length < 256 || e.length < 1) {
      throw new XenoError("invalid_cose_key", "RS256 COSE key must have >=2048-bit RSA modulus", 400);
    }
    return {
      coseAlg: COSE_ALG_RS256,
      jwk: {
        kty: "RSA",
        n: bytesToBase64Url(n),
        e: bytesToBase64Url(e)
      }
    };
  }
  throw new XenoError("unsupported_cose_alg", "Only ES256 (-7) and RS256 (-257) passkeys are supported", 400);
}

export function extractAuthDataFromAttestationObject(attestationObjectBytes: Uint8Array): Uint8Array {
  const decoded = decodeCborValue(attestationObjectBytes, 0);
  if (!(decoded.value instanceof Map)) {
    throw new XenoError("invalid_attestation", "attestationObject must be a CBOR map", 400);
  }
  const authData = decoded.value.get("authData");
  if (!(authData instanceof Uint8Array) || authData.length < 37) {
    throw new XenoError("invalid_attestation", "attestationObject missing valid authData", 400);
  }
  return authData;
}

export function parseAuthenticatorData(
  authData: Uint8Array,
  expectAttestedCredentialData: boolean
): ParsedAuthenticatorData {
  if (authData.length < 37) {
    throw new XenoError("invalid_auth_data", "authenticatorData too short", 400);
  }
  const rpIdHash = authData.slice(0, 32);
  const flags = authData[32]!;
  const userPresent = (flags & 0x01) !== 0;
  const userVerified = (flags & 0x04) !== 0;
  const attestedCredentialDataIncluded = (flags & 0x40) !== 0;
  const signCount =
    ((authData[33]! << 24) >>> 0) +
    (authData[34]! << 16) +
    (authData[35]! << 8) +
    authData[36]!;

  if (!expectAttestedCredentialData) {
    return {
      rpIdHash,
      flags,
      userPresent,
      userVerified,
      attestedCredentialDataIncluded,
      signCount
    };
  }

  if (!attestedCredentialDataIncluded || authData.length < 55) {
    throw new XenoError("invalid_auth_data", "Registration authenticatorData missing attested credential data", 400);
  }
  // 16-byte AAGUID at offset 37..52, 2-byte big-endian credentialIdLength at 53..54
  const credIdLen = (authData[53]! << 8) | authData[54]!;
  if (credIdLen < 16 || credIdLen > 1024 || 55 + credIdLen >= authData.length) {
    throw new XenoError("invalid_auth_data", "Invalid attested credentialId length", 400);
  }
  const credIdBytes = authData.slice(55, 55 + credIdLen);
  const credentialId = bytesToBase64Url(credIdBytes);
  const coseDecoded = decodeCborValue(authData, 55 + credIdLen);
  if (!(coseDecoded.value instanceof Map)) {
    throw new XenoError("invalid_cose_key", "Attested credential public key must be a CBOR map", 400);
  }
  const { coseAlg, jwk } = coseMapToJwk(coseDecoded.value);
  return {
    rpIdHash,
    flags,
    userPresent,
    userVerified,
    attestedCredentialDataIncluded,
    signCount,
    credentialId,
    coseAlg,
    publicKeyJwk: jwk
  };
}

/**
 * Convert an ASN.1 DER ECDSA signature (as returned by WebAuthn authenticators for ES256)
 * into a 64-byte IEEE P1363 (r || s) buffer expected by Web Crypto `ECDSA`.
 * If already 64 bytes (raw P1363), returns a copy directly.
 */
function normalizeEcdsaP256Signature(sigBytes: Uint8Array): Uint8Array | null {
  if (sigBytes.length === 64) {
    return new Uint8Array(sigBytes);
  }
  if (sigBytes.length < 8 || sigBytes[0] !== 0x30) return null;
  let pos = 1;
  let seqLen = sigBytes[pos++]!;
  if ((seqLen & 0x80) !== 0) {
    const lenBytes = seqLen & 0x7f;
    if (lenBytes !== 1 || pos >= sigBytes.length) return null;
    seqLen = sigBytes[pos++]!;
  }
  if (pos + seqLen !== sigBytes.length) return null;

  const readDerInt32 = (): Uint8Array | null => {
    if (pos >= sigBytes.length || sigBytes[pos++] !== 0x02) return null;
    if (pos >= sigBytes.length) return null;
    const len = sigBytes[pos++]!;
    if (len === 0 || len > 33 || pos + len > sigBytes.length) return null;
    let slice = sigBytes.slice(pos, pos + len);
    pos += len;
    if (slice.length === 33) {
      if (slice[0] !== 0x00) return null;
      slice = slice.slice(1);
    }
    const out = new Uint8Array(32);
    out.set(slice, 32 - slice.length);
    return out;
  };

  const r = readDerInt32();
  const s = readDerInt32();
  if (!r || !s || pos !== sigBytes.length) return null;
  const combined = new Uint8Array(64);
  combined.set(r, 0);
  combined.set(s, 32);
  return combined;
}

async function importPasskeyCryptoKey(
  coseAlg: number,
  jwk: StoredPasskeyPublicJwk
): Promise<CryptoKey> {
  if (coseAlg === COSE_ALG_ES256 && jwk.kty === "EC" && jwk.crv === "P-256") {
    return crypto.subtle.importKey(
      "jwk",
      { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, ext: true },
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
  }
  if (coseAlg === COSE_ALG_RS256 && jwk.kty === "RSA") {
    return crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: jwk.n, e: jwk.e, alg: "RS256", ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );
  }
  throw new XenoError("unsupported_cose_alg", "Unsupported passkey COSE algorithm", 400);
}

export async function verifyPasskeyRegistrationResponse(input: {
  readonly expectedChallenge: string;
  readonly expectedOrigin: string;
  readonly expectedRpId: string;
  readonly clientDataJSONB64u: string;
  readonly authenticatorDataB64u?: string;
  readonly attestationObjectB64u?: string;
  readonly ownerSessionActive: boolean;
  readonly sameOriginAndCsrfOk: boolean;
  readonly challengeValid: boolean;
  readonly credentialIdUnique: boolean;
  readonly underPasskeyLimit: boolean;
  readonly recoveryPathPresent: boolean;
}): Promise<{
  readonly credentialId: string;
  readonly coseAlg: number;
  readonly publicKeyJwk: StoredPasskeyPublicJwk;
  readonly signCount: number;
}> {
  const clientDataBytes = base64UrlToBytes(input.clientDataJSONB64u);
  if (!clientDataBytes) {
    throw new XenoError("invalid_client_data", "Malformed base64url clientDataJSON", 400);
  }
  let clientData: Record<string, unknown>;
  try {
    clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as Record<string, unknown>;
  } catch {
    throw new XenoError("invalid_client_data", "clientDataJSON is not valid JSON", 400);
  }

  let authDataBytes: Uint8Array | null = null;
  if (input.attestationObjectB64u) {
    const attBytes = base64UrlToBytes(input.attestationObjectB64u);
    if (!attBytes) throw new XenoError("invalid_attestation", "Malformed attestationObject", 400);
    authDataBytes = extractAuthDataFromAttestationObject(attBytes);
  } else if (input.authenticatorDataB64u) {
    authDataBytes = base64UrlToBytes(input.authenticatorDataB64u);
  }
  if (!authDataBytes) {
    throw new XenoError("invalid_auth_data", "Missing authenticatorData or attestationObject", 400);
  }

  const parsedAuth = parseAuthenticatorData(authDataBytes, true);
  const expectedRpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.expectedRpId))
  );

  // Confirm Web Crypto can actually import the parsed public key!
  const supportedCoseAlg =
    (parsedAuth.coseAlg === COSE_ALG_ES256 || parsedAuth.coseAlg === COSE_ALG_RS256) &&
    parsedAuth.publicKeyJwk !== undefined;
  if (supportedCoseAlg) {
    await importPasskeyCryptoKey(parsedAuth.coseAlg!, parsedAuth.publicKeyJwk!);
  }

  const challengeMatches =
    typeof clientData.challenge === "string" && clientData.challenge === input.expectedChallenge;

  const allowed = verifyPasskeyRegisterProved({
    ownerSessionActive: input.ownerSessionActive,
    sameOriginAndCsrfOk: input.sameOriginAndCsrfOk,
    challengeValid: input.challengeValid && challengeMatches,
    clientDataTypeIsCreate: clientData.type === "webauthn.create",
    originMatches: clientData.origin === input.expectedOrigin,
    crossOrigin: clientData.crossOrigin === true,
    rpIdHashMatches: bytesEqual(parsedAuth.rpIdHash, expectedRpIdHash),
    userPresent: parsedAuth.userPresent,
    userVerified: parsedAuth.userVerified,
    supportedCoseAlg,
    credentialIdUnique: input.credentialIdUnique,
    underPasskeyLimit: input.underPasskeyLimit,
    recoveryPathPresent: input.recoveryPathPresent
  });

  if (!allowed || !parsedAuth.credentialId || !parsedAuth.publicKeyJwk || parsedAuth.coseAlg === undefined) {
    throw new XenoError(
      "passkey_registration_rejected",
      "WebAuthn passkey registration failed proved security checks (origin, rpIdHash, UP+UV, challenge, or recovery path).",
      403
    );
  }

  return {
    credentialId: parsedAuth.credentialId,
    coseAlg: parsedAuth.coseAlg,
    publicKeyJwk: parsedAuth.publicKeyJwk,
    signCount: parsedAuth.signCount
  };
}

export async function verifyPasskeyAssertionResponse(input: {
  readonly expectedChallenge: string;
  readonly expectedOrigin: string;
  readonly expectedRpId: string;
  readonly clientDataJSONB64u: string;
  readonly authenticatorDataB64u: string;
  readonly signatureB64u: string;
  readonly storedCoseAlg: number;
  readonly storedPublicKeyJwk: StoredPasskeyPublicJwk;
  readonly storedSignCount: number;
  readonly ownerExists: boolean;
  readonly passkeyMatchesOwner: boolean;
  readonly sameOriginOk: boolean;
  readonly challengeValid: boolean;
}): Promise<{ readonly newSignCount: number }> {
  const clientDataBytes = base64UrlToBytes(input.clientDataJSONB64u);
  const authDataBytes = base64UrlToBytes(input.authenticatorDataB64u);
  const rawSigBytes = base64UrlToBytes(input.signatureB64u);
  if (!clientDataBytes || !authDataBytes || !rawSigBytes) {
    throw new XenoError("invalid_assertion", "Malformed WebAuthn assertion encoding", 400);
  }

  let clientData: Record<string, unknown>;
  try {
    clientData = JSON.parse(new TextDecoder().decode(clientDataBytes)) as Record<string, unknown>;
  } catch {
    throw new XenoError("invalid_client_data", "clientDataJSON is not valid JSON", 400);
  }

  const parsedAuth = parseAuthenticatorData(authDataBytes, false);
  const expectedRpIdHash = new Uint8Array(
    await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input.expectedRpId))
  );

  const clientDataCopy = new Uint8Array(clientDataBytes.byteLength);
  clientDataCopy.set(clientDataBytes);
  const clientDataHash = new Uint8Array(await crypto.subtle.digest("SHA-256", clientDataCopy));
  const signedData = new Uint8Array(authDataBytes.length + clientDataHash.length);
  signedData.set(authDataBytes, 0);
  signedData.set(clientDataHash, authDataBytes.length);

  let signatureValid = false;
  try {
    const pubKey = await importPasskeyCryptoKey(input.storedCoseAlg, input.storedPublicKeyJwk);
    if (input.storedCoseAlg === COSE_ALG_ES256) {
      const p1363Sig = normalizeEcdsaP256Signature(rawSigBytes);
      if (p1363Sig) {
        const sigCopy = new Uint8Array(p1363Sig.byteLength);
        sigCopy.set(p1363Sig);
        signatureValid = await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" },
          pubKey,
          sigCopy,
          signedData
        );
      }
    } else if (input.storedCoseAlg === COSE_ALG_RS256) {
      const sigCopy = new Uint8Array(rawSigBytes.byteLength);
      sigCopy.set(rawSigBytes);
      signatureValid = await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        pubKey,
        sigCopy,
        signedData
      );
    }
  } catch {
    signatureValid = false;
  }

  const signCountMonotonic = isWebAuthnSignCountMonotonicProved(
    input.storedSignCount,
    parsedAuth.signCount
  );
  const challengeMatches =
    typeof clientData.challenge === "string" && clientData.challenge === input.expectedChallenge;

  const allowed = verifyPasskeyAssertProved({
    ownerExists: input.ownerExists,
    passkeyMatchesOwner: input.passkeyMatchesOwner,
    sameOriginOk: input.sameOriginOk,
    challengeValid: input.challengeValid && challengeMatches,
    clientDataTypeIsGet: clientData.type === "webauthn.get",
    originMatches: clientData.origin === input.expectedOrigin,
    crossOrigin: clientData.crossOrigin === true,
    rpIdHashMatches: bytesEqual(parsedAuth.rpIdHash, expectedRpIdHash),
    userPresent: parsedAuth.userPresent,
    userVerified: parsedAuth.userVerified,
    signatureValid,
    signCountMonotonic
  });

  if (!allowed) {
    throw new XenoError(
      "passkey_authentication_failed",
      "WebAuthn passkey assertion failed cryptographic, origin, UV, challenge, or signCount verification.",
      403
    );
  }

  return { newSignCount: parsedAuth.signCount };
}
