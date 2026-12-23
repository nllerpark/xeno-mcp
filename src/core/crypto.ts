/**
 * XENO — Web Crypto primitives (PKCE S256, OAuth 1.0a HMAC-SHA1, AES-256-GCM secret envelope).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

export interface CryptoProvider {
  randomBytes(length: number): Uint8Array;
  randomToken(prefix: string, byteLength?: number): string;
  sha256Hex(input: string): Promise<string>;
  sha256Base64Url(input: string): Promise<string>;
  verifyPkceS256(verifier: string, expectedChallenge: string): Promise<boolean>;
  hmacSha1Base64(key: string, message: string): Promise<string>;
  timingSafeEqual(a: string, b: string): boolean;
  encryptSecret(plaintext: string, keyMaterial: string): Promise<string>;
  decryptSecret(envelope: string, keyMaterial: string): Promise<string>;
  encryptSecretWithAad?(plaintext: string, keyMaterial: string, aad: string): Promise<string>;
  decryptSecretWithAad?(envelope: string, keyMaterial: string, aad: string): Promise<string>;
}

/**
 * Canonical AES-256-GCM Additional Authenticated Data (AAD) binding a stored credential
 * strictly to (ownerPrincipal, connectionId, providerId, providerSubject) so ciphertext
 * cannot be transplanted across accounts, connections, or providers.
 */
export function buildConnectionCredentialAad(params: {
  ownerPrincipal: string;
  connectionId: string;
  providerId: string;
  providerSubject: string;
}): string {
  return [
    "xeno-aad-v1",
    encodeURIComponent(params.ownerPrincipal),
    encodeURIComponent(params.connectionId),
    encodeURIComponent(params.providerId),
    encodeURIComponent(params.providerSubject)
  ].join("|");
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/** RFC 7636 section 4.1: 43 to 128 characters from ALPHA / DIGIT / "-" / "." / "_" / "~" */
export function isValidPkceVerifier(value: unknown): value is string {
  return typeof value === "string" && /^[A-Za-z0-9\-._~]{43,128}$/.test(value);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary);
}

export function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i]!.toString(16).padStart(2, "0");
  }
  return hex;
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2 !== 0) {
    throw new Error("Invalid hex key material");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function importAesKey(keyMaterial: string): Promise<CryptoKey> {
  let raw: Uint8Array;
  if (/^[0-9a-fA-F]{64}$/.test(keyMaterial)) {
    raw = hexToBytes(keyMaterial);
  } else {
    // Derive a deterministic 32-byte key only if caller passed base64url 32-byte key
    const decoded = base64UrlToBytes(keyMaterial);
    if (decoded.byteLength !== 32) {
      throw new Error("XENO_STORAGE_KEY must be 32 bytes (64 hex chars or 43-char base64url)");
    }
    raw = decoded;
  }
  return crypto.subtle.importKey(
    "raw",
    raw.buffer as ArrayBuffer,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export class WebCryptoProvider implements CryptoProvider {
  randomBytes(length: number): Uint8Array {
    const buf = new Uint8Array(length);
    crypto.getRandomValues(buf);
    return buf;
  }

  randomToken(prefix: string, byteLength = 32): string {
    return `${prefix}${bytesToBase64Url(this.randomBytes(byteLength))}`;
  }

  async sha256Hex(input: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
    return bytesToHex(new Uint8Array(digest));
  }

  async sha256Base64Url(input: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(input));
    return bytesToBase64Url(new Uint8Array(digest));
  }

  async verifyPkceS256(verifier: string, expectedChallenge: string): Promise<boolean> {
    if (!isValidPkceVerifier(verifier)) {
      return false;
    }
    if (!/^[A-Za-z0-9\-_]{43}$/.test(expectedChallenge)) {
      return false;
    }
    const computed = await this.sha256Base64Url(verifier);
    return this.timingSafeEqual(computed, expectedChallenge);
  }

  async hmacSha1Base64(key: string, message: string): Promise<string> {
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      encoder.encode(key),
      { name: "HMAC", hash: "SHA-1" },
      false,
      ["sign"]
    );
    const sig = await crypto.subtle.sign("HMAC", cryptoKey, encoder.encode(message));
    return bytesToBase64(new Uint8Array(sig));
  }

  /**
   * Compare two fixed-length digest/secret strings using runtime-provided
   * `crypto.subtle.timingSafeEqual` (Cloudflare Workers) when available,
   * otherwise a non-short-circuiting byte XOR comparison.
   *
   * NOTE: A JavaScript XOR loop is NOT a proof of constant-time execution
   * (JIT/runtime optimizations can affect timing). Callers compare fixed-length
   * SHA-256 digests where practical, and timing side-channel resistance remains
   * an explicit runtime assumption rather than a verified property.
   */
  timingSafeEqual(a: string, b: string): boolean {
    const aBytes = encoder.encode(a);
    const bBytes = encoder.encode(b);
    const subtleAny = crypto?.subtle as
      | (SubtleCrypto & { timingSafeEqual?: (x: ArrayBufferView, y: ArrayBufferView) => boolean })
      | undefined;
    if (
      subtleAny &&
      typeof subtleAny.timingSafeEqual === "function" &&
      aBytes.byteLength === bBytes.byteLength
    ) {
      return subtleAny.timingSafeEqual(aBytes, bBytes);
    }
    const maxLen = Math.max(aBytes.length, bBytes.length);
    let diff = aBytes.length ^ bBytes.length;
    for (let i = 0; i < maxLen; i++) {
      diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
    }
    return diff === 0;
  }

  async encryptSecret(plaintext: string, keyMaterial: string): Promise<string> {
    const key = await importAesKey(keyMaterial);
    const iv = this.randomBytes(12);
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer> },
      key,
      encoder.encode(plaintext)
    );
    return `v1:${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(encrypted))}`;
  }

  async decryptSecret(envelope: string, keyMaterial: string): Promise<string> {
    const parts = envelope.split(":");
    if (parts.length !== 3 || parts[0] !== "v1") {
      throw new Error("Unsupported secret envelope format");
    }
    const iv = base64UrlToBytes(parts[1]!);
    const ciphertext = base64UrlToBytes(parts[2]!);
    if (iv.byteLength !== 12) {
      throw new Error("Invalid secret envelope IV");
    }
    const key = await importAesKey(keyMaterial);
    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: iv as Uint8Array<ArrayBuffer> },
      key,
      ciphertext as Uint8Array<ArrayBuffer>
    );
    return decoder.decode(decrypted);
  }

  async encryptSecretWithAad(plaintext: string, keyMaterial: string, aad: string): Promise<string> {
    if (!aad || aad.length === 0) {
      throw new Error("Connection-bound AAD must be non-empty");
    }
    const key = await importAesKey(keyMaterial);
    const iv = this.randomBytes(12);
    const additionalData = encoder.encode(aad);
    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: additionalData as Uint8Array<ArrayBuffer>
      },
      key,
      encoder.encode(plaintext)
    );
    return `v2:${bytesToBase64Url(iv)}:${bytesToBase64Url(new Uint8Array(encrypted))}`;
  }

  async decryptSecretWithAad(envelope: string, keyMaterial: string, aad: string): Promise<string> {
    if (!aad || aad.length === 0) {
      throw new Error("Connection-bound AAD must be non-empty");
    }
    const parts = envelope.split(":");
    if (parts.length !== 3 || parts[0] !== "v2") {
      throw new Error("Unsupported AAD secret envelope format (expected v2)");
    }
    const iv = base64UrlToBytes(parts[1]!);
    const ciphertext = base64UrlToBytes(parts[2]!);
    if (iv.byteLength !== 12) {
      throw new Error("Invalid secret envelope IV");
    }
    const key = await importAesKey(keyMaterial);
    const additionalData = encoder.encode(aad);
    const decrypted = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv as Uint8Array<ArrayBuffer>,
        additionalData: additionalData as Uint8Array<ArrayBuffer>
      },
      key,
      ciphertext as Uint8Array<ArrayBuffer>
    );
    return decoder.decode(decrypted);
  }
}
