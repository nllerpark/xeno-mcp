/**
 * XENO — Portable Clock, SecretStore, Logger, and Egress-Pinned HTTP Transport.
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { XenoError } from "./types.js";
import { isPrivateOrLinkLocalIpProved } from "../verified/proved-phase10-runtime.js";

export interface Clock {
  nowMs(): number;
}

export class SystemClock implements Clock {
  nowMs(): number {
    return Date.now();
  }
}

export type XenoSecretName =
  | "ZOTERO_CONSUMER_KEY"
  | "ZOTERO_CONSUMER_SECRET"
  | "XENO_STORAGE_KEY"
  | "XENO_BOOTSTRAP_TOKEN_HASH"
  | "XENO_INSTALL_HANDOFF_HASH"
  | "XENO_ADMIN_RESET_TOKEN_HASH";

const SECRET_REF_NAME_RE = /^[A-Z][A-Z0-9_]{1,63}$/;

export function assertValidSecretRefName(name: string): string {
  if (typeof name !== "string" || !SECRET_REF_NAME_RE.test(name)) {
    throw new XenoError(
      "invalid_secret_ref",
      "Secret reference name must match ^[A-Z][A-Z0-9_]{1,63}$",
      500
    );
  }
  return name;
}

export interface SecretStore {
  /** Raw reads preserve the exact stored string for credentials with strict wire validation. */
  get(name: XenoSecretName | (string & {}), options?: { raw?: boolean }): Promise<string | undefined>;
}

export class RecordSecretStore implements SecretStore {
  private readonly values: Record<string, string | undefined>;

  constructor(values: Record<string, string | undefined>) {
    this.values = { ...values };
  }

  async get(name: XenoSecretName | (string & {}), options?: { raw?: boolean }): Promise<string | undefined> {
    assertValidSecretRefName(name);
    const val = this.values[name];
    if (options?.raw) return val;
    return val && val.trim().length > 0 ? val.trim() : undefined;
  }
}

export interface Logger {
  info(event: string, fields?: Record<string, unknown>): void;
  warn(event: string, fields?: Record<string, unknown>): void;
  error(event: string, fields?: Record<string, unknown>): void;
}

const SENSITIVE_KEY_RE =
  /(secret|token|key|password|authorization|cookie|signature|verifier|credential|bearer|session|csrf)/i;
const SENSITIVE_VALUE_RE =
  /(Bearer\s+[A-Za-z0-9\-._~+/]+=*|"Authorization"\s*:\s*"(?:\\.|[^"\\])*"|Authorization\s*[:=]\s*[^\r\n]+|(?:Zotero-API-Key|Cookie|Set-Cookie|X-Xeno-Bootstrap-Token|X-Xeno-Admin-Token|X-Xeno-Install-Handoff|X-API-Key)\s*[:=]\s*[^\r\n;]+|(?:oauth_signature|oauth_token_secret|oauth_token|access_token|refresh_token|client_secret|code_verifier)=[^&\s"]+|xeno_(?:at|rt|ac|boot|reset|rec|cs|ih)_[A-Za-z0-9\-_]+|\b(?:os|ob|fb|cs|ust|ucb|upv)_[A-Za-z0-9\-_]{12,})/gi;

function redactString(input: string, secretValues: readonly string[]): string {
  let out = input;
  const knownValues = secretValues
    .filter((value) => value.length > 0)
    .flatMap((value) => [value, JSON.stringify(value).slice(1, -1)])
    .sort((a, b) => b.length - a.length);
  for (const value of knownValues) {
    out = out.split(value).join("[REDACTED]");
  }
  return out.replace(SENSITIVE_VALUE_RE, "[REDACTED]");
}

export function redactValue(
  value: unknown,
  secretValues: readonly string[] = [],
  depth = 0,
  seen: WeakSet<object> = new WeakSet()
): unknown {
  if (typeof value === "string") {
    return redactString(value, secretValues);
  }
  if (depth >= 12) {
    return "[TRUNCATED]";
  }
  if (value instanceof Error) {
    return {
      name: redactString(value.name, secretValues),
      message: redactString(value.message, secretValues)
    };
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) return "[CIRCULAR]";
    seen.add(value);
    return value.map((item) => redactValue(item, secretValues, depth + 1, seen));
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) return "[CIRCULAR]";
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const safeKey = redactString(k, secretValues);
      if (SENSITIVE_KEY_RE.test(k)) {
        out[safeKey] = "[REDACTED]";
      } else {
        out[safeKey] = redactValue(v, secretValues, depth + 1, seen);
      }
    }
    return out;
  }
  return value;
}

export class RedactingLogger implements Logger {
  private readonly sink: (level: "info" | "warn" | "error", line: string) => void;
  private readonly secretProvider?: () => readonly string[];

  constructor(
    sink: (level: "info" | "warn" | "error", line: string) => void = (level, line) => {
      if (level === "error") console.error(line);
      else if (level === "warn") console.warn(line);
      else console.info(line);
    },
    secretProvider?: () => readonly string[]
  ) {
    this.sink = sink;
    this.secretProvider = secretProvider;
  }

  private emit(level: "info" | "warn" | "error", event: string, fields?: Record<string, unknown>): void {
    const secrets = this.secretProvider ? this.secretProvider() : [];
    const safeFields = fields ? (redactValue(fields, secrets) as Record<string, unknown>) : undefined;
    const payload = JSON.stringify({
      level,
      event: redactValue(event, secrets),
      ...(safeFields ? { fields: safeFields } : {})
    });
    this.sink(level, payload);
  }

  info(event: string, fields?: Record<string, unknown>): void {
    this.emit("info", event, fields);
  }

  warn(event: string, fields?: Record<string, unknown>): void {
    this.emit("warn", event, fields);
  }

  error(event: string, fields?: Record<string, unknown>): void {
    this.emit("error", event, fields);
  }
}

export interface HttpFetchRequest {
  url: string;
  method: "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE";
  headers?: Record<string, string>;
  body?: string | Uint8Array | ReadableStream<Uint8Array>;
  timeoutMs?: number;
  signal?: AbortSignal;
  maxResponseBytes?: number;
  /** Synchronous authorization/claim after egress checks and before outbound I/O. */
  beforeDispatch?: () => void;
}

/** Bound the wait for host DNS. Late resolutions never authorize a provider request. */
export async function resolveOutboundAddresses(
  lookup: (hostname: string) => Promise<readonly string[]>, hostname: string, request: HttpFetchRequest,
  defaultTimeoutMs: number
): Promise<readonly string[]> {
  const timeout = AbortSignal.timeout(request.timeoutMs ?? defaultTimeoutMs);
  const signal = request.signal ? AbortSignal.any([request.signal, timeout]) : timeout;
  signal.throwIfAborted();
  return new Promise((resolve, reject) => {
    const abort = () => reject(new XenoError(
      timeout.aborted ? "upstream_timeout" : "upstream_cancelled", "Outbound DNS lookup stopped", 504));
    signal.addEventListener("abort", abort, { once: true });
    lookup(hostname).then(resolve, reject).finally(() => signal.removeEventListener("abort", abort));
  });
}

export interface HttpFetchResponse {
  status: number;
  headers: Headers;
  bodyText: string;
}

export interface HttpTransport {
  send(request: HttpFetchRequest): Promise<HttpFetchResponse>;
}

export interface EgressRule {
  origin: string;
  /** Exact normalized URL paths allowed (e.g. "/oauth/request", "/oauth/access"). */
  exactPaths?: readonly string[];
  /**
   * Slash-delimited path prefixes allowed (e.g. "/users/").
   * A prefix without trailing slash (e.g. "/users") matches only "/users" or "/users/...".
   */
  pathPrefixes?: readonly string[];
}

export interface PinnedEgressOptions {
  rules: readonly EgressRule[];
  fetchImpl?: typeof fetch;
  maxResponseBytes?: number;
  defaultTimeoutMs?: number;
  /**
   * Optional host-supplied DNS resolution hook (e.g. Node `dns.promises.lookup(..., { all: true })`).
   * When provided, every resolved IP address is screened by Lean-proved `isPrivateOrLinkLocalIpProved`
   * before opening an outbound connection to mitigate DNS-rebinding SSRF where the host contract permits.
   */
  dnsLookup?: (hostname: string) => Promise<readonly string[]>;
}

export function matchesEgressPath(pathname: string, rule: EgressRule): boolean {
  if (rule.exactPaths && rule.exactPaths.some((exact) => pathname === exact)) {
    return true;
  }
  if (rule.pathPrefixes) {
    for (const rawPrefix of rule.pathPrefixes) {
      if (rawPrefix.endsWith("/")) {
        if (pathname.startsWith(rawPrefix)) {
          return true;
        }
      } else if (pathname === rawPrefix || pathname.startsWith(`${rawPrefix}/`)) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Enforces strict origin + exact/slash-delimited path allowlisting, disables
 * automatic redirect following so credentials are never forwarded across redirects,
 * bounds response body memory incrementally, and keeps the timeout active across
 * both header fetch and full body consumption.
 */
export class PinnedEgressTransport implements HttpTransport {
  private readonly rules: readonly EgressRule[];
  private readonly fetchImpl: typeof fetch;
  private readonly maxResponseBytes: number;
  private readonly defaultTimeoutMs: number;
  private readonly dnsLookup?: (hostname: string) => Promise<readonly string[]>;

  constructor(options: PinnedEgressOptions) {
    this.rules = options.rules;
    this.fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
    this.maxResponseBytes = options.maxResponseBytes ?? 2 * 1024 * 1024;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.dnsLookup = options.dnsLookup;
  }

  private assertAllowed(rawUrl: string): URL {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new XenoError("egress_invalid_url", "Blocked malformed outbound URL", 500);
    }
    if (parsed.protocol !== "https:") {
      throw new XenoError("egress_insecure_scheme", "Outbound credentials require HTTPS", 500);
    }
    if (parsed.username || parsed.password) {
      throw new XenoError("egress_url_userinfo", "Userinfo in outbound URL is forbidden", 500);
    }
    if (isPrivateOrLinkLocalIpProved(parsed.hostname)) {
      throw new XenoError(
        "egress_private_ip_blocked",
        "Outbound egress to private, loopback, or link-local IP addresses is forbidden",
        500
      );
    }
    // Reject encoded path-traversal or encoded slash smuggling in raw pathname
    if (/%2f|%5c|%2e%2e/i.test(parsed.pathname)) {
      throw new XenoError("egress_blocked", "Encoded traversal characters in outbound URL are forbidden", 500);
    }
    const matched = this.rules.some(
      (rule) => parsed.origin === rule.origin && matchesEgressPath(parsed.pathname, rule)
    );
    if (!matched) {
      throw new XenoError("egress_blocked", "Outbound request target is not allowlisted", 500);
    }
    return parsed;
  }

  async send(request: HttpFetchRequest): Promise<HttpFetchResponse> {
    const parsed = this.assertAllowed(request.url);
    request.signal?.throwIfAborted();
    if (this.dnsLookup) {
      const resolvedIps = await resolveOutboundAddresses(this.dnsLookup, parsed.hostname, request, this.defaultTimeoutMs);
      if (resolvedIps.length === 0 || resolvedIps.some((ip) => isPrivateOrLinkLocalIpProved(ip))) {
        throw new XenoError(
          "egress_dns_private_ip",
          "Outbound DNS resolution returned an empty or private/link-local IP address",
          500
        );
      }
    }
    const controller = new AbortController();
    const timeoutMs = request.timeoutMs ?? this.defaultTimeoutMs;
    const maxBytes = Math.min(this.maxResponseBytes, request.maxResponseBytes ?? this.maxResponseBytes);
    const abort = () => controller.abort();
    request.signal?.addEventListener("abort", abort, { once: true });
    if (request.signal?.aborted) abort();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);

    try {
      let res: Response;
      try {
        const fetchInit: RequestInit & { duplex?: "half" } = {
          method: request.method,
          headers: request.headers,
          body: request.body as BodyInit | undefined,
          redirect: "manual",
          signal: controller.signal
        };
        if (request.body && typeof ReadableStream !== "undefined" && request.body instanceof ReadableStream) {
          fetchInit.duplex = "half";
        }
        request.signal?.throwIfAborted();
        request.beforeDispatch?.();
        res = await this.fetchImpl(parsed.toString(), fetchInit);
      } catch (err) {
        if (err instanceof XenoError) throw err;
        if (timedOut) {
          throw new XenoError("upstream_timeout", "Upstream service request timed out", 504);
        }
        throw new XenoError("upstream_network_error", "Upstream service request failed", 502);
      }

      if (res.status >= 300 && res.status < 400) {
        void res.body?.cancel().catch(() => {});
        throw new XenoError(
          "upstream_redirect_blocked",
          "Upstream redirect was refused to prevent credential forwarding",
          502
        );
      }

      const declaredLen = res.headers.get("content-length");
      if (declaredLen !== null) {
        const numericLen = Number(declaredLen);
        if (Number.isFinite(numericLen) && numericLen > maxBytes) {
          void res.body?.cancel().catch(() => {});
          throw new XenoError("upstream_response_too_large", "Upstream response exceeded size limit", 502);
        }
      }

      const bodyText = await this.readBoundedResponseBody(res, controller, () => timedOut, maxBytes);
      return {
        status: res.status,
        headers: res.headers,
        bodyText
      };
    } finally {
      clearTimeout(timer);
      request.signal?.removeEventListener("abort", abort);
    }
  }

  private async readBoundedResponseBody(
    res: Response,
    controller: AbortController,
    isTimedOut: () => boolean,
    maxBytes: number
  ): Promise<string> {
    if (!res.body) {
      return "";
    }
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;

    let onAbort: (() => void) | null = null;
    const abortPromise = new Promise<never>((_, reject) => {
      if (controller.signal.aborted) {
        reject(new Error("aborted"));
        return;
      }
      onAbort = () => reject(new Error("aborted"));
      controller.signal.addEventListener("abort", onAbort, { once: true });
    });

    try {
      while (true) {
        const result = await Promise.race([reader.read(), abortPromise]);
        if (result.done) break;
        const value = result.value;
        total += value.byteLength;
        if (total > maxBytes) {
          controller.abort();
          // Do not await an untrusted cancel() callback indefinitely
          void reader.cancel().catch(() => {});
          throw new XenoError("upstream_response_too_large", "Upstream response exceeded size limit", 502);
        }
        chunks.push(value);
      }
    } catch (err) {
      controller.abort();
      void reader.cancel().catch(() => {});
      if (err instanceof XenoError) throw err;
      if (isTimedOut()) {
        throw new XenoError("upstream_timeout", "Upstream response body timed out", 504);
      }
      throw new XenoError("upstream_network_error", "Upstream response stream failed", 502);
    } finally {
      if (onAbort) {
        controller.signal.removeEventListener("abort", onAbort);
      }
      try {
        reader.releaseLock();
      } catch {
        // Ignore if stream was already released or errored
      }
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return new TextDecoder().decode(merged);
  }
}
