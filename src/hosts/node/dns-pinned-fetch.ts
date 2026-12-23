/**
 * XENO — Node.js DNS-to-Connect Pinned HTTPS Transport.
 * Resolves the allowlisted HTTPS hostname,
 * verifying ALL resolved IPs via Lean-proved `selectPinnedPublicIpProved` (blocking RFC 1918,
 * loopback, link-local, cloud metadata 169.254.169.254, and IPv4-mapped IPv6), and pinning
 * the exact validated IP directly into `node:https` socket connect with TLS SNI = hostname.
 *
 * Supports string, Uint8Array, and genuine `ReadableStream<Uint8Array>` streaming bodies
 * without automatic redirect following or automatic retries.
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { lookup as nodeDnsLookup } from "node:dns/promises";
import https from "node:https";
import { isIP } from "node:net";
import {
  matchesEgressPath, resolveOutboundAddresses,
  type EgressRule, type HttpFetchRequest, type HttpFetchResponse, type HttpTransport
} from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import { selectPinnedPublicIpProved } from "../../verified/proved-phase11-host.js";

export interface NodeDnsPinnedTransportOptions {
  rules: readonly EgressRule[];
  maxResponseBytes?: number;
  defaultTimeoutMs?: number;
  /** Optional resolver override (defaults to `node:dns/promises` `lookup(..., { all: true })`) */
  resolveIps?: (hostname: string) => Promise<readonly string[]>;
  /**
   * Optional custom pinned-socket requester (for deterministic unit/mock tests without real sockets).
   * Receives the EXACT pre-validated `pinnedIp` alongside `hostname` (TLS SNI) and `request`.
   */
  pinnedRequester?: (params: {
    url: URL;
    pinnedIp: string;
    ipFamily: 4 | 6;
    request: HttpFetchRequest;
    timeoutMs: number;
    maxResponseBytes: number;
  }) => Promise<HttpFetchResponse>;
}

async function defaultNodePinnedHttpsRequest(params: {
  url: URL;
  pinnedIp: string;
  ipFamily: 4 | 6;
  request: HttpFetchRequest;
  timeoutMs: number;
  maxResponseBytes: number;
}): Promise<HttpFetchResponse> {
  // Node skips custom lookup for IP-literal hostnames. Refuse a mismatched pin.
  const literal = params.url.hostname.replace(/^\[|\]$/g, "");
  if (isIP(literal) && literal !== params.pinnedIp) {
    throw new XenoError("egress_dns_private_ip", "DNS-to-connect pin does not match literal hostname", 500);
  }
  return new Promise<HttpFetchResponse>((resolve, reject) => {
    let settled = false;
    const finishErr = (err: Error) => {
      if (settled) return;
      settled = true;
      reject(err);
    };
    const finishOk = (res: HttpFetchResponse) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };

    const req = https.request(
      {
        protocol: "https:",
        hostname: params.url.hostname,
        port: params.url.port ? Number(params.url.port) : 443,
        path: `${params.url.pathname}${params.url.search}`,
        method: params.request.method,
        signal: params.request.signal,
        headers: params.request.headers,
        servername: params.url.hostname,
        rejectUnauthorized: true,
        // Each dispatch must connect to its own screened IP, even for the same origin.
        agent: false,
        // Node's automatic family selection requests an array. Supply only the pin
        // in either callback shape, so there is no second DNS lookup or fallback IP.
        lookup: (_hostname, opts, cb) => {
          if (opts.all === true) {
            cb(null, [{ address: params.pinnedIp, family: params.ipFamily }]);
          } else {
            cb(null, params.pinnedIp, params.ipFamily);
          }
        }
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          finishErr(
            new XenoError(
              "upstream_redirect_blocked",
              "Upstream redirect was refused to prevent credential forwarding",
              502
            )
          );
          return;
        }
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (typeof v === "string") headers.set(k, v);
          else if (Array.isArray(v)) headers.set(k, v.join(", "));
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > params.maxResponseBytes) {
            res.destroy();
            finishErr(
              new XenoError("upstream_response_too_large", "Upstream response exceeded size budget", 502)
            );
            return;
          }
          chunks.push(chunk);
        });
        res.on("end", () => {
          finishOk({
            status,
            headers,
            bodyText: Buffer.concat(chunks, total).toString("utf8")
          });
        });
        res.on("error", () => {
          finishErr(new XenoError("upstream_network_error", "Upstream response stream failed", 502));
        });
      }
    );

    const timer = setTimeout(() => {
      req.destroy(new Error("timeout"));
      finishErr(new XenoError("upstream_timeout", "Upstream service request timed out", 504));
    }, params.timeoutMs);

    req.on("close", () => clearTimeout(timer));
    req.on("error", () => {
      clearTimeout(timer);
      finishErr(new XenoError("upstream_network_error", "Upstream pinned TLS connect failed", 502));
    });

    const body = params.request.body;
    if (body === undefined) {
      req.end();
    } else if (typeof body === "string" || body instanceof Uint8Array) {
      req.end(body);
    } else {
      // Genuine streaming pump from Web ReadableStream<Uint8Array> into Node HTTPS ClientRequest
      const reader = body.getReader();
      (async () => {
        try {
          while (true) {
            const next = await reader.read();
            if (next.done) break;
            if (!req.write(next.value)) {
              await new Promise<void>((r) => req.once("drain", r));
            }
          }
          req.end();
        } catch {
          req.destroy();
          finishErr(new XenoError("upstream_stream_error", "Failed while streaming staged upload body", 502));
        } finally {
          try {
            reader.releaseLock();
          } catch {
            // ignore
          }
        }
      })();
    }
  });
}

export class NodeDnsPinnedHttpTransport implements HttpTransport {
  private readonly rules: readonly EgressRule[];
  private readonly maxResponseBytes: number;
  private readonly defaultTimeoutMs: number;
  private readonly resolveIps: (hostname: string) => Promise<readonly string[]>;
  private readonly pinnedRequester: NonNullable<NodeDnsPinnedTransportOptions["pinnedRequester"]>;

  constructor(options: NodeDnsPinnedTransportOptions) {
    this.rules = options.rules;
    this.maxResponseBytes = options.maxResponseBytes ?? 2 * 1024 * 1024;
    this.defaultTimeoutMs = options.defaultTimeoutMs ?? 15_000;
    this.resolveIps =
      options.resolveIps ??
      (async (hostname) => {
        const records = await nodeDnsLookup(hostname, { all: true });
        return records.map((r) => r.address);
      });
    this.pinnedRequester = options.pinnedRequester ?? defaultNodePinnedHttpsRequest;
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
    const resolvedIps = await resolveOutboundAddresses(this.resolveIps, parsed.hostname, request, this.defaultTimeoutMs);
    request.signal?.throwIfAborted();
    // Validate address syntax in addition to the emitted Phase 11 selection predicate.
    const pinnedIp = selectPinnedPublicIpProved(resolvedIps);
    if (pinnedIp === null || resolvedIps.some((ip) => isIP(ip) === 0)) {
      throw new XenoError(
        "egress_dns_private_ip",
        "DNS-to-connect pinning refused empty, invalid or private/link-local resolved IP",
        500
      );
    }
    const ipFamily: 4 | 6 = pinnedIp.includes(":") ? 6 : 4;
    request.beforeDispatch?.();
    const res = await this.pinnedRequester({
      url: parsed,
      pinnedIp,
      ipFamily,
      request,
      timeoutMs: request.timeoutMs ?? this.defaultTimeoutMs,
      maxResponseBytes: Math.min(this.maxResponseBytes, request.maxResponseBytes ?? this.maxResponseBytes)
    });
    if (res.status >= 300 && res.status < 400) {
      throw new XenoError(
        "upstream_redirect_blocked",
        "Upstream redirect was refused to prevent credential forwarding",
        502
      );
    }
    return res;
  }
}
