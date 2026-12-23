/**
 * Independent regressions from the XENO implementation review.
 * Copyright (c) 2026 Park Junhu. BSD-3-Clause.
 */
import { describe, expect, it, vi } from "vitest";
import { PinnedEgressTransport } from "../src/core/runtime.js";

const endpoint = "https://www.zotero.org/oauth/request";
function makeTransport(fetchImpl: typeof fetch, options = {}) {
  return new PinnedEgressTransport({
    rules: [{ origin: "https://www.zotero.org", exactPaths: ["/oauth/request"] }],
    maxResponseBytes: 8,
    defaultTimeoutMs: 25,
    fetchImpl,
    ...options,
  });
}
const request = { url: endpoint, method: "POST" as const, headers: {} };

describe("review: bounded credential-bearing egress", () => {
  it("rejects an endpoint-prefix collision before sending credentials", async () => {
    const upstream = vi.fn(async () => new Response("ok"));
    const transport = makeTransport(upstream as typeof fetch);
    await expect(transport.send({ ...request, url: endpoint + "-attacker" }))
      .rejects.toMatchObject({ code: "egress_blocked" });
    expect(upstream).not.toHaveBeenCalled();
  });

  it("refuses redirects without requesting the redirect target", async () => {
    const upstream = vi.fn(async (_url: unknown, init?: RequestInit) => {
      expect(init?.redirect).toBe("manual");
      return new Response(null, { status: 302, headers: { location: "https://evil.invalid/key" } });
    });
    await expect(makeTransport(upstream as typeof fetch).send(request))
      .rejects.toMatchObject({ code: "upstream_redirect_blocked" });
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it.each([undefined, "1"])("bounds streamed bytes with declared length %s", async (declared) => {
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode("12345"));
        controller.enqueue(new TextEncoder().encode("67890"));
      },
      cancel() { cancelled = true; },
    });
    const headers: Record<string, string> = declared ? { "content-length": declared } : {};
    const upstream = (async () => new Response(body, { headers })) as typeof fetch;
    await expect(makeTransport(upstream).send(request))
      .rejects.toMatchObject({ code: "upstream_response_too_large" });
    expect(cancelled).toBe(true);
  });

  it("retains its deadline after response headers have arrived", async () => {
    let cancelled = false;
    const body = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array([1])); },
      cancel() { cancelled = true; },
    });
    const upstream = (async () => new Response(body)) as typeof fetch;
    await expect(makeTransport(upstream).send(request))
      .rejects.toMatchObject({ code: "upstream_timeout" });
    expect(cancelled).toBe(true);
  }, 1_000);

  it("does not await a never-finishing cancellation callback on timeout", async () => {
    const body = new ReadableStream<Uint8Array>({
      cancel() { return new Promise<void>(() => {}); },
    });
    const upstream = (async () => new Response(body)) as typeof fetch;
    await expect(makeTransport(upstream).send(request))
      .rejects.toMatchObject({ code: "upstream_timeout" });
  }, 1_000);

  it("does not await a never-finishing cancellation callback on overflow", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new Uint8Array(9)); },
      cancel() { return new Promise<void>(() => {}); },
    });
    const upstream = (async () => new Response(body)) as typeof fetch;
    await expect(makeTransport(upstream).send(request))
      .rejects.toMatchObject({ code: "upstream_response_too_large" });
  }, 1_000);

  it("accepts a response at the byte limit and preserves the exact body", async () => {
    const upstream = (async () => new Response("12345678")) as typeof fetch;
    const response = await makeTransport(upstream).send(request);
    expect(response.bodyText).toBe("12345678");
    expect(response.status).toBe(200);
  });
});
