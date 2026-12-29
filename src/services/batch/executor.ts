import type { BatchEffect } from "../../compiler/batch-effect.js";
import { assertNoRawAuthorizationEcho } from "../../core/outbound-credentials.js";
import type { Clock, HttpFetchRequest, HttpFetchResponse, HttpTransport } from "../../core/runtime.js";
import type { BatchAccess, BatchGrant } from "../../core/batch-store.js";
import { XenoError } from "../../core/types.js";
import { isRecord, parseSpecDocument } from "../../compiler/spec.js";
import { batchProjectProved, batchRequestBoundProved, MAX_GRAPH_BATCH_ENVELOPE } from "../../verified/proved-batch.js";
import { parseRetrySeconds } from "../zotero/client.js";
import {
  jsonBytes, MAX_NODE_BYTES, MAX_PROVIDER_BYTES, MAX_RESULT_BYTES, operationFor, resultId
} from "./plan.js";
import type { BatchPlan, Node, Provider } from "./plan.js";
import { invalidReference, referenceDispatchGuard } from "./reference.js";

const GRAPH = "https://graph.microsoft.com";
const GRAPH_BATCH = GRAPH + "/v1.0/$batch";
const MAX_DURATION_MS = 20_000;
const RESULT_METADATA_BYTES = 8192;

export type BatchItem = {
  id: string;
  state: "ok" | "partial" | "blocked" | "failed" | "uncertain";
  status?: number;
  pageStatuses?: number[];
  reason?: string;
  data?: unknown;
  continuation?: string;
  resourceId?: string;
};
type WireItem = { status: number; body: unknown };
export type Prepared = {
  method: HttpFetchRequest["method"];
  effect?: BatchEffect;
  url: string;
  headers: Record<string, string>;
  secret: string;
  grant: BatchGrant;
  dependencies: BatchAccess[];
  nextLink: (raw: unknown) => string;
  validateResponse: (body: unknown) => unknown;
};
export interface Execution {
  provider: Provider;
  clock: Clock;
  bucket: string;
  transport: (url: string) => HttpTransport;
  prepare(node: Node, target?: string): Promise<Prepared>;
  preflight(requests: readonly Prepared[], bucket: string): void;
  admit(requests: readonly Prepared[], bucket: string, write: { node: string; intent: string } | undefined, clock: () => number): void;
  setCooldown(bucket: string, until: number): void;
  settle?(node: Node, status?: number, id?: string): void;
}

function batchError(code: string): never {
  throw new XenoError(code, "Batch operation failed", 502);
}

function reason(error: unknown): string {
  const code = error instanceof XenoError ? error.code : "";
  return /^[a-z0-9_]{1,65}$/.test(code) ? code : "batch_operation_failed";
}

function pagePath(path: string): string {
  if (/%2f|%5c|%25/i.test(path)) return batchError("batch_invalid_next_link");
  try {
    return path.split("/").map(decodeURIComponent).join("/");
  } catch {
    return batchError("batch_invalid_next_link");
  }
}

export function graphNextLink(raw: unknown, original: string): string {
  if (typeof raw !== "string" || raw.length > 4096 ||
      !raw.startsWith(GRAPH + "/v1.0/") || /[\u0000-\u0020\u007f\\#]/.test(raw)) {
    return batchError("batch_invalid_next_link");
  }
  const url = new URL(raw);
  const rawPath = raw.slice(GRAPH.length).split("?")[0]!;
  if (url.origin !== GRAPH || url.username || url.password || url.hash ||
      url.href !== raw || url.pathname !== rawPath || pagePath(url.pathname) !== pagePath(new URL(original).pathname)) {
    return batchError("batch_invalid_next_link");
  }
  const keys = new Set<string>();
  for (const [rawKey, value] of url.searchParams) {
    const key = rawKey.toLowerCase();
    if (!["$skiptoken", "$skip", "$top"].includes(key) || keys.has(key) || !value ||
        (key !== "$skiptoken" && !/^\d{1,10}$/.test(value))) return batchError("batch_invalid_next_link");
    keys.add(key);
    if (key === "$top" && (Number(value) < 1 || Number(value) > 100)) return batchError("batch_invalid_next_link");
  }
  if (!keys.has("$skiptoken") && !keys.has("$skip")) return batchError("batch_invalid_next_link");
  return raw;
}

function pageKey(raw: string) {
  const url = new URL(raw);
  const query = [...url.searchParams].map(([key, value]) => [key.toLowerCase(), value] as const)
    .sort(([a], [b]) => a.localeCompare(b));
  return JSON.stringify([pagePath(url.pathname), query]);
}

function parseJson(response: HttpFetchResponse): unknown {
  if (new TextEncoder().encode(response.bodyText).length > MAX_PROVIDER_BYTES) {
    return batchError("batch_provider_output_limit");
  }
  try {
    return JSON.parse(response.bodyText);
  } catch {
    return batchError("batch_invalid_response");
  }
}

export function providerCooldownUntil(provider: Provider, status: number, headers: Headers, now: number): number | null {
  const retry = parseRetrySeconds(headers.get("retry-after"), now);
  const backoff = provider === "zotero" || provider === "compiled" ? parseRetrySeconds(headers.get("backoff"), now) : null;
  const resetHeader = headers.get("x-ratelimit-reset");
  const reset = provider === "clickup" && /^\d{1,12}$/.test(resetHeader ?? "")
    ? Math.ceil((Number(resetHeader) * 1000 - now) / 1000) : 0;
  const delay = Math.max(backoff ?? 0, status === 429 || status === 503 ? Math.max(retry ?? 60, reset) : 0);
  return delay > 0 ? Math.min(Number.MAX_SAFE_INTEGER, now + delay * 1000) : null;
}

// Keep a single global deadline, result map and request budget across all connections.
export async function executePlan(plan: BatchPlan, caller: AbortSignal, executionFor: (node: Node) => Execution) {
  const signal = AbortSignal.any([caller, AbortSignal.timeout(MAX_DURATION_MS)]);
  const started = executionFor(plan.nodes[0]!).clock.nowMs();
  const results = new Map<string, BatchItem>();
  const byId = new Map(plan.nodes.map(node => [node.id, node]));
  const referenceGuards = new Map(plan.nodes.map(node => [node.id, referenceDispatchGuard(node, operationFor(node))]));
  let usedBytes = RESULT_METADATA_BYTES + (plan.nodes[0]?.connection ? 128 * plan.nodes.length : 0);
  let logicalRequests = 0;
  let httpRequests = 0;

  function add(item: BatchItem) {
    const size = (item.data === undefined ? 0 : jsonBytes(item.data)) + (item.continuation ? jsonBytes(item.continuation) : 0);
    if (size > MAX_NODE_BYTES || usedBytes + size > MAX_RESULT_BYTES) {
      results.set(item.id, {
        id: item.id, state: "partial", reason: "batch_output_limit", status: item.status, pageStatuses: item.pageStatuses
      });
      return;
    }
    usedBytes += size;
    results.set(item.id, item);
  }

  function cooldown(run: Execution, status: number, headers: Headers) {
    const until = providerCooldownUntil(run.provider, status, headers, run.clock.nowMs());
    if (until !== null) run.setCooldown(run.bucket, until);
  }

  async function send(run: Execution, request: HttpFetchRequest, prepared: readonly Prepared[], write?: Node, claim?: () => void) {
    if (signal.aborted) return batchError("batch_cancelled");
    const referenceGuard = write ? referenceGuards.get(write.id) : undefined;
    referenceGuard?.(request);
    run.preflight(prepared, run.bucket);
    const transport = run.transport(request.url);
    let dispatched = false;
    const outbound: HttpFetchRequest = {
      ...request, signal, timeoutMs: 5_000, maxResponseBytes: MAX_PROVIDER_BYTES,
      beforeDispatch: () => {
        if (!batchRequestBoundProved(logicalRequests, prepared.length, signal.aborted)) {
          return batchError(signal.aborted ? "batch_cancelled" : "batch_request_limit");
        }
        if (dispatched) return batchError("batch_dispatch_reused");
        if (referenceGuard) {
          referenceGuard(outbound);
          if (outbound.url !== request.url) return invalidReference();
        } else if (write?.reference !== undefined) return invalidReference();
        run.admit(prepared, run.bucket, write ? { node: write.id, intent: write.intent! } : undefined, () => {
          // Sample after SQLite acquires the write lock, even when timers could not fire.
          const now = run.clock.nowMs();
          if (signal.aborted || now < started || now - started >= MAX_DURATION_MS) return batchError("batch_cancelled");
          return now;
        });
        dispatched = true;
        claim?.();
        logicalRequests += prepared.length;
        httpRequests++;
      }
    };
    const response = await transport.send(outbound);
    if (!dispatched) return batchError("batch_transport_required");
    return response;
  }

  function prepare(run: Execution, node: Node) {
    if (signal.aborted) return batchError("batch_cancelled");
    const spec = operationFor(node);
    let target: string | undefined;
    if (typeof node.target === "object") {
      const source = results.get(node.target.from);
      const rows = spec.target?.[1] === "task" && isRecord(source?.data) ? source.data.tasks : source?.data;
      target = node.target.index === undefined ? source?.resourceId : Array.isArray(rows)
        ? resultId(spec.target?.[1], rows[node.target.index]) : undefined;
    } else target = node.target;
    if (spec.target && !spec.target[2].safeParse(target).success) return batchError("batch_reference_unavailable");
    return run.prepare(node, target);
  }

  function outboundBody(node: Node) {
    const transfer = node.transfer;
    if (!transfer) return node.body;
    const source = results.get(transfer.from);
    const record = transfer.index === undefined ? source?.data :
      Array.isArray(source?.data) ? source.data[transfer.index] : undefined;
    if (!isRecord(record) || !isRecord(node.body) || typeof node.body[transfer.to] !== "string") {
      return batchError("batch_reference_unavailable");
    }
    const zotero = operationFor(byId.get(transfer.from)!).provider === "zotero";
    const value = zotero ? (isRecord(record.data) ? record.data.title : undefined) : record[transfer.field];
    const name = batchProjectProved(source?.state === "ok", transfer.allowCrossProvider, value, node.body[transfer.to] as string);
    if (name === undefined) return batchError("batch_transfer_mismatch");
    return node.body; // Equality was checked. Never substitute upstream bytes.
  }

  async function ordinary(run: Execution, node: Node) {
    const op = operationFor(node);
    let claimed = false;
    let status: number | undefined;
    try {
      const request = await prepare(run, node);
      const write = node.intent !== undefined;
      if ((op.method === "declared") !== Boolean(request.effect) || write !== (request.method !== "GET")) {
        return batchError("batch_effect_mismatch");
      }
      if (write && !run.settle) return batchError("batch_approval_required");
      const res = await send(run, {
        url: request.url, method: request.method, headers: request.headers,
        body: node.body === undefined ? undefined : JSON.stringify(outboundBody(node))
      }, [request], write ? node : undefined, write ? () => { claimed = true; } : undefined);
      status = res.status;
      cooldown(run, status, res.headers);
      if (signal.aborted) return batchError("batch_cancelled");
      if (request.effect) {
        const effect = request.effect;
        if (!claimed || status !== effect.success) return batchError("batch_upstream_status");
        const expected = effect.targetParam ? String(node.args!.path![effect.targetParam]) : undefined;
        let id = expected;
        if (effect.success === 204) {
          if (!expected || res.bodyText !== "") return batchError("batch_invalid_response");
        } else {
          if (res.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") {
            return batchError("batch_invalid_response");
          }
          // Duplicate keys make the acknowledgement ambiguous. Bound the strict parse too.
          if (jsonBytes(res.bodyText) > MAX_NODE_BYTES) return batchError("batch_provider_output_limit");
          const data = parseSpecDocument(res.bodyText, "json");
          assertNoRawAuthorizationEcho(data, request.secret);
          const value = request.validateResponse(data);
          if (!isRecord(value) || typeof value.id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(value.id) ||
              (expected && expected !== value.id)) return batchError("batch_invalid_resource_id");
          id = value.id;
        }
        assertNoRawAuthorizationEcho(id, request.secret);
        run.settle!(node, status, id);
        add({ id: node.id, state: "ok", status, resourceId: id });
        return;
      }
      // A queued or multi-status response cannot acknowledge a completed write.
      if (status !== 200 && status !== (write ? 201 : 206)) {
        return batchError("batch_upstream_status");
      }
      const data = parseJson(res);
      assertNoRawAuthorizationEcho(data, request.secret);
      const normalized = request.validateResponse(data);
      const id = resultId(op.output, normalized);
      if (op.output && !id) return batchError("batch_invalid_resource_id");
      if (id && op.target?.[1] === op.output) {
        const expected = decodeURIComponent(new URL(request.url).pathname.split("/").at(-1)!);
        if (id !== expected) return batchError("batch_resource_mismatch");
      }
      if (claimed) run.settle!(node, status, id);
      // Confirmed writes disclose only the resource ID and status.
      const more = status === 206 || run.provider === "compiled" && (res.headers.has("link") ||
        isRecord(normalized) && ("@odata.nextLink" in normalized || Boolean(normalized.next))) ||
        node.operation === "clickup_tasks" && (!isRecord(normalized) || normalized.last_page !== true) ||
        run.provider === "zotero" && Array.isArray(normalized) &&
        ((res.headers.get("link") ?? "").includes('rel="next"') ||
        !/^\d+$/.test(res.headers.get("total-results") ?? "") || Number(res.headers.get("total-results")) > normalized.length);
      add({ id: node.id, state: more ? "partial" : "ok", reason: more ? "batch_page_limit" : undefined,
        status, resourceId: id, ...(claimed ? {} : { data: normalized }) });
    } catch (error) {
      if (claimed) {
        try { run.settle!(node, status); } catch { /* Durable inflight still suppresses replay. */ }
      }
      add({ id: node.id, state: claimed ? "uncertain" : "failed", status, reason: signal.aborted ? "batch_cancelled" : reason(error) });
    }
  }

  async function finishGraph(run: Execution, node: Node, request: Prepared, first: WireItem, initialUrl: string) {
    const pageStatuses: number[] = [];
    const pages: unknown[][] = [];
    const seen = new Set([pageKey(initialUrl)]);
    let continuation = node.continuation;
    try {
      let item = first;
      while (true) {
        pageStatuses.push(item.status);
        if (signal.aborted) return batchError("batch_cancelled");
        if (item.status !== 200) return batchError("batch_upstream_status");
        assertNoRawAuthorizationEcho(item.body, request.secret);
        const data = request.validateResponse(item.body);
        if (!isRecord(data) || !Array.isArray(data.value)) return batchError("batch_invalid_response");
        // Commit a whole page only if both its data and its outgoing cursor fit.
        const link = isRecord(item.body) ? item.body["@odata.nextLink"] : undefined;
        let url: string | undefined;
        let badContinuation = false;
        if (link !== undefined) {
          try { url = request.nextLink(link); } catch { badContinuation = true; }
        }
        const size = jsonBytes([...pages.flat(), ...data.value]) + (url ? jsonBytes(url) : 0);
        if (size > MAX_NODE_BYTES || size + usedBytes > MAX_RESULT_BYTES) return batchError("batch_output_limit");
        pages.push(data.value);
        continuation = undefined;
        if (badContinuation) return batchError("batch_invalid_next_link");
        if (url === undefined) {
          add({ id: node.id, state: "ok", status: first.status, pageStatuses, data: pages.flat() });
          return;
        }
        const key = pageKey(url);
        if (seen.has(key)) return batchError("batch_pagination_loop");
        seen.add(key);
        continuation = url;
        if (pages.length >= node.pages) return batchError("batch_page_limit");
        const res = await send(run, { url, method: "GET", headers: request.headers }, [request]);
        cooldown(run, res.status, res.headers);
        item = { status: res.status, body: res.status >= 200 && res.status < 300 ? parseJson(res) : null };
      }
    } catch (error) {
      add({ id: node.id, state: pages.length ? "partial" : "failed", status: first.status,
        pageStatuses, reason: signal.aborted ? "batch_cancelled" : reason(error),
        ...(pages.length ? { data: pages.flat() } : {}), continuation });
    }
  }

  async function graphGroup(run: Execution, nodes: Node[]) {
    const ready: { node: Node; request: Prepared; url: string }[] = [];
    for (const node of nodes) {
      try {
        const request = await prepare(run, node);
        const url = node.continuation ? request.nextLink(node.continuation) : request.url;
        ready.push({ node, request, url });
      } catch (error) {
        add({ id: node.id, state: "failed", reason: reason(error) });
      }
    }
    if (!ready.length) return;
    try {
      const first = ready[0]!;
      if (ready.some(({ request, url }) => request.secret !== first.request.secret || !url.startsWith(GRAPH + "/v1.0/"))) {
        return batchError("batch_credential_changed");
      }
      const res = await send(run, {
        url: GRAPH_BATCH, method: "POST", headers: { Authorization: "Bearer " + first.request.secret, "Content-Type": "application/json" },
        body: JSON.stringify({ requests: ready.map(({ node, request, url }) => ({
          id: node.id, method: "GET", url: url.slice((GRAPH + "/v1.0").length),
          headers: Object.fromEntries(Object.entries(request.headers).filter(([key]) => key.toLowerCase() !== "authorization"))
        })) })
      }, ready.map(({ request }) => request));
      cooldown(run, res.status, res.headers);
      if (res.status !== 200) {
        for (const { node } of ready) add({ id: node.id, state: "failed", status: res.status, reason: "batch_envelope_status" });
        return;
      }
      const parsed = parseJson(res);
      if (!isRecord(parsed) || !Array.isArray(parsed.responses) || parsed.responses.length > ready.length) {
        return batchError("batch_invalid_envelope");
      }
      const expected = new Set(ready.map(({ node }) => node.id.toLowerCase()));
      const matched = new Map<string, WireItem>();
      for (const item of parsed.responses) {
        const id = isRecord(item) && typeof item.id === "string" ? item.id.toLowerCase() : "";
        if (!isRecord(item) || !expected.has(id) || matched.has(id) ||
            typeof item.status !== "number" || !Number.isInteger(item.status) || item.status < 200 || item.status > 599) {
          return batchError("batch_invalid_envelope");
        }
        const hints = new Headers();
        if (isRecord(item.headers)) {
          for (const [key, value] of Object.entries(item.headers)) {
            if (key.toLowerCase() === "retry-after" && typeof value === "string" && value.length < 128) {
              try { hints.set("retry-after", value); } catch { /* Ignore a malformed hint. */ }
            }
          }
        }
        cooldown(run, item.status, hints);
        matched.set(id, { status: item.status, body: item.body });
      }
      for (const { node, request, url } of ready) {
        const item = matched.get(node.id.toLowerCase());
        if (item) await finishGraph(run, node, request, item, url);
        else add({ id: node.id, state: "failed", reason: "batch_missing_item" });
      }
    } catch (error) {
      for (const { node } of ready) add({ id: node.id, state: "failed", reason: signal.aborted ? "batch_cancelled" : reason(error) });
    }
  }

  const pending = new Set(plan.nodes);
  while (pending.size) {
    const ready: Node[] = [];
    let run: Execution | undefined;
    for (const node of pending) {
      const blocked = node.after.some((id) => results.has(id) && results.get(id)?.state !== "ok");
      if (signal.aborted || blocked) {
        add({ id: node.id, state: "blocked", reason: signal.aborted ? "batch_cancelled" : "batch_dependency_failed" });
        pending.delete(node);
      } else if (node.after.every((id) => results.get(id)?.state === "ok")) {
        // Never combine Graph accounts, even if their bearer strings happen to match.
        const candidate = executionFor(node);
        if (run && candidate !== run) continue;
        run = candidate;
        ready.push(node);
        pending.delete(node);
        if (run.provider !== "graph" || ready.length >= MAX_GRAPH_BATCH_ENVELOPE) break;
      }
    }
    if (!run) {
      for (const node of pending) add({ id: node.id, state: "blocked", reason: "batch_dependency_failed" });
      break;
    }
    if (run.provider === "graph") await graphGroup(run, ready);
    else await ordinary(run, ready[0]!);
  }
  const items = plan.nodes.map(({ id, connection, operation }) => {
    const item = results.get(id)!;
    return connection ? { ...item, connection, operation } : item;
  });
  return { untrustedContent: true, complete: items.every((item) => item.state === "ok"), logicalRequests, httpRequests, items };
}
