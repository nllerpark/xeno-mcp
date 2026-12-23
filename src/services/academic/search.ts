import { isRecord } from "../../compiler/spec.js";
import { assertNoRawAuthorizationEcho } from "../../core/outbound-credentials.js";
import type { EgressRule, HttpTransport } from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import { parseRetrySeconds } from "../zotero/client.js";
import { PROVIDERS, type AcademicProvider, type AcademicSettings } from "./contract.js";
import { mergePapers, type PaperSource } from "./metadata.js";
import { parseProvider, providerRequest, type AcademicRequest } from "./providers.js";

const TIMEOUT_MS = 8000;
const MAX_BYTES = 512 * 1024;
const MAX_RATE_LIMIT_BODY_BYTES = 4 * 1024;
const DEFAULT_COOLDOWN_SECONDS = 60;
const MAX_DAILY_RESET_SECONDS = 24 * 60 * 60;
const OPENALEX_RATE_LIMIT_REASONS = [
  "daily_budget", "requests_per_second", "broad_boolean_query", "wide_or_filter", "semantic_search", "first_dollar"
] as const;

type RateLimitReason = typeof OPENALEX_RATE_LIMIT_REASONS[number];

type Status = "ok" | "partial" | "cooldown" | "rate_limited" | "auth_error" | "http_error" |
  "timeout" | "network_error" | "bad_schema" | "provider_error" | "blocked" | "response_too_large" |
  "credential_echo" | "cancelled";

interface ProviderStatus {
  provider: AcademicProvider;
  status: Status;
  resultCount: number;
  httpStatus: number | null;
  retryAfterSeconds: number | null;
  rateLimitReason?: RateLimitReason;
  elapsedMs: number;
  partial: boolean;
}

export interface AcademicRuntime {
  transport(rule: EgressRule): HttpTransport;
  beforeDispatch?(): void;
  rate: {
    acquire(provider: AcademicProvider, lease: string, now: number): number;
    release(provider: AcademicProvider, lease: string, retryAt: number): void;
  };
  now(): number;
  lease(): string;
  signal?: AbortSignal;
}

class Cooldown extends XenoError {
  constructor(readonly retryAfter: number) { super("academic_cooldown", "Academic provider cooldown.", 429); }
}

function openAlexRateLimit(body: string, headers: Headers) {
  let error: unknown;
  if (body.length <= MAX_RATE_LIMIT_BODY_BYTES && new TextEncoder().encode(body).byteLength <= MAX_RATE_LIMIT_BODY_BYTES) {
    try { error = JSON.parse(body); } catch { /* Headers can still provide a cooldown. */ }
  }
  const details = isRecord(error) ? error : {};
  const reason = OPENALEX_RATE_LIMIT_REASONS.find(value => value === details.reason);
  const exhausted = reason === "daily_budget" || details.dailyRemainingUsd === 0 ||
    ["x-ratelimit-remaining", "x-ratelimit-remaining-usd"].some(header => /^0+(?:\.0+)?$/.test(headers.get(header)?.trim() ?? ""));
  if (!exhausted) return { reason, resetSeconds: null };

  // OpenAlex reports a relative duration until the next daily refill.
  const reset = headers.get("x-ratelimit-reset")?.trim() ?? "";
  const seconds = Number(reset);
  const resetSeconds = /^\d+(?:\.\d+)?$/.test(reset) && seconds <= MAX_DAILY_RESET_SECONDS ? seconds : null;
  return { reason, resetSeconds };
}

function transportStatus(error: unknown, deadline: AbortSignal, cancelled?: AbortSignal): Status {
  if (cancelled?.aborted) return "cancelled";
  if (deadline.aborted) return "timeout";
  if (error instanceof XenoError) {
    if (error.code === "upstream_timeout") return "timeout";
    if (error.code === "upstream_response_too_large") return "response_too_large";
    if (error.code.startsWith("egress_") || error.code === "upstream_redirect_blocked") return "blocked";
  }
  return "network_error";
}

async function searchProvider(runtime: AcademicRuntime, provider: AcademicProvider, input: AcademicRequest, settings: AcademicSettings) {
  const started = runtime.now();
  const lease = runtime.lease();
  const deadline = AbortSignal.timeout(TIMEOUT_MS);
  const signal = runtime.signal ? AbortSignal.any([runtime.signal, deadline]) : deadline;
  let acquired = false;
  let authorityError: unknown;
  let retryAt = 0;
  let httpStatus: number | null = null;
  let retryAfterSeconds: number | null = null;
  let rateLimitReason: RateLimitReason | undefined;
  const finish = (status: Status, records: PaperSource[] = []) => ({
    records,
    report: {
      provider, status, resultCount: records.length, httpStatus, retryAfterSeconds,
      ...(rateLimitReason ? { rateLimitReason } : {}),
      elapsedMs: Math.max(0, runtime.now() - started), partial: status === "partial"
    } satisfies ProviderStatus
  });

  const request = providerRequest(provider, input, settings);
  try {
    const response = await runtime.transport(request.rule).send({
      url: request.url, headers: request.headers, method: "GET", signal, timeoutMs: TIMEOUT_MS,
      maxResponseBytes: MAX_BYTES,
      beforeDispatch: () => {
        try { runtime.beforeDispatch?.(); } catch (error) { authorityError = error; throw error; }
        const wait = runtime.rate.acquire(provider, lease, runtime.now());
        if (wait > 0) throw new Cooldown(wait);
        acquired = true;
      }
    });
    httpStatus = response.status;
    const now = runtime.now();
    let retryAfter = parseRetrySeconds(response.headers.get("retry-after"), now);
    if (provider === "openalex" && response.status === 429) {
      const { reason, resetSeconds } = openAlexRateLimit(response.bodyText, response.headers);
      rateLimitReason = reason;
      if (resetSeconds !== null) retryAfter = Math.max(retryAfter ?? 0, resetSeconds);
      // The shared provider ledger also enforces a one-second request interval.
      retryAfter = Math.max(1, retryAfter ?? DEFAULT_COOLDOWN_SECONDS);
    }
    if (retryAfter !== null || response.status === 429) {
      const seconds = retryAfter ?? DEFAULT_COOLDOWN_SECONDS;
      retryAt = Math.min(Number.MAX_SAFE_INTEGER, now + Math.ceil(seconds) * 1000);
      retryAfterSeconds = Math.ceil((retryAt - now) / 1000);
    }
    if (response.status === 429) return finish("rate_limited");
    if (response.status === 401 || response.status === 403) return finish("auth_error");
    if (response.status !== 200) return finish("http_error");
    if (response.bodyText.length > MAX_BYTES || new TextEncoder().encode(response.bodyText).byteLength > MAX_BYTES) {
      return finish("response_too_large");
    }

    try {
      const privateValues = Object.values(settings).filter((value): value is string => typeof value === "string" && !!value);
      for (const value of privateValues) {
        if ([value, encodeURIComponent(value), JSON.stringify(value).slice(1, -1)].some(secret => response.bodyText.includes(secret))) {
          return finish("credential_echo");
        }
      }
      const { records, partial } = parseProvider(provider, response.bodyText, input);
      const normalized = mergePapers(records);
      for (const value of privateValues) assertNoRawAuthorizationEcho(normalized, value);
      return finish(partial ? "partial" : "ok", records);
    } catch (error) {
      if (error instanceof XenoError && error.code === "academic_provider_error") return finish("provider_error");
      if (error instanceof XenoError && error.code === "upstream_credential_echo") return finish("credential_echo");
      return finish("bad_schema");
    }
  } catch (error) {
    if (authorityError !== undefined) throw authorityError;
    if (error instanceof Cooldown) {
      retryAfterSeconds = error.retryAfter;
      return finish("cooldown");
    }
    return finish(transportStatus(error, deadline, runtime.signal));
  } finally {
    if (acquired) runtime.rate.release(provider, lease, retryAt);
  }
}

export async function academicSearch(runtime: AcademicRuntime, input: AcademicRequest, settings: AcademicSettings,
  providers: readonly AcademicProvider[] = PROVIDERS) {
  const settled = await Promise.allSettled(providers.map(provider => searchProvider(runtime, provider, input, settings)));
  const results = settled.map(result => {
    if (result.status === "rejected") throw result.reason;
    return result.value;
  });
  const papers = mergePapers(results.flatMap(result => result.records));
  const reports = results.map(result => result.report);
  const allFailed = reports.every(report => report.status !== "ok" && report.status !== "partial");
  const partial = !allFailed && reports.some(report => report.status !== "ok");
  return {
    status: allFailed ? "all_failed" : partial ? "partial" : papers.length ? "ok" : "no_results",
    allFailed, partial, providers: reports, papers, untrustedContent: true
  };
}
