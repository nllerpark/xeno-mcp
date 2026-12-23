import { isRecord } from "../../compiler/spec.js";
import { applyOutboundCredentialHeader } from "../../core/outbound-credentials.js";
import type { EgressRule } from "../../core/runtime.js";
import { XenoError } from "../../core/types.js";
import { crossrefAbstract, parseArxiv } from "./arxiv.js";
import { openAlexId, type AcademicProvider, type AcademicSettings } from "./contract.js";
import { authors, count, date, doi, identifiers, invertedAbstract, link, list, paperText, year, type PaperSource } from "./metadata.js";

const ENDPOINTS: Record<AcademicProvider, string> = {
  openalex: "https://api.openalex.org/works",
  arxiv: "https://export.arxiv.org/api/query",
  crossref: "https://api.crossref.org/works",
  semantic_scholar: "https://api.semanticscholar.org/graph/v1/paper/search"
};

const OPENALEX_FIELDS = "id,doi,ids,title,authorships,publication_year,publication_date,abstract_inverted_index,primary_location,best_oa_location,cited_by_count";
const S2_FIELDS = "title,year,publicationDate,abstract,authors,externalIds,url,openAccessPdf,citationCount";

export type AcademicRequest = { query: string; limit: number } | { workId: string };

export function providerRequest(provider: AcademicProvider, input: AcademicRequest, settings: AcademicSettings) {
  const url = new URL(ENDPOINTS[provider]);
  const headers: Record<string, string> = { Accept: provider === "arxiv" ? "application/atom+xml" : "application/json" };
  if ("workId" in input) {
    if (provider !== "openalex" || !openAlexId.test(input.workId)) throw new XenoError("invalid_work_id", "Invalid OpenAlex work ID.", 400);
    url.pathname += "/" + input.workId;
  }
  if (provider === "openalex") {
    url.searchParams.set("select", OPENALEX_FIELDS);
    if ("query" in input) {
      url.searchParams.set("search", input.query);
      url.searchParams.set("per_page", String(input.limit));
    }
    if (settings.openAlexKey) applyOutboundCredentialHeader(headers, { type: "bearer", token: settings.openAlexKey });
  } else if ("query" in input) {
    const limit = String(input.limit);
    if (provider === "arxiv") {
      url.searchParams.set("search_query", `all:"${input.query.replace(/["\\]/g, " ")}"`);
      url.searchParams.set("start", "0");
      url.searchParams.set("max_results", limit);
    } else if (provider === "crossref") {
      url.searchParams.set("query.bibliographic", input.query);
      url.searchParams.set("rows", limit);
      if (settings.crossrefEmail) url.searchParams.set("mailto", settings.crossrefEmail);
      if (settings.crossrefKey) applyOutboundCredentialHeader(headers, {
        type: "apiKeyHeader", headerName: "crossref-api-key", apiKey: `Bearer ${settings.crossrefKey}`
      });
    } else {
      url.searchParams.set("query", input.query);
      url.searchParams.set("limit", limit);
      url.searchParams.set("fields", S2_FIELDS);
      if (settings.semanticScholarKey) applyOutboundCredentialHeader(headers, {
        type: "apiKeyHeader", headerName: "x-api-key", apiKey: settings.semanticScholarKey
      });
    }
  }
  const rule: EgressRule = { origin: url.origin, exactPaths: [url.pathname] };
  return { url: url.href, headers, rule };
}

function openAlexPaper(item: Record<string, unknown>, title: string): PaperSource {
  const ids = isRecord(item.ids) ? item.ids : {};
  const oa = isRecord(item.best_oa_location) ? item.best_oa_location : {};
  const primary = isRecord(item.primary_location) ? item.primary_location : {};
  const sourceUrl = link(item.id);
  return {
    provider: "openalex", title, authors: authors(item.authorships, row => isRecord(row.author) ? row.author.display_name : undefined),
    year: year(item.publication_year), date: date(item.publication_date), abstract: invertedAbstract(item.abstract_inverted_index),
    ...identifiers([item.doi, ids.doi], [ids.arxiv, doi(item.doi)?.match(/^10\.48550\/arxiv\.(.+)$/)?.[1],
      doi(ids.doi)?.match(/^10\.48550\/arxiv\.(.+)$/)?.[1], primary.landing_page_url, oa.landing_page_url]),
    sourceId: sourceUrl ? /^https?:\/\/openalex\.org\/(W[1-9]\d{0,19})$/.exec(sourceUrl)?.[1] : undefined,
    sourceUrl, canonicalUrl: link(primary.landing_page_url) ?? sourceUrl,
    openAccessPdf: link(oa.pdf_url), citationCount: count(item.cited_by_count)
  };
}

function crossrefPaper(item: Record<string, unknown>, title: string): PaperSource {
  const published = item.published ?? item.issued;
  const parts = isRecord(published) ? list(list(published["date-parts"])[0]) : [];
  const publishedYear = year(parts[0]);
  const fullDate = publishedYear && count(parts[1]) && count(parts[2])
    ? date(parts.slice(0, 3).map((part, index) => String(part).padStart(index === 0 ? 4 : 2, "0")).join("-")) : undefined;
  const canonicalUrl = isRecord(item.resource) && isRecord(item.resource.primary) ? link(item.resource.primary.URL) : undefined;
  const id = doi(item.DOI);
  return {
    provider: "crossref", title, authors: authors(item.author, row => paperText(row.name) ??
      [paperText(row.given), paperText(row.family)].filter(Boolean).join(" ")),
    year: publishedYear, date: fullDate || undefined, abstract: crossrefAbstract(item.abstract),
    ...identifiers([item.DOI], [id?.match(/^10\.48550\/arxiv\.(.+)$/)?.[1], canonicalUrl]),
    sourceId: id, sourceUrl: link(item.URL), canonicalUrl, citationCount: count(item["is-referenced-by-count"])
  };
}

function semanticSourceUrl(value: unknown): string | undefined {
  const source = link(value);
  if (!source) return;
  const url = new URL(source);
  if (url.hostname === "www.semanticscholar.org" || url.hostname === "semanticscholar.org") {
    url.searchParams.set("utm_source", "api");
  }
  return url.href;
}

function semanticPaper(item: Record<string, unknown>, title: string): PaperSource {
  const ids = isRecord(item.externalIds) ? item.externalIds : {};
  const oa = isRecord(item.openAccessPdf) ? item.openAccessPdf : {};
  const sourceUrl = semanticSourceUrl(item.url);
  return {
    provider: "semantic_scholar", title, authors: authors(item.authors, row => row.name),
    year: year(item.year), date: date(item.publicationDate), abstract: paperText(item.abstract, 12000),
    ...identifiers([ids.DOI], [ids.ArXiv, doi(ids.DOI)?.match(/^10\.48550\/arxiv\.(.+)$/)?.[1]]),
    sourceId: paperText(item.paperId, 128), sourceUrl, canonicalUrl: sourceUrl,
    openAccessPdf: link(oa.url), citationCount: count(item.citationCount)
  };
}

function invalidSchema(): never {
  throw new XenoError("academic_bad_schema", "Unexpected academic provider response.", 502);
}

export function parseProvider(provider: AcademicProvider, body: string, input: AcademicRequest) {
  const detail = "workId" in input;
  const limit = detail ? 1 : input.limit;
  if (provider === "arxiv") return parseArxiv(body, limit);
  let response: unknown;
  try { response = JSON.parse(body); } catch { return invalidSchema(); }
  if (!isRecord(response)) return invalidSchema();
  const timedOut = provider === "openalex" && isRecord(response.meta) && response.meta.timed_out === true;
  const rows = provider === "openalex" ? (detail ? [response] : response.results)
    : provider === "crossref" ? (isRecord(response.message) ? response.message.items : undefined)
    : response.data;
  if (!Array.isArray(rows)) return invalidSchema();
  let dropped = 0;
  const records: PaperSource[] = [];
  for (const row of rows.slice(0, limit)) {
    if (!isRecord(row)) { dropped++; continue; }
    const title = paperText(provider === "crossref" ? list(row.title)[0] : row.title);
    if (!title) { dropped++; continue; }
    const paper = provider === "openalex" ? openAlexPaper(row, title)
      : provider === "crossref" ? crossrefPaper(row, title) : semanticPaper(row, title);
    if (detail && paper.sourceId !== input.workId) return invalidSchema();
    records.push(paper);
  }
  if (!records.length && dropped) return invalidSchema();
  return { records, partial: timedOut || dropped > 0 };
}
