import { afterEach, describe, expect, it } from "vitest";
import { ACADEMIC_RATE_SCHEMA, SqlAcademicRateStore } from "../src/core/academic-rate-store.js";
import { PinnedEgressTransport } from "../src/core/runtime.js";
import { XenoError } from "../src/core/types.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { parseProvider, providerRequest } from "../src/services/academic/providers.js";
import { academicSearch, type AcademicRuntime } from "../src/services/academic/search.js";
import { arxivId, doi, mergePapers } from "../src/services/academic/metadata.js";

const query = { query: "scientific computing", limit: 5 };
const ATOM = "http://www.w3.org/2005/Atom";
const atom = `<a:feed xmlns:a="${ATOM}" xmlns:x="http://arxiv.org/schemas/atom">
<a:entry><a:id>http://arxiv.org/abs/1234.56789v2</a:id><a:title>Example &amp; test</a:title>
<a:author><a:name>Name</a:name></a:author><a:summary><![CDATA[Abstract.]]></a:summary>
<a:published>2024-02-29T00:00:00Z</a:published><x:doi>10.1234/abc</x:doi>
<a:link title="pdf" href="http://arxiv.org/pdf/1234.56789v2"/>
</a:entry></a:feed>`;
const alex = { id: "https://openalex.org/W123", title: "Example", doi: "https://doi.org/10.1234/ABC",
  publication_year: 2024, publication_date: "2024-02-29", cited_by_count: 19, best_oa_location: null,
  authorships: [{ author: { display_name: "Name" } }, null],
  abstract_inverted_index: { word: [1], First: [0] } };

describe("academic normalization", () => {
  it("normalizes exact DOI and arXiv identifiers without title matching", () => {
    expect(doi("https://dx.doi.org/10.1234/a%2Fb?source=example")).toBe("10.1234/a/b");
    expect(doi("DOI:10.1234/abc.")).toBe("10.1234/abc.");
    expect(doi("https://elsewhere.test/10.1234/a")).toBeUndefined();
    expect(arxivId("arXiv:hep-th/9901001v3")).toEqual({ id: "hep-th/9901001", version: 3 });
    expect(arxivId("https://arxiv.org/pdf/1234.56789v2.pdf")).toEqual({ id: "1234.56789", version: 2 });
    expect(arxivId("https://elsewhere.test/abs/1234.56789")).toBeUndefined();
    const a = parseProvider("openalex", JSON.stringify({ results: [alex] }), query).records[0]!;
    const b = parseProvider("arxiv", atom, query).records[0]!;
    const c = parseProvider("semantic_scholar", JSON.stringify({ data: [{
      title: "Other title", authors: null, externalIds: { ArXiv: "1234.56789v1" },
      citationCount: 5, abstract: null, openAccessPdf: { url: "javascript:alert(1)" }
    }] }), query).records[0]!;
    const d = { ...a, dois: [], citationCount: 7 };
    const merged = mergePapers([a, b, c, d]);
    expect(merged).toHaveLength(2);
    expect(merged[0]).toMatchObject({
      title: "Example", authors: ["Name"], year: 2024, date: "2024-02-29", abstract: "First word",
      dois: ["10.1234/abc"], arxivIds: [{ id: "1234.56789", version: 2 }, { id: "1234.56789", version: 1 }],
      openAccessPdf: "https://arxiv.org/pdf/1234.56789v2", canonicalUrl: "https://doi.org/10.1234/abc",
      citationCounts: { openalex: [19], semantic_scholar: [5] }
    });
    expect(merged[0]!.sources).toEqual([a, b, c]);
    expect(c.openAccessPdf).toBeUndefined();
  });

  it("joins an OpenAlex journal record to its arXiv preprint by the supplied arXiv ID", () => {
    const landingPage = "https://journal.example.test/article/abc";
    const openalex = parseProvider("openalex", JSON.stringify({ results: [{
      ...alex, title: "Published article on scientific computing",
      ids: { doi: alex.doi, arxiv: "https://arxiv.org/abs/1234.56789v3" },
      primary_location: { landing_page_url: landingPage }
    }] }), query).records[0]!;
    const preprint = parseProvider("arxiv", atom.replace("<x:doi>10.1234/abc</x:doi>", ""), query).records[0]!;
    expect(openalex).toMatchObject({
      dois: ["10.1234/abc"], arxivIds: [{ id: "1234.56789", version: 3 }], canonicalUrl: landingPage
    });
    expect(preprint.dois).toEqual([]);
    expect(mergePapers([openalex, preprint])).toEqual([expect.objectContaining({
      canonicalUrl: "https://doi.org/10.1234/abc", sources: [openalex, preprint],
      arxivIds: [{ id: "1234.56789", version: 3 }, { id: "1234.56789", version: 2 }]
    })]);
    const conflicting = parseProvider("arxiv", atom.replace("10.1234/abc", "10.1234/conflict"), query).records[0]!;
    expect(mergePapers([openalex, conflicting]).map(paper => paper.sources)).toEqual([[openalex], [conflicting]]);
  });

  it("preserves contradictory IDs and prevents ambiguous transitive merging", () => {
    const a = parseProvider("arxiv", atom, query).records[0]!;
    const b = { ...a, dois: ["10.1234/def"] };
    const c = { ...a, dois: [] };
    const d = { ...a, arxivIds: [{ id: "1234.99999" }] };
    expect(mergePapers([a, b, c, d]).map(paper => paper.sources)).toEqual([[a], [b], [c], [d]]);
    const contradictory = { ...a, dois: ["10.1234/abc", "10.1234/def"] };
    expect(mergePapers([a, contradictory])).toHaveLength(2);
    expect(contradictory.dois).toHaveLength(2);
    expect(mergePapers([a, { ...a, citationCount: 2 }, { ...a, citationCount: 3 }])[0]!.citationCounts)
      .toEqual({ arxiv: [2, 3] });
  });

  it("validates optional metadata and extracts Crossref JATS text and partial dates safely", () => {
    const result = parseProvider("crossref", JSON.stringify({ message: { items: [{
      DOI: "10.1234/test", title: ["Example"], author: [{ given: "A", family: "Writer" }, { ORCID: null }],
      abstract: "<jats:p>First &amp; second.</jats:p><jats:p>Third.</jats:p>",
      issued: { "date-parts": [[2024]] }, "is-referenced-by-count": 0, link: [{ URL: "https://example.com/toll.pdf" }]
    }, { title: [null] }] } }), query);
    expect(result.partial).toBe(true);
    expect(result.records[0]).toMatchObject({ authors: ["A Writer"], abstract: "First & second. Third.", year: 2024, citationCount: 0 });
    expect(result.records[0]!.date).toBeUndefined();
    expect(result.records[0]!.openAccessPdf).toBeUndefined();
    const optional = parseProvider("openalex", JSON.stringify({ results: [{ title: "X", publication_date: "2025-02-29",
      publication_year: "2025", authorships: null, abstract_inverted_index: { a: [0], b: [5] }, cited_by_count: -1
    }] }), query).records[0]!;
    expect(optional).toMatchObject({ year: undefined, date: undefined, authors: undefined, abstract: undefined, citationCount: undefined });
    expect(() => parseProvider("openalex", JSON.stringify(alex), { workId: "W456" })).toThrow();
  });

  it("rejects untrusted XML declarations, namespaces, deep nesting and malformed feeds", () => {
    for (const xml of [
      '<!DOCTYPE feed [<!ENTITY leak SYSTEM "file:///private/file">]>' + atom,
      atom.replace("Example &amp; test", "Example &leak;"),
      atom.replace(ATOM, "https://not-atom.example"),
      atom.replace("<a:entry>", "<a:entry>" + "<a:a>".repeat(25)).replace("</a:entry>", "</a:a>".repeat(25) + "</a:entry>"),
      atom.slice(0, -7)
    ]) expect(() => parseProvider("arxiv", xml, query)).toThrow("Invalid academic XML");
    const forged = parseProvider("arxiv", atom.replaceAll("x:doi", "q:doi").replace("<a:entry>", '<a:entry xmlns:q="urn:foreign">'), query);
    expect(forged.records[0]!.dois).toEqual([]);
    expect(() => parseProvider("arxiv", atom.replace("http://arxiv.org/abs/1234.56789v2", "https://export.arxiv.org/api/errors#query"), query))
      .toThrow("arXiv returned an error entry");
    expect(parseProvider("arxiv", `<feed xmlns="${ATOM}" xmlns:o="http://a9.com/-/spec/opensearch/1.1/">
      <o:totalResults>0</o:totalResults></feed>`, query).records).toEqual([]);
  });

  it("constructs only exact HTTPS targets and scopes each credential to its provider", () => {
    const settings = { openAlexKey: "local-fixture-oa", crossrefKey: "local-fixture-cr", crossrefEmail: "test@example.test",
      semanticScholarKey: "local-fixture-s2" };
    for (const [provider, url, headers] of [
      ["openalex", "https://api.openalex.org/works", { Authorization: "Bearer local-fixture-oa" }],
      ["arxiv", "https://export.arxiv.org/api/query", {}],
      ["crossref", "https://api.crossref.org/works", { "crossref-api-key": "Bearer local-fixture-cr" }],
      ["semantic_scholar", "https://api.semanticscholar.org/graph/v1/paper/search", { "x-api-key": "local-fixture-s2" }]
    ] as const) {
      const request = providerRequest(provider, { ...query, query: 'text" &api_key=injected\\' }, settings);
      const target = new URL(request.url);
      expect(target.origin + target.pathname).toBe(url);
      expect(request.rule).toEqual({ origin: target.origin, exactPaths: [target.pathname] });
      const { Accept, ...credentialHeaders } = request.headers;
      expect(Accept).toBeTruthy();
      expect(credentialHeaders).toEqual(headers);
      expect(target.searchParams.has("api_key")).toBe(false);
      expect(target.searchParams.has("mailto")).toBe(provider === "crossref");
    }
    expect(() => providerRequest("openalex", { workId: "../W123" }, settings)).toThrow();
  });
});

const drivers: NodeSqliteDriver[] = [];
afterEach(() => { for (const db of drivers.splice(0)) db.close(); });

function harness(send: (url: URL) => Response | Promise<Response>) {
  const db = new NodeSqliteDriver(":memory:");
  drivers.push(db);
  db.exec(ACADEMIC_RATE_SCHEMA);
  let now = Date.UTC(2026, 11, 23);
  let sequence = 0;
  const runtime: AcademicRuntime = {
    transport: rule => new PinnedEgressTransport({ rules: [rule], fetchImpl: url => Promise.resolve(send(new URL(String(url)))) }),
    rate: new SqlAcademicRateStore(db),
    now: () => now,
    lease: () => String(++sequence)
  };
  return { runtime, tick: (ms: number) => { now += ms; }, db };
}

it("retains Semantic Scholar provenance and tags public source links without following them", async () => {
  const requests: string[] = [];
  const host = "https://www.semanticscholar.org";
  const lookalike = "https://www.semanticscholar.org.example.test/paper/fixture";
  const pdf = "https://journal.example.test/open.pdf";
  const h = harness(url => {
    requests.push(url.hostname);
    return Response.json({ data: [
      { paperId: "fixture", title: "First", url: `${host}/paper/fixture?ref=record&utm_source=previous#abstract`,
        openAccessPdf: { url: pdf } },
      { title: "Second", url: lookalike }
    ] });
  });
  const { papers } = await academicSearch(h.runtime, query, {}, ["semantic_scholar"]);
  const attributed = `${host}/paper/fixture?ref=record&utm_source=api#abstract`;
  expect(papers).toMatchObject([
    { canonicalUrl: attributed, openAccessPdf: pdf, sources: [{
      provider: "semantic_scholar", sourceId: "fixture", sourceUrl: attributed, canonicalUrl: attributed
    }] },
    { canonicalUrl: lookalike, sources: [{ provider: "semantic_scholar", sourceUrl: lookalike }] }
  ]);
  expect(requests).toEqual(["api.semanticscholar.org"]);
});

it("preserves successful peers, represents OpenAlex partial timeouts, and honors Retry-After without retrying", async () => {
  const calls: string[] = [];
  const h = harness(url => {
    calls.push(url.hostname);
    if (url.hostname === "api.openalex.org") return Response.json({ meta: { timed_out: true }, results: [alex] });
    if (url.hostname === "api.crossref.org") throw new XenoError("upstream_timeout", "internal fixture message", 504);
    if (url.hostname === "export.arxiv.org") return new Response("not xml");
    return new Response("fixture failure", { status: 429, headers: { "Retry-After": "45" } });
  });
  const result = await academicSearch(h.runtime, query, {});
  expect(result).toMatchObject({ status: "partial", allFailed: false, partial: true });
  expect(result.papers).toHaveLength(1);
  expect(result.providers).toMatchObject([
    { status: "partial", resultCount: 1, httpStatus: 200, partial: true },
    { status: "bad_schema", resultCount: 0, httpStatus: 200, partial: false },
    { status: "timeout", resultCount: 0, httpStatus: null },
    { status: "rate_limited", resultCount: 0, httpStatus: 429, retryAfterSeconds: 45 }
  ]);
  h.tick(1000);
  expect((await academicSearch(h.runtime, query, {}, ["semantic_scholar"])).providers[0])
    .toMatchObject({ status: "cooldown", httpStatus: null, retryAfterSeconds: 44 });
  expect(calls).toHaveLength(4);
});

it("applies a reset-only OpenAlex daily budget cooldown across calls while keeping successful peers", async () => {
  let openAlexCalls = 0;
  const h = harness(url => {
    if (url.hostname === "api.crossref.org") {
      return Response.json({ message: { items: [{ title: ["Peer paper"] }] } });
    }
    if (++openAlexCalls === 1) {
      return Response.json({ reason: "daily_budget" }, { status: 429, headers: { "X-RateLimit-Reset": "43210" } });
    }
    return Response.json({ results: [alex] });
  });
  const result = await academicSearch(h.runtime, query, {}, ["openalex", "crossref"]);
  expect(result).toMatchObject({ status: "partial", papers: [{ title: "Peer paper" }], providers: [
    { status: "rate_limited", httpStatus: 429, rateLimitReason: "daily_budget", retryAfterSeconds: 43210 },
    { status: "ok", resultCount: 1 }
  ] });
  expect(h.db.get<{ next_at: number }>("SELECT next_at FROM academic_provider_rate WHERE provider = 'openalex'")?.next_at)
    .toBe(h.runtime.now() + 43_210_000);
  h.tick(43_209_999);
  const otherRuntime = { ...h.runtime, rate: new SqlAcademicRateStore(h.db) };
  expect((await academicSearch(otherRuntime, query, {}, ["openalex"])).providers[0])
    .toMatchObject({ status: "cooldown", retryAfterSeconds: 1 });
  expect(openAlexCalls).toBe(1);
  h.tick(1);
  expect((await academicSearch(otherRuntime, query, {}, ["openalex"])).status).toBe("ok");
  expect(openAlexCalls).toBe(2);
});

it.each([
  { retry: "30", reset: "3210", seconds: 3210 },
  { retry: "86460", reset: "3210", seconds: 86460 },
  { retry: "Wed, 23 Dec 2026 01:00:00 GMT", reset: "3210", seconds: 3600 },
  { retry: "0", reset: "0", seconds: 1 }
])("uses a shared OpenAlex cooldown of $seconds seconds with Retry-After $retry and reset $reset", async ({ retry, reset, seconds }) => {
  const h = harness(() => Response.json({ reason: "daily_budget" }, {
    status: 429, headers: { "Retry-After": retry, "X-RateLimit-Reset": reset }
  }));
  expect((await academicSearch(h.runtime, query, {}, ["openalex"])).providers[0])
    .toMatchObject({ status: "rate_limited", retryAfterSeconds: seconds });
  expect((await academicSearch(h.runtime, query, {}, ["openalex"])).providers[0])
    .toMatchObject({ status: "cooldown", retryAfterSeconds: seconds });
});

it.each([
  ["X-RateLimit-Remaining", "0"],
  ["X-RateLimit-Remaining-USD", "0.0000"]
])("uses the OpenAlex reset when %s reports exhaustion", async (header, remaining) => {
  const h = harness(() => new Response("Unexpected upstream payload", {
    status: 429, headers: { "X-RateLimit-Reset": "121", [header]: remaining }
  }));
  expect((await academicSearch(h.runtime, query, {}, ["openalex"])).providers[0])
    .toMatchObject({ status: "rate_limited", retryAfterSeconds: 121 });
});

it.each([
  { name: "missing hints", headers: new Headers(), seconds: 60 },
  { name: "malformed hints", headers: new Headers({ "Retry-After": "later", "X-RateLimit-Reset": "-5" }), seconds: 60 },
  { name: "epoch-shaped reset", headers: new Headers({ "X-RateLimit-Reset": "1797980400", "Retry-After": "20" }), seconds: 20 }
])("handles $name in an OpenAlex daily budget response", async ({ headers, seconds }) => {
  const h = harness(() => Response.json({ reason: "daily_budget" }, { status: 429, headers }));
  expect((await academicSearch(h.runtime, query, {}, ["openalex"])).providers[0])
    .toMatchObject({ status: "rate_limited", rateLimitReason: "daily_budget", retryAfterSeconds: seconds });
});

it("keeps only allowlisted OpenAlex 429 reasons and ignores oversized error metadata", async () => {
  const secret = "fixture-reflected-secret";
  const bodies = [
    { reason: secret, error: "Unexpected label", message: "Reflected " + secret },
    { reason: "requests_per_second", error: secret, message: "Reflected " + secret, dailyRemainingUsd: 0.25 },
    { reason: "daily_budget", message: "あ".repeat(1500) + secret },
    { message: secret, dailyRemainingUsd: 0 }
  ];
  const h = harness(() => Response.json(bodies.shift(), {
    status: 429, headers: { "X-RateLimit-Reset": "120", "Retry-After": "2" }
  }));
  const settings = { openAlexKey: secret };
  for (const [reason, seconds] of [[undefined, 2], ["requests_per_second", 2], [undefined, 2], [undefined, 120]] as const) {
    const result = await academicSearch(h.runtime, query, settings, ["openalex"]);
    expect(result.providers[0]).toEqual({
      provider: "openalex", status: "rate_limited", resultCount: 0, httpStatus: 429, retryAfterSeconds: seconds,
      ...(reason ? { rateLimitReason: reason } : {}), elapsedMs: 0, partial: false
    });
    expect(JSON.stringify(result)).not.toContain(secret);
    h.tick(seconds * 1000);
  }
  expect(bodies).toHaveLength(0);
});

it("separates no results and all-failed, refuses reflected credentials and never retries anonymously", async () => {
  const secret = "test-failure-credential";
  const cases = [
    new Response(secret, { status: 401 }),
    new Response(secret, { status: 403 }),
    new Response(secret, { status: 503 }),
    Response.json({ results: [{ ...alex, title: secret }] }),
    new Response(null, { status: 302, headers: { Location: "https://elsewhere.test/" } }),
    new Response("z".repeat(525000)),
    Response.json({ results: [] })
  ];
  const h = harness(url => {
    expect(url.hostname).toBe("api.openalex.org");
    return cases.shift()!;
  });
  for (const status of ["auth_error", "auth_error", "http_error", "credential_echo", "blocked", "response_too_large", "ok"]) {
    const result = await academicSearch(h.runtime, query, { openAlexKey: secret }, ["openalex"]);
    expect(result.status).toBe(status === "ok" ? "no_results" : "all_failed");
    expect(result.providers[0]!.status).toBe(status);
    expect(JSON.stringify(result)).not.toContain(secret);
    h.tick(1000);
  }
  expect(cases).toHaveLength(0);
});

it("shares one provider lease across executions and enforces arXiv and Crossref spacing", async () => {
  let release!: () => void;
  const hold = new Promise<void>(resolve => { release = resolve; });
  const started: string[] = [];
  const h = harness(async url => {
    started.push(url.hostname);
    await hold;
    return url.hostname === "export.arxiv.org" ? new Response(atom) : Response.json({ message: { items: [] } });
  });
  const providers = ["arxiv", "crossref"] as const;
  const first = academicSearch(h.runtime, query, {}, providers);
  try {
    const second = await academicSearch({ ...h.runtime, rate: new SqlAcademicRateStore(h.db) }, query, {}, providers);
    expect(second.providers.every(provider => provider.status === "cooldown")).toBe(true);
    h.tick(3000);
    expect((await academicSearch(h.runtime, query, {}, providers)).allFailed).toBe(true);
  } finally {
    release();
    await first;
  }
  expect(started).toHaveLength(2);
  const third = await academicSearch(h.runtime, query, {}, providers);
  expect(third.providers.map(provider => provider.status)).toEqual(["ok", "ok"]);
  h.tick(999);
  expect((await academicSearch(h.runtime, query, {}, providers)).providers.map(provider => provider.retryAfterSeconds)).toEqual([3, 1]);
  h.tick(1);
  expect((await academicSearch(h.runtime, query, {}, providers)).providers.map(provider => provider.status)).toEqual(["cooldown", "ok"]);
});
