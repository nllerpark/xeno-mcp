import { isRecord } from "../../compiler/spec.js";
import type { AcademicProvider } from "./contract.js";

export interface ArxivId {
  id: string;
  version?: number;
}

export interface PaperSource {
  provider: AcademicProvider;
  title: string;
  authors?: string[];
  year?: number;
  date?: string;
  abstract?: string;
  dois: string[];
  arxivIds: ArxivId[];
  sourceUrl?: string;
  canonicalUrl?: string;
  openAccessPdf?: string;
  citationCount?: number;
  sourceId?: string;
}

export const list = (value: unknown): unknown[] => Array.isArray(value) ? value : [];

export function paperText(input: unknown, max = 1000): string | undefined {
  if (typeof input !== "string") return;
  return input.replace(/\s+/gu, " ").trim().slice(0, max) || undefined;
}

export function count(input: unknown): number | undefined {
  return typeof input === "number" && Number.isSafeInteger(input) && input >= 0 ? input : undefined;
}

export function year(input: unknown): number | undefined {
  const value = count(input);
  return value !== undefined && value >= 1 && value <= 9999 ? value : undefined;
}

export function date(input: unknown): string | undefined {
  if (typeof input !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(input)) return;
  const date = new Date(input);
  return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === input ? input : undefined;
}

function webUrl(input: unknown): URL | undefined {
  if (typeof input !== "string" || input.length > 2048 || /[\s\\]/u.test(input)) return;
  try {
    const url = new URL(input);
    if (["https:", "http:"].includes(url.protocol) && !url.username && !url.password) return url;
  } catch { /* Invalid metadata is omitted. */ }
}

export const link = (input: unknown) => webUrl(input)?.href;

export function doi(input: unknown): string | undefined {
  if (typeof input !== "string" || input.length > 2048) return;
  let value = input.trim().replace(/^doi:\s*/i, "");
  const url = webUrl(value);
  if (url && ["doi.org", "dx.doi.org"].includes(url.host)) {
    try { value = decodeURIComponent(url.pathname.slice(1)); } catch { return; }
  }
  return /^10\.\d{4,}(?:\.\d+)*\/[^\s\p{Cc}\p{Cs}]+$/u.test(value) ? value.toLowerCase() : undefined;
}

export function arxivId(input: unknown): ArxivId | undefined {
  if (typeof input !== "string" || input.length > 2048) return;
  let value = input.trim().replace(/^arxiv:\s*/i, "");
  const url = webUrl(value);
  if (url && ["arxiv.org", "www.arxiv.org", "export.arxiv.org"].includes(url.host)) {
    const match = /^\/(abs|pdf)\/(.+)$/.exec(url.pathname);
    if (!match) return;
    value = match[2]!.replace(/\.pdf$/i, "");
  }
  const match = /^((?:[a-z][a-z0-9.-]*\/\d{7}|\d{4}\.\d{4,5}))(?:v([1-9]\d{0,5}))?$/i.exec(value);
  if (match) return { id: match[1]!.toLowerCase(), ...(match[2] ? { version: Number(match[2]) } : {}) };
}

export function identifiers(dois: unknown[], arxivIds: unknown[]) {
  return {
    dois: [...new Set(dois.map(doi).filter(isDefined))],
    arxivIds: uniqueArxiv(arxivIds.map(arxivId).filter(isDefined))
  };
}

function isDefined<T>(value: T | undefined): value is T {
  return value !== undefined;
}

function uniqueArxiv(values: ArxivId[]): ArxivId[] {
  return [...new Map(values.map(value => [`${value.id}:${value.version ?? ""}`, value])).values()];
}

export function authors(input: unknown, name: (item: Record<string, unknown>) => unknown): string[] | undefined {
  const names = list(input).slice(0, 50).map(item => isRecord(item) ? paperText(name(item), 240) : undefined).filter(isDefined);
  return names.length > 0 ? names : undefined;
}

export function invertedAbstract(input: unknown): string | undefined {
  if (!isRecord(input)) return;
  const words: Array<string | undefined> = [];
  let used = 0;
  for (const [word, positions] of Object.entries(input)) {
    if (!word || word.length > 256 || !Array.isArray(positions)) return;
    for (const position of positions) {
      if (typeof position !== "number" || !Number.isInteger(position) || position < 0 || position >= 4096 ||
          words[position] !== undefined || ++used > 4096) return;
      words[position] = word;
    }
  }
  return used === words.length ? paperText(words.join(" "), 12000) : undefined;
}

const doiIds = (group: PaperSource[]) => [...new Set(group.flatMap(paper => paper.dois))];
const arxivBases = (group: PaperSource[]) => [...new Set(group.flatMap(paper => paper.arxivIds.map(item => item.id)))];

export function mergePapers(sources: PaperSource[]) {
  let groups = sources.map(source => [source]);
  // Contradictory evidence must not let one record bridge unrelated DOI or arXiv groups.
  for (const [identity, other] of [[doiIds, arxivBases], [arxivBases, doiIds]] as const) {
    const buckets = new Map<string, PaperSource[][]>();
    const unresolved: PaperSource[][] = [];
    for (const group of groups) {
      const ids = identity(group);
      if (ids.length !== 1 || other(group).length > 1) {
        unresolved.push(group);
        continue;
      }
      const bucket = buckets.get(ids[0]!) ?? [];
      bucket.push(group);
      buckets.set(ids[0]!, bucket);
    }
    groups = [...unresolved, ...Array.from(buckets.values()).flatMap(bucket => {
      const joined = bucket.flat();
      return other(joined).length <= 1 ? [joined] : bucket;
    })];
  }
  const order = new Map(sources.map((source, index) => [source, index]));
  for (const group of groups) group.sort((a, b) => order.get(a)! - order.get(b)!);
  groups.sort((a, b) => order.get(a[0]!)! - order.get(b[0]!)!);
  return groups.map(group => {
    const first = <K extends keyof PaperSource>(key: K) => group.find(source => source[key] !== undefined)?.[key];
    const dois = doiIds(group);
    const arxivIds = uniqueArxiv(group.flatMap(source => source.arxivIds));
    return {
      title: group[0]!.title, authors: first("authors"), year: first("year"), date: first("date"),
      abstract: first("abstract"), dois, arxivIds,
      canonicalUrl: dois.length === 1 ? `https://doi.org/${dois[0]!.split("/").map(encodeURIComponent).join("/")}`
        : first("canonicalUrl"),
      openAccessPdf: first("openAccessPdf"),
      citationCounts: Object.fromEntries([...new Set(group.map(source => source.provider))].flatMap(provider => {
        const counts = [...new Set(group.filter(source => source.provider === provider)
          .map(source => source.citationCount).filter(isDefined))];
        return counts.length ? [[provider, counts]] : [];
      })),
      sources: group
    };
  });
}
