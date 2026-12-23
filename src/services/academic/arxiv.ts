import { SaxesParser } from "saxes";
import { XenoError } from "../../core/types.js";
import { arxivId, date, identifiers, link, paperText, type PaperSource } from "./metadata.js";

const ATOM = "http://www.w3.org/2005/Atom";
const ARXIV = "http://arxiv.org/schemas/atom";
const OPENSEARCH = "http://a9.com/-/spec/opensearch/1.1/";
const FIELD_LIMIT = 16000;

function invalidXml(): never {
  throw new XenoError("academic_bad_schema", "Invalid academic XML response.", 502);
}

type Element = { uri: string; local: string; text: string };
type Entry = { authors: string[]; id?: string; title?: string; summary?: string; published?: string; doi?: string; pdf?: string; alternate?: string };

function arxivLink(value: unknown, format: "abs" | "pdf"): string | undefined {
  const url = link(value);
  if (!url || !arxivId(url) || !new URL(url).pathname.startsWith("/" + format + "/")) return;
  return url.replace(/^http:/, "https:");
}

export function parseArxiv(body: string, limit: number) {
  const stack: Element[] = [];
  const records: PaperSource[] = [];
  const parser = new SaxesParser({ xmlns: true });
  let entry: Entry | undefined;
  let total: number | undefined;
  let dropped = 0;
  let root = false;

  parser.on("error", invalidXml);
  parser.on("doctype", invalidXml);
  parser.on("opentag", ({ uri, local, attributes }) => {
    if (stack.length >= 24) invalidXml();
    if (stack.length === 0) {
      if (uri !== ATOM || local !== "feed") invalidXml();
      root = true;
    }
    const direct = stack.length === 2 && entry && uri === ATOM;
    if (stack.length === 1 && uri === ATOM && local === "entry") entry = { authors: [] };
    if (direct && entry && local === "link") {
      const href = attributes.href?.value;
      if (attributes.title?.value === "pdf") entry.pdf = href;
      if (attributes.rel?.value === "alternate") entry.alternate = href;
    }
    stack.push({ uri, local, text: "" });
  });
  const append = (text: string) => {
    const current = stack.at(-1);
    if (current && current.text.length < FIELD_LIMIT) current.text += text.slice(0, FIELD_LIMIT - current.text.length);
  };
  parser.on("text", append);
  parser.on("cdata", append);
  parser.on("closetag", () => {
    const field = stack.pop()!;
    const parent = stack.at(-1);
    if (stack.length === 1 && field.uri === OPENSEARCH && field.local === "totalResults" && /^\d+$/.test(field.text.trim())) {
      total = Number(field.text.trim());
    }
    if (!entry) return;
    if (stack.length === 3 && parent?.uri === ATOM && parent.local === "author" && field.uri === ATOM && field.local === "name") {
      const name = paperText(field.text, 240);
      if (name && entry.authors.length < 50) entry.authors.push(name);
    }
    if (stack.length === 2 && parent?.local === "entry" && parent.uri === ATOM) {
      if (field.uri === ATOM && (field.local === "id" || field.local === "title" ||
          field.local === "summary" || field.local === "published")) entry[field.local] = field.text;
      if (field.uri === ARXIV && field.local === "doi") entry.doi = field.text;
    }
    if (stack.length !== 1 || field.uri !== ATOM || field.local !== "entry") return;
    const title = paperText(entry.title);
    const id = arxivId(entry.id);
    if (!id && (title?.toLowerCase() === "error" || [entry.id, entry.alternate].some(value =>
      /^https?:\/\/(?:export\.)?arxiv\.org\/api\/errors(?:[#/?]|$)/i.test(value?.trim() ?? "")))) {
      throw new XenoError("academic_provider_error", "arXiv returned an error entry.", 502);
    }
    if (!title || !id) {
      dropped++;
    } else if (records.length < limit) {
      const published = date(entry.published?.slice(0, 10));
      records.push({
        provider: "arxiv", title, authors: entry.authors.length ? entry.authors : undefined,
        year: published ? Number(published.slice(0, 4)) : undefined, date: published,
        abstract: paperText(entry.summary, 12000), ...identifiers([entry.doi], [entry.id]),
        canonicalUrl: `https://arxiv.org/abs/${id.id}`,
        sourceUrl: arxivLink(entry.id, "abs") ?? arxivLink(entry.alternate, "abs"),
        openAccessPdf: arxivLink(entry.pdf, "pdf"),
        sourceId: id.id + (id.version ? `v${id.version}` : "")
      });
    }
    entry = undefined;
  });

  parser.write(body).close();
  if (!root || (!records.length && (dropped || total !== 0))) invalidXml();
  return { records, partial: dropped > 0 };
}

export function crossrefAbstract(input: unknown): string | undefined {
  if (typeof input !== "string" || input.length > 32000) return;
  if (!/[<&]/.test(input)) return paperText(input, 12000);
  const parser = new SaxesParser({ fragment: true });
  let text = "";
  let depth = 0;
  parser.on("error", invalidXml);
  parser.on("doctype", invalidXml);
  parser.on("opentag", () => { if (++depth > 24) invalidXml(); });
  parser.on("closetag", tag => {
    depth--;
    if (/(?:^|:)(?:p|title|sec)$/.test(tag.name)) text += " ";
  });
  parser.on("text", chunk => { text += chunk; });
  parser.on("cdata", chunk => { text += chunk; });
  try {
    parser.write(input).close();
    return paperText(text, 12000);
  } catch {
    return undefined;
  }
}
