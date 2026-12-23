import { z } from "zod";
import type { CompilerPolicy } from "../../compiler/ir.js";
import { XenoError } from "../../core/types.js";

export const ACADEMIC_MODE = "academic_search" as const;
export const ACADEMIC_SCOPE = "academic:read";
export const ACADEMIC_SUBJECT = "public-literature";
export const PROVIDERS = ["openalex", "arxiv", "crossref", "semantic_scholar"] as const;
export type AcademicProvider = typeof PROVIDERS[number];
export const PROVIDER_NAMES: Record<AcademicProvider, string> = {
  openalex: "OpenAlex", arxiv: "arXiv", crossref: "Crossref", semantic_scholar: "Semantic Scholar"
};

const key = z.string().regex(/^[!-~]{1,512}$/);
const settingsSchema = z.strictObject({
  openAlexKey: key.optional(),
  semanticScholarKey: key.optional(),
  crossrefKey: key.optional(),
  crossrefEmail: z.email().max(254).optional()
});
export type AcademicSettings = z.infer<typeof settingsSchema>;
export const ACADEMIC_FIELDS = ["openAlexKey", "semanticScholarKey", "crossrefKey", "crossrefEmail"] as const;

export function academicSettings(input: unknown): AcademicSettings {
  const result = settingsSchema.safeParse(input);
  if (!result.success) throw new XenoError("invalid_academic_settings", "Enter a valid API key or contact email.", 400);
  return result.data;
}

export const searchInput = z.strictObject({
  query: z.string().trim().min(1).max(240).regex(/^[^\p{Cc}]+$/u).describe("Paper search text"),
  providers: z.array(z.enum(PROVIDERS)).min(1).max(4)
    .refine(values => new Set(values).size === values.length).optional()
    .describe("Providers to search. By default, searches all four."),
  limit: z.number().int().min(1).max(10).optional().describe("Results per provider, default 5, maximum 10")
});
export const openAlexId = /^W[1-9]\d{0,19}$/;
export const detailInput = z.strictObject({
  workId: z.string().regex(openAlexId).describe("OpenAlex work ID, for example W2741809807")
});

// The connection uses the compiled contract for scope, read classification and tool metadata.
// The managed adapter supplies the federated request and response handling.
export const academicPolicy: CompilerPolicy = {
  serviceId: "academic",
  baseOrigin: "https://api.openalex.org",
  basePath: "/",
  auth: { type: "none" },
  allowWrite: false,
  operations: [
    { operationKey: "searchPapers", effect: "read", toolName: "search_papers", requiredScope: ACADEMIC_SCOPE },
    { operationKey: "getOpenAlexPaper", effect: "read", toolName: "get_openalex_paper", requiredScope: ACADEMIC_SCOPE }
  ]
};

const ok = { "200": { description: "Paper metadata" } };
export const academicSpec = {
  openapi: "3.1.0",
  info: { title: "Academic Search", version: "1.0.0" },
  servers: [{ url: academicPolicy.baseOrigin }],
  paths: {
    "/works": { get: { operationId: "searchPapers", summary: "Search academic papers", responses: ok } },
    "/works/{workId}": { get: {
      operationId: "getOpenAlexPaper", summary: "Read a paper by OpenAlex work ID", responses: ok,
      parameters: [{ name: "workId", in: "path", required: true,
        schema: { type: "string", maxLength: 21, pattern: openAlexId.source } }]
    } }
  }
};
