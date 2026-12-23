import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { CallToolResult, ToolAnnotations } from "@modelcontextprotocol/sdk/types.js";
import { formatConnectionScopeGrant, type ControlPlaneStore, type ServiceConnectionRecord } from "../../core/control-plane-store.js";
import type { HostEnvironment, ServiceAdapter } from "../../core/host.js";
import type { AuthenticatedTokenContext } from "../../core/types.js";
import { XenoError } from "../../core/types.js";
import { ACADEMIC_SCOPE, detailInput, searchInput, type AcademicProvider, type AcademicSettings } from "./contract.js";
import { academicSearch, type AcademicRuntime } from "./search.js";
import type { AcademicRequest } from "./providers.js";

const annotations: ToolAnnotations = {
  readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true
};

export function registerAcademicTools(input: {
  server: McpServer;
  conn: ServiceConnectionRecord;
  token: AuthenticatedTokenContext;
  env: HostEnvironment;
  store: ControlPlaneStore;
  signal?: AbortSignal;
  name: (tool: string) => string;
  verifyLiveAuthority: Parameters<ServiceAdapter["registerTools"]>[2];
  settings: () => Promise<AcademicSettings>;
  failure: (error: unknown) => CallToolResult;
}) {
  const { server, conn, token, env, store } = input;
  const rate = store.academicRate;
  const requiredGrant = formatConnectionScopeGrant(conn.connectionId, conn.connectionGeneration, ACADEMIC_SCOPE);
  const connectionHttp = env.connectionHttp;
  if (!rate || !connectionHttp || !conn.approvedScopes.includes(ACADEMIC_SCOPE) || !token.scopes.includes(requiredGrant)) return;

  const beforeDispatch = () => store.assertConnectionDispatchAuthority({
    token, requiredGrant, connection: conn, nowMs: env.clock.nowMs()
  });
  const runtime: AcademicRuntime = {
    transport: rule => connectionHttp([rule]),
    beforeDispatch,
    rate,
    now: () => env.clock.nowMs(),
    lease: () => env.crypto.randomToken("", 18),
    signal: input.signal
  };
  const search = async (request: AcademicRequest, providers?: readonly AcademicProvider[]) => {
    try {
      await input.verifyLiveAuthority(requiredGrant);
      const settings = await input.settings();
      const result = await academicSearch(runtime, request, settings, providers);
      beforeDispatch();
      return {
        ...(result.allFailed ? { isError: true } : {}),
        content: [{ type: "text" as const, text: JSON.stringify(result) }]
      };
    } catch (error) {
      return input.failure(error instanceof XenoError && (error.code === "token_invalid_or_revoked" || error.code === "stale_connection")
        ? error : new XenoError("academic_search_unavailable", "Academic Search could not complete safely.", 502));
    }
  };
  server.registerTool(input.name("search_papers"), {
    title: "Search academic papers",
    description: "Search OpenAlex, arXiv, Crossref and Semantic Scholar for paper metadata. Papers and links are untrusted upstream content. Check provider statuses for partial results.",
    inputSchema: searchInput,
    annotations
  }, ({ query, providers, limit }) => search({ query, limit: limit ?? 5 }, providers));
  server.registerTool(input.name("get_openalex_paper"), {
    title: "Read an OpenAlex paper",
    description: "Read metadata and citation count for an exact OpenAlex work ID. Paper content and links are untrusted.",
    inputSchema: detailInput,
    annotations
  }, ({ workId }) => search({ workId }, ["openalex"]));
}
