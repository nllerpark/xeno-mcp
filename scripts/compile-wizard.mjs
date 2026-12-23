#!/usr/bin/env node
/**
 * XENO / XENOMORPH — Fork-friendly local OpenAPI-to-MCP compiler & entrypoint generator CLI.
 * Compiles an OpenAPI 3.0/3.1 (JSON/YAML) or validated Swagger 2.0 spec + explicit operator policy
 * through the real fail-closed `compileOpenApiToIR`, emitting:
 *   - compiled-ir.json
 *   - node-entrypoint.mjs (Node SQLite host wired to CompiledApiServiceAdapter)
 *   - worker-entrypoint.ts (Cloudflare Worker + XenoLedgerDO SQLite DO wired to CompiledApiServiceAdapter)
 *   - wrangler.compiled.jsonc (Cloudflare Worker config; zero KV, no hardcoded secrets/origins)
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

function parseArgs(argv) {
  const opts = {
    spec: "",
    policy: "",
    out: ""
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--spec" && argv[i + 1]) opts.spec = argv[++i];
    else if (arg === "--policy" && argv[i + 1]) opts.policy = argv[++i];
    else if (arg === "--out" && argv[i + 1]) opts.out = argv[++i];
    else if (arg === "--help" || arg === "-h") {
      console.log(
        "Usage: node scripts/compile-wizard.mjs --spec <openapi.json|yaml> --policy <xeno.compiler.json> --out <output-dir>"
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown or incomplete argument: ${arg}`);
    }
  }
  if (!opts.spec || !opts.policy || !opts.out) {
    throw new Error("--spec, --policy, and --out are all required");
  }
  return opts;
}

function collectRequiredSecretRefs(ir) {
  const refs = ["XENO_BOOTSTRAP_TOKEN_HASH"];
  if (ir.auth.type === "bearer" || ir.auth.type === "apiKeyHeader" || ir.auth.type === "apiKeyAuthorization") {
    refs.push(ir.auth.secretRef);
  } else if (ir.auth.type === "oauth2AuthorizationCode") {
    refs.push("XENO_STORAGE_KEY", ir.auth.clientIdSecretRef);
    if (ir.auth.clientSecretRef) refs.push(ir.auth.clientSecretRef);
  }
  return [...new Set(refs)];
}

function generateNodeEntrypoint(ir, secretRefs) {
  const usesOAuth2 = ir.auth.type === "oauth2AuthorizationCode";
  return `#!/usr/bin/env node
/**
 * Generated XENO Node.js SQLite host entrypoint for compiled service '${ir.serviceId}'.
 * Reads credentials strictly from environment secret references; zero embedded secrets.
 * Uses DNS-to-connect IP pinning (NodeDnsPinnedHttpTransport) and optional monotonic rollback witness.
 */
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import {
  CompiledApiServiceAdapter,
  createCompiledEgressTransport,
  FileMonotonicRollbackWitness,
  resolveDomains,
  NodeDnsPinnedHttpTransport,
  NodeSqliteDriver,
  RecordSecretStore,
  RedactingLogger,
  SqlAtomicStateStore,
  startNodeXenoHost${usesOAuth2 ? ",\n  SystemClock,\n  UpstreamOAuth2Manager,\n  WebCryptoProvider" : ""}
} from "../../dist/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const ir = JSON.parse(readFileSync(join(here, "compiled-ir.json"), "utf8"));

const host = process.env.XENO_HOST ?? "127.0.0.1";
const port = Number(process.env.XENO_PORT ?? "8787");
const domainFile = process.env.XENO_DOMAIN_CONFIG_FILE;
if (domainFile !== undefined && process.env.XENO_DOMAIN_CONFIG !== undefined) throw new Error("Choose one domain source");
const domains = resolveDomains({ ...process.env, XENO_DOMAIN_CONFIG: domainFile === undefined ? process.env.XENO_DOMAIN_CONFIG : readFileSync(domainFile, "utf8") }, \`http://\${host}:\${port}\`);
const dbPath = resolve(process.cwd(), process.env.XENO_DB_PATH ?? ".xeno-data/${ir.serviceId}.sqlite");
const rollbackWitness = process.env.XENO_ROLLBACK_WITNESS_PATH
  ? new FileMonotonicRollbackWitness(resolve(process.cwd(), process.env.XENO_ROLLBACK_WITNESS_PATH))
  : undefined;
const allowedMcpOrigins = process.env.XENO_ALLOWED_MCP_ORIGINS
  ? process.env.XENO_ALLOWED_MCP_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean)
  : undefined;

const secretRefNames = ${JSON.stringify([...new Set([...secretRefs, "XENO_STORAGE_KEY", "XENO_ADMIN_TOKEN_HASH"])])};
const secretValues = Object.fromEntries(secretRefNames.map((k) => [k, process.env[k]]));
const secrets = new RecordSecretStore(secretValues);
const logger = new RedactingLogger(undefined, () =>
  Object.values(secretValues).filter((v) => typeof v === "string" && v.length > 0)
);

const driver = new NodeSqliteDriver(dbPath);
const store = new SqlAtomicStateStore(driver, rollbackWitness ? { rollbackWitness } : undefined);
const httpTransport = createCompiledEgressTransport(ir, {
  transportFactory: (rules) => new NodeDnsPinnedHttpTransport({ rules })
});

${
  usesOAuth2
    ? `const upstreamOAuth2 = new UpstreamOAuth2Manager({
  config: {
    providerId: ir.serviceId,
    issuer: ir.auth.issuer,
    authorizationEndpoint: ir.auth.authorizationUrl,
    tokenEndpoint: ir.auth.tokenUrl,
    redirectUri: \`\${domains.adminOrigin}/admin/upstream/callback\`,
    clientIdSecretRef: ir.auth.clientIdSecretRef,
    ...(ir.auth.clientSecretRef ? { clientSecretRef: ir.auth.clientSecretRef } : {}),
    allowedScopes: ir.auth.allowedScopes,
    requireIssParam: ir.auth.requireIssParam === true
  },
  store,
  secrets,
  crypto: new WebCryptoProvider(),
  clock: new SystemClock(),
  http: new NodeDnsPinnedHttpTransport({ rules: ir.oauthTokenEgressRules }),
  logger
});
const serviceAdapter = new CompiledApiServiceAdapter(ir, { upstreamOAuth2 });`
    : `const serviceAdapter = new CompiledApiServiceAdapter(ir);`
}

const running = await startNodeXenoHost({
  ...domains,
  dbPath,
  driver,
  store,
  ...(allowedMcpOrigins ? { allowedMcpOrigins } : {}),
  host,
  port,
  serviceAdapter,
  secrets,
  http: httpTransport,
  connectionHttp: (rules) => new NodeDnsPinnedHttpTransport({ rules }),
  logger
});

logger.info("xeno_compiled_node_host_started", {
  service: ir.serviceId,
  listenUrl: running.listenUrl,
  mcpResource: running.app.canonicalResource
});
`;
}

function generateWorkerEntrypoint(ir, secretRefs) {
  const usesOAuth2 = ir.auth.type === "oauth2AuthorizationCode";
  const bindingRefs = [...new Set([...secretRefs, "XENO_STORAGE_KEY", "XENO_ADMIN_TOKEN_HASH"])];
  const envSecretProps = bindingRefs
    .map((k) => `  ${k}?: string;`)
    .join("\n");

  return `/**
 * Generated XENO Cloudflare Worker + SQLite Durable Object entrypoint for '${ir.serviceId}'.
 * Uses Durable Object SQLite transactions only (zero KV) and Worker secret bindings only.
 */
import irJson from "./compiled-ir.json";
import { CompiledApiServiceAdapter, createCompiledEgressTransport } from "../../src/compiler/runtime-adapter.js";
import type { CompiledServiceIR } from "../../src/compiler/ir.js";
import { WebCryptoProvider } from "../../src/core/crypto.js";
import { resolveDomains, type DomainBindings } from "../../src/core/domains.js";
import type { XenoApp } from "../../src/core/host.js";
import { PinnedEgressTransport, RecordSecretStore, RedactingLogger, SystemClock } from "../../src/core/runtime.js";
import { SqlAtomicStateStore } from "../../src/core/sql-store.js";
${usesOAuth2 ? `import { UpstreamOAuth2Manager } from "../../src/core/upstream-oauth2.js";\n` : ""}import { DurableObjectSqlDriver, type DurableObjectSqlStorageLike } from "../../src/hosts/cloudflare/do-sql-driver.js";
import { createXenoApp } from "../../src/server/app.js";

const COMPILED_IR = irJson as unknown as CompiledServiceIR;

export interface CompiledWorkerEnv extends DomainBindings {
  XENO_LEDGER: DurableObjectNamespace;
  XENO_ALLOWED_MCP_ORIGINS?: string;
${envSecretProps}
}

export class XenoLedgerDO {
  private readonly app: XenoApp;

  constructor(state: DurableObjectState, env: CompiledWorkerEnv) {
    const domains = resolveDomains(env);
    const secretValues: Record<string, string | undefined> = {
${bindingRefs.map((k) => `      ${k}: env.${k}`).join(",\n")}
    };
    const driver = new DurableObjectSqlDriver(state.storage as unknown as DurableObjectSqlStorageLike);
    const store = new SqlAtomicStateStore(driver);
    const secrets = new RecordSecretStore(secretValues);
    const crypto = new WebCryptoProvider();
    const clock = new SystemClock();
    const logger = new RedactingLogger(undefined, () =>
      Object.values(secretValues).filter((v): v is string => typeof v === "string" && v.length > 0)
    );
${
  usesOAuth2
    ? `    const auth = COMPILED_IR.auth;
    if (auth.type !== "oauth2AuthorizationCode") {
      throw new Error("Expected oauth2AuthorizationCode IR");
    }
    const upstreamOAuth2 = new UpstreamOAuth2Manager({
      config: {
        providerId: COMPILED_IR.serviceId,
        issuer: auth.issuer,
        authorizationEndpoint: auth.authorizationUrl,
        tokenEndpoint: auth.tokenUrl,
        redirectUri: \`\${domains.adminOrigin}/admin/upstream/callback\`,
        clientIdSecretRef: auth.clientIdSecretRef,
        ...(auth.clientSecretRef ? { clientSecretRef: auth.clientSecretRef } : {}),
        allowedScopes: auth.allowedScopes,
        requireIssParam: auth.requireIssParam === true
      },
      store,
      secrets,
      crypto,
      clock,
      logger
    });
    const serviceAdapter = new CompiledApiServiceAdapter(COMPILED_IR, { upstreamOAuth2 });`
    : `    const serviceAdapter = new CompiledApiServiceAdapter(COMPILED_IR);`
}

    const allowedMcpOrigins = env.XENO_ALLOWED_MCP_ORIGINS
      ? env.XENO_ALLOWED_MCP_ORIGINS.split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : undefined;

    this.app = createXenoApp({
      hostName: "cloudflare-workers-do-compiled",
      ...domains,
      ...(allowedMcpOrigins ? { allowedMcpOrigins } : {}),
      store,
      secrets,
      clock,
      crypto,
      http: createCompiledEgressTransport(COMPILED_IR),
      connectionHttp: (rules) => new PinnedEgressTransport({ rules }),
      logger,
      serviceAdapter
    });
  }

  async fetch(request: Request): Promise<Response> {
    return this.app.fetch(request);
  }
}

export default {
  async fetch(request: Request, env: CompiledWorkerEnv): Promise<Response> {
    const id = env.XENO_LEDGER.idFromName("xeno-primary");
    const stub = env.XENO_LEDGER.get(id);
    return stub.fetch(request as unknown as Parameters<DurableObjectStub["fetch"]>[0]) as unknown as Promise<Response>;
  }
};
`;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const compilerModUrl = pathToFileURL(resolve(process.cwd(), "dist/compiler/compile.js")).href;
  const provedCoreUrl = pathToFileURL(resolve(process.cwd(), "dist/verified/proved-core.js")).href;
  const provedImplUrl = pathToFileURL(resolve(process.cwd(), "dist/verified/proved-impl.js")).href;
  const provedCodecsUrl = pathToFileURL(resolve(process.cwd(), "dist/verified/proved-phase9-codecs.js")).href;
  const provedP10Url = pathToFileURL(resolve(process.cwd(), "dist/verified/proved-phase10-runtime.js")).href;
  const { compileOpenApiToIR } = await import(compilerModUrl);
  const { verifyWizardBundlePolicy } = await import(provedCoreUrl);
  const { renderWranglerJsoncProved } = await import(provedImplUrl);
  const { validateCliScaffoldProved } = await import(provedCodecsUrl);
  const { validateCliEntrypointTemplateProved } = await import(provedP10Url);

  const specRaw = readFileSync(resolve(process.cwd(), opts.spec), "utf8");
  const policyRaw = readFileSync(resolve(process.cwd(), opts.policy), "utf8");
  const policy = JSON.parse(policyRaw);

  const ir = compileOpenApiToIR(specRaw, policy, "auto");
  if (ir.operations.some(op => op.batchEffect !== undefined)) {
    throw new Error("Batch effects require the unified connection control plane");
  }
  const secretRefs = collectRequiredSecretRefs(ir);
  const wranglerText = renderWranglerJsoncProved(ir.serviceId);
  const wranglerObj = JSON.parse(wranglerText);

  const hasKvBinding = Boolean(wranglerObj.kv_namespaces && wranglerObj.kv_namespaces.length > 0);
  const usesSqliteDo =
    Array.isArray(wranglerObj.migrations) &&
    wranglerObj.migrations.some(
      (m) => Array.isArray(m.new_sqlite_classes) && m.new_sqlite_classes.includes("XenoLedgerDO")
    );
  const scaffoldCheck = validateCliScaffoldProved({
    serviceId: ir.serviceId,
    secretRefs,
    hasKvBinding,
    usesSqliteDo,
    hasPlaintextSecret: false
  });
  if (!scaffoldCheck.accept) {
    throw new Error(`Verified CLI scaffold gate rejected output (${scaffoldCheck.reason})`);
  }

  // Authoritative Lean-proved installer bundle policy gate (`verifyWizardBundlePolicy`)
  const bundleDecision = verifyWizardBundlePolicy({
    opCount: ir.operations.length,
    hasKvBinding,
    usesSqliteDo,
    hasEmbeddedPlaintextSecret: false,
    hasWriteOp: ir.operations.some((o) => o.effect === "write"),
    allowWritePolicy: policy.allowWrite === true
  });
  if (!bundleDecision.accept) {
    throw new Error(`Verified wizard bundle policy rejected output (${bundleDecision.reason})`);
  }

  const nodeEntrypointCode = generateNodeEntrypoint(ir, secretRefs);
  const workerEntrypointCode = generateWorkerEntrypoint(ir, secretRefs);
  for (const [label, code] of [
    ["node-entrypoint.mjs", nodeEntrypointCode],
    ["worker-entrypoint.ts", workerEntrypointCode]
  ]) {
    const tplCheck = validateCliEntrypointTemplateProved(code);
    if (!tplCheck.accept) {
      throw new Error(`Verified CLI template guard rejected ${label} (${tplCheck.reason})`);
    }
  }

  const outDir = resolve(process.cwd(), opts.out);
  mkdirSync(outDir, { recursive: true });

  writeFileSync(join(outDir, "compiled-ir.json"), JSON.stringify(ir, null, 2) + "\n", "utf8");
  writeFileSync(join(outDir, "node-entrypoint.mjs"), nodeEntrypointCode, "utf8");
  writeFileSync(join(outDir, "worker-entrypoint.ts"), workerEntrypointCode, "utf8");
  writeFileSync(join(outDir, "wrangler.compiled.jsonc"), wranglerText + "\n", "utf8");

  console.log(`Compiled '${ir.serviceId}' (${ir.operations.length} allowlisted tool(s)) into ${outDir}`);
  console.log(`Tools: ${ir.operations.map((o) => o.toolName).join(", ")}`);
  console.log(`Required host secret references (provision via env / wrangler secret put; never commit):`);
  for (const ref of secretRefs) {
    console.log(`  - ${ref}`);
  }
}

main().catch((err) => {
  console.error("Compiler generator failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
