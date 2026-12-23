import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { build } from "esbuild";
import { convertV4MiniflareOptions, Miniflare } from "miniflare";
import { expect, it } from "vitest";
import { compileOpenApiToIR } from "../src/compiler/compile.js";
import { SqlAtomicStateStore, type SqlParam } from "../src/core/sql-store.js";
import { NodeSqliteDriver } from "../src/hosts/node/sqlite-driver.js";
import { MAX_CONTROL_PLANE_CONNECTIONS, PROVED_CONTROL_PLANE_SQL } from "../src/verified/proved-control-plane.js";

// The deployed schema before the migration. In particular, the alias constraint is inline.
const legacyDdl = "CREATE TABLE IF NOT EXISTS service_connections (connection_id TEXT PRIMARY KEY, owner_principal TEXT NOT NULL, alias TEXT NOT NULL, provider_id TEXT NOT NULL, display_name TEXT NOT NULL, provider_subject TEXT NOT NULL, auth_mode TEXT NOT NULL, compiled_ir_json TEXT NOT NULL, approved_scopes_json TEXT NOT NULL, encrypted_credential_json TEXT, credential_expires_at_ms INTEGER, credential_version INTEGER NOT NULL DEFAULT 1, connection_generation INTEGER NOT NULL DEFAULT 1, status TEXT NOT NULL, created_at_ms INTEGER NOT NULL, updated_at_ms INTEGER NOT NULL, UNIQUE(owner_principal, alias))";
const schemas = [
  { name: "inline UNIQUE alone", ddl: [legacyDdl] },
  { name: "inline UNIQUE plus partial index", ddl: [legacyDdl,
    "CREATE UNIQUE INDEX service_connections_live_owner_alias ON service_connections (owner_principal, alias) WHERE status != 'deleted'"] }
];
const needsAliasMigration = PROVED_CONTROL_PLANE_SQL.SELECT_SERVICE_CONNECTION_ALIAS_MIGRATION_NEEDED.sql;
const needsContractMigration = PROVED_CONTROL_PLANE_SQL.SELECT_CONNECTION_CONTRACT_MIGRATION_NEEDED.sql;
const seedSql = "INSERT INTO service_connections VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
const readSql = "SELECT * FROM service_connections ORDER BY connection_id";
const owner = "operator:synthetic:owner";
const scope = "clickup:read";
const compiledIr = compileOpenApiToIR(readFileSync("examples/api/clickup-combined/openapi.json", "utf8"),
  JSON.parse(readFileSync("examples/api/clickup-combined/policy.json", "utf8")));
const oldConnections = [
  ["conn_0000000000000001", "clickup_personal", "deleted", null, null],
  ["conn_0000000000000002", "clickup_survivor", "active", "synthetic-ciphertext", 9000],
  ["conn_0000000000000003", "clickup_disabled", "disabled", "synthetic-disabled-ciphertext", 8000],
  ["conn_0000000000000004", "clickup_reauth", "needs_reauth", null, null]
] as const;
const occupiedAliases = oldConnections.filter(([, , status]) => status !== "deleted").map(([, alias]) => alias);
const oldRecords: SqlParam[][] = oldConnections.map(([id, alias, status, ciphertext, expiry]) => [
  id, owner, alias, "clickup", "Synthetic account", "subject:" + alias, "api_key_authorization",
  JSON.stringify(compiledIr), JSON.stringify([scope]), ciphertext, expiry, 3, 7, status, 1000, 2000
]);

const replacementInput = {
  connectionId: "conn_0000000000000005", ownerPrincipal: owner, alias: "clickup_personal", providerId: "clickup",
  displayName: "Synthetic replacement", providerSubject: "subject:replacement", authMode: "api_key_authorization",
  compiledIr, approvedScopes: [scope], encryptedCredentialJson: "synthetic-new-ciphertext",
  credentialExpiresAtMs: null, nowMs: 3000
} as const;
const overflowId = "conn_ffffffffffffffff";
const fillerId = (i: number) => `conn_${(100 + i).toString(16).padStart(16, "0")}`;

it.each(schemas)("migrates a persisted Node database with $name and initializes contract revisions", async ({ ddl }) => {
  const temp = mkdtempSync(join(tmpdir(), "xeno-node-alias-migration-"));
  const file = join(temp, "state.sqlite");
  let driver: NodeSqliteDriver | undefined;
  try {
    driver = new NodeSqliteDriver(file);
    for (const stmt of ddl) driver.exec(stmt);
    for (const row of oldRecords) driver.run(seedSql, row);
    const before = driver.all(readSql);
    const migrated = before.map(row => ({ ...row, contract_revision: 1 }));
    driver.close();
    driver = undefined;

    class FailingIndexDriver extends NodeSqliteDriver {
      override exec(sql: string): void {
        if (sql.startsWith("CREATE UNIQUE INDEX IF NOT EXISTS service_connections_live_owner_alias")) {
          throw new Error("Injected alias index failure");
        }
        super.exec(sql);
      }
    }
    driver = new FailingIndexDriver(file);
    expect(() => new SqlAtomicStateStore(driver!)).toThrow("Injected alias index failure");
    expect(driver.all(readSql)).toEqual(before);
    expect(driver.get<{ sql: string }>("SELECT sql FROM sqlite_master WHERE name = 'service_connections'")?.sql)
      .toContain("UNIQUE(owner_principal, alias)");
    driver.close();
    driver = undefined;

    driver = new NodeSqliteDriver(file);
    const store = new SqlAtomicStateStore(driver);
    expect(driver.get(needsAliasMigration)).toBeUndefined();
    expect(driver.get(needsContractMigration)).toBeUndefined();
    expect(driver.all(readSql)).toEqual(migrated);
    expect((await store.listConnections(owner)).map(row => row.status)).toEqual(["active", "disabled", "needs_reauth"]);
    for (const alias of occupiedAliases) {
      await expect(store.createConnection({ ...replacementInput, alias }))
        .rejects.toMatchObject({ code: "connection_alias_conflict", httpStatus: 409 });
    }
    const created = await store.createConnection(replacementInput);
    expect(created).toMatchObject({ connectionId: replacementInput.connectionId, connectionGeneration: 1, contractRevision: 1 });
    driver.close();
    driver = undefined;

    driver = new NodeSqliteDriver(file);
    const reopened = new SqlAtomicStateStore(driver);
    expect(await reopened.getConnection(created.connectionId)).toEqual(created);
    expect(driver.all(readSql).slice(0, migrated.length)).toEqual(migrated);

    const occupied = (await reopened.listConnections(owner)).length;
    for (let i = occupied; i < MAX_CONTROL_PLANE_CONNECTIONS; i++) {
      await reopened.createConnection({ ...replacementInput, connectionId: fillerId(i), alias: `other_${i}` });
    }
    // A BEFORE INSERT trigger also fires for an upsert that would ultimately be ignored.
    driver.exec(`CREATE TEMP TRIGGER reject_capacity_insert BEFORE INSERT ON service_connections
      BEGIN SELECT RAISE(ABORT, 'Registration attempted an insert at capacity'); END`);
    for (const alias of occupiedAliases) {
      await expect(reopened.createConnection({ ...replacementInput, connectionId: overflowId, alias }))
        .rejects.toMatchObject({ code: "connection_alias_conflict", httpStatus: 409 });
    }
    await expect(reopened.createConnection({ ...replacementInput, connectionId: overflowId, alias: "clickup_overflow" }))
      .rejects.toMatchObject({ code: "connection_quota_exceeded", httpStatus: 400 });
    expect(await reopened.getConnection(overflowId)).toBeNull();
    expect(await reopened.listConnections(owner)).toHaveLength(MAX_CONTROL_PLANE_CONNECTIONS);
  } finally {
    driver?.close();
    rmSync(temp, { recursive: true, force: true });
  }
});

it.each(schemas)("migrates a persisted workerd SQLite DO with $name and initializes contract revisions", async ({ ddl }) => {
  const temp = mkdtempSync(join(tmpdir(), "xeno-worker-alias-migration-"));
  const origin = "https://xeno-alias-migration.example";
  const boot = async (legacy: boolean) => {
    const worker = `
import { SqlAtomicStateStore } from "./src/core/sql-store.ts";
import { DurableObjectSqlDriver } from "./src/hosts/cloudflare/do-sql-driver.ts";
import { XenoError } from "./src/core/types.ts";
export class AliasLedger {
  constructor(state) {
    this.driver = new DurableObjectSqlDriver(state.storage);
    ${legacy ? `for (const stmt of ${JSON.stringify(ddl)}) this.driver.exec(stmt);
    for (const row of ${JSON.stringify(oldRecords)}) this.driver.run(${JSON.stringify(seedSql)}, row);`
    : `this.store = new SqlAtomicStateStore(this.driver);
    if (this.driver.get(${JSON.stringify(needsAliasMigration)}) || this.driver.get(${JSON.stringify(needsContractMigration)})) {
      throw new Error("Connection migrations were not idempotent");
    }`}
  }
  async fetch(request) {
    if (request.method === "POST") {
      const input = await request.json();
      try { return Response.json(await this.store.createConnection(input), { status: 201 }); }
      catch (error) {
        if (error instanceof XenoError) return Response.json({ code: error.code }, { status: error.httpStatus });
        throw error;
      }
    }
    return Response.json(this.driver.all(${JSON.stringify(readSql)}));
  }
}
export default {
  fetch(request, env) { return env.LEDGER.get(env.LEDGER.idFromName("singleton")).fetch(request); }
};`;
    const bundle = await build({
      stdin: { contents: worker, resolveDir: process.cwd(), loader: "ts" },
      bundle: true, write: false, format: "esm", platform: "browser", target: "es2022",
      conditions: ["workerd", "worker", "browser"], external: ["node:*", "cloudflare:*"]
    });
    const options = convertV4MiniflareOptions({
      host: "127.0.0.1", port: 0, cf: false, telemetry: { enabled: false },
      resourcePersistencePath: join(temp, "state"), resourceTmpPath: join(temp, "runtime"),
      workers: [{ name: "xeno-alias-migration", modules: true, script: bundle.outputFiles[0]!.text,
        compatibilityDate: "2026-01-15", compatibilityFlags: ["nodejs_compat"],
        durableObjects: { LEDGER: { className: "AliasLedger", useSQLite: true } } }]
    });
    options.enableDevRegistry = false;
    return new Miniflare(options);
  };
  let mf: Miniflare | undefined;
  try {
    mf = await boot(true);
    const before = await (await mf.dispatchFetch(origin)).json() as Record<string, unknown>[];
    expect(before).toHaveLength(oldRecords.length);
    const migrated = before.map(row => ({ ...row, contract_revision: 1 }));
    await mf.dispose();
    mf = undefined;

    mf = await boot(false);
    expect(await (await mf.dispatchFetch(origin)).json()).toEqual(migrated);
    const register = (alias: string, connectionId: string = replacementInput.connectionId) => mf!.dispatchFetch(origin, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ...replacementInput, alias, connectionId })
    });
    for (const alias of occupiedAliases) {
      const rejected = await register(alias);
      expect(rejected.status).toBe(409);
      expect(await rejected.json()).toEqual({ code: "connection_alias_conflict" });
    }
    const created = await register(replacementInput.alias);
    expect(created.status).toBe(201);
    expect(await created.json()).toMatchObject({ connectionGeneration: 1, contractRevision: 1 });
    const saved = await (await mf.dispatchFetch(origin)).json() as unknown[];
    expect(saved).toHaveLength(oldRecords.length + 1);
    expect(saved.slice(0, migrated.length)).toEqual(migrated);
    await mf.dispose();
    mf = undefined;

    mf = await boot(false);
    expect(await (await mf.dispatchFetch(origin)).json()).toEqual(saved);
    for (let i = occupiedAliases.length + 1; i < MAX_CONTROL_PLANE_CONNECTIONS; i++) {
      const filler = await register(`other_${i}`, fillerId(i));
      expect(filler.status).toBe(201);
      await filler.arrayBuffer();
    }
    const full = await (await mf.dispatchFetch(origin)).json() as unknown[];
    expect(full).toHaveLength(MAX_CONTROL_PLANE_CONNECTIONS + 1); // Includes the deleted row.
    for (const alias of occupiedAliases) {
      const rejected = await register(alias, overflowId);
      expect(rejected.status).toBe(409);
      expect(await rejected.json()).toEqual({ code: "connection_alias_conflict" });
    }
    const overflow = await register("clickup_overflow", overflowId);
    expect(overflow.status).toBe(400);
    expect(await overflow.json()).toEqual({ code: "connection_quota_exceeded" });
    expect(await (await mf.dispatchFetch(origin)).json()).toEqual(full);
  } finally {
    await mf?.dispose();
    rmSync(temp, { recursive: true, force: true });
  }
}, 30_000);
