// Run after npm run build. This command uses public endpoints and an isolated in-memory ledger.
import { WebCryptoProvider } from "../dist/core/crypto.js";
import { SqlAtomicStateStore } from "../dist/core/sql-store.js";
import { NodeDnsPinnedHttpTransport } from "../dist/hosts/node/dns-pinned-fetch.js";
import { NodeSqliteDriver } from "../dist/hosts/node/sqlite-driver.js";
import { academicSearch } from "../dist/services/academic/search.js";

const db = new NodeSqliteDriver(":memory:");
const crypto = new WebCryptoProvider();
const startedAt = new Date().toISOString();
try {
  const store = new SqlAtomicStateStore(db);
  const result = await academicSearch({
    transport: rule => new NodeDnsPinnedHttpTransport({ rules: [rule] }),
    rate: store.academicRate,
    now: Date.now,
    lease: () => crypto.randomToken("", 18)
  }, { query: "scientific computing", limit: 5 }, {});
  console.log(JSON.stringify({
    startedAt, completedAt: new Date().toISOString(), timeZone: "UTC",
    query: "scientific computing", status: result.status, partial: result.partial,
    paperCount: result.papers.length, providers: result.providers
  }, null, 2));
  if (result.allFailed) process.exitCode = 1;
} finally {
  db.close();
}
