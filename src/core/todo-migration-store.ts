import type { SyncSqlDriver } from "./sql-store.js";
import { XenoError } from "./types.js";

export interface MigrationAuthority {
  ownerPrincipal: string;
  ownerGeneration: number;
  sourceConnection: string;
  sourceGeneration: number;
  targetConnection: string;
  targetGeneration: number;
}

export interface MigrationSession {
  idHash: string;
  nowMs: number;
}

export interface MigrationCredentialVersions {
  source?: number;
  target?: number;
}

export interface SavedMigration {
  id: string;
  authority: MigrationAuthority;
  digest: string;
  ciphertext: string;
  expiresAtMs: number;
}

export interface MigrationReceipt {
  state: "inflight" | "unknown" | "confirmed";
  targetId: string | null;
  appliedCiphertext: string | null;
  verification: MigrationFieldVerification | null;
}

export type MigrationField = "name" | "description" | "status" | "dueDate" | "assignees";

export interface MigrationFieldVerification {
  state: "verified" | "mismatch" | "unverified";
  mismatched: MigrationField[];
  unavailable: MigrationField[];
}

export const TODO_MIGRATION_SCHEMA = [
  `CREATE TABLE IF NOT EXISTS todo_migration_previews (
    id TEXT PRIMARY KEY, owner TEXT NOT NULL, authority TEXT NOT NULL,
    digest TEXT NOT NULL, ciphertext TEXT NOT NULL, expires_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS todo_migration_receipts (
    owner TEXT NOT NULL, identity TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('inflight','unknown','confirmed')),
    target_id TEXT, PRIMARY KEY (owner, identity)
  )`,
  `CREATE TABLE IF NOT EXISTS todo_migration_receipt_drafts (
    owner TEXT NOT NULL, identity TEXT NOT NULL, ciphertext TEXT NOT NULL,
    verification TEXT, PRIMARY KEY (owner, identity)
  )`
];

export class SqlTodoMigrationStore {
  constructor(
    private readonly driver: SyncSqlDriver,
    private readonly checkAuthority: (
      authority: MigrationAuthority, session: MigrationSession, versions?: MigrationCredentialVersions
    ) => void
  ) {}

  check(authority: MigrationAuthority, session: MigrationSession, versions?: MigrationCredentialVersions): void {
    this.checkAuthority(authority, session, versions);
  }

  save(preview: SavedMigration, session: MigrationSession): void {
    this.driver.transaction(() => {
      this.checkAuthority(preview.authority, session);
      this.driver.run("DELETE FROM todo_migration_previews WHERE expires_at <= ?", [session.nowMs]);
      const count = this.driver.get<{ n: number }>("SELECT COUNT(*) AS n FROM todo_migration_previews WHERE owner = ?", [preview.authority.ownerPrincipal]);
      if (Number(count?.n) >= 16) throw new XenoError("migration_preview_limit", "Discard or finish an existing preview before creating another", 429);
      this.driver.run("INSERT INTO todo_migration_previews VALUES (?, ?, ?, ?, ?, ?)", [
        preview.id, preview.authority.ownerPrincipal, JSON.stringify(preview.authority), preview.digest, preview.ciphertext, preview.expiresAtMs
      ]);
    });
  }

  list(owner: string, now: number): { id: string; expiresAtMs: number }[] {
    return this.driver.all<{ id: string; expiresAtMs: number }>(
      "SELECT id, expires_at AS expiresAtMs FROM todo_migration_previews WHERE owner = ? AND expires_at > ? ORDER BY expires_at DESC",
      [owner, now]
    );
  }

  get(owner: string, id: string, now: number): SavedMigration {
    const row = this.driver.get<{ authority: string; digest: string; ciphertext: string; expiresAtMs: number }>(
      "SELECT authority, digest, ciphertext, expires_at AS expiresAtMs FROM todo_migration_previews WHERE owner = ? AND id = ? AND expires_at > ?",
      [owner, id, now]
    );
    if (!row) throw new XenoError("migration_preview_missing", "Migration preview expired or was removed", 404);
    return { id, ...row, authority: JSON.parse(row.authority) as MigrationAuthority };
  }

  discard(owner: string, id: string): void {
    this.driver.run("DELETE FROM todo_migration_previews WHERE owner = ? AND id = ?", [owner, id]);
  }

  receipt(owner: string, identity: string): MigrationReceipt | undefined {
    const row = this.driver.get<{
      state: MigrationReceipt["state"]; targetId: string | null; appliedCiphertext: string | null; verification: string | null;
    }>(
      `SELECT r.state, r.target_id AS targetId, d.ciphertext AS appliedCiphertext, d.verification
       FROM todo_migration_receipts r LEFT JOIN todo_migration_receipt_drafts d ON r.owner = d.owner AND r.identity = d.identity
       WHERE r.owner = ? AND r.identity = ?`, [owner, identity]
    );
    return row && { ...row, verification: row.verification ? JSON.parse(row.verification) : null };
  }

  claim(
    preview: SavedMigration, identity: string, appliedCiphertext: string, session: MigrationSession,
    versions: Required<MigrationCredentialVersions>
  ): boolean {
    return this.driver.transaction(() => {
      const current = this.get(preview.authority.ownerPrincipal, preview.id, session.nowMs);
      if (current.digest !== preview.digest) throw new XenoError("migration_preview_changed", "Preview changed", 409);
      this.checkAuthority(preview.authority, session, versions);
      const key = [preview.authority.ownerPrincipal, identity];
      const inserted = this.driver.run(
        "INSERT INTO todo_migration_receipts VALUES (?, ?, 'inflight', NULL) ON CONFLICT DO NOTHING", key
      );
      if (inserted.changes !== 1) return false;
      this.driver.run("INSERT INTO todo_migration_receipt_drafts VALUES (?, ?, ?, NULL)", [...key, appliedCiphertext]);
      return true;
    });
  }

  confirm(
    authority: MigrationAuthority, identity: string, targetId: string, session: MigrationSession,
    evidence?: { ciphertext: string; verification: MigrationFieldVerification }
  ): void {
    this.driver.transaction(() => {
      this.checkAuthority(authority, session);
      this.driver.run(
        `INSERT INTO todo_migration_receipts VALUES (?, ?, 'confirmed', ?)
         ON CONFLICT(owner, identity) DO UPDATE SET state = 'confirmed', target_id = excluded.target_id
         WHERE todo_migration_receipts.state != 'confirmed'`, [authority.ownerPrincipal, identity, targetId]
      );
      if (evidence) {
        this.driver.run(
          `UPDATE todo_migration_receipt_drafts SET verification = ? WHERE owner = ? AND identity = ? AND ciphertext = ?
           AND EXISTS (SELECT 1 FROM todo_migration_receipts WHERE owner = ? AND identity = ? AND target_id = ?)`,
          [JSON.stringify(evidence.verification), authority.ownerPrincipal, identity, evidence.ciphertext,
            authority.ownerPrincipal, identity, targetId]
        );
      }
    });
  }

  unknown(authority: MigrationAuthority, identity: string, session: MigrationSession): void {
    this.driver.transaction(() => {
      this.checkAuthority(authority, session);
      this.driver.run(
        "UPDATE todo_migration_receipts SET state = 'unknown' WHERE owner = ? AND identity = ? AND state = 'inflight'",
        [authority.ownerPrincipal, identity]
      );
    });
  }
}
