import { DatabaseSync } from "node:sqlite";
import { describe, expect, it } from "vitest";
import {
  decodeGraphDeviceCountProved,
  decodeGraphDeviceRowProved,
  PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS,
  PROVED_GRAPH_DEVICE_SQL as sql
} from "../src/verified/proved-graph-device.js";
import { bindProvedSql } from "../src/verified/proved-sql.js";

describe("Graph device pending SQL catalog", () => {
  it("prepares every statement against the emitted schema and preserves reservation bindings", () => {
    const db = new DatabaseSync(":memory:");
    try {
      for (const ddl of PROVED_GRAPH_DEVICE_SCHEMA_STATEMENTS) {
        expect(ddl).not.toContain("?");
        db.exec(ddl);
        db.exec(ddl);
      }
      for (const [name, spec] of Object.entries(sql)) {
        expect(spec.sql.match(/\?/g) ?? [], name).toHaveLength(spec.paramTypes.length);
        db.prepare(spec.sql);
      }

      const count = db.prepare(sql.COUNT_PENDING.sql);
      expect(decodeGraphDeviceCountProved(count.get())).toBe(0);
      const reserve = bindProvedSql(sql.INSERT_RESERVATION, ["flow", "owner", "session", 2, "connection", 30_000]);
      const insert = db.prepare(reserve.sql);
      expect(insert.run(...reserve.params).changes).toBe(1);
      expect(() => insert.run(...reserve.params)).toThrow(/unique/i);
      expect(decodeGraphDeviceCountProved(count.get())).toBe(1);

      const select = db.prepare(sql.SELECT_BY_FLOW.sql);
      expect(select.get("different-flow")).toBeUndefined();
      expect(decodeGraphDeviceRowProved(select.get("flow")!)).toEqual({
        binding: { owner: "owner", session: "session", generation: 2 },
        poll: { phase: "starting", expires: 30_000, due: 0, interval: 0, attempt: 0 },
        connectionId: "connection",
        encrypted: ""
      });

      insert.run("other-flow", "owner", "session", 2, "other-connection", 30_000);
      expect(db.prepare(sql.DELETE_BY_CONNECTION.sql).run("connection").changes).toBe(1);
      expect(db.prepare(sql.LIST_PENDING.sql).all()).toEqual([select.get("other-flow")]);
    } finally {
      db.close();
    }
  });

  it("rejects malformed SQL bindings and stored values", () => {
    expect(() => bindProvedSql(sql.DELETE_STALE, [123, "owner"])).toThrow(/arity/);
    expect(() => bindProvedSql(sql.DELETE_STALE, [123, 2, "owner"])).toThrow(/must be string/);
    expect(() => bindProvedSql(sql.DELETE_STALE, [123, "owner", 1.5])).toThrow(/safe non-negative/);

    const row = {
      owner: "owner", session_hash: "session", generation: 2, connection_id: "connection", encrypted: "ciphertext",
      expires: 30_000, due: 5_000, interval_ms: 5_000, attempt: 1, polling: 1
    };
    expect(decodeGraphDeviceRowProved(row).poll.phase).toBe("polling");
    expect(decodeGraphDeviceRowProved({ ...row, polling: 0 }).poll.phase).toBe("waiting");
    for (const [column, value] of Object.entries({
      owner: null, session_hash: 7, generation: 0, connection_id: true, encrypted: undefined,
      expires: "30000", due: -1, interval_ms: 0.5, attempt: Number.MAX_SAFE_INTEGER + 1, polling: 2
    })) {
      expect(() => decodeGraphDeviceRowProved({ ...row, [column]: value })).toThrow(column);
    }
    for (const invalidCount of [undefined, {}, { count: null }, { count: "0" }, { count: -1 }, { count: 1.5 }]) {
      expect(() => decodeGraphDeviceCountProved(invalidCount)).toThrow(/count.*safe non-negative/);
    }
  });
});
