#!/usr/bin/env node
/**
 * Reproduce XENO's local verification and retain exact logs.
 * Copyright (c) 2026 Park Junhu. BSD-3-Clause.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const root = fileURLToPath(new URL("../", import.meta.url));
const output = join(root, "docs", "verification");
mkdirSync(output, { recursive: true });
const tasks = [
  ["dependencies", "npm", ["ls", "--depth=0"]],
  ["typecheck", "npm", ["run", "typecheck"]],
  ["build", "npm", ["run", "build"]],
  ["tests", "npm", ["test"]],
  ["formal-gate-selftest", "node", ["scripts/verify-lean.mjs", "--self-test"]],
  ["formal", "npm", ["run", "verify:lean"]],
  ["generated", "npm", ["run", "check:verified"]],
  ["templates", "npm", ["run", "templates:check"]],
  ["branding", "npm", ["run", "branding:check"]],
  ["diagnostics", "python3", ["-m", "unittest", "discover", "-s", "scripts", "-p", "test_xeno_readonly_diag.py", "-v"]],
  ["worker-dry-run", "npm", ["run", "worker:dry-run"]],
];
const report = { node: process.version, startedAt: new Date().toISOString(), results: [] };
for (const [name, command, args] of tasks) {
  const start = Date.now();
  const result = spawnSync(command, args, {
    cwd: root,
    encoding: "utf8",
    env: { ...process.env, CI: "true" },
    timeout: 600_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const log = [
    "$ " + [command, ...args].join(" "),
    result.stdout ?? "",
    result.stderr ?? "",
    result.error ? String(result.error) : "",
    "exit_code=" + String(result.status),
  ].join("\n");
  writeFileSync(join(output, name + ".txt"), log, "utf8");
  report.results.push({
    name, command: [command, ...args],
    exitCode: result.status, signal: result.signal,
    elapsedMs: Date.now() - start,
  });
  writeFileSync(join(output, "summary.json"), JSON.stringify(report, null, 2) + "\n");
  if (result.status !== 0) {
    process.stderr.write(name + ": FAILED; see docs/verification/" + name + ".txt\n");
    process.exit(1);
  }
  process.stdout.write(name + ": PASS\n");
}
report.finishedAt = new Date().toISOString();
writeFileSync(join(output, "summary.json"), JSON.stringify(report, null, 2) + "\n");
process.stdout.write("All local verification gates passed. No cloud deployment performed.\n");
