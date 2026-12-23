#!/usr/bin/env node
/**
 * XENO — Verify all formal/*.lean modules with the repository's Lean toolchain (read-only).
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import { execFileSync } from "node:child_process";
import { readdirSync } from "node:fs";
import { join, resolve } from "node:path";

const formalDir = resolve(process.cwd(), "formal");
const files = readdirSync(formalDir)
  .filter((f) => f.endsWith(".lean"))
  .sort();

if (files.length === 0) {
  console.error("No .lean files found in formal/");
  process.exit(1);
}

for (const file of files) {
  const fullPath = join(formalDir, file);
  console.log(`Checking ${file}...`);
  const out = execFileSync("lean", [fullPath], { encoding: "utf8" });
  if (out.trim()) {
    console.log(out.trim());
  }
}

console.log(`All ${files.length} Lean files verified cleanly.`);
