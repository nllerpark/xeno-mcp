#!/usr/bin/env node
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { API_TEMPLATE_CATALOG, createApiTemplate } from "../dist/compiler/templates.js";

const check = process.argv.includes("--check");
for (const { dialect, auth } of API_TEMPLATE_CATALOG) {
  const directory = join("templates", "api", auth, dialect);
  const template = createApiTemplate(dialect, auth);
  if (!check) mkdirSync(directory, { recursive: true });
  for (const [file, value] of [["openapi.json", template.spec], ["policy.json", template.policy]]) {
    const path = join(directory, file);
    const content = JSON.stringify(value, null, 2) + "\n";
    if (check) {
      if (readFileSync(path, "utf8") !== content) throw new Error(`Template drift: ${path}`);
    } else {
      writeFileSync(path, content);
    }
  }
}
console.log(`${check ? "Verified" : "Generated"} ${API_TEMPLATE_CATALOG.length} generic API templates.`);
