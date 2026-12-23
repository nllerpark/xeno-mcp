import type { z } from "zod";

/** Produce only schema paths and type/constraint labels. Never include Zod messages or unknown keys. */
export function describeResponseIssues(error: z.ZodError, data: unknown): string {
  const descriptions = new Set<string>();
  for (const issue of error.issues.slice(0, 16)) {
    let path = "$";
    let field = data;
    for (const part of issue.path) {
      if (typeof part === "number") path += "[]";
      else if (typeof part === "string" && /^[A-Za-z_][A-Za-z0-9_]{0,63}$/.test(part)) path += "." + part;
      else path += ".*";
      field = field !== null && typeof field === "object" && Object.hasOwn(field, part)
        ? (field as Record<PropertyKey, unknown>)[part]
        : undefined;
    }
    if (issue.code === "invalid_type") {
      const actual = field === null ? "null" : field === undefined ? "missing" :
        Array.isArray(field) ? "array" : Number.isInteger(field) ? "integer" : typeof field;
      descriptions.add(`${path} expected ${issue.expected}, got ${actual}`);
    } else if (issue.code === "unrecognized_keys") {
      descriptions.add(`${path}.* unexpected field`);
    } else {
      descriptions.add(`${path} ${issue.code}`);
    }
  }
  return [...descriptions].join(" | ");
}
