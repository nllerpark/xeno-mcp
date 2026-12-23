import type { CompiledOperationIR, CompiledSchema, CompiledServiceIR } from "../../compiler/ir.js";
import { compileSchema } from "../../compiler/schema.js";
import { IMPORT_VAULT_SECRET_REF } from "../../compiler/security.js";

const string = (maxLength: number) => ({ type: "string", maxLength });
const nullableString = (maxLength: number) => ({ type: ["string", "null"], maxLength });
const integer = { type: "integer" };
const object = (properties: Record<string, unknown>, required: string[] = []) =>
  ({ type: "object", additionalProperties: false, properties, required });
const array = (items: unknown) => ({ type: "array", maxItems: 200, items });

// Preserve the exact contracts emitted by the original read-only and combined examples.
const legacyIdentity = {
  id: integer, username: string(256), email: string(320), color: string(64),
  profilePicture: string(2048), initials: string(64)
};
const legacyPreferences = {
  week_start_day: integer, global_font_support: { type: "boolean" },
  timezeone: string(128), timezone: string(128)
};
const legacyUser = object({ ...legacyIdentity, ...legacyPreferences });
const userResponse = (user: unknown) => object({ user }, ["user"]);
const teamsResponse = (member: unknown, color: unknown, avatar: unknown) => object({
  teams: array(object({ id: string(64), name: string(256), color, avatar, members: array(member) },
    ["id", "name", "color", "avatar", "members"]))
}, ["teams"]);

const identity = {
  ...legacyIdentity, color: nullableString(64), profilePicture: nullableString(2048),
  initials: nullableString(64)
};
const user = {
  ...identity,
  week_start_day: { type: ["integer", "null"] },
  global_font_support: { type: ["boolean", "null"] },
  timezeone: nullableString(128), timezone: nullableString(128)
};
const timestamp = nullableString(64);
const memberUser = object({
  ...user, username: nullableString(256),
  role: integer, role_subtype: integer, role_key: string(64),
  custom_role: {
    ...object({ id: integer, name: string(256) }, ["id", "name"]),
    type: ["object", "null"]
  },
  last_active: timestamp, date_joined: timestamp, date_invited: timestamp
});
const invitedBy = object({
  ...identity, username: nullableString(256), banned_date: timestamp, status: string(64)
});

export const clickUpResponseSchemas = {
  "/v2/user": userResponse(object(user)),
  "/v2/team": teamsResponse(object({ user: memberUser, invited_by: invitedBy }, ["user"]),
    nullableString(64), nullableString(2048))
};

// Sort object keys so JSON storage or equivalent field order cannot affect the match.
function schemaSignature(schema: CompiledSchema | null): string {
  return JSON.stringify(schema, (_key, value: unknown) =>
    value !== null && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0))
      : value
  );
}

const upgrades = ([
  { path: "/v2/user", id: "GetAuthorizedUser", legacy: userResponse(legacyUser) },
  { path: "/v2/team", id: "GetAuthorizedTeams",
    legacy: teamsResponse(object({ user: legacyUser }, ["user"]), string(64), string(2048)) }
] as const).map(({ path, id, legacy }) => ({
  path: "/api" + path,
  id,
  legacy: schemaSignature(compileSchema({}, legacy, id)),
  response: compileSchema({}, clickUpResponseSchemas[path], id, true)
}));

/** Read-time upgrade for previously imported stock schemas. No stored record is rewritten. */
export function registeredClickUpResponseSchema(ir: CompiledServiceIR, op: CompiledOperationIR): CompiledSchema | null {
  if (ir.sourceSpecVersion !== "openapi-3.1" || ir.baseOrigin !== "https://api.clickup.com" ||
      ir.basePath !== "/api" || ir.auth.type !== "apiKeyAuthorization" ||
      ir.auth.schemeName !== "Authorization_Token" || ir.auth.secretRef !== IMPORT_VAULT_SECRET_REF ||
      op.method !== "GET" || op.effect !== "read" || op.trustedExtension !== null ||
      op.pathParams.length !== 0 || op.queryParams.length !== 0 || op.requestBody !== null) {
    return op.responseSchema;
  }
  const upgrade = upgrades.find(entry => op.operationId === entry.id && op.pathTemplate === entry.path);
  if (upgrade && schemaSignature(op.responseSchema) === upgrade.legacy) return upgrade.response;
  return op.responseSchema;
}
