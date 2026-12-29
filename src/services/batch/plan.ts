import { z } from "zod";
import { isValidConnectionAliasProved } from "../../verified/proved-control-plane.js";
import { XenoError } from "../../core/types.js";
import { batchReferenceAllowedProved, MAX_BATCH_NODES as MAX_NODES,
  MAX_BATCH_PAGES as MAX_PAGES, MAX_BATCH_REQUESTS as MAX_REQUESTS } from "../../verified/proved-batch.js";
import { assertReferenceWrite, referenceSchema } from "./reference.js";

export const MAX_RESULT_BYTES = 128 * 1024;
export const MAX_NODE_BYTES = 32 * 1024;
export const MAX_PROVIDER_BYTES = 768 * 1024;
export const jsonBytes = (value: unknown) => new TextEncoder().encode(JSON.stringify(value)).byteLength;

const nodeId = z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,31}$/);
const numericId = z.string().regex(/^[0-9]{1,20}$/);
const segment = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const name = z.string().min(1).max(256);
const users = z.array(z.number().int().positive()).max(100)
  .refine((ids) => new Set(ids).size === ids.length);
const features = z.strictObject({
  due_dates: z.strictObject({
    enabled: z.boolean(), start_date: z.boolean(),
    remap_due_dates: z.boolean(), remap_closed_due_date: z.boolean()
  }),
  time_tracking: z.strictObject({ enabled: z.boolean() }),
  tags: z.strictObject({ enabled: z.boolean() }),
  time_estimates: z.strictObject({ enabled: z.boolean() }),
  checklists: z.strictObject({ enabled: z.boolean() }),
  custom_fields: z.strictObject({ enabled: z.boolean() }),
  remap_dependencies: z.strictObject({ enabled: z.boolean() }),
  dependency_warning: z.strictObject({ enabled: z.boolean() }),
  portfolios: z.strictObject({ enabled: z.boolean() })
});
const assignees = z.strictObject({ add: users, rem: users }).refine(({ add, rem }) =>
  add.length + rem.length > 0 && !add.some((id) => rem.includes(id)));

export type Provider = "graph" | "clickup" | "zotero" | "compiled";
type Resource = "workspace" | "space" | "folder" | "list" | "task" | "todoList" | "notebook" | "section" | "zoteroItem";
type Target = readonly [param: string, kind: Resource, schema: z.ZodType<string>];
type Operation = {
  provider: Provider;
  path: string;
  method: "GET" | "POST" | "PUT" | "declared";
  target?: Target;
  output?: Resource;
  collection?: string;
  collectionOutput?: Resource;
  body?: z.ZodType;
  referenceField?: string;
};

const list = ["list_id", "list", numericId] as const;
const task = ["task_id", "task", segment] as const;
const space = ["space_id", "space", numericId] as const;
const folder = ["folder_id", "folder", numericId] as const;
const todoId = z.string().regex(/^[A-Za-z0-9_=-]{1,256}$/);
const onenoteId = z.string().regex(/^[A-Za-z0-9_!.-]{1,256}$/).refine((id) => id !== "." && id !== "..");

export const operations: Readonly<Record<string, Operation>> = {
  compiled_write: { provider: "compiled", method: "declared", path: "" },
  compiled_read: { provider: "compiled", method: "GET", path: "" },
  graph_todo_lists: { provider: "graph", method: "GET", path: "/v1.0/me/todo/lists", collection: "value", collectionOutput: "todoList" },
  graph_todo_tasks: { provider: "graph", method: "GET", path: "/v1.0/me/todo/lists/{todoTaskListId}/tasks",
    target: ["todoTaskListId", "todoList", todoId], collection: "value" },
  graph_notebooks: { provider: "graph", method: "GET", path: "/v1.0/me/onenote/notebooks", collection: "value", collectionOutput: "notebook" },
  graph_sections: { provider: "graph", method: "GET", path: "/v1.0/me/onenote/notebooks/{notebookId}/sections",
    target: ["notebookId", "notebook", onenoteId], collection: "value", collectionOutput: "section" },
  graph_pages: { provider: "graph", method: "GET", path: "/v1.0/me/onenote/sections/{sectionId}/pages",
    target: ["sectionId", "section", onenoteId], collection: "value" },
  clickup_workspaces: { provider: "clickup", method: "GET", path: "/api/v2/team", collection: "teams" },
  clickup_list: { provider: "clickup", method: "GET", path: "/api/v2/list/{list_id}", target: list, output: "list" },
  clickup_tasks: { provider: "clickup", method: "GET", path: "/api/v2/list/{list_id}/task", target: list, collection: "tasks", collectionOutput: "task" },
  clickup_task: { provider: "clickup", method: "GET", path: "/api/v2/task/{task_id}", target: task, output: "task" },
  zotero_items: { provider: "zotero", method: "GET", path: "/items", collectionOutput: "zoteroItem" },
  zotero_collections: { provider: "zotero", method: "GET", path: "/collections" },
  zotero_item: { provider: "zotero", method: "GET", path: "/items/{itemKey}",
    target: ["itemKey", "zoteroItem", z.string().regex(/^[A-Z0-9]{8}$/)] },
  clickup_create_space: { provider: "clickup", method: "POST", path: "/api/v2/team/{team_id}/space",
    target: ["team_id", "workspace", numericId], output: "space",
    body: z.strictObject({ name, multiple_assignees: z.boolean(), features }) },
  clickup_create_folder: { provider: "clickup", method: "POST", path: "/api/v2/space/{space_id}/folder",
    target: space, output: "folder", body: z.strictObject({ name }) },
  clickup_create_list: { provider: "clickup", method: "POST", path: "/api/v2/folder/{folder_id}/list",
    target: folder, output: "list", body: z.strictObject({ name, assignee: z.number().int().positive().optional() }) },
  clickup_create_folderless_list: { provider: "clickup", method: "POST", path: "/api/v2/space/{space_id}/list",
    target: space, output: "list", body: z.strictObject({ name, assignee: z.number().int().positive().optional() }) },
  clickup_create_task: { provider: "clickup", method: "POST", path: "/api/v2/list/{list_id}/task",
    target: list, output: "task", referenceField: "description", body: z.strictObject({
      name,
      description: z.string().max(16000).optional(),
      assignees: users.optional(),
      status: z.string().min(1).max(128).optional(),
      priority: z.number().int().min(1).max(4).optional(),
      archived: z.boolean().optional(),
      due_date: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
      due_date_time: z.boolean().optional(),
      start_date: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional(),
      time_estimate: z.number().int().min(0).max(Number.MAX_SAFE_INTEGER).optional()
    }) },
  clickup_update_assignees: { provider: "clickup", method: "PUT", path: "/api/v2/task/{task_id}",
    target: task, output: "task", body: z.strictObject({ assignees }) }
};

const nodeSchema = z.strictObject({
  id: nodeId,
  operation: z.string().max(40),
  after: z.array(nodeId).max(MAX_NODES - 1).default([]),
  target: z.union([z.string().max(256), z.strictObject({ from: nodeId, field: z.literal("id"), index: z.number().int().min(0).max(199).optional() })]).optional(),
  body: z.unknown().optional(),
  reference: referenceSchema.optional(),
  top: z.number().int().min(1).max(100).optional(),
  continuation: z.string().min(1).max(4096).optional(),
  pages: z.number().int().min(1).max(MAX_PAGES).default(1),
  intent: z.string().regex(/^[A-Za-z0-9_-]{16,64}$/).optional()
});
export const batchPlanSchema = z.strictObject({ nodes: z.array(nodeSchema).min(1).max(MAX_NODES) });
const transferSchema = z.strictObject({
  from: nodeId,
  field: z.enum(["title", "displayName"]),
  index: z.number().int().min(0).max(199).optional(),
  to: z.string().regex(/^[A-Za-z][A-Za-z0-9_-]{0,63}$/),
  allowCrossProvider: z.literal(true)
});
const unifiedFields = {
  connection: z.string().refine(isValidConnectionAliasProved),
  transfer: transferSchema.optional(),
  tool: z.string().regex(/^[a-z][a-z0-9_]{2,63}$/).optional(),
  args: z.strictObject({
    path: z.record(z.string(), z.union([z.string(), z.number()])).optional(),
    query: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])).optional()
  }).optional()
};
const unifiedNode = nodeSchema.extend(unifiedFields);
export const unifiedPlanSchema = z.strictObject({ nodes: z.array(unifiedNode).min(1).max(MAX_NODES) });
export const referencePlanSchema = z.strictObject({
  nodes: z.array(unifiedNode.extend({ reference: referenceSchema })).min(1).max(MAX_NODES)
});
export type Node = z.output<typeof nodeSchema> & Partial<z.output<typeof unifiedNode>>;
export type BatchPlan = { nodes: Node[] };

// Only a reviewed, literal string field may be sourced from an external read.
// Projection is closed over the catalog, never an arbitrary object path.
function validTransfer(node: Node, source: Node | undefined): boolean {
  const t = node.transfer!;
  if (!source || !node.after.includes(t.from) ||
      !(node.operation === "compiled_write" || (node.operation === "clickup_create_task" && t.to === "name"))) return false;
  const field = source.operation === "graph_todo_lists" ? "displayName" :
    ["graph_todo_tasks", "zotero_items", "zotero_item"].includes(source.operation) ? "title" : undefined;
  const typed = field === t.field && (source.operation === "zotero_item") === (t.index === undefined);
  return batchReferenceAllowedProved(typed, source.connection === node.connection, t.allowCrossProvider);
}

export function invalidPlan(): never {
  throw new XenoError("invalid_batch_plan", "The batch plan failed operation, schema, dependency or limit validation", 400);
}

export function validatePlan(input: unknown, provider: Provider | "unified", writes: boolean): BatchPlan {
  // Reject pathological depth before validators recurse or serialize the plan.
  const queue: [unknown, number][] = [[input, 0]];
  for (const [value, depth] of queue) {
    if (depth > 32 || queue.length > 16_384) return invalidPlan();
    if (value && typeof value === "object") {
      for (const [key, child] of Object.entries(value)) {
        if (["__proto__", "constructor", "prototype"].includes(key)) return invalidPlan();
        queue.push([child, depth + 1]);
      }
    }
  }
  const parsed = (provider === "unified" ? unifiedPlanSchema : batchPlanSchema).safeParse(input);
  if (!parsed.success) return invalidPlan();
  const plan: BatchPlan = parsed.data;
  const preceding = new Map<string, Node>();
  const wireIds = new Set<string>();
  const intents = new Set<string>();
  const indexedTargets = new Set<string>();
  let pages = 0;
  for (const node of plan.nodes) {
    const op = Object.hasOwn(operations, node.operation) ? operations[node.operation] : undefined;
    const wireId = node.id.toLowerCase();
    if (!op || (provider !== "unified" && op.provider !== provider) || wireIds.has(wireId) ||
        new Set(node.after).size !== node.after.length || node.after.some((id) => !preceding.has(id))) return invalidPlan();
    if (op.provider === "compiled" ? !node.tool : node.tool !== undefined || node.args !== undefined) return invalidPlan();
    if (node.transfer && !validTransfer(node, preceding.get(node.transfer.from))) return invalidPlan();
    wireIds.add(wireId);
    const write = op.method !== "GET";
    if (write && (!writes || !node.intent || intents.has(node.intent))) return invalidPlan();
    if (node.intent && !write) return invalidPlan();
    if (node.intent) intents.add(node.intent);
    if (op.body) {
      const body = op.body.safeParse(node.body);
      if (!body.success) return invalidPlan();
      node.body = body.data;
    } else if (node.body !== undefined && node.operation !== "compiled_write") return invalidPlan();
    assertReferenceWrite(node, op);
    if (op.target) {
      if (typeof node.target === "string") {
        if (!op.target[2].safeParse(node.target).success) return invalidPlan();
      } else {
        if (!node.target || !node.after.includes(node.target.from)) return invalidPlan();
        const source = preceding.get(node.target.from)!;
        const producer = operationFor(source);
        const output = node.target.index === undefined ? producer.output : producer.collectionOutput;
        // Collection positions can change. Never derive a write destination from an index.
        if (node.target.index !== undefined || indexedTargets.has(source.id)) {
          if (write) return invalidPlan();
          indexedTargets.add(node.id);
        }
        if (!batchReferenceAllowedProved(output === op.target[1], source.connection === node.connection, false)) return invalidPlan();
      }
    } else if (node.target !== undefined) return invalidPlan();
    if (op.provider !== "graph" && (node.pages !== 1 || node.top !== undefined || node.continuation !== undefined)) return invalidPlan();
    pages += node.pages;
    preceding.set(node.id, node);
  }
  if (pages > MAX_REQUESTS || jsonBytes(plan) > 32 * 1024 || (writes && intents.size === 0)) return invalidPlan();
  return plan;
}

export function operationFor(node: Node): Operation {
  return operations[node.operation]!;
}

export function resultId(resource: Resource | undefined, value: unknown): string | undefined {
  if (!resource || typeof value !== "object" || value === null) return undefined;
  if (resource === "zoteroItem") {
    const key = (value as { key?: unknown }).key;
    return typeof key === "string" && /^[A-Z0-9]{8}$/.test(key) ? key : undefined;
  }
  if (!Object.hasOwn(value, "id")) return undefined;
  const raw = (value as { id: unknown }).id;
  const id = typeof raw === "number" && Number.isSafeInteger(raw) && raw > 0 ? String(raw) : raw;
  const result = (resource === "task" ? segment : resource === "todoList" ? todoId
    : resource === "notebook" || resource === "section" ? onenoteId : numericId).safeParse(id);
  return result.success ? result.data : undefined;
}
