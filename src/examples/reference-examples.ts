/**
 * XENO / XENOMORPH — Stage B Reference Examples: Zotero, Microsoft To Do, and Microsoft OneNote.
 *
 * Built strictly from public OpenAPI / Microsoft Graph v1.0 / Zotero Web API v3 specifications:
 *   - Default read-only policies (`allowWrite: false`) with least-privilege upstream scopes
 *   - Explicit opt-in write policies (`allowWrite: true`, `explicitWriteApproval: true`, `noAutoReplay: true`)
 *   - Secret references ONLY (never plaintext credentials, tenant IDs, or real user accounts)
 *   - Honest fail-closed boundary for OneNote HTML/multipart page creation (`text/html` / `multipart/form-data`)
 *
 * Original BSD-3-Clause implementation, Copyright (c) 2026 Park Junhu.
 */

import type { CompilerPolicy } from "../compiler/ir.js";
import {
  createZoteroDeclarativeFullPolicy,
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy
} from "../services/zotero/declarative-spec.js";

export {
  createZoteroDeclarativeOpenApiSpec,
  createZoteroDeclarativeReadPolicy,
  createZoteroDeclarativeFullPolicy
};
export * from "./zenodo-example.js";

export const MS_GRAPH_ORIGIN = "https://graph.microsoft.com";
export const MS_GRAPH_BASE_PATH = "/v1.0";
export const MS_IDENTITY_ISSUER = "https://login.microsoftonline.com/common/v2.0";
export const MS_IDENTITY_AUTH_URL =
  "https://login.microsoftonline.com/common/oauth2/v2.0/authorize";
export const MS_IDENTITY_TOKEN_URL =
  "https://login.microsoftonline.com/common/oauth2/v2.0/token";

/**
 * Microsoft To Do (Microsoft Graph v1.0) declarative OpenAPI 3.1 specification.
 * Supports read-only default (`Tasks.Read`) and explicit opt-in write (`Tasks.ReadWrite`)
 * with strict closed JSON schemas and zero unrelated Microsoft Graph permissions.
 */
export function createMicrosoftTodoOpenApiSpec(): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "Microsoft Graph To Do API v1.0 (Least-Privilege Subset)",
      version: "1.0.0"
    },
    servers: [
      {
        url: `${MS_GRAPH_ORIGIN}${MS_GRAPH_BASE_PATH}`
      }
    ],
    components: {
      securitySchemes: {
        msGraphOAuth2: {
          type: "oauth2",
          flows: {
            authorizationCode: {
              authorizationUrl: MS_IDENTITY_AUTH_URL,
              tokenUrl: MS_IDENTITY_TOKEN_URL,
              scopes: {
                "Tasks.Read": "Read user To Do task lists and tasks",
                "Tasks.ReadWrite": "Create and update user To Do tasks"
              }
            }
          }
        }
      },
      schemas: {
        TodoTaskList: {
          type: "object",
          additionalProperties: false,
          required: ["id", "displayName"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isOwner: { type: "boolean" },
            wellknownListName: { type: "string", maxLength: 64 }
          }
        },
        TodoTaskListCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: { $ref: "#/components/schemas/TodoTaskList" }
            }
          }
        },
        ItemBody: {
          type: "object",
          additionalProperties: false,
          required: ["content", "contentType"],
          properties: {
            content: { type: "string", maxLength: 10000 },
            contentType: { type: "string", enum: ["text"] }
          }
        },
        DateTimeTimeZone: {
          type: "object",
          additionalProperties: false,
          required: ["dateTime", "timeZone"],
          properties: {
            dateTime: { type: "string", minLength: 10, maxLength: 64 },
            timeZone: { type: "string", minLength: 1, maxLength: 64 }
          }
        },
        PatternedRecurrence: {
          type: "object",
          additionalProperties: false,
          required: ["pattern", "range"],
          properties: {
            pattern: {
              type: "object",
              additionalProperties: false,
              required: ["type", "interval"],
              properties: {
                type: {
                  type: "string",
                  enum: [
                    "daily",
                    "weekly",
                    "absoluteMonthly",
                    "relativeMonthly",
                    "absoluteYearly",
                    "relativeYearly"
                  ]
                },
                interval: { type: "integer", minimum: 1, maximum: 99 },
                daysOfWeek: {
                  type: "array",
                  maxItems: 7,
                  items: {
                    type: "string",
                    enum: ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]
                  }
                },
                dayOfMonth: { type: "integer", minimum: 1, maximum: 31 },
                month: { type: "integer", minimum: 1, maximum: 12 }
              }
            },
            range: {
              type: "object",
              additionalProperties: false,
              required: ["type", "startDate"],
              properties: {
                type: { type: "string", enum: ["endDate", "noEnd", "numbered"] },
                startDate: { type: "string", minLength: 10, maxLength: 32 },
                endDate: { type: "string", minLength: 10, maxLength: 32 },
                numberOfOccurrences: { type: "integer", minimum: 1, maximum: 999 }
              }
            }
          }
        },
        ChecklistItem: {
          type: "object",
          additionalProperties: false,
          required: ["id", "displayName", "isChecked"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isChecked: { type: "boolean" }
          }
        },
        ChecklistItemCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: { $ref: "#/components/schemas/ChecklistItem" }
            }
          }
        },
        CreateChecklistItemInput: {
          type: "object",
          additionalProperties: false,
          required: ["displayName"],
          properties: {
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isChecked: { type: "boolean" }
          }
        },
        UpdateChecklistItemInput: {
          type: "object",
          additionalProperties: false,
          required: [],
          properties: {
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isChecked: { type: "boolean" }
          }
        },
        CreateTodoTaskListInput: {
          type: "object",
          additionalProperties: false,
          required: ["displayName"],
          properties: {
            displayName: { type: "string", minLength: 1, maxLength: 256 }
          }
        },
        TodoTask: {
          type: "object",
          additionalProperties: false,
          required: ["id", "title", "status"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            title: { type: "string", minLength: 1, maxLength: 500 },
            status: {
              type: "string",
              enum: ["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"]
            },
            importance: { type: "string", enum: ["low", "normal", "high"] },
            body: { $ref: "#/components/schemas/ItemBody" },
            dueDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            reminderDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            isReminderOn: { type: "boolean" },
            recurrence: {
              type: "object",
              additionalProperties: false,
              required: ["pattern", "range"],
              properties: {
                pattern: {
                  type: "object",
                  additionalProperties: false,
                  required: ["type", "interval"],
                  properties: {
                    type: {
                      type: "string",
                      enum: [
                        "daily",
                        "weekly",
                        "absoluteMonthly",
                        "relativeMonthly",
                        "absoluteYearly",
                        "relativeYearly"
                      ]
                    },
                    interval: { type: "integer", minimum: 1, maximum: 99 },
                    daysOfWeek: {
                      type: "array",
                      maxItems: 7,
                      items: {
                        type: "string",
                        enum: ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"]
                      }
                    },
                    dayOfMonth: { type: "integer", minimum: 1, maximum: 31 },
                    month: { type: "integer", minimum: 1, maximum: 12 }
                  }
                },
                range: {
                  type: "object",
                  additionalProperties: false,
                  required: ["type", "startDate"],
                  properties: {
                    type: { type: "string", enum: ["endDate", "noEnd", "numbered"] },
                    startDate: { type: "string", minLength: 10, maxLength: 32 },
                    endDate: { type: "string", minLength: 10, maxLength: 32 },
                    numberOfOccurrences: { type: "integer", minimum: 1, maximum: 999 }
                  }
                }
              }
            },
            categories: {
              type: "array",
              maxItems: 20,
              items: { type: "string", minLength: 1, maxLength: 64 }
            }
          }
        },
        TodoTaskCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: {
                type: "object",
                additionalProperties: false,
                required: ["id", "title", "status"],
                properties: {
                  id: { type: "string", minLength: 1, maxLength: 256 },
                  title: { type: "string", minLength: 1, maxLength: 500 },
                  status: {
                    type: "string",
                    enum: ["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"]
                  },
                  importance: { type: "string", enum: ["low", "normal", "high"] },
                  isReminderOn: { type: "boolean" },
                  dueDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
                  reminderDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
                  recurrence: { $ref: "#/components/schemas/PatternedRecurrence" }
                }
              }
            }
          }
        },
        CreateTodoTaskInput: {
          type: "object",
          additionalProperties: false,
          required: ["title"],
          properties: {
            title: { type: "string", minLength: 1, maxLength: 500 },
            importance: { type: "string", enum: ["low", "normal", "high"] },
            status: {
              type: "string",
              enum: ["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"]
            },
            body: { $ref: "#/components/schemas/ItemBody" },
            dueDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            reminderDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            isReminderOn: { type: "boolean" },
            recurrence: { $ref: "#/components/schemas/PatternedRecurrence" },
            categories: {
              type: "array",
              maxItems: 20,
              items: { type: "string", minLength: 1, maxLength: 64 }
            }
          }
        },
        UpdateTodoTaskInput: {
          type: "object",
          additionalProperties: false,
          required: [],
          properties: {
            title: { type: "string", minLength: 1, maxLength: 500 },
            importance: { type: "string", enum: ["low", "normal", "high"] },
            status: {
              type: "string",
              enum: ["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"]
            },
            dueDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            reminderDateTime: { $ref: "#/components/schemas/DateTimeTimeZone" },
            isReminderOn: { type: "boolean" },
            recurrence: { $ref: "#/components/schemas/PatternedRecurrence" },
            categories: {
              type: "array",
              maxItems: 20,
              items: { type: "string", minLength: 1, maxLength: 64 }
            }
          }
        }
      }
    },
    paths: {
      "/me/todo/lists": {
        get: {
          operationId: "listTaskLists",
          summary: "List Microsoft To Do task lists for the signed-in user",
          security: [{ msGraphOAuth2: ["Tasks.Read"] }],
          parameters: [
            {
              name: "$top",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            }
          ],
          responses: {
            "200": {
              description: "Task lists",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTaskListCollection" }
                }
              }
            }
          }
        },
        post: {
          operationId: "createTaskList",
          summary: "Create a Microsoft To Do task list",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateTodoTaskListInput" }
              }
            }
          },
          responses: {
            "201": {
              description: "Created task list",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTaskList" }
                }
              }
            }
          }
        }
      },
      "/me/todo/lists/{todoTaskListId}": {
        patch: {
          operationId: "updateTaskList",
          summary: "Rename a Microsoft To Do task list",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateTodoTaskListInput" }
              }
            }
          },
          responses: {
            "200": {
              description: "Updated task list",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTaskList" }
                }
              }
            }
          }
        },
        delete: {
          operationId: "deleteTaskList",
          summary: "Delete a Microsoft To Do task list (requires explicit destructive approval)",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: { "204": { description: "Deleted task list" } }
        }
      },
      "/me/todo/lists/{todoTaskListId}/tasks": {
        get: {
          operationId: "listTasks",
          summary: "List tasks inside a Microsoft To Do task list",
          security: [{ msGraphOAuth2: ["Tasks.Read"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "$top",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            }
          ],
          responses: {
            "200": {
              description: "Tasks",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTaskCollection" }
                }
              }
            }
          }
        },
        post: {
          operationId: "createTask",
          summary: "Create a Microsoft To Do task in a specified list",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateTodoTaskInput" }
              }
            }
          },
          responses: {
            "201": {
              description: "Created task",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTask" }
                }
              }
            }
          }
        }
      },
      "/me/todo/lists/{todoTaskListId}/tasks/{taskId}": {
        get: {
          operationId: "getTask",
          summary: "Fetch a single Microsoft To Do task by list and task ID",
          security: [{ msGraphOAuth2: ["Tasks.Read"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: {
            "200": {
              description: "Task",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTask" }
                }
              }
            }
          }
        },
        patch: {
          operationId: "updateTask",
          summary: "Update a Microsoft To Do task",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/UpdateTodoTaskInput" }
              }
            }
          },
          responses: {
            "200": {
              description: "Updated task",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/TodoTask" }
                }
              }
            }
          }
        },
        delete: {
          operationId: "deleteTask",
          summary: "Delete a Microsoft To Do task (requires explicit destructive approval)",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: { "204": { description: "Deleted task" } }
        }
      },
      "/me/todo/lists/{todoTaskListId}/tasks/{taskId}/checklistItems": {
        get: {
          operationId: "listChecklistItems",
          summary: "List checklist items inside a Microsoft To Do task",
          security: [{ msGraphOAuth2: ["Tasks.Read"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: {
            "200": {
              description: "Checklist items",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ChecklistItemCollection" }
                }
              }
            }
          }
        },
        post: {
          operationId: "createChecklistItem",
          summary: "Create a checklist item inside a Microsoft To Do task",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateChecklistItemInput" }
              }
            }
          },
          responses: {
            "201": {
              description: "Created checklist item",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ChecklistItem" }
                }
              }
            }
          }
        }
      },
      "/me/todo/lists/{todoTaskListId}/tasks/{taskId}/checklistItems/{checklistItemId}": {
        patch: {
          operationId: "updateChecklistItem",
          summary: "Update a checklist item inside a Microsoft To Do task",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "checklistItemId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/UpdateChecklistItemInput" }
              }
            }
          },
          responses: {
            "200": {
              description: "Updated checklist item",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/ChecklistItem" }
                }
              }
            }
          }
        },
        delete: {
          operationId: "deleteChecklistItem",
          summary: "Delete a checklist item (requires explicit destructive approval)",
          security: [{ msGraphOAuth2: ["Tasks.ReadWrite"] }],
          parameters: [
            {
              name: "todoTaskListId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "taskId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "checklistItemId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: { "204": { description: "Deleted checklist item" } }
        }
      }
    }
  };
}

/**
 * Default read-only least-privilege policy for Microsoft To Do (`Tasks.Read` only, zero writes).
 */
export function createMicrosoftTodoReadPolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-todo",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: false,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_TODO_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Tasks.Read"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listTaskLists", effect: "read" },
      { operationKey: "listTasks", effect: "read" },
      { operationKey: "getTask", effect: "read" }
    ]
  };
}

/**
 * Explicit opt-in write policy for Microsoft To Do (`Tasks.Read` + `Tasks.ReadWrite`, zero auto-replay).
 */
export function createMicrosoftTodoWritePolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-todo",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_TODO_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listTaskLists", effect: "read" },
      { operationKey: "listTasks", effect: "read" },
      { operationKey: "getTask", effect: "read" },
      { operationKey: "createTask", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateTask", effect: "write", explicitWriteApproval: true }
    ]
  };
}

/**
 * Microsoft OneNote (Microsoft Graph v1.0) declarative OpenAPI 3.1 specification (JSON subset).
 * Default read-only uses `Notes.Read`. Explicit least-privilege write uses `Notes.Create`
 * (NOT `Notes.ReadWrite.All`) for JSON section creation.
 * Unsupported `text/html` and `multipart/form-data` page content uploads are intentionally
 * NOT weakened; see `createMicrosoftOneNoteUnsupportedHtmlPageSpec()`.
 */
export function createMicrosoftOneNoteOpenApiSpec(): Record<string, unknown> {
  return {
    openapi: "3.1.0",
    info: {
      title: "Microsoft Graph OneNote API v1.0 (Least-Privilege JSON Subset)",
      version: "1.0.0"
    },
    servers: [
      {
        url: `${MS_GRAPH_ORIGIN}${MS_GRAPH_BASE_PATH}`
      }
    ],
    components: {
      securitySchemes: {
        msGraphOAuth2: {
          type: "oauth2",
          flows: {
            authorizationCode: {
              authorizationUrl: MS_IDENTITY_AUTH_URL,
              tokenUrl: MS_IDENTITY_TOKEN_URL,
              scopes: {
                "Notes.Read": "Read OneNote notebooks, sections, and page metadata",
                "Notes.Create": "Create new OneNote sections without read/modify access to existing content"
              }
            }
          }
        }
      },
      schemas: {
        OneNoteNotebook: {
          type: "object",
          additionalProperties: false,
          required: ["id", "displayName"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isDefault: { type: "boolean" }
          }
        },
        OneNoteNotebookCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: { $ref: "#/components/schemas/OneNoteNotebook" }
            }
          }
        },
        OneNoteSection: {
          type: "object",
          additionalProperties: false,
          required: ["id", "displayName"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            displayName: { type: "string", minLength: 1, maxLength: 256 },
            isDefault: { type: "boolean" }
          }
        },
        OneNoteSectionCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: { $ref: "#/components/schemas/OneNoteSection" }
            }
          }
        },
        OneNotePageMetadata: {
          type: "object",
          additionalProperties: false,
          required: ["id", "title"],
          properties: {
            id: { type: "string", minLength: 1, maxLength: 256 },
            title: { type: "string", maxLength: 500 },
            createdDateTime: { type: "string", maxLength: 64 }
          }
        },
        OneNotePageCollection: {
          type: "object",
          additionalProperties: false,
          required: ["value"],
          properties: {
            value: {
              type: "array",
              maxItems: 100,
              items: { $ref: "#/components/schemas/OneNotePageMetadata" }
            }
          }
        },
        CreateSectionInput: {
          type: "object",
          additionalProperties: false,
          required: ["displayName"],
          properties: {
            displayName: { type: "string", minLength: 1, maxLength: 128 }
          }
        }
      }
    },
    paths: {
      "/me/onenote/notebooks": {
        get: {
          operationId: "listNotebooks",
          summary: "List Microsoft OneNote notebooks",
          security: [{ msGraphOAuth2: ["Notes.Read"] }],
          parameters: [
            {
              name: "$top",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            }
          ],
          responses: {
            "200": {
              description: "Notebooks",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/OneNoteNotebookCollection" }
                }
              }
            }
          }
        }
      },
      "/me/onenote/notebooks/{notebookId}/sections": {
        get: {
          operationId: "listSections",
          summary: "List OneNote sections inside a notebook",
          security: [{ msGraphOAuth2: ["Notes.Read"] }],
          parameters: [
            {
              name: "notebookId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          responses: {
            "200": {
              description: "Sections",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/OneNoteSectionCollection" }
                }
              }
            }
          }
        },
        post: {
          operationId: "createSection",
          summary: "Create a new OneNote section inside a notebook (JSON body, Notes.Create)",
          security: [{ msGraphOAuth2: ["Notes.Create"] }],
          parameters: [
            {
              name: "notebookId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            }
          ],
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: { $ref: "#/components/schemas/CreateSectionInput" }
              }
            }
          },
          responses: {
            "201": {
              description: "Created section",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/OneNoteSection" }
                }
              }
            }
          }
        }
      },
      "/me/onenote/sections/{sectionId}/pages": {
        get: {
          operationId: "listPages",
          summary: "List OneNote page metadata entries inside a section",
          security: [{ msGraphOAuth2: ["Notes.Read"] }],
          parameters: [
            {
              name: "sectionId",
              in: "path",
              required: true,
              schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
            },
            {
              name: "$top",
              in: "query",
              required: false,
              schema: { type: "integer", minimum: 1, maximum: 100 }
            }
          ],
          responses: {
            "200": {
              description: "Page metadata entries",
              content: {
                "application/json": {
                  schema: { $ref: "#/components/schemas/OneNotePageCollection" }
                }
              }
            }
          }
        }
      }
    }
  };
}

/**
 * Spec demonstrating OneNote HTML/multipart page creation (`POST /me/onenote/sections/{sectionId}/pages`
 * with `text/html`). Used to verify fail-closed compiler rejection of unsupported non-JSON request media types.
 */
export function createMicrosoftOneNoteUnsupportedHtmlPageSpec(): Record<string, unknown> {
  const base = createMicrosoftOneNoteOpenApiSpec();
  const paths = base.paths as Record<string, Record<string, unknown>>;
  paths["/me/onenote/sections/{sectionId}/pages"] = {
    ...(paths["/me/onenote/sections/{sectionId}/pages"] ?? {}),
    post: {
      operationId: "createHtmlPage",
      summary: "Create a OneNote page using raw text/html (unsupported by JSON-only compiler subset)",
      security: [{ msGraphOAuth2: ["Notes.Create"] }],
      parameters: [
        {
          name: "sectionId",
          in: "path",
          required: true,
          schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
        }
      ],
      requestBody: {
        required: true,
        content: {
          "text/html": {
            schema: { type: "string", maxLength: 50000 }
          }
        }
      },
      responses: {
        "201": {
          description: "Created page"
        }
      }
    }
  };
  return base;
}

/**
 * Default read-only least-privilege policy for Microsoft OneNote (`Notes.Read` only, zero writes).
 */
export function createMicrosoftOneNoteReadPolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-onenote",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: false,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_ONENOTE_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Notes.Read"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listNotebooks", effect: "read" },
      { operationKey: "listSections", effect: "read" },
      { operationKey: "listPages", effect: "read" }
    ]
  };
}

/**
 * Explicit opt-in least-privilege write policy for Microsoft OneNote (`Notes.Read` + `Notes.Create` only).
 */
export function createMicrosoftOneNoteWritePolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-onenote",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_ONENOTE_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Notes.Read", "Notes.Create"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listNotebooks", effect: "read" },
      { operationKey: "listSections", effect: "read" },
      { operationKey: "listPages", effect: "read" },
      { operationKey: "createSection", effect: "write", explicitWriteApproval: true }
    ]
  };
}

/**
 * Explicit opt-in bounded OneNote XHTML page creation policy (`Notes.Create` only, NOT `Notes.ReadWrite.All`).
 * Accepts structured plain-text title + paragraphs and escapes every character via Lean-proved
 * `buildSafeOneNoteHtmlPageProved` — raw unextended `text/html` specs continue to fail closed.
 */
export function createMicrosoftOneNoteBoundedHtmlWritePolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-onenote",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_ONENOTE_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Notes.Read", "Notes.Create"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listNotebooks", effect: "read" },
      { operationKey: "listSections", effect: "read" },
      { operationKey: "listPages", effect: "read" },
      { operationKey: "createSection", effect: "write", explicitWriteApproval: true },
      {
        operationKey: "createHtmlPage",
        effect: "write",
        explicitWriteApproval: true,
        trustedExtension: {
          kind: "onenote_bounded_html_page",
          contentType: "text/html; charset=utf-8",
          maxTitleChars: 256,
          maxBodyChars: 16384,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}

/**
 * Explicit opt-in full Microsoft To Do CRUD policy (task lists, tasks with recurrence/reminders,
 * checklist items, and explicit destructive DELETE approval).
 */
export function createMicrosoftTodoFullCrudPolicy(options: {
  allowDestructive: boolean;
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-todo",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    allowDestructive: options.allowDestructive === true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options.clientIdSecretRef ?? "MS_TODO_CLIENT_ID",
      ...(options.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Tasks.Read", "Tasks.ReadWrite"],
      requireIssParam: options.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listTaskLists", effect: "read" },
      { operationKey: "createTaskList", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateTaskList", effect: "write", explicitWriteApproval: true },
      {
        operationKey: "deleteTaskList",
        effect: "write",
        explicitWriteApproval: true,
        explicitDestructiveApproval: options.allowDestructive === true
      },
      { operationKey: "listTasks", effect: "read" },
      { operationKey: "getTask", effect: "read" },
      { operationKey: "createTask", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateTask", effect: "write", explicitWriteApproval: true },
      {
        operationKey: "deleteTask",
        effect: "write",
        explicitWriteApproval: true,
        explicitDestructiveApproval: options.allowDestructive === true
      },
      { operationKey: "listChecklistItems", effect: "read" },
      { operationKey: "createChecklistItem", effect: "write", explicitWriteApproval: true },
      { operationKey: "updateChecklistItem", effect: "write", explicitWriteApproval: true },
      {
        operationKey: "deleteChecklistItem",
        effect: "write",
        explicitWriteApproval: true,
        explicitDestructiveApproval: options.allowDestructive === true
      }
    ]
  };
}

/**
 * Spec adding OneNote's official multipart/form-data page creation with structured attachments
 * (`POST /me/onenote/sections/{sectionId}/pages`). Compiles ONLY with explicit `onenote_bounded_multipart_page`.
 */
export function createMicrosoftOneNoteBoundedMultipartSpec(): Record<string, unknown> {
  const base = createMicrosoftOneNoteOpenApiSpec();
  const paths = base.paths as Record<string, Record<string, unknown>>;
  paths["/me/onenote/sections/{sectionId}/pages"] = {
    ...(paths["/me/onenote/sections/{sectionId}/pages"] ?? {}),
    post: {
      operationId: "createMultipartPage",
      summary: "Create a OneNote page with bounded allowlisted multipart attachments",
      security: [{ msGraphOAuth2: ["Notes.Create"] }],
      parameters: [
        {
          name: "sectionId",
          in: "path",
          required: true,
          schema: { type: "string", minLength: 1, maxLength: 128, pattern: "^[A-Za-z0-9._-]+$" }
        }
      ],
      requestBody: {
        required: true,
        content: {
          "multipart/form-data": {
            schema: {
              type: "object",
              additionalProperties: false,
              required: ["Presentation"],
              properties: {
                Presentation: { type: "string", maxLength: 32768 }
              }
            }
          }
        }
      },
      responses: {
        "201": {
          description: "Created page",
          content: {
            "application/json": {
              schema: { $ref: "#/components/schemas/OneNotePageMetadata" }
            }
          }
        }
      }
    }
  };
  return base;
}

/**
 * Explicit opt-in bounded OneNote multipart attachment policy (`Notes.Create`, <=4 attachments, <=64 KiB).
 */
export function createMicrosoftOneNoteBoundedMultipartPolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-onenote",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_ONENOTE_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Notes.Read", "Notes.Create"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listNotebooks", effect: "read" },
      { operationKey: "listSections", effect: "read" },
      { operationKey: "listPages", effect: "read" },
      {
        operationKey: "createMultipartPage",
        effect: "write",
        explicitWriteApproval: true,
        trustedExtension: {
          kind: "onenote_bounded_multipart_page",
          maxAttachments: 4,
          maxAttachmentBytes: 16384,
          maxTotalBytes: 65536,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}

/**
 * Phase 11 explicit opt-in staged multipart OneNote attachment policy (`Notes.Create`,
 * up to 1 MiB attachment / 3 MiB total multipart payload streamed as ReadableStream<Uint8Array>
 * safely within Microsoft Graph's 4 MiB single-page request cap).
 */
export function createMicrosoftOneNoteStagedMultipartPolicy(options?: {
  clientIdSecretRef?: string;
  clientSecretRef?: string;
  requireIssParam?: boolean;
}): CompilerPolicy {
  return {
    serviceId: "ms-onenote",
    baseOrigin: MS_GRAPH_ORIGIN,
    basePath: MS_GRAPH_BASE_PATH,
    allowWrite: true,
    respectBackoffHeaders: true,
    auth: {
      type: "oauth2AuthorizationCode",
      schemeName: "msGraphOAuth2",
      issuer: MS_IDENTITY_ISSUER,
      authorizationUrl: MS_IDENTITY_AUTH_URL,
      tokenUrl: MS_IDENTITY_TOKEN_URL,
      clientIdSecretRef: options?.clientIdSecretRef ?? "MS_ONENOTE_CLIENT_ID",
      ...(options?.clientSecretRef ? { clientSecretRef: options.clientSecretRef } : {}),
      allowedScopes: ["Notes.Read", "Notes.Create"],
      requireIssParam: options?.requireIssParam ?? true
    },
    operations: [
      { operationKey: "listNotebooks", effect: "read" },
      { operationKey: "listSections", effect: "read" },
      { operationKey: "listPages", effect: "read" },
      {
        operationKey: "createMultipartPage",
        effect: "write",
        explicitWriteApproval: true,
        toolName: "ms_onenote_staged_multipart",
        trustedExtension: {
          kind: "onenote_staged_multipart_page",
          maxChunks: 16,
          maxAttachmentBytes: 1048576,
          maxTotalBytes: 3145728,
          unknownOutcomeOnTimeout: true
        }
      }
    ]
  };
}
