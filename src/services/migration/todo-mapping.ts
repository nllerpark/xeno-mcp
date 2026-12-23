import { z } from "zod";
import { isRecord } from "../../compiler/spec.js";

export const TODO_ID = /^[A-Za-z0-9_=-]{1,256}$/;
export const TODO_STATUSES = ["notStarted", "inProgress", "completed", "waitingOnOthers", "deferred"] as const;
export const migrationInput = z.strictObject({
  sourceConnection: z.string().regex(/^conn_[0-9a-f]{16}$/),
  targetConnection: z.string().regex(/^conn_[0-9a-f]{16}$/),
  sourceList: z.string().regex(TODO_ID),
  targetList: z.string().regex(/^[0-9]{1,24}$/),
  decisions: z.strictObject({
    statuses: z.record(z.enum(TODO_STATUSES), z.string().trim().min(1).max(128)),
    assignee: z.number().int().min(1).max(2147483647).nullable(),
    body: z.literal("plain-text"),
    due: z.literal("utc-instant"),
    acknowledgeUnmapped: z.literal(true)
  })
});

export type MigrationInput = z.infer<typeof migrationInput>;

export interface TaskDraft {
  name: string;
  description: string;
  status: string;
  assignees: number[];
  due_date?: number;
  due_date_time?: true;
}

const metadata = new Set(["id", "title", "status", "body", "dueDateTime", "@odata.etag",
  "createdDateTime", "lastModifiedDateTime", "bodyLastModifiedDateTime", "completedDateTime",
  "importance", "isReminderOn"]);

function dueInstant(value: unknown): number | undefined {
  if (!isRecord(value) || value.timeZone !== "UTC" || typeof value.dateTime !== "string") return;
  const match = /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z?$/.exec(value.dateTime);
  if (!match || /[1-9]/.test((match[2] ?? "").slice(3))) return;
  const iso = `${match[1]}.${(match[2] ?? "").slice(0, 3).padEnd(3, "0")}Z`;
  const ms = Date.parse(iso);
  if (Number.isSafeInteger(ms) && ms >= 0 && new Date(ms).toISOString() === iso) return ms;
}

export function mapTodo(task: Record<string, unknown>, decisions: MigrationInput["decisions"], marker: string) {
  const title = typeof task.title === "string" ? task.title : "";
  const findings: string[] = [];
  if (!title.trim() || title.length > 1024) findings.push("Missing or oversized title");
  let text = "";
  if (task.body != null) {
    if (!isRecord(task.body) || typeof task.body.content !== "string" ||
        (task.body.content !== "" && task.body.contentType !== "text")) {
      findings.push("Unsupported body format. Preserve this body manually.");
    } else {
      text = task.body.content;
    }
  }
  if (text.length + marker.length + 2 > 16000) findings.push("Body exceeds the destination limit");
  const status = typeof task.status === "string" && Object.hasOwn(decisions.statuses, task.status)
    ? decisions.statuses[task.status as typeof TODO_STATUSES[number]] : undefined;
  if (!status) findings.push("Unmapped source status");
  const due = task.dueDateTime == null ? undefined : dueInstant(task.dueDateTime);
  if (task.dueDateTime != null && due === undefined) findings.push("Due date is ambiguous, outside range, or requires non-UTC conversion");
  if (task.isReminderOn === true) findings.push("Active reminder is unsupported");
  if (task.importance != null && task.importance !== "normal") findings.push("Non-default importance is unsupported");
  const others = Object.entries(task).filter(([field, value]) => !metadata.has(field) &&
    value != null && !(Array.isArray(value) && value.length === 0));
  if (others.length) findings.push("Additional source fields need review and cannot be migrated");
  const body: TaskDraft | null = findings.length || !status ? null : {
    name: title, description: text ? `${text}\n\n${marker}` : marker, status,
    assignees: decisions.assignee === null ? [] : [decisions.assignee],
    ...(due === undefined ? {} : { due_date: due, due_date_time: true })
  };
  return { title, findings, body };
}
