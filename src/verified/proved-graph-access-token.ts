// Generated from formal/VerifiedGraphAccessToken.lean. Do not edit.
export const GRAPH_ACCESS_MAX_AGE_MS = 3600000;
const paths = {
  'ms-todo': ['/me/todo/lists', '/me/todo/lists/{todoTaskListId}/tasks', '/me/todo/lists/{todoTaskListId}/tasks/{taskId}'],
  'ms-onenote': ['/me/onenote/notebooks', '/me/onenote/notebooks/{notebookId}/sections', '/me/onenote/sections/{sectionId}/pages']
};

export function graphAccessVerifiedProved(accountProbe: boolean, capabilityProbe: boolean): boolean {
  return accountProbe && capabilityProbe;
}

export function graphAccessMayReadProved(profile: keyof typeof paths, origin: string, basePath: string,
  method: string, path: string, effect: string): boolean {
  return origin === 'https://graph.microsoft.com' && basePath === '/v1.0' && method === 'GET' &&
    effect === 'read' && paths[profile].includes(path);
}

export function graphAccessLeaseLiveProved(now: number, expires: number | null): boolean {
  return expires !== null && now < expires;
}

export type GraphAccessBinding = { subject: string; generation: number; version: number };

export function graphAccessMayReplaceProved(current: GraphAccessBinding, expected: Omit<GraphAccessBinding, 'subject'>,
  presented: string, ownerLive: boolean, eligible: boolean, now: number, expires: number | null): boolean {
  return ownerLive && eligible && current.subject === presented && current.generation === expected.generation &&
    current.version === expected.version && graphAccessLeaseLiveProved(now, expires);
}
