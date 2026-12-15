/**
 * Thin Jira / JSM REST client. Text fields are read through REST v2, which
 * returns descriptions and comments as wiki-markup strings: that keeps
 * markup such as {color:#ffffff} that ADF would turn into invisible marks.
 */

import api, { route } from '@forge/api';
import type { AuthorType, Visibility } from './types';

export type Caller = 'app' | 'user';

const ISSUE_KEY = /^[A-Z][A-Z0-9_]{0,254}-[1-9][0-9]{0,9}$/;
const PROJECT_KEY = /^[A-Z][A-Z0-9_]{0,254}$/;

export function isIssueKey(value: unknown): value is string {
  return typeof value === 'string' && ISSUE_KEY.test(value);
}

export function isProjectKey(value: unknown): value is string {
  return typeof value === 'string' && PROJECT_KEY.test(value);
}

export class JiraError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

function client(caller: Caller) {
  return caller === 'user' ? api.asUser() : api.asApp();
}

async function json<T>(response: { ok: boolean; status: number; text(): Promise<string>; json(): Promise<unknown> }, what: string): Promise<T> {
  if (!response.ok) {
    const body = await response.text().catch(() => '');
    throw new JiraError(`${what} failed with ${response.status}: ${body.slice(0, 300)}`, response.status);
  }
  return (await response.json()) as T;
}

interface RawUser {
  accountId?: string;
  accountType?: string;
  displayName?: string;
}

export interface IssueText {
  id: string;
  key: string;
  projectKey: string;
  projectId: string;
  isServiceDesk: boolean;
  summary: string;
  description: string;
  reporter?: RawUser;
  created?: string;
  labels: string[];
}

export interface CommentText {
  id: string;
  body: string;
  author?: RawUser;
  created?: string;
  updated?: string;
  visibility: Visibility;
  /** Role- or group-restricted comment (Jira visibility), not JSM internal. */
  restricted: boolean;
}

export async function getIssueText(issueKey: string, caller: Caller = 'app'): Promise<IssueText> {
  const response = await client(caller).requestJira(
    route`/rest/api/2/issue/${issueKey}?fields=summary,description,reporter,project,labels,created`,
    { headers: { Accept: 'application/json' } },
  );
  const raw = await json<{
    id: string;
    key: string;
    fields: {
      summary?: string;
      description?: string | null;
      reporter?: RawUser;
      project?: { key: string; id: string; projectTypeKey?: string };
      labels?: string[];
      created?: string;
    };
  }>(response, `Reading ${issueKey}`);
  return {
    id: raw.id,
    key: raw.key,
    projectKey: raw.fields.project?.key ?? raw.key.split('-')[0]!,
    projectId: raw.fields.project?.id ?? '',
    isServiceDesk: raw.fields.project?.projectTypeKey === 'service_desk',
    summary: raw.fields.summary ?? '',
    description: raw.fields.description ?? '',
    reporter: raw.fields.reporter,
    created: raw.fields.created,
    labels: raw.fields.labels ?? [],
  };
}

/** Newest comments last. Bounded so one huge thread cannot exhaust a scan. */
export async function getComments(issueKey: string, caller: Caller = 'app', max = 500): Promise<CommentText[]> {
  const out: CommentText[] = [];
  let startAt = 0;
  while (out.length < max) {
    const response = await client(caller).requestJira(
      route`/rest/api/2/issue/${issueKey}/comment?startAt=${startAt}&maxResults=100&orderBy=created`,
      { headers: { Accept: 'application/json' } },
    );
    const page = await json<{
      comments: Array<{
        id: string;
        body?: string;
        author?: RawUser;
        created?: string;
        updated?: string;
        jsdPublic?: boolean;
        visibility?: { type: string; value: string };
      }>;
      total: number;
      startAt: number;
      maxResults: number;
    }>(response, `Reading comments on ${issueKey}`);
    for (const comment of page.comments) {
      out.push({
        id: comment.id,
        body: comment.body ?? '',
        author: comment.author,
        created: comment.created,
        updated: comment.updated,
        visibility: comment.jsdPublic === undefined ? 'n/a' : comment.jsdPublic ? 'public' : 'internal',
        restricted: Boolean(comment.visibility),
      });
    }
    startAt += page.comments.length;
    if (page.comments.length === 0 || startAt >= page.total) break;
  }
  return out.slice(0, max);
}

/**
 * Who wrote a unit. Portal customers have accountType "customer". In a
 * service project every licensed account is an agent; in other projects an
 * Atlassian account could be anyone, so it stays "unknown" (no discount).
 */
export function authorTypeOf(user: RawUser | undefined, isServiceDesk: boolean): AuthorType {
  switch (user?.accountType) {
    case 'customer':
      return 'customer';
    case 'app':
      return 'app';
    case 'atlassian':
      return isServiceDesk ? 'agent' : 'unknown';
    default:
      return 'unknown';
  }
}

export async function addLabel(issueKey: string, label: string): Promise<void> {
  const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ update: { labels: [{ add: label }] } }),
  });
  if (!response.ok && response.status !== 204) await json(response, `Adding label to ${issueKey}`);
}

export async function removeLabel(issueKey: string, label: string): Promise<void> {
  const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}`, {
    method: 'PUT',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ update: { labels: [{ remove: label }] } }),
  });
  if (!response.ok && response.status !== 204) await json(response, `Removing label from ${issueKey}`);
}

/**
 * Post a comment that customers can never see. In service projects this is a
 * JSM internal comment; other Jira projects have no portal customers.
 */
export async function postInternalComment(issueKey: string, isServiceDesk: boolean, body: string): Promise<string> {
  if (isServiceDesk) {
    const response = await api.asApp().requestJira(route`/rest/servicedeskapi/request/${issueKey}/comment`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({ body, public: false }),
    });
    const created = await json<{ id: string }>(response, `Posting internal comment on ${issueKey}`);
    return created.id;
  }
  const response = await api.asApp().requestJira(route`/rest/api/2/issue/${issueKey}/comment`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ body }),
  });
  const created = await json<{ id: string }>(response, `Posting comment on ${issueKey}`);
  return created.id;
}

export async function notify(issueKey: string, subject: string, text: string, accountIds: string[], groupNames: string[]): Promise<void> {
  if (accountIds.length === 0 && groupNames.length === 0) return;
  const response = await api.asApp().requestJira(route`/rest/api/3/issue/${issueKey}/notify`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      subject,
      textBody: text,
      to: {
        users: accountIds.map((accountId) => ({ accountId })),
        groups: groupNames.map((name) => ({ name })),
        reporter: false,
        assignee: false,
        watchers: false,
        voters: false,
      },
    }),
  });
  if (!response.ok && response.status !== 204) await json(response, `Notifying about ${issueKey}`);
}

export interface MyPermissions {
  browse: boolean;
  edit: boolean;
  administerProject: boolean;
  administerJira: boolean;
}

/** Permissions of the calling user, checked as that user. */
export async function myPermissions(issueKey?: string): Promise<MyPermissions> {
  const perms = 'BROWSE_PROJECTS,EDIT_ISSUES,ADMINISTER_PROJECTS,ADMINISTER';
  const response = issueKey
    ? await api.asUser().requestJira(route`/rest/api/3/mypermissions?issueKey=${issueKey}&permissions=${perms}`)
    : await api.asUser().requestJira(route`/rest/api/3/mypermissions?permissions=${perms}`);
  const data = await json<{ permissions: Record<string, { havePermission: boolean }> }>(response, 'Checking permissions');
  const has = (key: string): boolean => Boolean(data.permissions[key]?.havePermission);
  return {
    browse: has('BROWSE_PROJECTS'),
    edit: has('EDIT_ISSUES'),
    administerProject: has('ADMINISTER_PROJECTS'),
    administerJira: has('ADMINISTER'),
  };
}

/**
 * Can this account browse this issue? Used when a tool has to fall back to
 * app credentials, so the caller's own permissions are still enforced.
 * Any failure counts as "no": the check fails closed.
 */
export async function accountCanBrowse(accountId: string, issueId: string): Promise<boolean> {
  try {
    const response = await api.asApp().requestJira(route`/rest/api/3/permissions/check`, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: JSON.stringify({
        accountId,
        projectPermissions: [{ issues: [Number(issueId)], permissions: ['BROWSE_PROJECTS'] }],
      }),
    });
    if (!response.ok) return false;
    const data = (await response.json()) as { projectPermissions?: Array<{ permission: string; issues?: number[] }> };
    return Boolean(
      data.projectPermissions?.some((entry) => entry.permission === 'BROWSE_PROJECTS' && entry.issues?.includes(Number(issueId))),
    );
  } catch {
    return false;
  }
}

/** Search with the enhanced JQL endpoint, returning issue keys only. */
export async function searchKeys(
  jql: string,
  nextPageToken: string | undefined,
  maxResults: number,
  caller: Caller = 'app',
): Promise<{ keys: string[]; nextPageToken?: string }> {
  const response = await client(caller).requestJira(route`/rest/api/3/search/jql`, {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    body: JSON.stringify({ jql, fields: ['key'], maxResults, ...(nextPageToken ? { nextPageToken } : {}) }),
  });
  const data = await json<{ issues: Array<{ key: string }>; nextPageToken?: string }>(response, 'Searching issues');
  return { keys: data.issues.map((issue) => issue.key), nextPageToken: data.nextPageToken };
}

export async function listProjects(): Promise<Array<{ key: string; name: string; type: string }>> {
  const out: Array<{ key: string; name: string; type: string }> = [];
  let startAt = 0;
  for (let page = 0; page < 10; page++) {
    const response = await api.asApp().requestJira(route`/rest/api/3/project/search?startAt=${startAt}&maxResults=100&orderBy=key`);
    const data = await json<{ values: Array<{ key: string; name: string; projectTypeKey: string }>; isLast: boolean }>(response, 'Listing projects');
    for (const project of data.values) out.push({ key: project.key, name: project.name, type: project.projectTypeKey });
    if (data.isLast || data.values.length === 0) break;
    startAt += data.values.length;
  }
  return out;
}
