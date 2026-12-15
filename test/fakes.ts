/**
 * In-memory fakes for @forge/api, @forge/kvs and @forge/events, so the
 * backend can be tested end to end without a Jira site.
 */

export interface FakeComment {
  id: string;
  body: string;
  accountType: 'customer' | 'atlassian' | 'app';
  public?: boolean;
}

export interface FakeIssue {
  id: string;
  key: string;
  projectKey: string;
  serviceDesk: boolean;
  summary: string;
  description: string;
  reporterType: 'customer' | 'atlassian';
  labels: string[];
  comments: FakeComment[];
  /** Account IDs allowed to browse. */
  visibleTo: Set<string>;
}

export const world = {
  issues: new Map<string, FakeIssue>(),
  currentUser: 'user-agent',
  admins: new Set<string>(['user-admin']),
  /** When true, asUser() throws as if the MCP client had no user consent. */
  userConsentMissing: false,
  notifications: [] as Array<{ issueKey: string; subject: string }>,
  postedComments: [] as Array<{ issueKey: string; body: string; internal: boolean }>,
  calls: [] as string[],
  kv: new Map<string, unknown>(),
  entities: new Map<string, Map<string, Record<string, unknown>>>(),
  queue: [] as unknown[],
  reset(): void {
    this.issues.clear();
    this.currentUser = 'user-agent';
    this.admins = new Set(['user-admin']);
    this.userConsentMissing = false;
    this.notifications = [];
    this.postedComments = [];
    this.calls = [];
    this.kv.clear();
    this.entities.clear();
    this.queue = [];
  },
};

function response(status: number, body?: unknown) {
  return {
    ok: status >= 200 && status < 300,
    status,
    text: async () => (body === undefined ? '' : JSON.stringify(body)),
    json: async () => body,
  };
}

let nextComment = 1000;

function handle(as: 'user' | 'app', path: string, init?: { method?: string; body?: string }) {
  const method = init?.method ?? 'GET';
  world.calls.push(`${as} ${method} ${path}`);
  const url = new URL(path, 'https://site.example');
  const parts = url.pathname.split('/').filter(Boolean);
  const issueFor = (key: string) => {
    const issue = world.issues.get(key);
    if (!issue) return undefined;
    if (as === 'user' && !issue.visibleTo.has(world.currentUser)) return undefined;
    return issue;
  };

  if (url.pathname === '/rest/api/3/mypermissions') {
    const key = url.searchParams.get('issueKey');
    const issue = key ? issueFor(key) : undefined;
    const isAdmin = world.admins.has(world.currentUser);
    const browse = key ? Boolean(issue) : true;
    return response(200, {
      permissions: {
        BROWSE_PROJECTS: { havePermission: browse },
        EDIT_ISSUES: { havePermission: browse },
        ADMINISTER_PROJECTS: { havePermission: isAdmin },
        ADMINISTER: { havePermission: isAdmin },
      },
    });
  }
  if (url.pathname === '/rest/api/3/permissions/check') {
    const body = JSON.parse(init?.body ?? '{}');
    const ids: number[] = body.projectPermissions?.[0]?.issues ?? [];
    const allowed = ids.filter((id) => Array.from(world.issues.values()).some((i) => Number(i.id) === id && i.visibleTo.has(body.accountId)));
    return response(200, { projectPermissions: [{ permission: 'BROWSE_PROJECTS', issues: allowed }] });
  }
  if (url.pathname === '/rest/api/3/search/jql') {
    const body = JSON.parse(init?.body ?? '{}');
    const keys = String(body.jql).match(/[A-Z]+-\d+/g) ?? [];
    const projectMatch = String(body.jql).match(/project = "([A-Z]+)"/);
    const pool = projectMatch ? Array.from(world.issues.values()).filter((i) => i.projectKey === projectMatch[1]).map((i) => i.key) : keys;
    return response(200, { issues: pool.filter((k) => issueFor(k)).map((key) => ({ key })) });
  }
  if (url.pathname === '/rest/api/3/project/search') {
    const projects = Array.from(new Set(Array.from(world.issues.values()).map((i) => i.projectKey)));
    return response(200, { values: projects.map((key) => ({ key, name: key, projectTypeKey: 'service_desk' })), isLast: true });
  }
  if (parts[0] === 'rest' && parts[1] === 'servicedeskapi' && parts[4] === 'comment') {
    const issue = issueFor(parts[3]!);
    if (!issue) return response(404);
    const body = JSON.parse(init?.body ?? '{}');
    const id = String(nextComment++);
    issue.comments.push({ id, body: body.body, accountType: 'app', public: body.public });
    world.postedComments.push({ issueKey: issue.key, body: body.body, internal: body.public === false });
    return response(201, { id });
  }
  if (parts[0] === 'rest' && parts[1] === 'api' && parts[3] === 'issue') {
    const issue = issueFor(parts[4]!);
    if (!issue) return response(404, { errorMessages: ['Issue does not exist or you do not have permission to see it.'] });
    if (parts[5] === 'comment' && method === 'GET') {
      return response(200, {
        startAt: 0,
        maxResults: 100,
        total: issue.comments.length,
        comments: issue.comments.map((c) => ({
          id: c.id,
          body: c.body,
          author: { accountId: `acc-${c.id}`, accountType: c.accountType },
          created: '2026-12-01T10:00:00.000Z',
          ...(issue.serviceDesk ? { jsdPublic: c.public !== false } : {}),
        })),
      });
    }
    if (parts[5] === 'comment' && method === 'POST') {
      const body = JSON.parse(init?.body ?? '{}');
      const id = String(nextComment++);
      issue.comments.push({ id, body: body.body, accountType: 'app' });
      world.postedComments.push({ issueKey: issue.key, body: body.body, internal: false });
      return response(201, { id });
    }
    if (parts[5] === 'notify') {
      world.notifications.push({ issueKey: issue.key, subject: JSON.parse(init?.body ?? '{}').subject });
      return response(204);
    }
    if (method === 'PUT') {
      const body = JSON.parse(init?.body ?? '{}');
      for (const op of body.update?.labels ?? []) {
        if (op.add && !issue.labels.includes(op.add)) issue.labels.push(op.add);
        if (op.remove) issue.labels = issue.labels.filter((l) => l !== op.remove);
      }
      return response(204);
    }
    return response(200, {
      id: issue.id,
      key: issue.key,
      fields: {
        summary: issue.summary,
        description: issue.description,
        reporter: { accountId: 'reporter', accountType: issue.reporterType },
        project: { key: issue.projectKey, id: '10000', projectTypeKey: issue.serviceDesk ? 'service_desk' : 'software' },
        labels: issue.labels,
        created: '2026-12-01T09:00:00.000Z',
      },
    });
  }
  return response(404, { error: `fake does not handle ${method} ${path}` });
}

export const forgeApi = {
  default: {
    asUser: () => ({
      requestJira: async (path: string, init?: { method?: string; body?: string }) => {
        if (world.userConsentMissing) throw new Error('NEEDS_AUTHENTICATION_ERR');
        return handle('user', path, init);
      },
    }),
    asApp: () => ({ requestJira: async (path: string, init?: { method?: string; body?: string }) => handle('app', path, init) }),
  },
  route: (strings: TemplateStringsArray, ...values: unknown[]) =>
    strings.reduce((acc, s, i) => acc + s + (i < values.length ? encodeURIComponent(String(values[i])).replace(/%2C/g, ',') : ''), ''),
};

type Clause = { condition: string; values: unknown[] };

function entityStore(name: string) {
  if (!world.entities.has(name)) world.entities.set(name, new Map());
  const store = world.entities.get(name)!;
  const INDEXES: Record<string, Record<string, { partition: string[]; range: string }>> = {
    'tripwire-scan': {
      'by-issue-scanned': { partition: ['issueKey'], range: 'scannedAt' },
      'by-project-level': { partition: ['projectKey', 'riskLevel'], range: 'scannedAt' },
      'by-level-scanned': { partition: ['riskLevel'], range: 'scannedAt' },
      'by-status-scanned': { partition: ['status'], range: 'scannedAt' },
      'by-scanned': { partition: [], range: 'scannedAt' },
    },
    'tripwire-issue': {
      'by-level-scanned': { partition: ['level'], range: 'lastScannedAt' },
      'by-project-level-scanned': { partition: ['projectKey', 'level'], range: 'lastScannedAt' },
    },
    'tripwire-egress': {
      'by-created': { partition: [], range: 'createdAt' },
      'by-status-created': { partition: ['status'], range: 'createdAt' },
    },
    'tripwire-audit': {
      'by-at': { partition: [], range: 'at' },
      'by-issue-at': { partition: ['issueKey'], range: 'at' },
    },
  };
  return {
    get: async (key: string) => store.get(key),
    set: async (key: string, value: Record<string, unknown>) => void store.set(key, value),
    delete: async (key: string) => void store.delete(key),
    query: () => ({
      index: (indexName: string, options?: { partition?: unknown[] }) => {
        const def = INDEXES[name]?.[indexName];
        if (!def) throw new Error(`unknown index ${name}.${indexName}`);
        let where: Clause | undefined;
        let sort = 'ASC';
        let limit = 100;
        const builder = {
          where(clause: Clause) { where = clause; return builder; },
          sort(s: string) { sort = s; return builder; },
          limit(n: number) { limit = n; return builder; },
          cursor() { return builder; },
          filters() { return builder; },
          async getMany() {
            let rows = Array.from(store.entries()).map(([key, value]) => ({ key, value }));
            rows = rows.filter((row) => def.partition.every((field, i) => row.value[field] === options?.partition?.[i]));
            if (where) {
              rows = rows.filter((row) => {
                const v = String(row.value[def.range]);
                const [a, b] = where!.values.map(String);
                if (where!.condition === 'BETWEEN') return v >= a! && v <= b!;
                if (where!.condition === 'GREATER_THAN_EQUAL_TO') return v >= a!;
                return true;
              });
            }
            rows.sort((x, y) => (String(x.value[def.range]) < String(y.value[def.range]) ? -1 : 1));
            if (sort === 'DESC') rows.reverse();
            return { results: rows.slice(0, limit) };
          },
          async getOne() { return (await builder.getMany()).results[0]; },
        };
        return builder;
      },
    }),
  };
}

export const forgeKvs = {
  kvs: {
    get: async (key: string) => world.kv.get(key),
    set: async (key: string, value: unknown) => void world.kv.set(key, value),
    delete: async (key: string) => void world.kv.delete(key),
    entity: (name: string) => entityStore(name),
  },
  Sort: { ASC: 'ASC', DESC: 'DESC' },
  WhereConditions: {
    between: (a: unknown, b: unknown) => ({ condition: 'BETWEEN', values: [a, b] }),
    greaterThanEqualTo: (a: unknown) => ({ condition: 'GREATER_THAN_EQUAL_TO', values: [a] }),
  },
};

export const forgeEvents = {
  Queue: class {
    async push(event: unknown) {
      world.queue.push(event);
      return { jobId: 'job-1' };
    }
  },
};

export const forgeResolver = {
  default: class {
    defs: Record<string, (req: unknown) => unknown> = {};
    define(name: string, fn: (req: unknown) => unknown) { this.defs[name] = fn; }
    getDefinitions() { return this.defs; }
  },
};
