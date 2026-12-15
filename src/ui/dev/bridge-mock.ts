/** Preview-only stand-in for @forge/bridge, backed by fixtures.json. */
import fixtures from './fixtures.json';

const mode = new URLSearchParams(location.search).get('mode') ?? 'panel';
const data = fixtures as Record<string, unknown>;

export async function invoke(name: string, payload: Record<string, unknown> = {}) {
  await new Promise((r) => setTimeout(r, 60));
  if (name === 'getIssueView' && payload.issueKey === 'SUP-176') return { ok: true, data: data.getIssueViewClean };
  if (name in data) return { ok: true, data: data[name] };
  return { ok: true, data: {} };
}

export const view = {
  theme: { enable: async () => undefined },
  getContext: async () => {
    if (mode === 'admin') return { moduleKey: 'tripwire-admin', localId: 'ari:cloud:ecosystem::extension/3f8e2c1a-5b7d-4e9f-a1c2-6d4b8e0f2a93/env/static/tripwire-admin', extension: { type: 'jira:adminPage' } };
    if (mode === 'compare') return { moduleKey: 'tripwire-issue-context', extension: { modal: { mode: 'compare', issueKey: 'SUP-201' } } };
    if (mode === 'clean') return { moduleKey: 'tripwire-issue-context', extension: { issue: { key: 'SUP-176' } } };
    return { moduleKey: 'tripwire-issue-context', extension: { issue: { key: 'SUP-201' } } };
  },
};

export class Modal {
  constructor(private opts: unknown) {}
  async open() {
    console.log('modal', this.opts);
  }
}
export const router = { open: async () => undefined, navigate: async () => undefined };
export function showFlag(opts: unknown) {
  console.log('flag', opts);
  return { close: async () => undefined };
}
