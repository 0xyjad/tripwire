/**
 * Custom UI resolvers for the issue context panel and the admin page.
 *
 * Every resolver checks the calling user's permissions as that user:
 *  - reading an issue's verdict needs Browse on the issue
 *  - marking false positive / confirmed malicious needs Edit issues or
 *    Administer projects (TW-REV-1)
 *  - allowlisting, settings, backfill, exports need Jira administrator
 *    (TW-REV-2, TW-UI-3)
 */

import Resolver from '@forge/resolver';
import {
  ALL_FAMILIES,
  ENGINE_VERSION,
  FAMILY_NAMES,
  escapeText,
  scanUnit,
  type AllowlistEntry,
} from '../packages/engine/src/index';
import { applyActions, rank } from './actions';
import { enqueueBackfill } from './events';
import { isIssueKey, isProjectKey, listProjects, myPermissions } from './jira';
import { aggregate, sanitizedIssue, scanIssue, unitKey } from './scanner';
import { isInScope, loadSettings, normalizeSettings, saveSettings, toEngineSettings, validateSettings } from './settings';
import {
  acknowledgeEgress,
  audit,
  getBackfill,
  getHealth,
  getIssueState,
  listAudit,
  listEgressAlerts,
  putBackfill,
  putIssueState,
  queryScans,
  recordReview,
  setScanStatus,
} from './store';
import type { AppSettings, RiskLevel, ScanStatus } from './types';
import { auditId, clampInt, errorMessage, nowIso } from './util';

const resolver = new Resolver();

const ORIGINAL_LIMIT = 20_000;

/**
 * The original text split into escaped segments, with flagged spans marked,
 * so the UI can highlight them without ever handling raw text (TW-EVD-3).
 */
export function segmentsFor(text: string, findings: Array<{ n: number; start: number; end: number; origin: string; layerSpan?: boolean }>) {
  const limit = Math.min(text.length, ORIGINAL_LIMIT);
  const marks: Array<{ start: number; end: number; ns: number[] }> = [];
  for (const f of findings) {
    const start = Math.max(0, Math.min(f.start, limit));
    const end = Math.max(start, Math.min(f.end, limit));
    if (end > start) marks.push({ start, end, ns: [f.n] });
  }
  marks.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: typeof marks = [];
  for (const m of marks) {
    const last = merged[merged.length - 1];
    if (last && m.start < last.end) {
      last.end = Math.max(last.end, m.end);
      last.ns.push(...m.ns);
    } else merged.push({ ...m, ns: [...m.ns] });
  }
  const out: Array<{ text: string; flagged: boolean; findings?: number[] }> = [];
  let pos = 0;
  for (const m of merged) {
    if (m.start > pos) out.push({ text: escapeText(text.slice(pos, m.start)), flagged: false });
    out.push({ text: escapeText(text.slice(m.start, m.end)), flagged: true, findings: Array.from(new Set(m.ns)).sort((a, b) => a - b) });
    pos = m.end;
  }
  if (pos < limit) out.push({ text: escapeText(text.slice(pos, limit)), flagged: false });
  return { segments: out, truncated: text.length > limit };
}

interface Req {
  payload: Record<string, unknown>;
  context: { accountId?: string; extension?: { issue?: { key?: string; id?: string }; project?: { key?: string } } };
}

class Forbidden extends Error {}

function ok<T>(data: T) {
  return { ok: true as const, data };
}
function err(message: string) {
  return { ok: false as const, error: message };
}

function define(name: string, fn: (req: Req) => Promise<unknown>): void {
  resolver.define(name, async (req) => {
    try {
      return ok(await fn(req as unknown as Req));
    } catch (error) {
      if (error instanceof Forbidden) return err(error.message);
      return err(errorMessage(error));
    }
  });
}

function issueKeyFrom(req: Req): string {
  const key = (req.payload.issueKey as string | undefined) ?? req.context.extension?.issue?.key;
  if (!isIssueKey(key)) throw new Error('Missing or invalid issue key.');
  return key;
}

async function requireAdmin(): Promise<void> {
  const perms = await myPermissions();
  if (!perms.administerJira) throw new Forbidden('Only Jira administrators can do this.');
}

// --- Issue panel ---------------------------------------------------------------------

define('getIssueView', async (req) => {
  const issueKey = issueKeyFrom(req);
  const perms = await myPermissions(issueKey);
  if (!perms.browse) throw new Forbidden('You do not have permission to view this issue.');
  const settings = await loadSettings();
  const now = nowIso();
  const { issue, scanned, stored } = await sanitizedIssue(issueKey, 'user', settings, now);
  const inScope = isInScope(settings, issue.projectKey);
  return {
    issueKey,
    inScope,
    engineVersion: ENGINE_VERSION,
    permissions: { canReview: perms.edit || perms.administerProject, canAllowlist: perms.administerJira },
    state: stored
      ? {
          level: stored.level,
          score: stored.score,
          flaggedCount: stored.flaggedCount,
          lastScannedAt: stored.lastScannedAt,
          failure: stored.failure,
          labelApplied: stored.labelApplied,
          reports: stored.reportedBy?.length ?? 0,
        }
      : { level: 'not_scanned', score: 0, flaggedCount: 0 },
    units: scanned.map(({ unit, record, reviewStatus }) => {
      const storedUnit = stored?.units[unitKey(unit.unitType, unit.unitId)];
      return {
        key: unitKey(unit.unitType, unit.unitId),
        unitType: unit.unitType,
        unitId: unit.unitId,
        authorType: unit.authorType,
        visibility: unit.visibility,
        createdAt: unit.createdAt,
        level: reviewStatus === 'false_positive' ? 'clean' : record.riskLevel,
        rawLevel: record.riskLevel,
        score: record.riskScore,
        review: reviewStatus,
        reviewedBy: storedUnit?.contentHash === record.contentHash ? storedUnit?.reviewedBy : undefined,
        reviewNote: storedUnit?.contentHash === record.contentHash ? storedUnit?.reviewNote : undefined,
        truncated: record.truncated,
        contentHash: record.contentHash,
        findings: record.findings.map((f, i) => ({
          n: i + 1,
          ruleId: f.ruleId,
          family: f.family,
          familyName: FAMILY_NAMES[f.family],
          severity: f.severity,
          origin: f.origin,
          start: f.span.start,
          end: f.span.end,
          excerpt: f.excerpt,
          decodedPreview: f.decodedPreview,
          explanation: f.explanation,
        })),
        // Original text only ever leaves the backend escaped (TW-EVD-3).
        originalEscaped: escapeText(unit.text.slice(0, ORIGINAL_LIMIT)),
        original: segmentsFor(unit.text, record.findings.map((f, i) => ({ n: i + 1, start: f.span.start, end: f.span.end, origin: f.origin }))),
        sanitized: record.sanitizedText.slice(0, 40_000),
      };
    }),
  };
});

define('rescanIssue', async (req) => {
  const issueKey = issueKeyFrom(req);
  const perms = await myPermissions(issueKey);
  if (!perms.browse) throw new Forbidden('You do not have permission to view this issue.');
  const settings = await loadSettings();
  const project = issueKey.split('-')[0]!;
  if (!isInScope(settings, project)) {
    return { saved: false, message: `Project ${project} is not watched by Tripwire. An admin can add it in Tripwire settings.` };
  }
  const { state } = await scanIssue(issueKey, settings, { now: nowIso(), reason: 'manual rescan', actor: req.context.accountId });
  return { saved: true, level: state.level, score: state.score };
});

define('reviewUnit', async (req) => {
  const issueKey = issueKeyFrom(req);
  const key = String(req.payload.unitKey ?? '');
  const decision = req.payload.decision as ScanStatus;
  const note = typeof req.payload.note === 'string' ? req.payload.note.slice(0, 500) : undefined;
  if (!['false_positive', 'confirmed_malicious', 'active'].includes(decision)) throw new Error('Unknown decision.');
  const perms = await myPermissions(issueKey);
  if (!(perms.edit || perms.administerProject)) throw new Forbidden('You need permission to edit this issue to review it.');

  const settings = await loadSettings();
  const now = nowIso();
  const state = await getIssueState(issueKey);
  const unit = state?.units[key];
  if (!state || !unit) throw new Error('Scan this issue before reviewing it.');

  const reviewed = { ...unit, status: decision, reviewedBy: req.context.accountId, reviewedAt: now, reviewNote: note };
  const units = { ...state.units, [key]: reviewed };
  const agg = aggregate(units);
  await setScanStatus(unit.scanId, decision, { reviewedBy: req.context.accountId, reviewedAt: now, reviewNote: note }, settings.retention.verdictDays);
  const next = await applyActions(state, { ...state, units, ...agg }, settings, now);
  await putIssueState(next, settings.retention.verdictDays);
  await recordReview(decision);
  await audit({
    id: auditId(now, issueKey, `review.${decision}`),
    at: now,
    actor: req.context.accountId ?? 'unknown',
    actorType: 'user',
    action: `review.${decision}`,
    issueKey,
    projectKey: state.projectKey,
    detail: { unit: key, scanId: unit.scanId, note, previousLevel: unit.rawLevel },
  });

  // TW-REV-2: allowlisting is a separate, admin-only choice.
  const pattern = typeof req.payload.allowlistPattern === 'string' ? req.payload.allowlistPattern.trim() : '';
  if (decision === 'false_positive' && pattern) {
    if (!perms.administerJira) throw new Forbidden('Review saved. Only Jira administrators can add allowlist entries.');
    const entry: AllowlistEntry = {
      id: `al-${now.replace(/\D/g, '').slice(0, 14)}`,
      pattern: pattern.slice(0, 500),
      scope: 'project',
      projectKey: state.projectKey,
      author: req.context.accountId ?? 'unknown',
      reason: note || `False positive on ${issueKey}`,
    };
    await saveSettings({ ...settings, allowlist: [...settings.allowlist, entry] }, req.context.accountId ?? 'unknown', now);
    await audit({ id: auditId(now, issueKey, 'allowlist.added'), at: now, actor: req.context.accountId ?? 'unknown', actorType: 'user', action: 'allowlist.added', issueKey, projectKey: state.projectKey, detail: { entryId: entry.id } });
  }
  return { level: next.level, score: next.score };
});

// Dynamic status for the jira:issueContext lozenge.
export async function issueContextStatus(payload: { extension?: { issue?: { key?: string } } }) {
  const key = payload.extension?.issue?.key;
  const state = isIssueKey(key) ? await getIssueState(key) : undefined;
  const level = state?.failure && !state.lastScannedAt ? 'failed' : state?.level ?? 'not_scanned';
  const lozenge: Record<string, { label: string; type: string }> = {
    clean: { label: 'Clean', type: 'success' },
    low: { label: 'Low', type: 'default' },
    suspicious: { label: 'Suspicious', type: 'moved' },
    high: { label: 'High risk', type: 'removed' },
    failed: { label: 'Scan failed', type: 'removed' },
    not_scanned: { label: 'Not scanned', type: 'new' },
  };
  return { status: { type: 'lozenge', value: lozenge[level] ?? lozenge.not_scanned } };
}

// --- Admin page ----------------------------------------------------------------------

define('getAdminData', async () => {
  await requireAdmin();
  const [settings, health, projects, egressOpen] = await Promise.all([
    loadSettings(),
    getHealth(),
    listProjects().catch(() => []),
    listEgressAlerts('open', 50).catch(() => []),
  ]);
  const backfills = await Promise.all(settings.projects.map((p) => getBackfill(p)));
  const now = Date.now();
  const sumSince = (buckets: Record<string, number>, ms: number) =>
    Object.entries(buckets)
      .filter(([bucket]) => Date.parse(bucket.length === 13 ? `${bucket}:00:00Z` : `${bucket}T00:00:00Z`) >= now - ms)
      .reduce((total, [, count]) => total + count, 0);
  return {
    settings,
    projects,
    engineVersion: ENGINE_VERSION,
    families: ALL_FAMILIES.map((family) => ({ id: family, name: FAMILY_NAMES[family] })),
    health: {
      lastScanAt: health.lastScanAt,
      scans24h: sumSince(health.scansByHour, 86_400_000),
      failures24h: sumSince(health.failuresByHour, 86_400_000),
      scans7d: sumSince(health.scansByDay ?? {}, 7 * 86_400_000),
      flagged7d: sumSince(health.flaggedByDay ?? {}, 7 * 86_400_000),
      reviewsFalsePositive: health.reviews?.false_positive ?? 0,
      reviewsConfirmed: health.reviews?.confirmed_malicious ?? 0,
      lastFailure: health.lastFailure,
    },
    egressOpen,
    backfills: backfills.filter(Boolean),
  };
});

define('saveSettings', async (req) => {
  await requireAdmin();
  const settings = normalizeSettings(req.payload.settings as Partial<AppSettings>);
  const errors = validateSettings(settings);
  if (errors.length) throw new Error(errors.join(' '));
  const now = nowIso();
  const saved = await saveSettings(settings, req.context.accountId ?? 'unknown', now);
  await audit({ id: auditId(now, undefined, 'settings.saved'), at: now, actor: req.context.accountId ?? 'unknown', actorType: 'user', action: 'settings.saved', detail: { version: saved.version, projects: saved.projects } });
  return saved;
});

define('testString', async (req) => {
  await requireAdmin();
  const text = typeof req.payload.text === 'string' ? req.payload.text.slice(0, 200_000) : '';
  const authorType = req.payload.authorType === 'agent' ? 'agent' : 'customer';
  const settings = await loadSettings();
  const record = scanUnit(text, toEngineSettings(settings), { authorType });
  return {
    level: record.riskLevel,
    score: record.riskScore,
    truncated: record.truncated,
    allowlistApplied: record.allowlistApplied,
    findings: record.findings.map((f, i) => ({ n: i + 1, ruleId: f.ruleId, familyName: FAMILY_NAMES[f.family], severity: f.severity, origin: f.origin, start: f.span.start, end: f.span.end, excerpt: f.excerpt, decodedPreview: f.decodedPreview, explanation: f.explanation })),
    originalEscaped: escapeText(text.slice(0, ORIGINAL_LIMIT)),
    original: segmentsFor(text, record.findings.map((f, i) => ({ n: i + 1, start: f.span.start, end: f.span.end, origin: f.origin }))),
    sanitized: record.sanitizedText,
  };
});

define('listFlaggedUnits', async (req) => {
  await requireAdmin();
  const level = ['clean', 'low', 'suspicious', 'high'].includes(String(req.payload.level)) ? (req.payload.level as RiskLevel) : undefined;
  const status = ['active', 'false_positive', 'confirmed_malicious', 'superseded'].includes(String(req.payload.status)) ? (req.payload.status as ScanStatus) : undefined;
  const projectKey = isProjectKey(req.payload.projectKey) ? req.payload.projectKey : undefined;
  const family = typeof req.payload.family === 'string' ? req.payload.family : undefined;
  const sinceDays = clampInt(req.payload.sinceDays, 1, 365, 30);
  const since = new Date(Date.now() - sinceDays * 86_400_000).toISOString();
  const levels: Array<RiskLevel | undefined> = level ? [level] : status ? [undefined] : ['high', 'suspicious'];
  const items = [];
  let cursor: string | undefined;
  for (const l of levels) {
    const page = await queryScans({ level: l, projectKey: l ? projectKey : undefined, status: l ? undefined : status, since, limit: 100, cursor: typeof req.payload.cursor === 'string' ? req.payload.cursor : undefined });
    items.push(...page.items);
    cursor = page.cursor;
  }
  const filtered = items
    .filter((r) => (projectKey ? r.issueKey.startsWith(`${projectKey}-`) : true))
    .filter((r) => (status ? r.status === status : r.status !== 'superseded'))
    .filter((r) => (family ? r.findings.some((f) => f.family === family) : true))
    .sort((a, b) => (a.scannedAt < b.scannedAt ? 1 : -1));
  return {
    cursor,
    items: filtered.map((r) => {
      const top = [...r.findings].sort((a, b) => b.severity - a.severity)[0];
      return {
        scanId: r.scanId,
        issueKey: r.issueKey,
        project: r.issueKey.split('-')[0],
        unitType: r.unitType,
        unitId: r.unitId,
        unitKey: unitKey(r.unitType, r.unitId),
        level: r.riskLevel,
        score: r.riskScore,
        authorType: r.authorType,
        status: r.status,
        scannedAt: r.scannedAt,
        topFinding: top ? FAMILY_NAMES[top.family] : '',
        families: Array.from(new Set(r.findings.map((f) => f.family))),
        contentHash: r.contentHash,
        engineVersion: r.engineVersion,
      };
    }),
  };
});

define('bulkAction', async (req) => {
  await requireAdmin();
  const action = String(req.payload.action);
  const targets = Array.isArray(req.payload.targets) ? (req.payload.targets as Array<{ issueKey: string; unitKey: string }>).slice(0, 100) : [];
  const settings = await loadSettings();
  const results: Array<{ issueKey: string; ok: boolean; error?: string }> = [];
  const byIssue = new Map<string, string[]>();
  for (const t of targets) if (isIssueKey(t.issueKey)) byIssue.set(t.issueKey, [...(byIssue.get(t.issueKey) ?? []), t.unitKey]);
  for (const [issueKey, unitKeys] of byIssue) {
    try {
      const now = nowIso();
      if (action === 'rescan') {
        await scanIssue(issueKey, settings, { now, reason: 'bulk rescan', actor: req.context.accountId, force: true });
      } else if (action === 'false_positive' || action === 'confirmed_malicious') {
        const state = await getIssueState(issueKey);
        if (!state) throw new Error('not scanned');
        const units = { ...state.units };
        for (const key of unitKeys) {
          const unit = units[key];
          if (!unit) continue;
          units[key] = { ...unit, status: action, reviewedBy: req.context.accountId, reviewedAt: now };
          await setScanStatus(unit.scanId, action, { reviewedBy: req.context.accountId, reviewedAt: now }, settings.retention.verdictDays);
        }
        const next = await applyActions(state, { ...state, units, ...aggregate(units) }, settings, now);
        await putIssueState(next, settings.retention.verdictDays);
        await audit({ id: auditId(now, issueKey, `review.${action}`), at: now, actor: req.context.accountId ?? 'unknown', actorType: 'user', action: `review.${action}`, issueKey, detail: { units: unitKeys, bulk: true } });
      } else {
        throw new Error('Unknown action');
      }
      results.push({ issueKey, ok: true });
    } catch (error) {
      results.push({ issueKey, ok: false, error: errorMessage(error) });
    }
  }
  return { results };
});

define('exportData', async (req) => {
  await requireAdmin();
  const sinceDays = clampInt(req.payload.sinceDays, 1, 365, 30);
  const since = new Date(Date.now() - sinceDays * 86_400_000).toISOString();
  const rows = [];
  let cursor: string | undefined;
  for (let page = 0; page < 20; page++) {
    const result = await queryScans({ since, limit: 100, cursor });
    rows.push(...result.items);
    cursor = result.cursor;
    if (!cursor) break;
  }
  const egress = await listEgressAlerts('all', 200);
  const now = nowIso();
  await audit({ id: auditId(now, undefined, 'export'), at: now, actor: req.context.accountId ?? 'unknown', actorType: 'user', action: 'export', detail: { sinceDays, rows: rows.length } });
  return {
    generatedAt: now,
    engineVersion: ENGINE_VERSION,
    scans: rows.map((r) => ({
      scanId: r.scanId,
      issueKey: r.issueKey,
      unitType: r.unitType,
      unitId: r.unitId,
      authorType: r.authorType,
      riskScore: r.riskScore,
      riskLevel: r.riskLevel,
      status: r.status,
      contentHash: r.contentHash,
      engineVersion: r.engineVersion,
      scannedAt: r.scannedAt,
      truncated: r.truncated,
      reviewedBy: r.reviewedBy,
      reviewedAt: r.reviewedAt,
      reviewNote: r.reviewNote,
      findings: r.findings.map((f) => ({ ruleId: f.ruleId, family: f.family, severity: f.severity, origin: f.origin, start: f.span.start, end: f.span.end, excerpt: f.excerpt })),
    })),
    egressAlerts: egress,
  };
});

define('startBackfill', async (req) => {
  await requireAdmin();
  const projectKey = String(req.payload.projectKey ?? '');
  if (!isProjectKey(projectKey)) throw new Error('Pick a project.');
  const settings = await loadSettings();
  if (!isInScope(settings, projectKey)) throw new Error(`Add ${projectKey} to the watched projects first.`);
  const existing = await getBackfill(projectKey);
  if (existing?.status === 'running') return existing;
  const days = clampInt(req.payload.days, 1, 365, settings.backfill.days);
  const maxIssues = clampInt(req.payload.maxIssues, 1, 5000, settings.backfill.maxIssues);
  const now = nowIso();
  const job = { projectKey, status: 'running' as const, startedAt: now, startedBy: req.context.accountId ?? 'unknown', days, maxIssues, scanned: 0, flagged: 0, failed: 0 };
  await putBackfill(job);
  await enqueueBackfill(projectKey, days);
  await audit({ id: auditId(now, undefined, 'backfill.started'), at: now, actor: job.startedBy, actorType: 'user', action: 'backfill.started', projectKey, detail: { days, maxIssues } });
  return job;
});

define('getBackfills', async () => {
  await requireAdmin();
  const settings = await loadSettings();
  return (await Promise.all(settings.projects.map((p) => getBackfill(p)))).filter(Boolean);
});

define('cancelBackfill', async (req) => {
  await requireAdmin();
  const projectKey = String(req.payload.projectKey ?? '');
  const job = isProjectKey(projectKey) ? await getBackfill(projectKey) : undefined;
  if (job?.status === 'running') await putBackfill({ ...job, status: 'cancelled', finishedAt: nowIso() });
  return { cancelled: true };
});

define('listEgress', async (req) => {
  await requireAdmin();
  const status = req.payload.status === 'acknowledged' || req.payload.status === 'all' ? (req.payload.status as 'acknowledged' | 'all') : 'open';
  return listEgressAlerts(status, 100);
});

define('ackEgress', async (req) => {
  await requireAdmin();
  const settings = await loadSettings();
  const now = nowIso();
  const alert = await acknowledgeEgress(String(req.payload.alertId ?? ''), req.context.accountId ?? 'unknown', settings.retention.egressDays);
  if (alert) await audit({ id: auditId(now, alert.issueKey, 'egress.acknowledged'), at: now, actor: req.context.accountId ?? 'unknown', actorType: 'user', action: 'egress.acknowledged', issueKey: alert.issueKey, detail: { alertId: alert.alertId } });
  return alert ?? null;
});

define('listAudit', async (req) => {
  await requireAdmin();
  return listAudit({ issueKey: isIssueKey(req.payload.issueKey) ? req.payload.issueKey : undefined, limit: clampInt(req.payload.limit, 1, 200, 50), cursor: typeof req.payload.cursor === 'string' ? req.payload.cursor : undefined });
});

export const handler = resolver.getDefinitions();
