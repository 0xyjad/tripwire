/**
 * Forge storage access. Four custom entities (declared in manifest.yml):
 *
 *   tripwire-scan    one record per scanned unit (findings, no raw text)
 *   tripwire-issue   issue-level verdict and per-unit summaries
 *   tripwire-egress  egress alerts
 *   tripwire-audit   audit log of everything Tripwire or a reviewer did
 *
 * Sanitized text is never stored: it is recomputed from the live field by the
 * deterministic engine whenever a tool or the UI needs it.
 */

import { kvs, Sort, WhereConditions } from '@forge/kvs';
import type { ScanRecord } from '../packages/engine/src/index';
import type { AuditEntry, BackfillJob, EgressAlert, IssueState, RiskLevel, ScanStatus } from './types';

type StoredScan = Omit<ScanRecord, 'sanitizedText'>;

interface ScanEntity {
  scanId: string;
  issueKey: string;
  projectKey: string;
  unitType: string;
  unitId: string;
  riskLevel: string;
  riskScore: number;
  status: string;
  scannedAt: string;
  record: StoredScan;
}

interface IssueEntity {
  issueKey: string;
  projectKey: string;
  level: string;
  score: number;
  flaggedCount: number;
  lastScannedAt: string;
  state: IssueState;
}

interface EgressEntity {
  alertId: string;
  issueKey: string;
  projectKey: string;
  severity: string;
  status: string;
  createdAt: string;
  alert: EgressAlert;
}

interface AuditEntity {
  id: string;
  at: string;
  issueKey: string;
  action: string;
  entry: AuditEntry;
}

const days = (value: number) => ({ value: Math.max(1, Math.round(value)), unit: 'DAYS' as const });

// --- Scan records ------------------------------------------------------------

export async function putScan(record: ScanRecord, projectKey: string, retentionDays: number): Promise<void> {
  const { sanitizedText: _omit, ...stored } = record;
  await kvs.entity<ScanEntity>('tripwire-scan').set(
    record.scanId,
    {
      scanId: record.scanId,
      issueKey: record.issueKey,
      projectKey,
      unitType: record.unitType,
      unitId: record.unitId,
      riskLevel: record.riskLevel,
      riskScore: record.riskScore,
      status: record.status,
      scannedAt: record.scannedAt,
      record: stored,
    },
    { ttl: days(retentionDays) },
  );
}

export async function getScan(scanId: string): Promise<ScanEntity | undefined> {
  return kvs.entity<ScanEntity>('tripwire-scan').get(scanId);
}

export async function setScanStatus(
  scanId: string,
  status: ScanStatus,
  review: { reviewedBy?: string; reviewedAt?: string; reviewNote?: string },
  retentionDays: number,
): Promise<void> {
  const current = await getScan(scanId);
  if (!current) return;
  const record = { ...current.record, status, ...review };
  // Confirmed-malicious records are excluded from automatic cleanup (TW-REV-3).
  const options = status === 'confirmed_malicious' ? undefined : { ttl: days(retentionDays) };
  await kvs.entity<ScanEntity>('tripwire-scan').set(scanId, { ...current, status, record }, options);
}

export async function scansForIssue(issueKey: string, limit = 100): Promise<StoredScan[]> {
  const result = await kvs
    .entity<ScanEntity>('tripwire-scan')
    .query()
    .index('by-issue-scanned', { partition: [issueKey] })
    .sort(Sort.DESC)
    .limit(limit)
    .getMany();
  return result.results.map((item) => item.value.record);
}

export interface ScanQuery {
  level?: RiskLevel;
  projectKey?: string;
  status?: ScanStatus;
  since?: string;
  until?: string;
  cursor?: string;
  limit: number;
}

/** Flagged-unit queue for the security overview. */
export async function queryScans(query: ScanQuery): Promise<{ items: StoredScan[]; cursor?: string }> {
  const entity = kvs.entity<ScanEntity>('tripwire-scan').query();
  const range = WhereConditions.between(query.since ?? '0000', query.until ?? '9999');
  let builder;
  if (query.projectKey && query.level) {
    builder = entity.index('by-project-level', { partition: [query.projectKey, query.level] });
  } else if (query.level) {
    builder = entity.index('by-level-scanned', { partition: [query.level] });
  } else if (query.status) {
    builder = entity.index('by-status-scanned', { partition: [query.status] });
  } else {
    builder = entity.index('by-scanned');
  }
  builder = builder.where(range).sort(Sort.DESC).limit(query.limit);
  if (query.cursor) builder = builder.cursor(query.cursor);
  const result = await builder.getMany();
  return { items: result.results.map((item) => item.value.record), cursor: result.nextCursor };
}

// --- Issue states --------------------------------------------------------------

export async function getIssueState(issueKey: string): Promise<IssueState | undefined> {
  const entity = await kvs.entity<IssueEntity>('tripwire-issue').get(issueKey);
  return entity?.state;
}

export async function putIssueState(state: IssueState, retentionDays: number): Promise<void> {
  await kvs.entity<IssueEntity>('tripwire-issue').set(
    state.issueKey,
    {
      issueKey: state.issueKey,
      projectKey: state.projectKey,
      level: state.level,
      score: state.score,
      flaggedCount: state.flaggedCount,
      lastScannedAt: state.lastScannedAt ?? '0000',
      state,
    },
    { ttl: days(retentionDays) },
  );
}

/** Issues at a given level, newest scan first. */
export async function issuesAtLevel(
  level: string,
  options: { projectKey?: string; since?: string; limit: number; cursor?: string },
): Promise<{ items: IssueState[]; cursor?: string }> {
  const query = kvs.entity<IssueEntity>('tripwire-issue').query();
  let builder = options.projectKey
    ? query.index('by-project-level-scanned', { partition: [options.projectKey, level] })
    : query.index('by-level-scanned', { partition: [level] });
  builder = builder.where(WhereConditions.greaterThanEqualTo(options.since ?? '0000')).sort(Sort.DESC).limit(options.limit);
  if (options.cursor) builder = builder.cursor(options.cursor);
  const result = await builder.getMany();
  return { items: result.results.map((item) => item.value.state), cursor: result.nextCursor };
}

// --- Egress alerts -------------------------------------------------------------

export async function putEgressAlert(alert: EgressAlert, retentionDays: number): Promise<boolean> {
  const entity = kvs.entity<EgressEntity>('tripwire-egress');
  const existing = await entity.get(alert.alertId);
  if (existing) return false;
  await entity.set(
    alert.alertId,
    {
      alertId: alert.alertId,
      issueKey: alert.issueKey,
      projectKey: alert.projectKey,
      severity: alert.severity,
      status: alert.status,
      createdAt: alert.createdAt,
      alert,
    },
    { ttl: days(retentionDays) },
  );
  return true;
}

export async function listEgressAlerts(status: 'open' | 'acknowledged' | 'all', limit = 50): Promise<EgressAlert[]> {
  const query = kvs.entity<EgressEntity>('tripwire-egress').query();
  const builder =
    status === 'all'
      ? query.index('by-created')
      : query.index('by-status-created', { partition: [status] });
  const result = await builder.where(WhereConditions.greaterThanEqualTo('0000')).sort(Sort.DESC).limit(limit).getMany();
  return result.results.map((item) => item.value.alert);
}

export async function acknowledgeEgress(alertId: string, accountId: string, retentionDays: number): Promise<EgressAlert | undefined> {
  const entity = kvs.entity<EgressEntity>('tripwire-egress');
  const existing = await entity.get(alertId);
  if (!existing) return undefined;
  const alert: EgressAlert = { ...existing.alert, status: 'acknowledged', acknowledgedBy: accountId };
  await entity.set(alertId, { ...existing, status: 'acknowledged', alert }, { ttl: days(retentionDays) });
  return alert;
}

// --- Audit log -----------------------------------------------------------------

export async function audit(entry: AuditEntry): Promise<void> {
  await kvs.entity<AuditEntity>('tripwire-audit').set(
    entry.id,
    { id: entry.id, at: entry.at, issueKey: entry.issueKey ?? '-', action: entry.action, entry },
    { ttl: days(365) },
  );
}

export async function listAudit(options: { issueKey?: string; since?: string; limit: number; cursor?: string }): Promise<{ items: AuditEntry[]; cursor?: string }> {
  const query = kvs.entity<AuditEntity>('tripwire-audit').query();
  let builder = options.issueKey ? query.index('by-issue-at', { partition: [options.issueKey] }) : query.index('by-at');
  builder = builder.where(WhereConditions.greaterThanEqualTo(options.since ?? '0000')).sort(Sort.DESC).limit(options.limit);
  if (options.cursor) builder = builder.cursor(options.cursor);
  const result = await builder.getMany();
  return { items: result.results.map((item) => item.value.entry), cursor: result.nextCursor };
}

// --- Backfill jobs and health ----------------------------------------------------

export async function getBackfill(projectKey: string): Promise<BackfillJob | undefined> {
  return kvs.get<BackfillJob>(`backfill:${projectKey}`);
}

export async function putBackfill(job: BackfillJob): Promise<void> {
  await kvs.set(`backfill:${job.projectKey}`, job);
}

export interface Health {
  lastScanAt?: string;
  /** Hour buckets "YYYY-MM-DDTHH" -> count, last 48 kept. */
  scansByHour: Record<string, number>;
  failuresByHour: Record<string, number>;
  /** Day buckets "YYYY-MM-DD" -> scanned units / flagged units, last 30 kept. */
  scansByDay?: Record<string, number>;
  flaggedByDay?: Record<string, number>;
  reviews?: { false_positive: number; confirmed_malicious: number };
  lastFailure?: { at: string; issueKey: string; message: string };
}

const HEALTH_KEY = 'health:v1';

export async function getHealth(): Promise<Health> {
  return (await kvs.get<Health>(HEALTH_KEY)) ?? { scansByHour: {}, failuresByHour: {} };
}

export async function recordHealth(
  now: string,
  outcome: { ok: true; units: number; flagged: number } | { ok: false; issueKey: string; message: string },
): Promise<void> {
  const health = await getHealth();
  const hour = now.slice(0, 13);
  const day = now.slice(0, 10);
  if (outcome.ok) {
    health.lastScanAt = now;
    health.scansByHour[hour] = (health.scansByHour[hour] ?? 0) + 1;
    health.scansByDay = { ...health.scansByDay, [day]: (health.scansByDay?.[day] ?? 0) + outcome.units };
    health.flaggedByDay = { ...health.flaggedByDay, [day]: (health.flaggedByDay?.[day] ?? 0) + outcome.flagged };
  } else {
    health.failuresByHour[hour] = (health.failuresByHour[hour] ?? 0) + 1;
    health.lastFailure = { at: now, issueKey: outcome.issueKey, message: outcome.message.slice(0, 300) };
  }
  const keep = (buckets: Record<string, number>) =>
    Object.fromEntries(Object.entries(buckets).sort(([a], [b]) => (a < b ? 1 : -1)).slice(0, 48));
  const keepDays = (buckets: Record<string, number> | undefined) =>
    Object.fromEntries(Object.entries(buckets ?? {}).sort(([a], [b]) => (a < b ? 1 : -1)).slice(0, 30));
  health.scansByHour = keep(health.scansByHour);
  health.failuresByHour = keep(health.failuresByHour);
  health.scansByDay = keepDays(health.scansByDay);
  health.flaggedByDay = keepDays(health.flaggedByDay);
  await kvs.set(HEALTH_KEY, health);
}

export async function recordReview(decision: string): Promise<void> {
  if (decision !== 'false_positive' && decision !== 'confirmed_malicious') return;
  const health = await getHealth();
  const reviews = health.reviews ?? { false_positive: 0, confirmed_malicious: 0 };
  reviews[decision] += 1;
  await kvs.set(HEALTH_KEY, { ...health, reviews });
}
