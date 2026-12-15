/**
 * Scan orchestration: read an issue's text, run the engine over every unit,
 * store verdicts, apply actions and watch for egress.
 *
 * Idempotency (TW-ING-7): a unit whose content hash, engine version and
 * settings version are unchanged keeps its stored verdict and review status,
 * so a rescan never creates duplicate records, labels, comments or alerts.
 */

import { ENGINE_VERSION, scanUnit, sha256Hex, type ScanRecord } from '../packages/engine/src/index';
import { applyActions, COMMENT_MARKER, notifyEgress, rank } from './actions';
import { detectEgress } from './egress';
import { authorTypeOf, getComments, getIssueText, type Caller, type CommentText, type IssueText } from './jira';
import { toEngineSettings } from './settings';
import { audit, getIssueState, putEgressAlert, putIssueState, putScan, recordHealth, setScanStatus } from './store';
import type { AppSettings, EgressAlert, IssueLevel, IssueState, RiskLevel, UnitSummary, UnitType, Visibility } from './types';
import { auditId } from './util';

export interface Unit {
  unitType: UnitType;
  unitId: string;
  text: string;
  authorType: ReturnType<typeof authorTypeOf>;
  visibility: Visibility;
  createdAt?: string;
}

export function unitKey(unitType: UnitType, unitId: string): string {
  return `${unitType}:${unitId}`;
}

/** Tripwire's own warning comment is never scanned. */
function isOwnComment(comment: CommentText): boolean {
  return comment.author?.accountType === 'app' && comment.body.startsWith(COMMENT_MARKER);
}

export function buildUnits(issue: IssueText, comments: CommentText[], settings: AppSettings): Unit[] {
  const reporterType = authorTypeOf(issue.reporter, issue.isServiceDesk);
  const units: Unit[] = [
    { unitType: 'summary', unitId: 'summary', text: issue.summary, authorType: reporterType, visibility: 'n/a', createdAt: issue.created },
    { unitType: 'description', unitId: 'description', text: issue.description, authorType: reporterType, visibility: 'n/a', createdAt: issue.created },
  ];
  for (const comment of comments) {
    if (isOwnComment(comment)) continue;
    if (comment.visibility === 'internal' && !settings.scanInternalComments) continue;
    units.push({
      unitType: 'comment',
      unitId: comment.id,
      text: comment.body,
      authorType: authorTypeOf(comment.author, issue.isServiceDesk),
      visibility: comment.visibility,
      createdAt: comment.created,
    });
  }
  return units;
}

export function scanOne(unit: Unit, issue: Pick<IssueText, 'key' | 'projectKey'>, settings: AppSettings, now: string): ScanRecord {
  return scanUnit(unit.text, toEngineSettings(settings), {
    issueKey: issue.key,
    projectKey: issue.projectKey,
    unitType: unit.unitType,
    unitId: unit.unitId,
    authorType: unit.authorType,
    scannedAt: now,
  });
}

function summarize(record: ScanRecord, unit: Unit, settings: AppSettings): UnitSummary {
  const top = [...record.findings].sort((a, b) => b.severity - a.severity)[0];
  return {
    scanId: record.scanId,
    unitType: record.unitType,
    unitId: record.unitId,
    authorType: record.authorType,
    visibility: unit.visibility,
    contentHash: record.contentHash,
    riskScore: record.riskScore,
    rawLevel: record.riskLevel,
    level: record.riskLevel,
    status: 'active',
    findingCount: record.findings.length,
    families: Array.from(new Set(record.findings.map((f) => f.family))).sort(),
    topFinding: top ? { ruleId: top.ruleId, family: top.family, explanation: top.explanation } : undefined,
    truncated: record.truncated,
    scannedAt: record.scannedAt,
    createdAt: unit.createdAt,
    settingsVersion: settings.version,
    engineVersion: ENGINE_VERSION,
  };
}

/** Effective verdict of a unit after human review. */
export function effectiveLevel(unit: UnitSummary): RiskLevel {
  if (unit.status === 'false_positive') return 'clean';
  if (unit.status === 'confirmed_malicious') return rank(unit.rawLevel) >= rank('high') ? unit.rawLevel : 'high';
  return unit.rawLevel;
}

export function aggregate(units: Record<string, UnitSummary>): { level: IssueLevel; score: number; flaggedCount: number } {
  let level: RiskLevel = 'clean';
  let score = 0;
  let flaggedCount = 0;
  for (const unit of Object.values(units)) {
    const effective = effectiveLevel(unit);
    unit.level = effective;
    if (rank(effective) > rank(level)) level = effective;
    if (unit.status !== 'false_positive') score = Math.max(score, unit.riskScore);
    if (rank(effective) >= rank('suspicious')) flaggedCount += 1;
  }
  return { level, score, flaggedCount };
}

export interface ScanOutcome {
  state: IssueState;
  changedUnits: number;
  egressAlerts: EgressAlert[];
}

/**
 * Scan every unit of an issue. Reads with app credentials (the trigger has no
 * user); the UI and MCP tools check the caller's permission before showing
 * anything.
 */
export async function scanIssue(
  issueKey: string,
  settings: AppSettings,
  options: { now: string; reason: string; actor?: string; force?: boolean },
): Promise<ScanOutcome> {
  const { now } = options;
  const issue = await getIssueText(issueKey, 'app');
  const comments = await getComments(issueKey, 'app');
  const previous = await getIssueState(issueKey);
  const units = buildUnits(issue, comments, settings);

  const nextUnits: Record<string, UnitSummary> = {};
  const changed: Array<{ unit: Unit; summary: UnitSummary }> = [];

  for (const unit of units) {
    const key = unitKey(unit.unitType, unit.unitId);
    const old = previous?.units[key];
    const contentHash = sha256Hex(unit.text.slice(0, settings.scanLimit));
    // Unchanged content, engine and settings: keep the stored verdict and review.
    if (
      !options.force &&
      old &&
      old.contentHash === contentHash &&
      old.engineVersion === ENGINE_VERSION &&
      old.settingsVersion === settings.version
    ) {
      nextUnits[key] = old;
      continue;
    }
    const record = scanOne(unit, issue, settings, now);
    const summary = summarize(record, unit, settings);
    // A review applies to the exact text that was reviewed. Keep it when
    // only the engine or settings changed, not when the content changed.
    if (old && old.contentHash === record.contentHash && old.status !== 'active') {
      summary.status = old.status;
      summary.reviewedBy = old.reviewedBy;
      summary.reviewedAt = old.reviewedAt;
      summary.reviewNote = old.reviewNote;
      record.status = old.status;
    }
    await putScan(record, issue.projectKey, settings.retention.verdictDays);
    if (old && old.scanId !== record.scanId) {
      await setScanStatus(old.scanId, 'superseded', {}, settings.retention.verdictDays);
    }
    nextUnits[key] = summary;
    if (!old || old.contentHash !== record.contentHash) changed.push({ unit, summary });
  }

  // Units that disappeared (deleted comments) are superseded, not erased.
  for (const [key, old] of Object.entries(previous?.units ?? {})) {
    if (!nextUnits[key] && old.status !== 'confirmed_malicious') {
      await setScanStatus(old.scanId, 'superseded', {}, settings.retention.verdictDays);
    }
  }

  const { level, score, flaggedCount } = aggregate(nextUnits);
  const wasFlagged = previous?.everFlagged ?? false;
  const nowFlagged = rank(level) >= rank('suspicious');

  let state: IssueState = {
    issueKey: issue.key,
    issueId: issue.id,
    projectKey: issue.projectKey,
    isServiceDesk: issue.isServiceDesk,
    units: nextUnits,
    level,
    score,
    flaggedCount,
    everFlagged: wasFlagged || nowFlagged,
    firstFlaggedAt: previous?.firstFlaggedAt ?? (nowFlagged ? now : undefined),
    lastScannedAt: now,
    engineVersion: ENGINE_VERSION,
    labelApplied: issue.labels.includes(settings.actions.label.name),
    warnedForHigh: previous?.warnedForHigh ?? false,
    lastNotifiedAt: previous?.lastNotifiedAt,
    reportedBy: previous?.reportedBy,
  };

  // Egress watch: text written after the issue was first flagged.
  const egressAlerts: EgressAlert[] = [];
  if (settings.egress.enabled && wasFlagged && previous?.firstFlaggedAt) {
    const windowEnd = Date.parse(previous.firstFlaggedAt) + settings.egress.lookbackDays * 86_400_000;
    if (Date.parse(now) <= windowEnd) {
      const flaggedScanIds = Object.values(previous.units)
        .filter((u) => rank(u.level) >= rank('suspicious'))
        .map((u) => u.scanId);
      for (const { unit, summary } of changed) {
        if (unit.unitType === 'summary') continue;
        const found = detectEgress(unit.text, issue.projectKey);
        if (found.matches.length === 0) continue;
        const alert: EgressAlert = {
          alertId: sha256Hex(`${issue.key}|${unit.unitType}|${unit.unitId}|${summary.contentHash}`).slice(0, 32),
          issueKey: issue.key,
          projectKey: issue.projectKey,
          unitType: unit.unitType,
          unitId: unit.unitId,
          // Customer-visible text leaked to the attacker is critical (TW-EGR-2).
          severity: unit.visibility === 'public' || unit.unitType === 'description' ? 'critical' : 'high',
          matches: found.matches,
          linkedScanIds: flaggedScanIds,
          createdAt: now,
          status: 'open',
        };
        if (await putEgressAlert(alert, settings.retention.egressDays)) {
          egressAlerts.push(alert);
          await notifyEgress(alert, settings, now);
        }
      }
    }
  }

  state = await applyActions(previous, state, settings, now);
  await putIssueState(state, settings.retention.verdictDays);

  if (changed.length > 0 || !previous) {
    await audit({
      id: auditId(now, issue.key, 'scan'),
      at: now,
      actor: options.actor ?? 'tripwire',
      actorType: options.actor ? 'user' : 'app',
      action: 'scan',
      issueKey: issue.key,
      projectKey: issue.projectKey,
      detail: {
        reason: options.reason,
        level,
        score,
        changedUnits: changed.map((c) => ({ unit: unitKey(c.unit.unitType, c.unit.unitId), level: c.summary.rawLevel, contentHash: c.summary.contentHash })),
        engineVersion: ENGINE_VERSION,
      },
    });
  }
  await recordHealth(now, {
    ok: true,
    units: changed.length,
    flagged: changed.filter((c) => rank(c.summary.rawLevel) >= rank('suspicious')).length,
  });
  return { state, changedUnits: changed.length, egressAlerts };
}

export async function recordScanFailure(issueKey: string, projectKey: string, message: string, now: string, retentionDays: number): Promise<IssueState> {
  const previous = await getIssueState(issueKey);
  const attempts = (previous?.failure?.attempts ?? 0) + 1;
  const state: IssueState = previous
    ? { ...previous, failure: { at: now, message: message.slice(0, 300), attempts } }
    : {
        issueKey,
        issueId: '',
        projectKey,
        isServiceDesk: false,
        units: {},
        level: 'failed',
        score: 0,
        flaggedCount: 0,
        everFlagged: false,
        labelApplied: false,
        warnedForHigh: false,
        failure: { at: now, message: message.slice(0, 300), attempts },
      };
  await putIssueState(state, retentionDays);
  await recordHealth(now, { ok: false, issueKey, message });
  return state;
}

export function clearFailure(state: IssueState): IssueState {
  const { failure: _failure, ...rest } = state;
  return rest;
}

/** Fresh sanitized view of an issue, read with the given credentials. */
export async function sanitizedIssue(issueKey: string, caller: Caller, settings: AppSettings, now: string) {
  const issue = await getIssueText(issueKey, caller);
  const comments = await getComments(issueKey, caller);
  const units = buildUnits(issue, comments, settings);
  const stored = await getIssueState(issueKey);
  const scanned = units.map((unit) => {
    const record = scanOne(unit, issue, settings, now);
    const review = stored?.units[unitKey(unit.unitType, unit.unitId)];
    const reviewed = review && review.contentHash === record.contentHash ? review.status : 'active';
    return { unit, record, reviewStatus: reviewed };
  });
  return { issue, scanned, stored };
}
