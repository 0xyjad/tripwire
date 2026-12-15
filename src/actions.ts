/**
 * What Tripwire does in Jira after a verdict (TW-ACT-1..6). Every action is
 * idempotent: it compares the previous and new issue state, so rescanning
 * unchanged content never adds a second label, comment or notification.
 */

import { FAMILY_NAMES } from '../packages/engine/src/index';
import { addLabel, notify, postInternalComment, removeLabel } from './jira';
import { audit } from './store';
import type { AppSettings, EgressAlert, IssueState, RiskLevel } from './types';
import { auditId } from './util';

const RANK: Record<string, number> = { not_scanned: -1, failed: -1, clean: 0, low: 1, suspicious: 2, high: 3 };

export const COMMENT_MARKER = '[Tripwire]';

export function rank(level: string): number {
  return RANK[level] ?? -1;
}

function familyNames(state: IssueState): string[] {
  const names = new Set<string>();
  for (const unit of Object.values(state.units)) {
    if (rank(unit.level) < rank('suspicious')) continue;
    for (const family of unit.families) names.add(FAMILY_NAMES[family]);
  }
  return Array.from(names).sort();
}

export function warningCommentBody(state: IssueState): string {
  const families = familyNames(state);
  return [
    `${COMMENT_MARKER} This issue contains probable instructions aimed at AI tools (risk: HIGH, score ${state.score}).`,
    `Findings: ${families.length ? families.join(', ') : 'see the Tripwire panel'}.`,
    'Do not paste this issue into AI assistants. Read it through the Tripwire panel ("Copy sanitized text") or the tripwire_get_safe_issue tool, which removes the flagged text.',
    'The original text is unchanged and kept as evidence.',
  ].join('\n');
}

export async function applyActions(
  previous: IssueState | undefined,
  next: IssueState,
  settings: AppSettings,
  now: string,
): Promise<IssueState> {
  const state = { ...next };
  const level = state.level as RiskLevel;
  const label = settings.actions.label;
  const record = (action: string, detail?: Record<string, unknown>) =>
    audit({ id: auditId(now, state.issueKey, action), at: now, actor: 'tripwire', actorType: 'app', action, issueKey: state.issueKey, projectKey: state.projectKey, detail });

  // TW-ACT-1 / TW-ACT-5: label on, label off.
  const wantLabel = label.enabled && rank(level) >= rank(label.minLevel);
  if (wantLabel && !state.labelApplied) {
    await addLabel(state.issueKey, label.name);
    state.labelApplied = true;
    await record('label.added', { label: label.name, level });
  } else if (!wantLabel && state.labelApplied && rank(level) <= rank('low')) {
    await removeLabel(state.issueKey, label.name);
    state.labelApplied = false;
    await record('label.removed', { label: label.name, level });
  }

  // TW-ACT-2: one internal comment when the issue becomes high.
  if (level === 'high') {
    if (settings.actions.internalComment.enabled && !state.warnedForHigh) {
      const commentId = await postInternalComment(state.issueKey, state.isServiceDesk, warningCommentBody(state));
      state.warnedForHigh = true;
      await record('comment.posted', { commentId, families: familyNames(state) });
    }
  } else if (state.warnedForHigh && rank(level) < rank('high')) {
    // The verdict changed; a later return to high may warn again.
    state.warnedForHigh = false;
  }

  // TW-ACT-4: notifications on high, at most one per issue per hour.
  const notifySettings = settings.actions.notify;
  const becameHigh = level === 'high' && rank(previous?.level ?? 'not_scanned') < rank('high');
  if (notifySettings.enabled && becameHigh) {
    const last = state.lastNotifiedAt ? Date.parse(state.lastNotifiedAt) : 0;
    if (Date.parse(now) - last >= 60 * 60 * 1000) {
      await notify(
        state.issueKey,
        `[Tripwire] High-risk AI instructions found in ${state.issueKey}`,
        `${state.issueKey} contains probable prompt-injection content (score ${state.score}). Findings: ${familyNames(state).join(', ')}. Review it in the Tripwire panel before using AI tools on this issue.`,
        notifySettings.accountIds,
        notifySettings.groupNames,
      );
      state.lastNotifiedAt = now;
      await record('notification.sent', { level });
    }
  }

  return state;
}

/** TW-EGR-3: egress alerts notify immediately, without batching. */
export async function notifyEgress(alert: EgressAlert, settings: AppSettings, now: string): Promise<void> {
  await audit({
    id: auditId(now, alert.issueKey, 'egress.alert'),
    at: now,
    actor: 'tripwire',
    actorType: 'app',
    action: 'egress.alert',
    issueKey: alert.issueKey,
    projectKey: alert.projectKey,
    detail: { alertId: alert.alertId, severity: alert.severity, kinds: alert.matches.map((m) => m.kind) },
  });
  const n = settings.actions.notify;
  if (!n.enabled) return;
  await notify(
    alert.issueKey,
    `[Tripwire] ${alert.severity.toUpperCase()}: possible data leak in ${alert.issueKey}`,
    `A ${alert.unitType} on ${alert.issueKey}, an issue Tripwire flagged earlier, looks like it contains leaked data: ${alert.matches
      .map((m) => `${m.kind} (${m.masked})`)
      .join(', ')}. Open the issue and remove or restrict that ${alert.unitType} now. Tripwire does not edit it for you.`,
    n.accountIds,
    n.groupNames,
  );
}
