/**
 * Product-event trigger and the async work queue.
 *
 * The trigger scans inline (the engine takes milliseconds) so verdicts show
 * up within seconds (TW-ING-6). A failure never blocks Jira: it is recorded
 * as "scan failed" for admins and retried from the queue with backoff.
 */

import { Queue, type AsyncEvent } from '@forge/events';
import { isIssueKey, isProjectKey, searchKeys } from './jira';
import { recordScanFailure, scanIssue } from './scanner';
import { isInScope, loadSettings } from './settings';
import { getBackfill, putBackfill } from './store';
import { errorMessage, nowIso } from './util';

const queue = new Queue({ key: 'tripwire-work' });
const RETRY_DELAYS = [30, 120, 600];

interface IssueEvent {
  eventType?: string;
  selfGenerated?: boolean;
  issue?: { id?: string; key?: string; fields?: { project?: { key?: string } } };
  changelog?: { items?: Array<{ field?: string; fieldId?: string }> };
  comment?: { id?: string };
}

const TEXT_FIELDS = new Set(['summary', 'description']);

export function shouldScan(event: IssueEvent): boolean {
  if (event.selfGenerated) return false;
  if (!isIssueKey(event.issue?.key)) return false;
  if (event.eventType === 'avi:jira:updated:issue') {
    const items = event.changelog?.items ?? [];
    // TW-ING-3: rescan only when the summary or description changed.
    return items.some((item) => TEXT_FIELDS.has(String(item.fieldId ?? item.field ?? '').toLowerCase()));
  }
  return true;
}

export async function onIssueEvent(event: IssueEvent): Promise<void> {
  if (!shouldScan(event)) return;
  const issueKey = event.issue!.key!;
  const projectKey = event.issue?.fields?.project?.key ?? issueKey.split('-')[0]!;
  const settings = await loadSettings();
  if (!isInScope(settings, projectKey)) return;
  const now = nowIso();
  try {
    await scanIssue(issueKey, settings, { now, reason: event.eventType ?? 'event' });
  } catch (error) {
    await recordScanFailure(issueKey, projectKey, errorMessage(error), now, settings.retention.verdictDays);
    await queue.push({ body: { type: 'scan', issueKey, projectKey, attempt: 1 }, delayInSeconds: RETRY_DELAYS[0] });
  }
}

type WorkBody =
  | { type: 'scan'; issueKey: string; projectKey: string; attempt: number }
  | { type: 'backfill'; projectKey: string; nextPageToken?: string; jql: string };

export async function workConsumer(event: AsyncEvent): Promise<void> {
  const body = event.body as unknown as WorkBody;
  const settings = await loadSettings();
  const now = nowIso();

  if (body.type === 'scan') {
    if (!isIssueKey(body.issueKey)) return;
    try {
      await scanIssue(body.issueKey, settings, { now, reason: `retry ${body.attempt}` });
    } catch (error) {
      await recordScanFailure(body.issueKey, body.projectKey, errorMessage(error), now, settings.retention.verdictDays);
      if (body.attempt < RETRY_DELAYS.length) {
        await queue.push({ body: { ...body, attempt: body.attempt + 1 }, delayInSeconds: RETRY_DELAYS[body.attempt] });
      }
    }
    return;
  }

  if (body.type === 'backfill') {
    if (!isProjectKey(body.projectKey)) return;
    const job = await getBackfill(body.projectKey);
    if (!job || job.status !== 'running') return;
    try {
      const remaining = job.maxIssues - job.scanned - job.failed;
      const page = await searchKeys(body.jql, body.nextPageToken, Math.min(25, Math.max(1, remaining)));
      for (const key of page.keys) {
        try {
          const outcome = await scanIssue(key, settings, { now: nowIso(), reason: 'backfill' });
          job.scanned += 1;
          if (outcome.state.flaggedCount > 0) job.flagged += 1;
        } catch (error) {
          job.failed += 1;
          await recordScanFailure(key, body.projectKey, errorMessage(error), nowIso(), settings.retention.verdictDays);
        }
        // Progress is persisted per issue, so it survives the admin leaving the page.
        await putBackfill(job);
      }
      const done = !page.nextPageToken || job.scanned + job.failed >= job.maxIssues || page.keys.length === 0;
      if (done) {
        await putBackfill({ ...job, status: 'done', finishedAt: nowIso() });
      } else {
        await queue.push({ body: { ...body, nextPageToken: page.nextPageToken } });
      }
    } catch (error) {
      await putBackfill({ ...job, status: 'failed', error: errorMessage(error), finishedAt: nowIso() });
    }
  }
}

export async function enqueueBackfill(projectKey: string, days: number): Promise<void> {
  const jql = `project = "${projectKey}" AND created >= -${days}d ORDER BY created DESC`;
  await queue.push({ body: { type: 'backfill', projectKey, jql } });
}
