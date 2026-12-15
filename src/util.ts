import { sha256Hex } from '../packages/engine/src/index';

let counter = 0;

/** Unique, time-sortable audit ID without Math.random. */
export function auditId(now: string, issueKey: string | undefined, action: string): string {
  counter = (counter + 1) % 1_000_000;
  return `${now}#${sha256Hex(`${issueKey ?? '-'}|${action}|${counter}|${now}`).slice(0, 12)}`;
}

export function nowIso(): string {
  return new Date().toISOString();
}

export function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

export function clampInt(value: unknown, min: number, max: number, fallback: number): number {
  const n = typeof value === 'number' ? value : typeof value === 'string' ? Number.parseInt(value, 10) : Number.NaN;
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.trunc(n)));
}
