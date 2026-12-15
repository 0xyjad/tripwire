import React, { useState, type ReactNode } from 'react';
import { LEVEL_HELP, LEVEL_LABEL, ORIGIN_LABEL, S } from './strings';

// --- Icons (inline SVG: no external requests, TW-UI-5) -------------------------------

const paths: Record<string, ReactNode> = {
  clean: <path d="M5 10.5l3 3 7-7" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />,
  low: <circle cx="10" cy="10" r="3" fill="currentColor" />,
  suspicious: (
    <>
      <path d="M10 3l8 14H2z" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
      <path d="M10 8v4" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="10" cy="14.5" r="1" fill="currentColor" />
    </>
  ),
  high: (
    <>
      <path d="M7 2.5h6L17.5 7v6L13 17.5H7L2.5 13V7z" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinejoin="round" />
      <path d="M10 6.5v4.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      <circle cx="10" cy="13.7" r="1" fill="currentColor" />
    </>
  ),
  not_scanned: <circle cx="10" cy="10" r="6" fill="none" stroke="currentColor" strokeWidth="1.8" strokeDasharray="3 2.5" />,
  failed: <path d="M6 6l8 8M14 6l-8 8" stroke="currentColor" strokeWidth="2" strokeLinecap="round" />,
};

export function LevelIcon({ level, size = 16 }: { level: string; size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 20 20" aria-hidden="true" focusable="false">
      {paths[level] ?? paths.not_scanned}
    </svg>
  );
}

/** Risk chip: colour plus icon plus text, never colour alone. */
export function RiskChip({ level, score, large }: { level: string; score?: number; large?: boolean }) {
  return (
    <span className={`chip chip-${level}${large ? ' chip-large' : ''}`} title={LEVEL_HELP[level]}>
      <LevelIcon level={level} size={large ? 18 : 14} />
      <span>{LEVEL_LABEL[level] ?? level}</span>
      {typeof score === 'number' && level !== 'not_scanned' && level !== 'failed' ? <span className="chip-score">{score}</span> : null}
    </span>
  );
}

export function Button({
  children,
  onClick,
  kind = 'default',
  disabled,
  busy,
  title,
  type = 'button',
}: {
  children: ReactNode;
  onClick?: () => void;
  kind?: 'default' | 'primary' | 'subtle' | 'danger' | 'warning';
  disabled?: boolean;
  busy?: boolean;
  title?: string;
  type?: 'button' | 'submit';
}) {
  return (
    <button type={type} className={`btn btn-${kind}`} onClick={onClick} disabled={disabled || busy} aria-busy={busy || undefined} title={title}>
      {busy ? <Spinner small /> : null}
      {children}
    </button>
  );
}

export function Spinner({ small }: { small?: boolean }) {
  return <span className={`spinner${small ? ' spinner-small' : ''}`} role="status" aria-label={S.loading} />;
}

export function Loading({ label = S.loading }: { label?: string }) {
  return (
    <div className="state state-loading" aria-live="polite">
      <Spinner />
      <span>{label}</span>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="state state-error" role="alert">
      <LevelIcon level="failed" size={20} />
      <div>
        <strong>{S.errorTitle}</strong>
        <p>{message}</p>
        {onRetry ? <Button onClick={onRetry}>{S.retry}</Button> : null}
      </div>
    </div>
  );
}

export function Empty({ children, icon = 'clean' }: { children: ReactNode; icon?: string }) {
  return (
    <div className="state state-empty">
      <LevelIcon level={icon} size={20} />
      <div>{children}</div>
    </div>
  );
}

export function Banner({ kind, children }: { kind: 'info' | 'warning' | 'error' | 'success'; children: ReactNode }) {
  return (
    <div className={`banner banner-${kind}`} role={kind === 'error' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

export function Toggle({ checked, onChange, label, disabled }: { checked: boolean; onChange: (v: boolean) => void; label: string; disabled?: boolean }) {
  return (
    <label className="toggle">
      <input type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track" aria-hidden="true">
        <span className="toggle-thumb" />
      </span>
      <span>{label}</span>
    </label>
  );
}

export interface FindingView {
  n: number;
  ruleId: string;
  familyName: string;
  severity: number;
  origin: string;
  excerpt: string;
  decodedPreview?: string;
  explanation: string;
}

export function FindingList({ findings }: { findings: FindingView[] }) {
  if (findings.length === 0) return <p className="muted">{S.panel.noFindings}</p>;
  return (
    <ol className="findings">
      {findings.map((f) => (
        <li key={f.n} className="finding">
          <div className="finding-head">
            <span className="finding-n" aria-label={`Finding ${f.n}`}>
              {f.n}
            </span>
            <strong>{capitalize(f.familyName)}</strong>
            <span className={`tag tag-${f.origin}`}>{ORIGIN_LABEL[f.origin] ?? f.origin}</span>
            <span className="sev" aria-label={`Severity ${f.severity} of 5`} title={`Severity ${f.severity} of 5`}>
              {'●'.repeat(f.severity)}
              <span className="sev-off">{'●'.repeat(5 - f.severity)}</span>
            </span>
          </div>
          <p className="finding-why">{f.explanation}</p>
          {f.excerpt ? <code className="excerpt">{f.excerpt}</code> : null}
          {f.decodedPreview ? (
            <div className="decoded">
              <span className="muted">Decodes to:</span> <code className="excerpt">{f.decodedPreview}</code>
            </div>
          ) : null}
          <span className="rule-id">{f.ruleId}</span>
        </li>
      ))}
    </ol>
  );
}

export interface Segments {
  segments: Array<{ text: string; flagged: boolean; findings?: number[] }>;
  truncated: boolean;
}

const PLACEHOLDER = /(\[TRIPWIRE REMOVED:[^\]]*\]|\[ENCODED BLOCK, NOT DECODED[^\]]*\]|\[TRIPWIRE VERDICT:[^\]]*\])/g;

export function SideBySide({ original, sanitized }: { original: Segments; sanitized: string }) {
  return (
    <div className="compare">
      <section aria-label={S.compare.original}>
        <h4>{S.compare.original}</h4>
        <pre className="textbox">
          {original.segments.map((s, i) =>
            s.flagged ? (
              <mark key={i} title={`Finding ${s.findings?.join(', ')}`}>
                <sup className="mark-n">{s.findings?.join(',')}</sup>
                {s.text}
              </mark>
            ) : (
              <React.Fragment key={i}>{s.text}</React.Fragment>
            ),
          )}
        </pre>
        {original.truncated ? <p className="muted small">{S.compare.truncated}</p> : null}
      </section>
      <section aria-label={S.compare.sanitized}>
        <h4>{S.compare.sanitized}</h4>
        <pre className="textbox">
          {sanitized.split(PLACEHOLDER).map((part, i) =>
            PLACEHOLDER.test(part) ? (
              <span key={i} className={part.startsWith('[TRIPWIRE VERDICT') ? 'verdict-header' : 'placeholder'}>
                {part}
              </span>
            ) : (
              <React.Fragment key={i}>{part}</React.Fragment>
            ),
          )}
        </pre>
      </section>
      <p className="muted small compare-legend">{S.compare.legend}</p>
    </div>
  );
}

export function Collapsible({ title, children, defaultOpen, right }: { title: ReactNode; children: ReactNode; defaultOpen?: boolean; right?: ReactNode }) {
  const [open, setOpen] = useState(Boolean(defaultOpen));
  return (
    <div className={`collapsible${open ? ' open' : ''}`}>
      <div className="collapsible-head">
        <button type="button" className="collapsible-toggle" aria-expanded={open} onClick={() => setOpen(!open)}>
          <svg width="12" height="12" viewBox="0 0 12 12" aria-hidden="true" className="chev">
            <path d="M4 2.5L8 6l-4 3.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
          {title}
        </button>
        {right}
      </div>
      {open ? <div className="collapsible-body">{children}</div> : null}
    </div>
  );
}

export function capitalize(text: string): string {
  return text.charAt(0).toUpperCase() + text.slice(1);
}
