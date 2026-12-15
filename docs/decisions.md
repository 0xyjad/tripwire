# Design decisions

Short records of choices that were not obvious, with the reason.

## Deterministic engine, no LLM

Spec section 0.4. Detection must not be steerable by the content it inspects,
Forge LLM calls are billed, and judges value reproducibility. The engine has no
I/O, no clock and no randomness; the evaluation runner checks that every
verdict is byte-identical across two runs.

## Text is read through REST v2

Descriptions and comments are read as wiki-markup strings (REST v2), not ADF.
ADF turns `{color:#ffffff}` into a text-colour mark that is easy to lose in a
text extraction; the wiki string keeps it visible to the hidden-text rules.
The engine still accepts ADF documents (offsets map to the extracted text).

## Tag-like text is not stripped

The original normaliser removed anything shaped like an HTML tag. Jira does not
render HTML, and `<system>` or `<!-- -->` is exactly what the role and
hidden-text rules look for, so stripping it hid the attack. Text is now kept
verbatim; concealed markup is detected instead.

## Sanitized text is never stored

Scan records keep findings, scores and the content hash, not text. The
sanitized view is recomputed from the live field by the deterministic engine
whenever the UI or a tool asks. Storage stays small, nothing sensitive is
duplicated, and the content hash proves which text a stored verdict judged.

## Custom Entity Store

Verdicts must be queried by issue, project, risk level, status and date, so
they live in four custom entities (`tripwire-scan`, `tripwire-issue`,
`tripwire-egress`, `tripwire-audit`) with indexes, and retention is enforced
with per-record TTLs (verdicts 180 days, egress and audit 365 days).
Confirmed-malicious records are written without a TTL (TW-REV-3).

## Idempotency

A unit's verdict is reused when its content hash, the engine version and the
settings version are unchanged. Label, warning comment and notifications are
driven by state transitions (`labelApplied`, `warnedForHigh`,
`lastNotifiedAt`), so rescans never duplicate them. Tripwire's own warning
comment starts with `[Tripwire]`, is authored by the app and is never scanned.
The trigger uses `filter.ignoreSelf` and also checks `selfGenerated`.

## Scanning inline, retrying from a queue

The engine takes milliseconds, so product events are scanned inline to meet
TW-ING-6. A failure is recorded as "Scan failed" (never Clean) and retried from
the `tripwire-work` queue at 30 s, 2 min and 10 min. Backfill runs in the same
queue, one page at a time, saving progress after each issue.

## MCP tools and user consent

Forge docs note that `asUser()` can fail for third-party MCP clients when the
user has no app consent yet, and suggest `asApp()`. Using app credentials
alone would let any caller read any issue, breaking "tools run with the
caller's permissions". Tools therefore try `asUser()` first; only on a
non-404/403 failure do they fall back to `asApp()` **plus** a
`/rest/api/3/permissions/check` for the calling account, and they deny on any
failure of that check.

## `app.rovo` metadata

Forge docs say apps with `rovo:mcp` must define `app.rovo` metadata from
5 January 2027. As of 15 December 2026 the Forge CLI (`forge lint` and
`forge deploy`) accepts `app.rovo`, so it is now in `manifest.yml`. The
`@forge/manifest` 13.10.0 schema used by `npm run validate` still rejects the
property, so `scripts/validate-manifest.ts` downgrades that single error to a
warning and still fails on any other manifest error. Remove the exception once
`@forge/manifest` catches up.

## Egress auto-restrict: not built

TW-EGR-4 allows an "auto-restrict" option only if the platform reliably lets
the app restrict an existing comment's visibility. That was not verified, so
Tripwire alerts and links to the comment and leaves the change to a human.

## Comment visibility

JSM comments carry `jsdPublic`, which drives the customer-visible versus
internal distinction (egress severity, the "scan internal comments" setting).
In non-service projects there are no portal customers, so the warning is a
normal comment there and egress alerts are `high`, not `critical`.
