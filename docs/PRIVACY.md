# Tripwire privacy policy

Last updated: 16 December 2026

Tripwire is a Forge app for Jira and Jira Service Management, built by Yajan
Adhikari as an independent developer. This page explains what data it handles.

## Where data lives

Tripwire runs entirely on Atlassian's Forge platform ("Runs on Atlassian").
It makes no calls to external services, uses no third-party AI or analytics,
and sends no data outside Atlassian. Everything it stores is in Forge hosted
storage for your site.

## What Tripwire reads

In projects a Jira administrator has chosen to watch, Tripwire reads issue
summaries, descriptions and comments to scan them for prompt-injection
techniques. Text is processed in memory and is never copied into storage.

## What Tripwire stores

- **Scan records:** risk scores, verdicts, rule IDs, character offsets and a
  SHA-256 hash of each scanned field, plus short escaped excerpts (at most 120
  characters) of the flagged text.
- **Account IDs:** the Atlassian account ID of people who review a finding,
  change settings, start a backfill, or call Tripwire's MCP tools, kept in
  review records and the audit log. This is the personal data Tripwire stores.
- **Egress alerts:** the issue key, comment ID and masked matches (first 4 and
  last 2 characters only) when something that looks like a leaked secret is
  posted to a flagged issue.
- **Settings:** watched projects, thresholds, allowlist entries and
  notification recipients (account IDs or group names) set by administrators.

Tripwire never edits or deletes the original text in your issues.

## How long

Scan records and issue verdicts are kept for 180 days, and egress alerts and
audit entries for 365 days, after which Forge storage expires them
automatically. Records a reviewer marks as confirmed malicious are kept until
the app is uninstalled. Administrators can export this data from the Tripwire
admin page at any time.

## Deleting data

Uninstalling Tripwire from a site ends all processing. Data in Forge hosted
storage is then handled under Atlassian's Forge data retention terms.

## Contact

Questions or requests: https://github.com/vincentvega011/tripwire/issues
