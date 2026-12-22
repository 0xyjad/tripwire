# Devpost submission draft

Paste each section into the matching field.

## Project name

Tripwire

## Tagline

The airlock between your customers' text and your company's AI.

## Category

Apps for Software Teams

## Bonus prize

Best app with Atlassian MCP

## Inspiration

Anyone can write into a Jira Service Management portal. Sooner or later someone
asks an AI assistant to summarise that ticket, and the assistant reads it with
that person's internal permissions.

- **June 2025, Cato Networks, "Living off AI".** A proof of concept against
  Atlassian's MCP and JSM: an outside user files a ticket containing a prompt
  injection, a support engineer processes it with an MCP-connected AI, and
  internal data is written back into the attacker's own ticket.
  https://www.catonetworks.com/blog/cato-ctrl-poc-attack-targeting-atlassians-mcp/
- **August 2025, Zenity Labs, "AgentFlayer".** A Jira ticket carried a base64
  payload presented as an exception value. Cursor, with the Jira MCP, decoded it
  and, some of the time, followed it and leaked a secret token.
  https://labs.zenity.io/p/when-a-jira-ticket-can-steal-your-secrets
  https://simonwillison.net/2025/Aug/9/when-a-jira-ticket-can-steal-your-secrets/

Nothing sat between untrusted customer text and the AI that reads it.

## What it does

Tripwire is a Forge app for Jira Service Management and Jira.

- **Scans** every new or edited summary, description and comment in the projects
  an admin opts in.
- **Scores** each from 0 to 100, with findings that point at exact spans and
  show the decoded text of encoded payloads.
- **Flags** risky issues with a status lozenge, a `tripwire-flagged` label and
  one agent-only warning comment.
- **Sanitizes** what agents read: the customer's real problem stays, AI-targeted
  text is replaced by labelled placeholders, and a verdict header goes on top.
- **Watches egress:** if a flagged issue later gets a comment that looks like a
  leaked secret or bulk internal data, a critical alert appears, masked.
- **Teaches agents** with an open-source `skill.md`.

It never blocks a customer and never edits their text. The original is evidence.

On a live demo site, a base64 attack ticket and a plain-language one both scored
High, and a benign ticket with image base64 and "ignore previous emails" stayed
Clean. Jira's built-in AI summary of the attack ticket said the reporter
"provided the requested API key to assist troubleshooting". Tripwire rated that
ticket High.

From Claude Code over the external MCP endpoint, all five tools (verdict,
safe-issue, scan-text, list-flagged and report-suspected) were tested live and
returned the expected results on that site:
https://github.com/vincentvega011/tripwire/blob/main/docs/mcp-live-test.md

## How I built it

- **A deterministic engine, no LLM.** The detector must not be steerable by the
  content it inspects. It normalises text, reveals invisible and hidden content,
  decodes up to three layers (base64, hex, percent-encoding and more), matches
  ten rule families, scores the combinations seen in real attacks, and builds
  the sanitized copy. p50 0.5 ms and p99 under 10 ms per unit.
- **Forge backend:** product event triggers, an async queue for retries and
  backfill, Custom Entity Store for verdicts, alerts and the audit log.
- **Custom UI in React:** issue panel, side-by-side compare, security overview,
  settings, test box, health and audit log.
- **MCP:** five Forge actions exposed through one `rovo:mcp` module, running
  with the caller's permissions.
- **A test corpus** of 283 malicious and 336 benign samples with a repeatable
  evaluation command.

## Challenges

**Deterministic rules against paraphrase.** On the corpus I tuned on, Tripwire
catches 99.6% of attacks (282 of 283) with 0.0% false positives (0 of 336). That
flatters it. So I wrote two held-out sets after tuning and scored each once
before touching a rule: **60.5%** of attacks caught on the first set and
**50.0%** on the second, with 98.0% of benign samples kept Low or below on both.
Every encoded, hidden, buried or padded payload was caught on first sight. The
misses were plain-language paraphrases. That is the limit of rules, and it is
why agents also get the sanitized view, the `skill.md` rules and a report tool.

Other hard parts:

- Stripping HTML-like tags during normalisation hid the very attacks I was
  looking for, because Jira does not render HTML.
- Reading Atlassian Document Format can lose tricks such as white text, so the
  app reads wiki markup through REST v2.
- MCP clients may have no user consent yet. The tools fall back to app
  credentials only after an explicit permission check for the caller, and fail
  closed.

## Accomplishments that I'm proud of

- The published Cato and Zenity recreations score High, 11 of 11.
- An agent cannot switch the tripwire off: no MCP tool can lower a verdict,
  allowlist or mark a false positive.
- No external network calls. Forge reports the deployed version as eligible for
  Runs on Atlassian.
- 107 automated tests passing.
- Publishing held-out numbers that are much worse than the headline ones.

## What I learned

- Obfuscation is where deterministic detection is strongest. An encoded or
  invisible instruction is itself strong evidence.
- Plain paraphrase is where it is weakest, so detection needs to be one layer
  among several.
- Flagging is only half the job. Watching what gets written back catches the
  step where data actually leaves.

## What's next

- An optional model second opinion that can only raise a score, never lower it.
- Plain-text attachment scanning (`.txt`, `.log`, `.csv`, `.md`).
- Confluence pages and comments that outsiders can edit.
- Per-reporter and per-organisation risk history.
- A Marketplace listing.

## Built with

atlassian-forge, jira-service-management, jira, rovo, rovo-mcp,
model-context-protocol, typescript, react, node.js, vite, vitest,
forge-custom-entity-store

## How it meets the technology requirements

- **Forge app:** app id `ari:cloud:ecosystem::app/ab410db7-2fef-406c-928f-affdd5b40bf7`,
  Node.js 22 runtime, Custom UI.
- **Atlassian products:** Jira and Jira Service Management (issue triggers, issue
  context panel, admin page, internal JSM comments).
- **MCP:** one `rovo:mcp` module with 5 tools: `tripwire-get-safe-issue`,
  `tripwire-scan-text`, `tripwire-get-verdict`, `tripwire-list-flagged`,
  `tripwire-report-suspected`. Built for Rovo Studio agents (not yet
  tested there) and, after an admin turns it on, for external clients at
  `https://mcp.atlassian.com/forge/ab410db7-2fef-406c-928f-affdd5b40bf7`.
- **Open-source agent skill:** `skill.md`, MIT licence, for Claude Code, Cursor
  and other agents.

## Testing instructions for judges

Install from the link below, then follow part A of
https://github.com/vincentvega011/tripwire/blob/main/docs/SETUP.md. It takes you
to a High verdict in under five minutes using sample payloads with fake secrets.
External MCP clients need the admin toggle described there.
The install link was tested on a brand-new site on Dec 22 and reaches a High
verdict in under a minute after watching a project.

## Try it out

- Install link: `INSTALL_LINK_PLACEHOLDER`
- Source: https://github.com/vincentvega011/tripwire

## Demo video

`VIDEO_URL_PLACEHOLDER`
