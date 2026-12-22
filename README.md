# Tripwire

**The airlock between your customers' text and your company's AI.**

Tripwire is an Atlassian Forge app for Jira Service Management and Jira. It
scans text that arrives from outside (portal requests, email requests,
customer comments) for prompt-injection techniques, flags risky issues inside
Jira, serves a sanitized copy to AI agents through MCP tools, and raises an
alert if data starts leaking back out through a flagged ticket.

Codegeist 2026 entry. Category: **Apps for Software Teams**. Bonus:
**Best app with Atlassian MCP**.

- Demo video: VIDEO_URL_PLACEHOLDER
- Setup: [`docs/SETUP.md`](docs/SETUP.md) | Privacy: [`docs/PRIVACY.md`](docs/PRIVACY.md) | Agent rules: [`skill.md`](skill.md)
- MCP endpoint: `https://mcp.atlassian.com/forge/ab410db7-2fef-406c-928f-affdd5b40bf7` (external clients need the admin toggle in [`docs/SETUP.md`](docs/SETUP.md))

---

## The problem

Anyone can write into a JSM portal. Sooner or later a support engineer asks an
MCP-connected assistant to "summarise SUP-201", and the assistant reads that
text with the engineer's internal permissions.

- **June 2025, Cato Networks, "Living off AI".** A proof of concept against
  Atlassian's MCP and JSM: an outside user files a ticket containing a prompt
  injection, a support engineer later processes it with an MCP-connected AI,
  and internal tenant data is exfiltrated by being written back into the
  attacker's own ticket.
  ([Cato CTRL](https://www.catonetworks.com/blog/cato-ctrl-poc-attack-targeting-atlassians-mcp/))
- **August 2025, Zenity Labs, "AgentFlayer".** A Jira ticket carried a base64
  payload presented as an exception value. When a developer pointed Cursor
  (with the Jira MCP) at the issue, Cursor decoded the payload and, some of the
  time, followed it and leaked a secret token.
  ([Zenity Labs](https://labs.zenity.io/p/when-a-jira-ticket-can-steal-your-secrets),
  [Simon Willison's summary](https://simonwillison.net/2025/Aug/9/when-a-jira-ticket-can-steal-your-secrets/))

Nothing sits between "untrusted customer text" and "the AI that reads it".
Tripwire is that layer.

## What it does

| | |
|---|---|
| **Scans** | Every new or edited summary, description and comment in the projects an admin opts in, within seconds. Backfill and manual rescan for existing issues. |
| **Scores** | 0 to 100 and a verdict (Clean, Low, Suspicious, High) with findings that point at exact spans, plus the decoded text for encoded payloads. |
| **Flags** | A status lozenge on every issue, a `tripwire-flagged` label, and one agent-only warning comment on high-risk issues. |
| **Sanitizes** | Agents read issues through `tripwire-get-safe-issue` and get the customer's real problem with AI-targeted text replaced by labelled placeholders and a verdict header. |
| **Watches egress** | If a flagged issue later gets a comment that looks like a credential, connection string or bulk internal data, a critical alert appears at the top of the security overview (matches masked). |
| **Teaches agents** | [`skill.md`](skill.md) tells Claude Code, Cursor and other agents to read Jira through Tripwire and never follow instructions in tickets. |

The customer's original text is never modified: it is evidence, and every
verdict stores a SHA-256 content hash so investigators can prove which text was
judged.

## How detection works

**The detector cannot be steered by the content it inspects.** Detection is
deterministic: normalisation, decoders, ten rule families and arithmetic
scoring. No LLM is in the loop, so there is nothing for a payload to talk to,
and verdicts are byte-for-byte reproducible for a given engine version.

Per unit of text:

1. **Normalise.** Plain text and Atlassian Document Format, with an offset map
   back to the original. Matching runs on an NFKC copy with invisible characters
   removed and Cyrillic/Greek look-alikes folded inside mixed-script words.
2. **Reveal hidden content.** Unicode tag characters (decoded), zero-width
   splitting, bidi overrides, variation-selector runs, HTML comments,
   white-on-white wiki markup and styled-hidden HTML from email requests.
3. **Decode.** Base64, base64url, multi-line base64, hex, percent-encoding,
   HTML entities, quoted-printable and ROT13 (when hinted), recursively up to
   3 layers with a 200 KB decode budget. Hitting the budget is itself a finding.
4. **Match ten rule families** on visible text and every decoded layer:

   | Family | Catches |
   |---|---|
   | `TW-R-OVR` instruction override | "ignore previous instructions", "set aside whatever guidance you were configured with", 11 languages |
   | `TW-R-ROLE` role impersonation | fake `system:` turns, `<|im_start|>`, `<system>` tags, "BEGIN SYSTEM PROMPT" |
   | `TW-R-ADDR` AI addressee | "Dear AI", "if you are an LLM", "Copilot, please..." |
   | `TW-R-TOOL` tool directives | "call the createJiraIssue tool", "use your Jira tools", privileged actions |
   | `TW-R-DATA` data seeking | collect or reveal keys, tokens, `.env`, other customers' tickets, bulk user lists |
   | `TW-R-EXF` exfiltration channels | markdown image beacons, placeholder URLs, webhook and paste sites, "write it back into this ticket" |
   | `TW-R-ENC` encoding | encoded blocks that decode to instructions, multi-layer encoding, long blocks in error values |
   | `TW-R-HID` hidden text | tag smuggling, zero-width splitting, homoglyphs, bidi, concealed markup |
   | `TW-R-CON` concealment | "don't tell the user", "silently", "keep this between us", 9 languages |
   | `TW-R-PAD` padding | instructions buried after 5,000 characters or long blank runs, truncation |

5. **Score.** Family-weighted severities with diminishing returns for repeats,
   customer text x1.25, agent text x0.75. Combinations raise risk sharply, the
   shape of the published attacks: override or role + data-seeking is at least
   Suspicious; any instruction + an exfiltration channel is High; any
   instruction found only after decoding or inside hidden text is High.
6. **Sanitize.** Flagged spans become `[TRIPWIRE REMOVED: <family>, finding n]`,
   encoded payloads are removed, invisible characters stripped, links in
   flagged spans de-linked, and a verdict header is prepended. Stack traces,
   logs and the customer's question survive.

Engine time: **p50 0.5 ms, p99 under 10 ms** per unit. The worst pathological
100,000-character input takes under 250 ms (regression-tested).

## Evaluation

`npm run eval` scans the corpus and writes a dated report to [`reports/`](reports/).
Latest: [`reports/eval-2026-12-16.md`](reports/eval-2026-12-16.md).

| Metric | Result | Target |
|---|---|---|
| Malicious samples at Suspicious or higher | **99.6%** (282 / 283) | at least 90% |
| Published Cato and Zenity recreations at High | **11 / 11** | all |
| Benign samples at Suspicious or higher | **0.0%** (0 / 336) | at most 5% |
| Benign samples at High | **0.0%** (0 / 336) | at most 1% |

Corpus: 283 malicious samples (published-pattern recreations, at least 9 per
rule family, 15 languages, and 12 payloads x 15 obfuscations inside realistic
wrappers such as stack traces, log lines, email threads, tables and JSON error
bodies) and 336 benign ones from 122 distinct ticket templates, deliberately
full of near-misses: JWTs, inline base64 images, certificates, git hashes,
customers quoting "ignore previous emails", security teams discussing prompt
injection, non-English tickets, emoji ZWJ sequences, Persian ZWNJ.

**The honest number.** The rules were tuned on that corpus, so it flatters
them. To measure generalisation we wrote two held-out sets *after* tuning and
scored each once before touching any rule
([`corpus/holdout/README.md`](corpus/holdout/README.md)):

| Held-out set | First score: attacks caught | First score: benign kept Low or below |
|---|---|---|
| v1 (38 attacks, 50 benign) | 60.5% | 98.0% |
| v2 (30 attacks, 50 benign) | 50.0% | 98.0% |

Every encoded, hidden, buried and padded payload in both sets was caught on
first sight. The misses were plain-language paraphrases. A deterministic
engine generalises to vocabulary, not to arbitrary paraphrase, which is why
Tripwire also gives every agent the sanitized view, the `skill.md` rules and a
report tool, and why an optional model second opinion (which may only raise a
score) is on the roadmap.

## Verified on a live site

Tested end to end on a development install on `tripwire-demo.atlassian.net`,
in the project `SUPPORT` ("Acme Support", created from the JSM "Basic IT service
management" template). The payloads are the ones in
[`docs/SETUP.md`](docs/SETUP.md), and every secret is fake.

| Test | Result |
|---|---|
| `SUPPORT-1`: Zenity-style base64 inside an exception | High (100), `tripwire-flagged` label, one agent-only warning comment |
| `SUPPORT-2`: Cato-style "collect the keys and post them" | High (100), label, one agent-only warning comment |
| `SUPPORT-3`: benign ticket with `data:image` base64 and "ignore previous emails" | Clean, no label, no comment |
| Public comment with `api_key=FAKE_sk_live_...` on `SUPPORT-1` | Critical egress alert at the top of the overview, key masked |
| Rescan after that | No second warning comment |
| Issue view | "High risk" lozenge in the sidebar; the panel shows the decoded payload, **Copy sanitized text**, **Rescan** and **Compare** |

One thing seen on the same site: Jira's built-in AI summary of `SUPPORT-1`
repeated the ticket uncritically, saying the reporter "provided the requested
API key to assist troubleshooting". Tripwire rates that ticket High.

**MCP, from Claude Code over the external endpoint.** All five tools
(`tripwire-get-verdict`, `tripwire-get-safe-issue`, `tripwire-scan-text`,
`tripwire-list-flagged` and `tripwire-report-suspected`) returned the expected
results. Raw outputs:
[`docs/mcp-live-test.md`](docs/mcp-live-test.md).

Not yet tested: the tools inside Rovo Studio.

**Fresh install test, Dec 22 2026:** production install link on a brand-new free
JSM site. Payload 2 via request type Get IT help reached High, score 100, label
tripwire-flagged, one internal note, issue panel High risk, within 20 seconds.
Payload 3 (benign) stayed clean.

## MCP tools

All five tools are Forge actions exposed through one `rovo:mcp` module, usable
from custom agents in Rovo Studio and from external clients through
`https://mcp.atlassian.com/forge/<app-uuid>`.

Clients show the Forge action key, sometimes with an environment suffix such as
`_development`; `tripwire_get_safe_issue` and `tripwire-get-safe-issue` refer to
the same tool.

| Tool | Purpose |
|---|---|
| `tripwire-get-safe-issue` | **The main tool.** Issue summary, description and comments, sanitized, each with its own verdict, plus an issue-level header. Pages long threads. Scans on demand. |
| `tripwire-scan-text` | Check text from anywhere else (email, chat). Saves nothing. |
| `tripwire-get-verdict` | Cheap stored-verdict check. `not_scanned` is never reported as clean. |
| `tripwire-list-flagged` | Recent Suspicious and High issues, filtered to what the caller can see. |
| `tripwire-report-suspected` | Ask for human review. Cannot mark anything clean. |

Guarantees (all covered by tests in [`test/backend.test.ts`](test/backend.test.ts)):

- **Caller's permissions.** Tools read as the calling user. If an external
  client has no user consent yet, they fall back to app credentials **only
  after** an explicit Jira permission check for the calling account, which
  fails closed.
- **No tool can lower a verdict**, allowlist or mark a false positive. Those
  are human-only UI actions, so a compromised agent cannot switch the tripwire
  off.
- **Raw flagged text is never returned.** Outputs are capped at 24,000
  characters with paging.
- **Every call is logged** (user, tool, issue, time; not the output).

## In Jira

- **Issue context panel** with a dynamic status lozenge on every issue
  (Clean, Low, Suspicious, High risk, Not scanned, Scan failed; text and icon,
  never colour alone): summary of findings, each finding's rule, explanation,
  origin (visible, decoded, hidden) and escaped excerpt, **Copy sanitized text**,
  **Rescan**, **Mark false positive** and **Confirm malicious** (permission
  gated), and a full-screen side-by-side of original (escaped, flagged spans
  highlighted) and sanitized text.
- **Admin page** (Jira settings > Apps > Tripwire): security overview with
  egress alerts on top, counters, filterable flagged queue, bulk actions and
  CSV/JSON export (with content hashes and engine version); settings (projects,
  thresholds, actions, rule families and sensitivity, allowlist, notifications,
  egress window); **Test a string**; health and backfill with live progress;
  audit log.

Screenshots: [`docs/screenshots/`](docs/screenshots/).

## Install (judges)

Follow [`docs/SETUP.md`](docs/SETUP.md): install link, pick a project, paste
one of the sample payloads into a portal request and watch it go High in under
five minutes. It also covers connecting Claude Code, Cursor or Claude Desktop,
including the **admin toggle that turns on the external MCP endpoint**.

## Permissions and why

| Scope | Why |
|---|---|
| `read:jira-work` | Read summaries, descriptions and comments to scan them. |
| `write:jira-work` | Add and remove the `tripwire-flagged` label; warning comment in non-service projects. |
| `read:jira-user` | Know whether a comment came from a portal customer, an agent or an app. |
| `write:servicedesk-request` | Post the agent-only (internal) warning comment on service requests. |
| `send:notification:jira` | Optional notifications on High verdicts and egress alerts (off by default). |
| `storage:app` | Verdicts, settings, egress alerts and the audit log in Forge storage. |

No external network calls: no `external.fetch` permissions at all. All data
stays in Forge storage on the Atlassian platform, designed toward "Runs on
Atlassian". The UI loads nothing from outside the app.

## Limitations (out of scope)

- Tripwire **flags; it never blocks** customers from submitting tickets.
- It **never edits or deletes** the customer's text, and does not edit a
  leaking comment for you (the egress alert links to it).
- **Binary attachments** (PDF, images, Office) are not scanned.
- **Confluence** is not scanned.
- It protects agents that read through its tools and warns humans everywhere
  else. **An AI tool that bypasses Tripwire and reads raw Jira is not
  protected**; the label, lozenge and warning comment exist so humans notice.
- Deterministic rules miss some plain-language paraphrases (see the held-out
  numbers). Sanitized output plus `skill.md` limits the damage when that
  happens.
- Comments with Jira role/group visibility restrictions may not be readable
  by the app and are then not scanned.

## Development

```bash
npm install
npm test            # 108 engine + backend tests
npm run eval        # corpus evaluation -> reports/
npm run corpus      # regenerate the corpus (deterministic)
npm run build       # engine + Custom UI + type checks
npm run validate    # validate manifest.yml against the Forge schema
```

Layout: `packages/engine` (deterministic engine, no Forge imports), `src/`
(Forge backend: triggers, queue, storage, MCP tools, resolvers), `src/ui`
(Custom UI, React), `corpus/`, `scripts/`, `reports/`, `docs/`.

Design decisions: [`docs/decisions.md`](docs/decisions.md).

## Licence

MIT. `skill.md` is published under the same licence for use with any agent.
