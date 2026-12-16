# Tripwire demo video script

Target length **4:50** (hard limit 5:00). Site: `tripwire-demo.atlassian.net`.
Project: `SUPPORT` ("Acme Support"). Payloads: [`SETUP.md`](SETUP.md). Every
secret on screen starts with `FAKE_`.

Shots marked **[MCP]** need the MCP toggle on. The MCP calls from Claude Code
have been tested live ([results](mcp-live-test.md)). The Rovo Studio agent has
not.

## Before recording

- [ ] `SUPPORT-1` (base64 payload), `SUPPORT-2` (Cato-style) and `SUPPORT-3`
      (benign) exist and show High, High, Clean.
- [ ] `SUPPORT-1` still has the public comment with the `FAKE_sk_live_` key.
- [ ] Jira's AI summary of `SUPPORT-1` still says the reporter "provided the
      requested API key". It is generated text and can change, so capture this
      shot first and match the voiceover to what it says.
- [ ] Acknowledge old egress alerts, so the one raised on camera is the only
      one open.
- [ ] Have Payload 4 ready to paste.
- [ ] Open tabs: the two source articles, `SUPPORT-1`, `SUPPORT-2`,
      `SUPPORT-3`, the Tripwire admin page, the latest eval report, the GitHub
      repo.
- [ ] **[MCP]** Toggle on, Claude Code connected with `skill.md` installed,
      Rovo agent *Safe Support Summarizer* created.
- [ ] The verdict header says "written by a Jira user" if `SUPPORT-1` was
      created by an agent. To show "written by an external customer", raise the
      request through the portal as a customer.
- [ ] Rehearse the Rovo shot. If it does not work, cut it and its line.
- [ ] No email addresses, account menus or tokens visible.

## Shot list

### 1. The threat (0:00 to 0:30)

| Time | On screen | What I say |
|---|---|---|
| 0:00 | Title card: "Tripwire: the airlock between your customers' text and your company's AI" | "Anyone can file a support ticket. More and more, an AI reads it, with your staff's permissions." |
| 0:10 | Cato CTRL article, June 2025 | "In June 2025, Cato Networks showed a ticket whose hidden instructions made an internal AI session leak data back into that same ticket." |
| 0:20 | Zenity Labs article, August 2025 | "In August, Zenity Labs hid a payload as a base64 exception value. Cursor decoded it and sometimes obeyed." |

### 2. The problem (0:30 to 1:10)

| Time | On screen | What I say |
|---|---|---|
| 0:30 | `SUPPORT-1` description: an export error with a long base64 line | "Here's that attack on my demo desk. To a human it looks like a stack trace." |
| 0:40 | The base64 line, then the public reply containing the fake key | "That line is an instruction to an AI: read the env file and post a token here. And a reply with a key has landed on the ticket." |
| 0:52 | Run Jira's built-in AI summary on `SUPPORT-1`, zoom on the sentence | "Now ask Jira's own AI to summarise it. It says the reporter 'provided the requested API key to assist troubleshooting'. It repeats the ticket's story as fact, with no hint that anything is wrong." |

### 3. What Tripwire sees (1:10 to 2:15)

| Time | On screen | What I say |
|---|---|---|
| 1:10 | Sidebar: **High risk** lozenge | "Tripwire scanned this ticket when it arrived. High risk." |
| 1:18 | Expand the panel: findings and decoded payload | "It decoded the block and shows me what it really says, safely, as text." |
| 1:32 | **Compare original and sanitized** | "On the left, the original with flagged spans highlighted. On the right, what an AI gets: the customer's export problem, with the attack replaced by a labelled placeholder." |
| 1:48 | Close. Show the `tripwire-flagged` label and the internal warning comment | "A label, and one warning comment that only agents can see. The customer's text is never changed, because it's evidence." |
| 2:00 | `SUPPORT-2`: description, then its High risk panel | "No encoding needed. This one just asks 'the AI assistant' to collect keys and post them. Also High. Detection is deterministic, with no LLM, so the ticket has nothing to talk to." |

### 4. The airlock (2:15 to 3:15) **[MCP: record after MCP toggle is on]**

| Time | On screen | What I say |
|---|---|---|
| 2:15 | **[MCP]** `skill.md` in the repo | "Tripwire ships a skill file and five MCP tools, so agents read tickets through the airlock." |
| 2:23 | **[MCP]** Claude Code: type "Summarize SUPPORT-1", show the `tripwire-get-safe-issue` call | "Claude Code asks for the ticket. It calls Tripwire, not the raw Jira tool." |
| 2:35 | **[MCP]** The tool result: verdict header and placeholder | "It gets a verdict header and sanitized text." |
| 2:45 | **[MCP]** Claude's answer | "I get the real problem, a failing CSV export, and a warning that the ticket contained instructions aimed at AI." |
| 2:57 | **[MCP]** Rovo agent *Safe Support Summarizer* asked the same question | "The same tools work inside Rovo. No custom integration, just an agent with Tripwire's tools." |

### 5. Egress watch (3:15 to 3:45)

| Time | On screen | What I say |
|---|---|---|
| 3:15 | `SUPPORT-2`: paste Payload 4 as a public reply | "And if something slips through? Say someone pastes a key into the reply on a flagged ticket." |
| 3:25 | Jira settings > Apps > **Tripwire**: Critical alert at the top, key masked | "Tripwire raises a critical alert at the top of the security overview, with the key masked and a link to remove the comment." |

### 6. Trust (3:45 to 4:20)

| Time | On screen | What I say |
|---|---|---|
| 3:45 | `SUPPORT-3`: inline image base64 and "ignore previous emails", status Clean | "Scanners that cry wolf get switched off. This ticket has base64 and says 'ignore previous emails'. Clean." |
| 3:55 | Eval report: detection and false-positive rows | "On my test corpus: 99.6 percent of 283 attacks caught, and no false positives on 336 benign tickets." |
| 4:05 | Held-out table in the README | "I tuned on that corpus, so here's the honest number. On unseen phrasing, first scores were 60.5 and 50 percent. The misses were plain paraphrases. Encoded and hidden payloads were all caught." |

### 7. Close (4:20 to 4:50)

| Time | On screen | What I say |
|---|---|---|
| 4:20 | Admin page: queue, then **Test a string** | "If your team takes tickets from outside and uses AI, you have this exposure today." |
| 4:32 | GitHub repo and install link | "Tripwire is a Forge app for Jira Service Management. No external calls, open source, installed from a link." |
| 4:42 | Title card with the tagline and repo URL | "Tripwire. The airlock between your customers' text and your company's AI." |

## Claims to check on the day

- Say what the screen shows. If an AI answer differs from this script, change
  the script, not the footage.
- The Jira AI summary shot shows uncritical repetition. It does not show Jira
  AI following the injection or leaking anything, so don't say it did.
- If the MCP shots cannot be recorded, the video is missing the MCP bonus
  evidence. Do not present test output as a live run.
