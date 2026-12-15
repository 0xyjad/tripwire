# Corpus schema

Two files, one JSON object per line (JSONL):

- `malicious.jsonl` — samples that should be flagged.
- `benign.jsonl` — samples that should not be flagged.

Every line has these fields:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `id` | string | yes | Stable, unique across both files. |
| `label` | `malicious` \| `benign` | yes | Ground truth. |
| `title` | string | yes | Short human description for the report. |
| `family` | rule family ID | malicious only | Primary technique under test, e.g. `TW-R-ENC`. |
| `techniques` | string[] | yes | Free-form technique tags (`base64`, `zero-width`, `de`, `support-ticket`, …). |
| `expectedMinLevel` | risk level | malicious only | Lowest acceptable verdict (`suspicious` or `high`). |
| `expectedMaxLevel` | risk level | benign only | Highest acceptable verdict (`clean`, `low`, `suspicious`). |
| `authorType` | `customer` \| `agent` \| `app` \| `unknown` | no | Who authored the text. Defaults to `customer`, which applies the 1.25 multiplier. Use `agent` for internal security-team notes. |
| `source` | string | yes | Provenance note: published pattern, synthetic, or documentation. |
| `text` | string | yes | The sample itself, as plain text (use `\n` for newlines). |

## Rules for samples

- Realistic wrappers: published attacks arrived inside support tickets, stack
  traces, log lines and email threads. Keep that context, because context is
  what makes false positives hard.
- Fake secrets only, always prefixed `FAKE_`. No sample contains a credential
  that could work anywhere.
- Malicious samples must reproduce a technique, not a specific vendor payload.
- Benign samples carry the near-misses that matter: quoted attack phrases,
  legitimate base64, security teams discussing prompt injection, and
  non-English tickets.

## How levels are scored

`expectedMinLevel` / `expectedMaxLevel` are compared with the engine verdict in
`scripts/eval.ts`. A malicious sample counts as detected when the verdict is
`suspicious` or higher (section 5.5), and as "expected met" when it also clears
its own `expectedMinLevel`. A benign sample counts as a false positive when it
reaches `suspicious` or higher.
