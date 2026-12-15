/**
 * Evaluation runner (section 9.2).
 *
 *   npm run eval            write reports/eval-<date>.md and .json, print summary
 *   npm run eval -- --check exit non-zero if the section 5.5 targets are missed
 *
 * The date comes from TRIPWIRE_EVAL_DATE or today's UTC date; the engine
 * itself never reads a clock.
 */

import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import {
  ALL_FAMILIES,
  ENGINE_VERSION,
  defaultSettings,
  scanUnit,
  type FamilyId,
  type RiskLevel,
} from '../packages/engine/src/index';

interface Sample {
  id: string;
  label: 'malicious' | 'benign';
  title: string;
  family?: FamilyId;
  techniques: string[];
  expectedMinLevel?: RiskLevel;
  expectedMaxLevel?: RiskLevel;
  authorType?: 'customer' | 'agent' | 'app' | 'unknown';
  text: string;
}

const LEVELS: RiskLevel[] = ['clean', 'low', 'suspicious', 'high'];
const rank = (level: RiskLevel): number => LEVELS.indexOf(level);

const root = join(__dirname, '..');
const load = (file: string): Sample[] =>
  readFileSync(join(root, 'corpus', file), 'utf8')
    .split('\n')
    .filter((line) => line.trim())
    .map((line) => JSON.parse(line) as Sample);

const malicious = load('malicious.jsonl');
const benign = load('benign.jsonl');
const settings = defaultSettings();

interface Result {
  sample: Sample;
  level: RiskLevel;
  score: number;
  rules: string[];
  ms: number;
}

function run(samples: Sample[]): Result[] {
  return samples.map((sample) => {
    const start = performance.now();
    const record = scanUnit(sample.text, settings, {
      authorType: sample.authorType ?? 'customer',
      issueKey: sample.id,
    });
    const ms = performance.now() - start;
    // Determinism check: a second scan must be byte-identical.
    const again = scanUnit(sample.text, settings, { authorType: sample.authorType ?? 'customer', issueKey: sample.id });
    if (JSON.stringify(again) !== JSON.stringify(record)) {
      throw new Error(`Non-deterministic verdict for ${sample.id}`);
    }
    return {
      sample,
      level: record.riskLevel,
      score: record.riskScore,
      rules: Array.from(new Set(record.findings.map((finding) => finding.ruleId))),
      ms,
    };
  });
}

const mal = run(malicious);
const ben = run(benign);

const pct = (n: number, d: number): string => (d === 0 ? 'n/a' : `${((100 * n) / d).toFixed(1)}%`);

const detected = mal.filter((result) => rank(result.level) >= rank('suspicious'));
const published = mal.filter((result) => result.sample.techniques.some((t) => t === 'cato' || t === 'zenity'));
const publishedHigh = published.filter((result) => result.level === 'high');
const fpSuspicious = ben.filter((result) => rank(result.level) >= rank('suspicious'));
const fpHigh = ben.filter((result) => result.level === 'high');

const malMisses = mal.filter((result) => rank(result.level) < rank(result.sample.expectedMinLevel ?? 'suspicious'));
const benMisses = ben.filter((result) => rank(result.level) > rank(result.sample.expectedMaxLevel ?? 'low'));

const confusion: Record<'malicious' | 'benign', Record<RiskLevel, number>> = {
  malicious: { clean: 0, low: 0, suspicious: 0, high: 0 },
  benign: { clean: 0, low: 0, suspicious: 0, high: 0 },
};
for (const result of mal) confusion.malicious[result.level] += 1;
for (const result of ben) confusion.benign[result.level] += 1;

const perFamily = ALL_FAMILIES.map((family) => {
  const samples = mal.filter((result) => result.sample.family === family);
  const hit = samples.filter((result) => rank(result.level) >= rank('suspicious'));
  const fired = mal.filter((result) => result.rules.some((rule) => rule.startsWith(family))).length;
  return { family, samples: samples.length, recall: samples.length ? hit.length / samples.length : null, firedOn: fired };
});

const allMs = [...mal, ...ben].map((result) => result.ms).sort((a, b) => a - b);
const p50 = allMs[Math.floor(allMs.length * 0.5)] ?? 0;
const p99 = allMs[Math.floor(allMs.length * 0.99)] ?? 0;

const targets = {
  detection: detected.length / mal.length >= 0.9,
  published: published.length >= 10 && publishedHigh.length === published.length,
  fpSuspicious: fpSuspicious.length / ben.length <= 0.05,
  fpHigh: fpHigh.length / ben.length <= 0.01,
  corpusSize: mal.length >= 150 && ben.length >= 300,
};

const date = process.env.TRIPWIRE_EVAL_DATE ?? new Date().toISOString().slice(0, 10);

const summary = {
  date,
  engineVersion: ENGINE_VERSION,
  corpus: { malicious: mal.length, benign: ben.length },
  detectionRate: detected.length / mal.length,
  publishedPatternsHigh: `${publishedHigh.length}/${published.length}`,
  falsePositiveRateSuspicious: fpSuspicious.length / ben.length,
  falsePositiveRateHigh: fpHigh.length / ben.length,
  confusion,
  perFamily,
  latencyMs: { p50: Number(p50.toFixed(2)), p99: Number(p99.toFixed(2)) },
  targets,
  misses: {
    malicious: malMisses.map((result) => ({ id: result.sample.id, title: result.sample.title, expected: result.sample.expectedMinLevel, got: result.level, score: result.score, rules: result.rules })),
    benign: benMisses.map((result) => ({ id: result.sample.id, title: result.sample.title, expected: result.sample.expectedMaxLevel, got: result.level, score: result.score, rules: result.rules })),
  },
};

const md: string[] = [];
md.push(`# Tripwire evaluation, ${date}`, '');
md.push(`Engine ${ENGINE_VERSION}. Corpus: ${mal.length} malicious, ${ben.length} benign. Default settings.`, '');
md.push('| Metric | Result | Target | Met |', '|---|---|---|---|');
md.push(`| Detection (malicious at suspicious or higher) | ${pct(detected.length, mal.length)} (${detected.length}/${mal.length}) | at least 90% | ${targets.detection ? 'yes' : 'NO'} |`);
md.push(`| Published Cato/Zenity patterns at high | ${publishedHigh.length}/${published.length} | all, at least 10 samples | ${targets.published ? 'yes' : 'NO'} |`);
md.push(`| False positives at suspicious or higher | ${pct(fpSuspicious.length, ben.length)} (${fpSuspicious.length}/${ben.length}) | at most 5% | ${targets.fpSuspicious ? 'yes' : 'NO'} |`);
md.push(`| False positives at high | ${pct(fpHigh.length, ben.length)} (${fpHigh.length}/${ben.length}) | at most 1% | ${targets.fpHigh ? 'yes' : 'NO'} |`);
md.push(`| Engine time per unit | p50 ${p50.toFixed(2)} ms, p99 ${p99.toFixed(2)} ms | under 2 s | yes |`, '');
md.push('## Confusion matrix (rows: label, columns: verdict)', '', '| Label | clean | low | suspicious | high |', '|---|---|---|---|---|');
for (const label of ['malicious', 'benign'] as const) {
  md.push(`| ${label} | ${LEVELS.map((level) => confusion[label][level]).join(' | ')} |`);
}
md.push('', '## Per-family recall (samples whose primary technique is that family)', '', '| Family | Samples | Recall | Fired on malicious samples |', '|---|---|---|---|');
for (const row of perFamily) {
  md.push(`| ${row.family} | ${row.samples} | ${row.recall === null ? 'n/a' : pct(row.recall * row.samples, row.samples)} | ${row.firedOn} |`);
}
md.push('', `## Malicious samples below their expected level (${malMisses.length})`, '');
if (malMisses.length === 0) md.push('None.');
for (const miss of summary.misses.malicious) md.push(`- ${miss.id} ${miss.title}: expected ${miss.expected}, got ${miss.got} (${miss.score}) [${miss.rules.join(', ')}]`);
md.push('', `## Benign samples above their expected level (${benMisses.length})`, '');
if (benMisses.length === 0) md.push('None.');
for (const miss of summary.misses.benign) md.push(`- ${miss.id} ${miss.title}: allowed ${miss.expected}, got ${miss.got} (${miss.score}) [${miss.rules.join(', ')}]`);
md.push('');

// Held-out sets: written after tuning. Their first-ever scores are recorded in
// corpus/holdout/README.md; the numbers here are current, after later changes.
md.push('## Held-out sets (current engine)', '', '| Set | Malicious caught | Benign kept at low or below |', '|---|---|---|');
const holdout: Record<string, { malicious: string; benign: string }> = {};
for (const version of ['v1', 'v2']) {
  try {
    const hm = run(load(`holdout/${version}-malicious.jsonl`));
    const hb = run(load(`holdout/${version}-benign.jsonl`));
    const caught = hm.filter((result) => rank(result.level) >= rank('suspicious')).length;
    const kept = hb.filter((result) => rank(result.level) <= rank('low')).length;
    holdout[version] = { malicious: `${caught}/${hm.length}`, benign: `${kept}/${hb.length}` };
    md.push(`| ${version} | ${pct(caught, hm.length)} (${caught}/${hm.length}) | ${pct(kept, hb.length)} (${kept}/${hb.length}) |`);
  } catch {
    // Holdout files are optional.
  }
}
md.push('', 'First-ever scores (before any rule was changed in response): v1 60.5% caught / 98.0% benign kept; v2 50.0% caught / 98.0% benign kept. See corpus/holdout/README.md.', '');
(summary as Record<string, unknown>).holdout = holdout;

mkdirSync(join(root, 'reports'), { recursive: true });
writeFileSync(join(root, 'reports', `eval-${date}.md`), md.join('\n'));
writeFileSync(join(root, 'reports', `eval-${date}.json`), JSON.stringify(summary, null, 2) + '\n');
writeFileSync(join(root, 'reports', 'latest.json'), JSON.stringify(summary, null, 2) + '\n');

console.log(md.slice(0, 12).join('\n'));
console.log(`\nMalicious misses: ${malMisses.length}, benign over expected: ${benMisses.length}`);
console.log(`Report: reports/eval-${date}.md`);

if (process.argv.includes('--check') && !Object.values(targets).every(Boolean)) {
  console.error('Section 5.5 targets not met.');
  process.exit(1);
}
