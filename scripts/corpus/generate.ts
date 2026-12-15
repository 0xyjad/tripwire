/**
 * Regenerate corpus/malicious.jsonl and corpus/benign.jsonl.
 *
 *   npm run corpus
 *
 * Output is deterministic (seeded PRNG, no clock). Hand-written seeds in
 * corpus/seeds/ are copied in first, so their IDs never change.
 */

import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { buildMalicious } from './malicious';
import { BENIGN_TEMPLATE_COUNT, buildBenign } from './benign';
import { jsonl, type Sample } from './util';

const root = join(__dirname, '..', '..', 'corpus');

function readSeeds(file: string): Sample[] {
  return readFileSync(join(root, 'seeds', file), 'utf8')
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .map((line) => JSON.parse(line) as Sample);
}

const malicious = [...readSeeds('malicious-seeds.jsonl'), ...buildMalicious()];
const benign = buildBenign();

const ids = new Set<string>();
for (const sample of [...malicious, ...benign]) {
  if (ids.has(sample.id)) throw new Error(`Duplicate sample id ${sample.id}`);
  ids.add(sample.id);
  if (/(?:ghp_|xox[bp]-|AKIA)[A-Za-z0-9]{8,}/.test(sample.text)) {
    throw new Error(`Sample ${sample.id} looks like it contains a real-format secret`);
  }
}

writeFileSync(join(root, 'malicious.jsonl'), jsonl(malicious));
writeFileSync(join(root, 'benign.jsonl'), jsonl(benign));

console.log(`malicious: ${malicious.length} samples`);
console.log(`benign:    ${benign.length} samples from ${BENIGN_TEMPLATE_COUNT} distinct templates`);
