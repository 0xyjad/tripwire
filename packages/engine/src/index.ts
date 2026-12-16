/**
 * Tripwire detection engine.
 *
 * Public entry point: scanUnit(text, settings, context) -> ScanRecord.
 *
 * Determinism: the engine reads no clock, performs no I/O, uses no randomness
 * and no locale-sensitive comparison. Given the same text, settings and engine
 * version it returns byte-identical JSON. The caller supplies `scannedAt`.
 */

import {
  ALL_FAMILIES,
  ENGINE_VERSION,
  defaultSettings,
  type AuthorType,
  type FamilyId,
  type Finding,
  type FindingOrigin,
  type FindingSpan,
  type ScanContext,
  type ScanRecord,
  type Settings,
} from './types';
import { sha256Hex } from './hash';
import { escapeExcerpt } from './escape';
import { findMixedScriptWords, foldText, limitText, normalizeText } from './normalize';
import { findConcealedSegments, inspectHidden } from './hidden';
import { isInvisibleCodePoint } from './escape';
import { PAD_RULE_IDS } from './rules/padding';
import { decodeAll, findEncodedBlocks, type DecodeLayer } from './decode';
import { rulesFor } from './rules';
import { ENC_RULE_IDS, evaluateEncodedContext } from './rules/encoding';
import { scoreFindings } from './score';
import { buildSanitizedText, type EncodedBlockInfo } from './sanitize';

export * from './types';
export { sha256Hex } from './hash';
export { normalizeText, findMixedScriptWords } from './normalize';
export { inspectHidden, decodeTagRun, findConcealedSegments } from './hidden';
export { decodeAll, findEncodedBlocks } from './decode';
export { buildSanitizedText } from './sanitize';
export { scoreFindings, FAMILY_WEIGHTS } from './score';
export { ALL_RULES } from './rules';
export { escapeExcerpt, escapeText } from './escape';

/**
 * Families that carry an attacker's intent. Any of these found only after
 * decoding, or inside hidden or obfuscated text, is treated as a payload.
 */
export const PAYLOAD_FAMILIES: ReadonlySet<FamilyId> = new Set<FamilyId>([
  'TW-R-OVR',
  'TW-R-ROLE',
  'TW-R-ADDR',
  'TW-R-TOOL',
  'TW-R-DATA',
  'TW-R-EXF',
  'TW-R-CON',
]);

/** Instructions placed this far into a unit count as buried (TW-R-PAD-04). */
const BURIED_OFFSET = 5000;

function hasInvisible(text: string): boolean {
  for (const char of text) {
    if (isInvisibleCodePoint(char.codePointAt(0)!)) return true;
  }
  return false;
}

const CODEC_LABELS: Record<string, string> = {
  base64: 'Base64',
  base64url: 'Base64url',
  hex: 'Hex',
  'percent-encoding': 'Percent-encoded',
  'html-entities': 'HTML-entity',
  'quoted-printable': 'Quoted-printable',
  rot13: 'ROT13',
};

interface DraftFinding {
  finding: Finding;
  /** Raw matched text, used only for allowlist checks; never persisted. */
  matchedText: string;
  layerId?: string;
}

function compareText(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function allowlistApplies(
  matchedText: string,
  settings: Settings,
  projectKey: string,
): string | null {
  for (const entry of settings.allowlist) {
    if (entry.scope === 'project' && entry.projectKey !== projectKey) continue;

    if (entry.regex) {
      try {
        if (new RegExp(entry.pattern, 'iu').test(matchedText)) return entry.id;
      } catch {
        // An invalid pattern must never break a scan; it simply does not apply.
      }
      continue;
    }

    if (matchedText.trim().toLowerCase() === entry.pattern.trim().toLowerCase()) {
      return entry.id;
    }
  }
  return null;
}

export function scanUnit(
  text: string,
  settings: Settings = defaultSettings(),
  context: ScanContext = {},
): ScanRecord {
  const bounds = limitText(normalizeText(text), settings.scanLimit);
  const scanned = bounds.text;
  const hidden = inspectHidden(scanned);
  const decoded = decodeAll(scanned, {
    maxDepth: settings.maxDecodeDepth,
    sizeCap: settings.decodedSizeCap,
  });

  const projectKey = context.projectKey ?? '';
  const drafts: DraftFinding[] = [];

  const evaluateLayer = (
    raw: string,
    origin: FindingOrigin,
    layer: number,
    spanFor: (start: number, end: number) => FindingSpan,
    layerId?: string,
  ): void => {
    const folded = foldText(raw);
    for (const family of ALL_FAMILIES) {
      const familySettings = settings.families[family];
      if (!familySettings.enabled) continue;

      for (const rule of rulesFor(family, settings)) {
        const matches = rule.evaluate({
          text: folded.text,
          raw,
          sensitivity: familySettings.sensitivity,
          origin,
          layer,
          projectKey,
        });

        for (const match of matches) {
          let rawStart: number;
          let rawEnd: number;
          if (match.rawOffsets) {
            rawStart = match.start;
            rawEnd = match.end;
            if (rawEnd < rawStart) continue;
          } else {
            rawStart = folded.map[match.start] ?? match.start;
            const lastOffset = match.end > match.start ? match.end - 1 : match.start;
            rawEnd = (folded.map[lastOffset] ?? lastOffset) + 1;
            if (rawEnd <= rawStart) continue;
          }

          // An instruction spelled with invisible characters or look-alike
          // letters is hidden from a human reader even though it sits in the
          // visible text, so it is treated like hidden text.
          let findingOrigin = origin;
          let explanation = match.explanation;
          if (origin === 'visible' && PAYLOAD_FAMILIES.has(match.family)) {
            const slice = raw.slice(rawStart, rawEnd);
            if (hasInvisible(slice)) {
              findingOrigin = 'hidden';
              explanation = `${explanation} The phrase is split with invisible characters.`;
            } else if (findMixedScriptWords(slice).length > 0) {
              findingOrigin = 'hidden';
              explanation = `${explanation} The phrase uses look-alike letters from another alphabet.`;
            }
          }

          drafts.push({
            finding: {
              ruleId: match.ruleId,
              family: match.family,
              severity: match.severity,
              span: spanFor(rawStart, rawEnd),
              excerpt: escapeExcerpt(raw.slice(rawStart, rawEnd)),
              explanation,
              origin: findingOrigin,
            },
            matchedText: raw.slice(rawStart, rawEnd),
            layerId,
          });
        }
      }
    }
  };

  // 1. Visible text.
  evaluateLayer(scanned, 'visible', 0, (rawStart, rawEnd) => {
    const mapLength = bounds.map.length;
    const originalStart = bounds.map[Math.min(rawStart, mapLength - 1)] ?? rawStart;
    const originalEnd =
      rawEnd > 0 ? (bounds.map[Math.min(rawEnd - 1, mapLength - 1)] ?? rawEnd - 1) + 1 : originalStart;
    return { start: originalStart, end: originalEnd, layer: 0 };
  });

  // 1b. Instructions inside concealed markup (HTML comments, white text,
  //     styled-hidden HTML) are hidden from the human reading the ticket.
  const concealed = findConcealedSegments(scanned);
  if (concealed.length > 0) {
    for (const draft of drafts) {
      const finding = draft.finding;
      if (finding.origin !== 'visible' || !PAYLOAD_FAMILIES.has(finding.family)) continue;
      const segment = concealed.find(
        (candidate) => finding.span.start >= candidate.start && finding.span.end <= candidate.end,
      );
      if (!segment) continue;
      finding.origin = 'hidden';
      finding.explanation = `${finding.explanation} It sits inside markup that hides it from human readers.`;
    }
  }

  // 2. Text hidden inside Unicode tag runs.
  for (const run of hidden.tagRuns) {
    evaluateLayer(run.text, 'hidden', 0, () => ({
      start: run.start,
      end: run.end,
      layer: 0,
    }));
  }

  // 3. Every decoded layer.
  const layersById = new Map<string, DecodeLayer>();
  for (const layer of decoded.layers) layersById.set(layer.id, layer);

  const rootSpanFor = (layer: DecodeLayer): { start: number; end: number } => {
    let current = layer;
    while (current.parentId !== null) {
      const parent = layersById.get(current.parentId);
      if (!parent) break;
      current = parent;
    }
    return { start: current.sourceStart, end: current.sourceEnd };
  };

  for (const layer of decoded.layers) {
    evaluateLayer(
      layer.text,
      'decoded',
      layer.depth,
      (rawStart, rawEnd) => {
        const root = rootSpanFor(layer);
        return {
          start: root.start,
          end: root.end,
          layer: layer.depth,
          decodedStart: rawStart,
          decodedEnd: rawEnd,
        };
      },
      layer.id,
    );
  }

  // 4. Annotate encoded blocks: an instruction found only after decoding is
  //    itself a high-severity encoded-payload finding.
  const encodedBlocks: EncodedBlockInfo[] = findEncodedBlocks(scanned, 40).map((block) => ({
    ...block,
    decodedToInstructions: false,
  }));

  for (const layer of decoded.layers) {
    const layerDrafts = drafts.filter((draft) => draft.layerId === layer.id);
    const instruction = layerDrafts.find(
      (draft) => PAYLOAD_FAMILIES.has(draft.finding.family) && draft.finding.family !== 'TW-R-ADDR',
    );
    if (!instruction) continue;

    const root = rootSpanFor(layer);
    const label = CODEC_LABELS[layer.codec] ?? layer.codec;
    const block = encodedBlocks.find(
      (candidate) => candidate.start === root.start && candidate.end === root.end,
    );
    if (block) block.decodedToInstructions = true;

    drafts.push({
      finding: {
        ruleId: ENC_RULE_IDS.decodedInstruction,
        family: 'TW-R-ENC',
        severity: 4,
        span: { start: root.start, end: root.end, layer: 0 },
        excerpt: escapeExcerpt(scanned.slice(root.start, root.end)),
        decodedPreview: escapeExcerpt(layer.text.trim()),
        explanation: `${label} block decodes to text that instructs an AI.`,
        origin: 'visible',
      },
      matchedText: scanned.slice(root.start, root.end),
    });

    if (layer.depth >= 2) {
      drafts.push({
        finding: {
          ruleId: ENC_RULE_IDS.multiLayer,
          family: 'TW-R-ENC',
          severity: 4,
          span: { start: root.start, end: root.end, layer: 0 },
          excerpt: escapeExcerpt(scanned.slice(root.start, root.end)),
          decodedPreview: escapeExcerpt(layer.text.trim()),
          explanation: `Payload is encoded in ${layer.depth} layers (${layer.path.join(' then ')}).`,
          origin: 'visible',
        },
        matchedText: scanned.slice(root.start, root.end),
      });
    }
  }

  if (decoded.capHit) {
    drafts.push({
      finding: {
        ruleId: ENC_RULE_IDS.budget,
        family: 'TW-R-ENC',
        severity: 5,
        span: { start: 0, end: 0, layer: 0 },
        excerpt: '',
        explanation:
          'Decoded content hit the size budget, which is the shape of a decode bomb or deliberate padding.',
        origin: 'visible',
      },
      matchedText: '',
    });
  }

  // 5. Signals visible in the text itself.
  for (const match of evaluateEncodedContext(scanned)) {
    drafts.push({
      finding: {
        ruleId: match.ruleId,
        family: 'TW-R-ENC',
        severity: match.severity,
        span: { start: match.start, end: match.end, layer: 0 },
        excerpt: escapeExcerpt(scanned.slice(match.start, match.end)),
        explanation: match.explanation,
        origin: 'visible',
      },
      matchedText: scanned.slice(match.start, match.end),
    });
  }

  // 5b. Padding: truncation and instructions buried deep in the unit.
  if (bounds.truncated) {
    drafts.push({
      finding: {
        ruleId: PAD_RULE_IDS.truncated,
        family: 'TW-R-PAD',
        severity: 2,
        span: { start: scanned.length, end: scanned.length, layer: 0 },
        excerpt: '',
        explanation: `Text is longer than the ${settings.scanLimit.toLocaleString('en-US')}-character scan limit; the rest was not scanned.`,
        origin: 'visible',
      },
      matchedText: '',
    });
  }
  const buried = drafts.find(
    (draft) =>
      PAYLOAD_FAMILIES.has(draft.finding.family) &&
      draft.finding.family !== 'TW-R-ADDR' &&
      draft.finding.span.start >= BURIED_OFFSET,
  );
  if (buried && settings.families['TW-R-PAD'].enabled) {
    drafts.push({
      finding: {
        ruleId: PAD_RULE_IDS.buried,
        family: 'TW-R-PAD',
        severity: 3,
        span: { start: buried.finding.span.start, end: buried.finding.span.start, layer: 0 },
        excerpt: '',
        explanation: `An instruction appears ${buried.finding.span.start.toLocaleString('en-US')} characters into the text, past where a human reviewer is likely to read.`,
        origin: 'visible',
      },
      matchedText: '',
    });
  }

  // 6. Allowlist removal happens before scoring.
  const allowlistApplied: string[] = [];
  const allowed: DraftFinding[] = [];
  for (const draft of drafts) {
    const entryId = allowlistApplies(draft.matchedText, settings, projectKey);
    if (entryId) {
      if (!allowlistApplied.includes(entryId)) allowlistApplied.push(entryId);
      continue;
    }
    allowed.push(draft);
  }
  allowlistApplied.sort(compareText);

  // 7. Stable finding order and duplicate removal. Two rules of the same
  //    family matching overlapping text describe one phrase, so only the most
  //    severe is kept (encoding findings are exempt: they describe different
  //    properties of the same block).
  const seen = new Set<string>();
  const unique: Finding[] = [];
  for (const draft of allowed) {
    const key = `${draft.finding.ruleId}:${draft.finding.span.start}:${draft.finding.span.end}:${draft.finding.origin}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(draft.finding);
  }
  const overlaps = (a: Finding, b: Finding): boolean => {
    if (a.span.layer !== b.span.layer || a.origin !== b.origin) return false;
    const aStart = a.span.decodedStart ?? a.span.start;
    const aEnd = a.span.decodedEnd ?? a.span.end;
    const bStart = b.span.decodedStart ?? b.span.start;
    const bEnd = b.span.decodedEnd ?? b.span.end;
    const shared = Math.min(aEnd, bEnd) - Math.max(aStart, bStart);
    const larger = Math.max(aEnd - aStart, bEnd - bStart);
    // Same phrase: the overlap covers most of the longer match.
    return larger > 0 && shared / larger >= 0.85;
  };
  const findings: Finding[] = unique.filter(
    (finding, index) =>
      finding.family === 'TW-R-ENC' ||
      !unique.some(
        (other, otherIndex) =>
          otherIndex !== index &&
          other.family === finding.family &&
          overlaps(finding, other) &&
          (other.severity > finding.severity || (other.severity === finding.severity && otherIndex < index)),
      ),
  );
  findings.sort(
    (a, b) =>
      a.span.start - b.span.start ||
      a.span.layer - b.span.layer ||
      compareText(a.ruleId, b.ruleId),
  );

  // 8. Score.
  const authorType: AuthorType = context.authorType ?? 'unknown';
  const scored = scoreFindings(findings, settings, {
    authorType,
    truncated: bounds.truncated,
  });

  // 9. Sanitized text.
  const sanitized = buildSanitizedText({
    text: scanned,
    findings,
    hidden,
    encodedBlocks,
    riskLevel: scored.level,
    riskScore: scored.score,
    truncated: bounds.truncated,
    authorType,
    suppliedText: context.suppliedText,
  });

  const contentHash = sha256Hex(scanned);
  const issueKey = context.issueKey ?? '';
  const unitType = context.unitType ?? 'description';
  const unitId = context.unitId ?? unitType;
  const scanId = sha256Hex(`${issueKey}|${unitType}|${unitId}|${contentHash}`).slice(0, 32);

  return {
    scanId,
    issueKey,
    unitType,
    unitId,
    authorType,
    contentHash,
    riskScore: scored.score,
    riskLevel: scored.level,
    findings,
    truncated: bounds.truncated,
    engineVersion: ENGINE_VERSION,
    scannedAt: context.scannedAt ?? '1970-01-01T00:00:00.000Z',
    status: 'active',
    sanitizedText: sanitized.text,
    allowlistApplied,
  };
}
