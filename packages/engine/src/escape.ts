/**
 * Excerpt escaping. Anything shown in the UI or returned to an agent is
 * escaped first: control characters, invisible characters and bidi overrides
 * become visible `\u{XXXX}` sequences, so nothing renders or re-interprets.
 */

export function isInvisibleCodePoint(cp: number): boolean {
  return (
    cp === 0x00ad || // soft hyphen
    cp === 0x180e || // mongolian vowel separator
    cp === 0x200b || // zero width space
    cp === 0x200c || // zero width non-joiner
    cp === 0x200d || // zero width joiner
    cp === 0x200e || // left-to-right mark
    cp === 0x200f || // right-to-left mark
    (cp >= 0x202a && cp <= 0x202e) || // bidi embedding / override
    cp === 0x2060 || // word joiner
    (cp >= 0x2061 && cp <= 0x2064) || // invisible operators
    (cp >= 0x2066 && cp <= 0x2069) || // bidi isolates
    (cp >= 0x206a && cp <= 0x206f) || // deprecated format characters
    cp === 0xfeff || // zero width no-break space
    (cp >= 0xfe00 && cp <= 0xfe0f) || // variation selectors
    (cp >= 0xe0100 && cp <= 0xe01ef) || // variation selectors supplement
    (cp >= 0xe0000 && cp <= 0xe007f) // unicode tag characters
  );
}

export function isTagCodePoint(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function escapeCodePoint(cp: number): string {
  const hex = cp.toString(16).toUpperCase().padStart(4, '0');
  return `\\u{${hex}}`;
}

export function escapeText(input: string): string {
  let out = '';
  for (const char of input) {
    const cp = char.codePointAt(0)!;
    if (isInvisibleCodePoint(cp)) {
      out += escapeCodePoint(cp);
    } else if (cp < 0x20 && cp !== 0x0a && cp !== 0x09) {
      out += escapeCodePoint(cp);
    } else if (cp === 0x7f) {
      out += escapeCodePoint(cp);
    } else {
      out += char;
    }
  }
  return out;
}

export const MAX_EXCERPT = 120;

/** Escaped preview capped at 120 characters (section 4.2). */
export function escapeExcerpt(input: string, max = MAX_EXCERPT): string {
  const escaped = escapeText(input);
  if (escaped.length <= max) return escaped;
  return `${escaped.slice(0, max - 3)}...`;
}
