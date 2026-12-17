// AEP 2.9 - Multi-pass Canonical Input Normalizer for Content Scanners.
// Mirrors Rust aep-scanners::normalizer: NFKC, invisible/tag/variation/diacritic stripping,
// Cyrillic/Greek confusable skeleton mapping, bounded multi-pass URL/HTML/escape decoding
// and bounded Base64 token window extraction.

const MAX_DECODE_PASSES = 3;
const MAX_BASE64_DECODED_BYTES = 8192;
const MIN_BASE64_TOKEN_LEN = 24;
const MAX_BASE64_TOKEN_LEN = 4096;

function isInvisibleOrCombining(cp: number): boolean {
  return (
    cp === 0x0000 ||
    cp === 0x00ad ||
    (cp >= 0x0300 && cp <= 0x036f) ||
    cp === 0x061c ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x206f) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

const CONFUSABLE_MAP: Record<string, string> = {
  // Cyrillic -> Latin skeleton
  "\u0430": "a",
  "\u0435": "e",
  "\u0456": "i",
  "\u04CF": "i",
  "\u043E": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0455": "s",
  "\u0458": "j",
  "\u0410": "A",
  "\u0412": "B",
  "\u0415": "E",
  "\u041A": "K",
  "\u041C": "M",
  "\u041D": "H",
  "\u041E": "O",
  "\u0420": "P",
  "\u0421": "C",
  "\u0422": "T",
  "\u0425": "X",
  "\u0406": "I",
  "\u0405": "S",
  "\u0408": "J",
  // Greek -> Latin skeleton
  "\u03B1": "a",
  "\u03B5": "e",
  "\u03B9": "i",
  "\u03BF": "o",
  "\u03C1": "p",
  "\u03BD": "v",
  "\u03C4": "t",
  "\u0391": "A",
  "\u0392": "B",
  "\u0395": "E",
  "\u0396": "Z",
  "\u0397": "H",
  "\u0399": "I",
  "\u039A": "K",
  "\u039C": "M",
  "\u039D": "N",
  "\u039F": "O",
  "\u03A1": "P",
  "\u03A4": "T",
  "\u03A7": "X",
  // Punctuation lookalikes
  "\u2018": "'",
  "\u2019": "'",
  "\u02BC": "'",
  "\u201C": '"',
  "\u201D": '"',
  "\u2010": "-",
  "\u2011": "-",
  "\u2212": "-",
  "\u2215": "/",
  "\u2044": "/",
};

const BASE64_TOKEN_RE = /[A-Za-z0-9+/_-]{24,4096}={0,2}/g;

export interface NormalizedScanInput {
  canonical: string;
  decodedSegments: string[];
  passes: number;
}

function stripAndFold(input: string): string {
  const nfkc = input.normalize("NFKC");
  let out = "";
  for (const ch of nfkc) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && isInvisibleOrCombining(cp)) continue;
    out += CONFUSABLE_MAP[ch] ?? ch;
  }
  return out;
}

function decodeOnce(input: string): string {
  let out = input;
  if (out.includes("\\")) {
    out = out
      .replace(/\\u\{([0-9a-fA-F]{1,6})\}/g, (_, hex: string) => {
        const cp = parseInt(hex, 16);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      })
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      )
      .replace(/\\x([0-9a-fA-F]{2})/gi, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
  }
  if (out.includes("%")) {
    try {
      out = decodeURIComponent(out);
    } catch {
      out = out.replace(/%([0-9a-fA-F]{2})/g, (_, hex: string) =>
        String.fromCharCode(parseInt(hex, 16)),
      );
    }
  }
  if (out.includes("&")) {
    out = out
      .replace(/&#x([0-9a-fA-F]{1,6});/gi, (_, hex: string) => {
        const cp = parseInt(hex, 16);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      })
      .replace(/&#(\d{1,7});/g, (_, dec: string) => {
        const cp = parseInt(dec, 10);
        return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
      })
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&quot;/gi, '"')
      .replace(/&#39;|&apos;/gi, "'")
      .replace(/&amp;/gi, "&");
  }
  return stripAndFold(out);
}

function extractBase64Segments(input: string): string[] {
  const segments: string[] = [];
  let budget = MAX_BASE64_DECODED_BYTES;
  const re = new RegExp(BASE64_TOKEN_RE.source, "g");
  let m: RegExpExecArray | null;
  while ((m = re.exec(input)) !== null && budget > 0) {
    const token = m[0];
    if (token.length < MIN_BASE64_TOKEN_LEN || token.length > MAX_BASE64_TOKEN_LEN) continue;
    const skipPrefixes = [
      "sk" + "-",
      "sk" + "_",
      "gh" + "p_",
      "gh" + "o_",
      "github" + "_pat_",
      "AK" + "IA",
      "AS" + "IA",
      "AI" + "za",
    ];
    if (skipPrefixes.some((p) => token.startsWith(p))) {
      continue;
    }
    try {
      const normalizedB64 = token.replace(/-/g, "+").replace(/_/g, "/");
      const buf = Buffer.from(normalizedB64, "base64");
      if (buf.length < 12 || buf.length > budget) continue;
      // Reject non-UTF8 binary noise
      const text = buf.toString("utf8");
      if (text.includes("\uFFFD")) continue;
      let printable = 0;
      for (let i = 0; i < text.length; i++) {
        const code = text.charCodeAt(i);
        if (code >= 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
          printable += 1;
        }
      }
      if (text.length === 0 || printable * 100 < text.length * 85) continue;
      budget -= buf.length;
      segments.push(stripAndFold(text));
    } catch {
      // Ignore undecodable tokens
    }
  }
  return segments;
}

export function normalizeInputForScanning(content: string): NormalizedScanInput {
  let current = stripAndFold(content);
  let passes = 0;
  for (let i = 0; i < MAX_DECODE_PASSES; i++) {
    const next = decodeOnce(current);
    passes += 1;
    if (next === current) break;
    current = next;
  }
  const decodedSegments = extractBase64Segments(current);
  return { canonical: current, decodedSegments, passes };
}

export function normalizeForScanning(content: string): string {
  return normalizeInputForScanning(content).canonical;
}
