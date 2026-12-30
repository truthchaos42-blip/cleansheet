/**
 * CleanSheet v1.0 — RFC-4180 CSV/TSV Parser, Encoding Detector & Formula Neutralizer
 * Handles UTF-16 LE/BE & UTF-8 BOM, explicit CP1252 fallback, sep= directive,
 * fullwidth/control/leading-CR formula bypasses, and strict accounting safe-list.
 */

export const MAX_CELL_BYTES = 1024 * 1024; // 1 MB per cell

const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
const UTF8_ENC = new TextEncoder();

// CP1252 mapping for 0x80..0x9F (avoids silent U+FFFD replacement on Windows CSV exports)
const CP1252_HIGH = [
  0x20ac, 0x0081, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021,
  0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008d, 0x017d, 0x008f,
  0x0090, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014,
  0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x009d, 0x017e, 0x0178,
];

function decodeCp1252(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    if (b >= 0x80 && b <= 0x9f) {
      out += String.fromCharCode(CP1252_HIGH[b - 0x80]);
    } else {
      out += String.fromCharCode(b);
    }
  }
  return out;
}

export function decodeCsvBytes(input) {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    const dec = new TextDecoder('utf-16le');
    return { text: dec.decode(bytes.subarray(2)), encoding: 'utf-16le' };
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    const dec = new TextDecoder('utf-16be');
    return { text: dec.decode(bytes.subarray(2)), encoding: 'utf-16be' };
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    try {
      return { text: UTF8_FATAL.decode(bytes.subarray(3)), encoding: 'utf-8-bom' };
    } catch {
      return { text: decodeCp1252(bytes.subarray(3)), encoding: 'cp1252' };
    }
  }
  try {
    return { text: UTF8_FATAL.decode(bytes), encoding: 'utf-8' };
  } catch {
    return { text: decodeCp1252(bytes), encoding: 'cp1252' };
  }
}

function parseRecords(text, delimiter, maxRecords = Infinity) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  let i = 0;
  const len = text.length;

  while (i < len) {
    const ch = text[i];

    if (inQuotes) {
      if (ch === '"') {
        if (i + 1 < len && text[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          inQuotes = false;
          i += 1;
        }
      } else {
        field += ch;
        i += 1;
      }
      if (field.length > MAX_CELL_BYTES) {
        throw new Error('ERR_CSV_CELL_TOO_LARGE: cell exceeds 1 MB limit');
      }
      continue;
    }

    if (ch === '"' && field.length === 0) {
      inQuotes = true;
      i += 1;
      continue;
    }

    if (ch === delimiter) {
      row.push(field);
      field = '';
      i += 1;
      continue;
    }

    if (ch === '\r' || ch === '\n') {
      row.push(field);
      field = '';
      rows.push(row);
      row = [];
      if (ch === '\r' && i + 1 < len && text[i + 1] === '\n') {
        i += 2;
      } else {
        i += 1;
      }
      if (rows.length >= maxRecords) {
        return rows;
      }
      continue;
    }

    field += ch;
    if (field.length > MAX_CELL_BYTES) {
      throw new Error('ERR_CSV_CELL_TOO_LARGE: cell exceeds 1 MB limit');
    }
    i += 1;
  }

  if (inQuotes) {
    throw new Error('ERR_CSV_UNCLOSED_QUOTE: unclosed quoted field at EOF');
  }

  // Push final row if non-empty or trailing comma/delimiter was present
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function detectDelimiter(text) {
  const candidates = [',', '\t', ';'];
  let bestDelim = ',';
  let bestScore = -1;

  for (const delim of candidates) {
    let sample;
    try {
      sample = parseRecords(text, delim, 20);
    } catch {
      continue;
    }
    if (sample.length === 0) continue;
    const widths = sample.map((r) => r.length);
    const avg = widths.reduce((a, b) => a + b, 0) / widths.length;
    if (avg <= 1) continue;
    const variance = widths.reduce((a, b) => a + (b - avg) ** 2, 0) / widths.length;
    const score = avg * 10 - variance * 4;
    if (score > bestScore) {
      bestScore = score;
      bestDelim = delim;
    }
  }
  return bestDelim;
}

export function parseCsvBytes(input, opts = {}) {
  const { text: decoded, encoding } = decodeCsvBytes(input);
  let text = decoded.replace(/^\uFEFF/, '');
  let hadSepDirective = false;
  let delimiter = opts.delimiter || null;

  // Detect Excel sep=<delim> line 1 directive
  const sepMatch = /^sep=([,\t;|])(?:\r\n|\r|\n)/i.exec(text);
  if (sepMatch) {
    hadSepDirective = true;
    delimiter = delimiter || sepMatch[1];
    text = text.slice(sepMatch[0].length);
  }

  if (!delimiter) {
    delimiter = detectDelimiter(text);
  }

  const rows = parseRecords(text, delimiter);
  return { rows, delimiter, encoding, hadSepDirective };
}

// Strict whole-cell anchored accounting safe-list (NO /m flag!)
const ACCOUNTING_NUM_RE = /^[+-](?:[$€£¥₹]\s*)?(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?%?$/;
const ACCOUNTING_SCI_RE = /^[+-]\d+(?:\.\d+)?[eE][+-]?\d+$/;
const LEADING_RAW_CTRL_RE = /^[\t\r\n]/;
const LEADING_STRIP_RE = /^[\s\x00-\x1F\uFEFF\u200B-\u200D\u2060\u202A-\u202E]+/;
const FORMULA_TRIGGER_RE = /^[=+\-@\uFF1D\uFF0B\uFF0D\uFF20\u2212]/;
const DDE_EXFIL_RE = /(?:\b(?:HYPERLINK|CMD|WEBSERVICE|IMPORTXML|IMPORTDATA|IMPORTHTML|IMPORTRANGE|CALL|REGISTER\.ID|MSEXCEL)\b|\|['"]?\s*\/[Cc])/i;

export function analyzeFormulaCell(raw) {
  if (typeof raw !== 'string' || raw.length === 0) {
    return { isFormula: false, isDde: false, normalized: String(raw ?? '') };
  }

  // Normalize bare internal \r (not followed by \n) to \n so row-splitting cannot forge a new "=" row
  const normalized = raw.replace(/\r(?!\n)/g, '\n');
  const hasRawLeadingCtrl = LEADING_RAW_CTRL_RE.test(normalized);
  const stripped = normalized.replace(LEADING_STRIP_RE, '');

  const triggers = hasRawLeadingCtrl || FORMULA_TRIGGER_RE.test(stripped);
  if (!triggers) {
    return { isFormula: false, isDde: false, normalized };
  }

  // Exempt pure numeric/currency accounting literals ONLY when no raw leading \t/\r/\n
  if (!hasRawLeadingCtrl && (ACCOUNTING_NUM_RE.test(stripped) || ACCOUNTING_SCI_RE.test(stripped))) {
    return { isFormula: false, isDde: false, normalized };
  }

  const isDde = DDE_EXFIL_RE.test(stripped);
  return { isFormula: true, isDde, normalized, stripped };
}

export function neutralizeCell(raw, action = 'neutralize') {
  const analysis = analyzeFormulaCell(raw);
  if (!analysis.isFormula) {
    return analysis.normalized;
  }
  if (action === 'keep') {
    return analysis.normalized;
  }
  if (action === 'strip_prefix') {
    // Remove leading triggers & control chars, then prefix ' to guarantee Excel safety
    const body = analysis.normalized
      .replace(LEADING_STRIP_RE, '')
      .replace(/^[=+\-@\uFF1D\uFF0B\uFF0D\uFF20\u2212]+/, '');
    return `'${body}`;
  }
  return `'${analysis.normalized}`;
}

function escapeCsvField(value, delimiter) {
  const s = String(value ?? '');
  if (
    s.includes(delimiter) ||
    s.includes('"') ||
    s.includes('\n') ||
    s.includes('\r')
  ) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function serializeCsvBytes(rows, delimiter = ',', { includeBom = true } = {}) {
  const lines = rows.map((row) =>
    row.map((cell) => escapeCsvField(cell, delimiter)).join(delimiter)
  );
  const body = lines.join('\r\n') + (lines.length > 0 ? '\r\n' : '');
  const bodyBytes = UTF8_ENC.encode(body);
  if (!includeBom) return bodyBytes;
  const out = new Uint8Array(3 + bodyBytes.byteLength);
  out[0] = 0xef;
  out[1] = 0xbb;
  out[2] = 0xbf;
  out.set(bodyBytes, 3);
  return out;
}
