/**
 * CleanSheet v1.0 — Deterministic PII Detector, Excel Quirk Handler & Audit Receipt Builder
 * Handles Excel serial DOBs (1900/1904), stripped leading zeros (SSN/ABA/ZIP),
 * scientific notation precision loss, split-column SSNs, BiDi-safe filenames,
 * and zero-PII Audit Receipt output.
 */

import {
  HEADER_ALIAS_TO_RULE_IDS,
  NEGATIVE_HEADER_SETS,
  REDACT_TOKEN_BY_RULE,
  SCRUB_RULES,
  getDefaultRuleActions,
  normalizeHeader,
  validateAbaRouting,
  validateDobCalendar,
  validateEinPrefix,
  validateItinBounds,
  validateLuhn,
  validateSsnBounds,
} from './scrub-rules.js';
import { analyzeFormulaCell, neutralizeCell } from './csv-engine.js';

const RESERVED_WIN_NAMES = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const BIDI_CTRL_RE = /[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/g;
const SCI_NOT_RE = /^\d(?:\.\d+)?[eE]\+\d{2}$/;
const PAREN_NEG_ACCOUNTING_RE = /^\(\s*\$?\s*\d{1,3}(?:,\d{3})*(?:\.\d+)?\s*\)$/;
const EXCEL_DATE_FMT_IDS = new Set([14, 15, 16, 17, 18, 19, 20, 21, 22, 45, 46, 47]);

// Free-text inline PII regexes (bounded, zero nested quantifiers)
const INLINE_SSN_RE = /(?<!\d)\d{3}[-\s]\d{2}[-\s]\d{4}(?!\d)/g;
const INLINE_EIN_RE = /(?<!\d)\d{2}-\d{7}(?!\d)/g;
const INLINE_EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const INLINE_PHONE_RE = /(?<!\d)(?:\+?1[-.\s]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[-.\s][2-9]\d{2}[-.\s]\d{4}(?!\d)/g;

export function stripBidiControls(str) {
  return String(str ?? '').replace(BIDI_CTRL_RE, '');
}

export function sanitizeFilename(rawName, ext = 'csv') {
  const safeExt = ['csv', 'tsv', 'xlsx'].includes(ext) ? ext : 'csv';
  const cleanedRaw = stripBidiControls(String(rawName ?? '')).replace(/[\x00-\x1F\x7F]/g, '');
  const parts = cleanedRaw.split(/[\\/]/);
  let base = parts[parts.length - 1] || '';

  // Remove known spreadsheet extensions
  base = base.replace(/\.(?:csv|tsv|xlsx|xlsm|xls)$/i, '');
  base = base.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^[._-]+|[._-]+$/g, '');

  if (!base) {
    base = 'export';
  }
  if (RESERVED_WIN_NAMES.test(base)) {
    base = `file_${base}`;
  }

  const suffix = `-cleansheet.${safeExt}`;
  const maxBaseLen = Math.max(1, 80 - suffix.length);
  base = base.slice(0, maxBaseLen).replace(/[._-]+$/g, '') || 'export';
  if (RESERVED_WIN_NAMES.test(base)) {
    base = `file_${base}`.slice(0, maxBaseLen);
  }
  return `${base}${suffix}`;
}

export function colIndexToLetter(idx) {
  let n = idx + 1;
  let letters = '';
  while (n > 0) {
    const rem = (n - 1) % 26;
    letters = String.fromCharCode(65 + rem) + letters;
    n = Math.floor((n - 1) / 26);
  }
  return letters;
}

function getHeaderRuleIds(rawHeader) {
  const norm = normalizeHeader(rawHeader);
  if (!norm) return new Set();
  const matched = new Set();

  const exact = HEADER_ALIAS_TO_RULE_IDS.get(norm);
  if (exact) {
    for (const id of exact) matched.add(id);
  }

  // Also check substring match for compound headers like "emp_bank_account"
  for (const [alias, ids] of HEADER_ALIAS_TO_RULE_IDS.entries()) {
    if (alias.length >= 3 && (norm === alias || norm.endsWith(`_${alias}`) || norm.startsWith(`${alias}_`))) {
      for (const id of ids) matched.add(id);
    }
  }

  // Apply negativeHeaderAliases disambiguation guards
  for (const [ruleId, negSet] of NEGATIVE_HEADER_SETS.entries()) {
    if (negSet.has(norm)) {
      matched.delete(ruleId);
    }
    // Check prefix/exact SKU / GL / invoice patterns
    if (ruleId === 'ssn' && /(?:^|_)(?:sku|invoice|order|part|gl_account|gl_code)(?:_|$)/.test(norm)) {
      matched.delete('ssn');
    }
    if (ruleId === 'account_number' && /(?:^|_)(?:gl_account|gl_code|gl_acct|coa|cost_center|invoice|order|sku)(?:_|$)/.test(norm)) {
      matched.delete('account_number');
    }
    if (ruleId === 'dob' && /(?:posting|invoice|trans|transaction|pay|period|due|created|updated)_?date|^date$/.test(norm)) {
      matched.delete('dob');
    }
  }

  return matched;
}

function isBlockedHeaderForRule(rawHeader, ruleId) {
  const norm = normalizeHeader(rawHeader);
  if (!norm) return false;
  const negSet = NEGATIVE_HEADER_SETS.get(ruleId);
  if (negSet && negSet.has(norm)) return true;
  if (ruleId === 'ssn' && /(?:^|_)(?:sku|invoice|order|part|gl_account|gl_code)(?:_|$)/.test(norm)) return true;
  if (ruleId === 'account_number' && /(?:^|_)(?:gl_account|gl_code|gl_acct|coa|cost_center|invoice|order|sku)(?:_|$)/.test(norm)) return true;
  if (ruleId === 'dob' && /(?:posting|invoice|trans|transaction|pay|period|due|created|updated)_?date|^date$/.test(norm)) return true;
  return false;
}

export function isDateNumberFormat(numFmtId, numFmtCode = '') {
  if (numFmtId !== null && numFmtId !== undefined && EXCEL_DATE_FMT_IDS.has(Number(numFmtId))) {
    return true;
  }
  if (numFmtCode && typeof numFmtCode === 'string') {
    const cleaned = numFmtCode.replace(/"[^"]*"|\[[^\]]*\]/g, '').toLowerCase();
    return /[ymd]/.test(cleaned) && !/^[0#.,\s]+$/.test(cleaned);
  }
  return false;
}

function maskLast4(raw, ruleId) {
  const s = String(raw ?? '').trim();
  const digits = s.replace(/\D/g, '');
  if (digits.length <= 4) {
    return '***';
  }
  if (ruleId === 'ssn' || ruleId === 'ssn_split_columns') {
    return `***-**-${digits.slice(-4)}`;
  }
  if (ruleId === 'ein') {
    return `**-***${digits.slice(-4)}`;
  }
  if (ruleId === 'routing_number') {
    const padded = digits.length === 8 ? digits.padStart(9, '0') : digits;
    return `${'*'.repeat(Math.max(1, padded.length - 4))}${padded.slice(-4)}`;
  }
  return `${'*'.repeat(Math.max(1, digits.length - 4))}${digits.slice(-4)}`;
}

function applyRuleAction(raw, ruleId, action) {
  if (action === 'keep') return raw;
  if (action === 'last4') {
    return maskLast4(raw, ruleId);
  }
  return REDACT_TOKEN_BY_RULE.get(ruleId) || `[REDACTED_${ruleId.toUpperCase()}]`;
}

export function detectHeaderRowIndex(rows, maxScan = 10) {
  if (!Array.isArray(rows) || rows.length === 0) return 0;
  const limit = Math.min(maxScan, rows.length);
  let bestIdx = 0;
  let bestScore = -1;

  for (let r = 0; r < limit; r += 1) {
    const row = rows[r];
    if (!Array.isArray(row) || row.length === 0) continue;
    let nonEmpty = 0;
    let textCount = 0;
    let aliasHits = 0;

    for (const cell of row) {
      const s = String(cell ?? '').trim();
      if (!s) continue;
      nonEmpty += 1;
      if (!/^[+-]?[$€£¥]?\d[\d,.\s%]*$/.test(s)) {
        textCount += 1;
      }
      const norm = normalizeHeader(s);
      if (HEADER_ALIAS_TO_RULE_IDS.has(norm)) {
        aliasHits += 3;
      } else {
        for (const negSet of NEGATIVE_HEADER_SETS.values()) {
          if (negSet.has(norm)) {
            aliasHits += 2;
            break;
          }
        }
      }
    }

    if (nonEmpty === 0) continue;
    const score = aliasHits + (textCount / nonEmpty) * 2 + (nonEmpty >= 2 ? 1 : -2);
    if (score > bestScore) {
      bestScore = score;
      bestIdx = r;
    }
  }
  return bestIdx;
}

/**
 * Standalone single-cell scrubber matching Masamune P0 #5 exact contract.
 */
export function scrubCell({
  col = '',
  raw = '',
  numFmtId = null,
  numFmtCode = '',
  mode = null,
  ruleActions = null,
  date1904 = false,
}) {
  const s = String(raw ?? '').trim();
  if (!s) return String(raw ?? '');

  const actions = ruleActions || getDefaultRuleActions();
  const resolveAction = (ruleId) => {
    if (mode === 'mask' || mode === 'redact') return 'redact';
    if (mode === 'last4') return 'last4';
    return actions[ruleId] ?? SCRUB_RULES.rules.find((r) => r.id === ruleId)?.defaultAction ?? 'redact';
  };

  const colRules = getHeaderRuleIds(col);

  // DOB (string date OR Excel numeric serial)
  if (colRules.has('dob')) {
    const isSerial = /^\d{1,5}(?:\.\d+)?$/.test(s) && Number(s) >= 1 && Number(s) <= 60000;
    if (validateDobCalendar(s) || isSerial || isDateNumberFormat(numFmtId, numFmtCode)) {
      return applyRuleAction(s, 'dob', resolveAction('dob'));
    }
  }

  // SSN (including scientific notation E+08, stripped 7-8 digit zero-pad, short <=4 chars)
  if (colRules.has('ssn') && !colRules.has('ein')) {
    if (SCI_NOT_RE.test(s)) {
      return applyRuleAction(s, 'ssn', resolveAction('ssn'));
    }
    const digits = s.replace(/\D/g, '');
    if (digits.length > 0 && digits.length <= 4 && mode === 'last4') {
      return '***';
    }
    if (digits.length >= 7 && digits.length <= 9) {
      const padded = digits.padStart(9, '0');
      if (validateSsnBounds(padded) || validateItinBounds(padded)) {
        return applyRuleAction(padded, 'ssn', resolveAction('ssn'));
      }
    }
  }

  // ABA Routing Number (including 8-digit leading-zero-stripped Chase/BofA/Citi)
  if (colRules.has('routing_number')) {
    const digits = s.replace(/\D/g, '');
    if (digits.length === 8 || digits.length === 9) {
      const padded = digits.padStart(9, '0');
      if (validateAbaRouting(padded)) {
        return applyRuleAction(padded, 'routing_number', resolveAction('routing_number'));
      }
    }
  }

  // Fallback for general call
  void date1904;
  return String(raw ?? '');
}

function detectSplitSsnColumns(headers, rows, startRow) {
  const groups = [];
  const used = new Set();

  // 1. Named alias triplets (e.g., SSN_Part1, SSN_Part2, SSN_Part3)
  const part1Idx = [];
  const part2Idx = [];
  const part3Idx = [];
  for (let c = 0; c < headers.length; c += 1) {
    const norm = normalizeHeader(headers[c]);
    if (/^ss(?:n)?_(?:part|p)?(?:1|area)$/.test(norm)) part1Idx.push(c);
    else if (/^ss(?:n)?_(?:part|p)?(?:2|group)$/.test(norm)) part2Idx.push(c);
    else if (/^ss(?:n)?_(?:part|p)?(?:3|serial)$/.test(norm)) part3Idx.push(c);
  }
  for (const c1 of part1Idx) {
    const c2 = part2Idx.find((x) => !used.has(x) && x > c1);
    const c3 = c2 !== undefined ? part3Idx.find((x) => !used.has(x) && x > c2) : undefined;
    if (c2 !== undefined && c3 !== undefined) {
      groups.push([c1, c2, c3]);
      used.add(c1);
      used.add(c2);
      used.add(c3);
    }
  }

  // 2. Adjacent unnamed (3, 2, 4) digit columns check across data rows
  for (let c = 0; c + 2 < headers.length; c += 1) {
    if (used.has(c) || used.has(c + 1) || used.has(c + 2)) continue;
    let hits = 0;
    for (let r = startRow; r < Math.min(rows.length, startRow + 30); r += 1) {
      const a = String(rows[r]?.[c] ?? '').trim();
      const b = String(rows[r]?.[c + 1] ?? '').trim();
      const d = String(rows[r]?.[c + 2] ?? '').trim();
      if (/^\d{3}$/.test(a) && /^\d{2}$/.test(b) && /^\d{4}$/.test(d)) {
        if (validateSsnBounds(`${a}${b}${d}`)) hits += 1;
      }
    }
    if (hits > 0) {
      groups.push([c, c + 1, c + 2]);
      used.add(c);
      used.add(c + 1);
      used.add(c + 2);
    }
  }

  return groups;
}

/**
 * Full matrix scrubber for CSV, TSV, and XLSX sheets.
 */
export function scrubSheetMatrix({
  sheetName = 'Sheet1',
  rows = [],
  cellMeta = null,
  headerRowOverride = null,
  ruleActions = null,
  date1904 = false,
}) {
  const actions = { ...getDefaultRuleActions(), ...(ruleActions || {}) };
  const cleanRows = rows.map((row) => row.map((c) => String(c ?? '')));

  const headerRowIndex =
    Number.isInteger(headerRowOverride) && headerRowOverride >= 0 && headerRowOverride < rows.length
      ? headerRowOverride
      : detectHeaderRowIndex(rows);

  const headers = (rows[headerRowIndex] || []).map((h) => String(h ?? '').trim());
  const colRuleSets = headers.map((h) => getHeaderRuleIds(h));
  const dataStartRow = headerRowIndex + 1;

  const findings = [];
  const warnings = [];
  const countsByRuleId = {};
  let cellsScanned = 0;
  let cellsModified = 0;
  let prefixesNeutralized = 0;
  let ddePayloadsStripped = 0;

  const recordHit = (ruleId, modified, actionApplied) => {
    if (!countsByRuleId[ruleId]) {
      countsByRuleId[ruleId] = { detected: 0, modified: 0, actionApplied };
    }
    countsByRuleId[ruleId].detected += 1;
    if (modified) countsByRuleId[ruleId].modified += 1;
  };

  // Detect 3-column split SSNs first
  const splitGroups = detectSplitSsnColumns(headers, rows, dataStartRow);
  const splitSkipCoords = new Set();

  for (const [c1, c2, c3] of splitGroups) {
    for (let r = dataStartRow; r < rows.length; r += 1) {
      const a = String(rows[r]?.[c1] ?? '').trim();
      const b = String(rows[r]?.[c2] ?? '').trim();
      const d = String(rows[r]?.[c3] ?? '').trim();
      if (!/^\d{3}$/.test(a) || !/^\d{2}$/.test(b) || !/^\d{4}$/.test(d)) continue;
      if (!validateSsnBounds(`${a}${b}${d}`)) continue;

      const action = actions.ssn_split_columns || 'redact';
      const coords = [
        `${colIndexToLetter(c1)}${r + 1}`,
        `${colIndexToLetter(c2)}${r + 1}`,
        `${colIndexToLetter(c3)}${r + 1}`,
      ];

      if (action === 'redact') {
        cleanRows[r][c1] = '[REDACTED_SSN]';
        cleanRows[r][c2] = '[REDACTED_SSN]';
        cleanRows[r][c3] = '[REDACTED_SSN]';
      } else if (action === 'last4') {
        cleanRows[r][c1] = '***';
        cleanRows[r][c2] = '**';
        // preserve c3 (last 4 digits)
      }

      const modified = action !== 'keep';
      for (let k = 0; k < 3; k += 1) {
        const colIdx = [c1, c2, c3][k];
        splitSkipCoords.add(`${r}:${colIdx}`);
        recordHit('ssn_split_columns', modified && !(action === 'last4' && k === 2), action);
        if (modified && !(action === 'last4' && k === 2)) {
          cellsModified += 1;
        }
      }
      findings.push({
        ruleId: 'ssn_split_columns',
        sheet: sheetName,
        cells: coords,
        columns: [headers[c1] || '', headers[c2] || '', headers[c3] || ''],
      });
      warnings.push({
        code: 'SPLIT_COLUMN_SSN_DETECTED',
        severity: 'high',
        sheet: sheetName,
        columnHeader: (headers[c1] || 'SSN_Part1').slice(0, 64),
        cellCoord: coords[0],
        message: 'Split-column 3-part SSN detected across adjacent/aliased columns.',
      });
    }
  }

  // Row-by-row, cell-by-cell pass
  for (let r = 0; r < rows.length; r += 1) {
    const row = rows[r];
    if (!Array.isArray(row)) continue;

    for (let c = 0; c < row.length; c += 1) {
      cellsScanned += 1;
      const original = String(row[c] ?? '');
      if (!original.trim() && !/[\t\r\n]/.test(original)) continue;
      if (r === headerRowIndex) {
        // Still check header cells for formula injection!
        const fCheck = analyzeFormulaCell(original);
        if (fCheck.isFormula) {
          const act = fCheck.isDde ? actions.formula_dde_function : actions.formula_injection;
          cleanRows[r][c] = neutralizeCell(original, act);
          recordHit('formula_injection', act !== 'keep', act);
          if (fCheck.isDde) recordHit('formula_dde_function', act !== 'keep', act);
          if (act !== 'keep') {
            cellsModified += 1;
            prefixesNeutralized += 1;
            if (fCheck.isDde) ddePayloadsStripped += 1;
          }
        }
        continue;
      }

      if (splitSkipCoords.has(`${r}:${c}`)) continue;

      const rawHeader = headers[c] || '';
      const colRules = colRuleSets[c] || new Set();
      const coord = `${colIndexToLetter(c)}${r + 1}`;
      const meta = cellMeta?.get?.(`${r}:${c}`) || {};
      const trimmed = original.trim();

      let cellValue = original;
      let cellModified = false;
      let fullReplaced = false;

      // Skip accounting negative parenthesis like ($450.25) from formula checks
      const isParenNeg = PAREN_NEG_ACCOUNTING_RE.test(trimmed);

      // 1. Check formula / DDE injection FIRST (never skip hostile formulas!)
      const fCheck = isParenNeg ? { isFormula: false, isDde: false, normalized: original } : analyzeFormulaCell(original);
      if (fCheck.isFormula) {
        const fAction = fCheck.isDde ? actions.formula_dde_function : actions.formula_injection;
        const nextVal = neutralizeCell(original, fAction);
        recordHit('formula_injection', fAction !== 'keep', fAction);
        findings.push({ ruleId: 'formula_injection', sheet: sheetName, cell: coord, column: rawHeader });
        if (fCheck.isDde) {
          recordHit('formula_dde_function', fAction !== 'keep', fAction);
          findings.push({ ruleId: 'formula_dde_function', sheet: sheetName, cell: coord, column: rawHeader });
          warnings.push({
            code: 'DDE_PAYLOAD_NEUTRALIZED',
            severity: 'high',
            sheet: sheetName,
            columnHeader: rawHeader.slice(0, 64),
            cellCoord: coord,
            message: 'High-risk DDE/exfiltration formula payload neutralized.',
          });
        }
        if (fAction !== 'keep') {
          cellValue = nextVal;
          cellModified = true;
          prefixesNeutralized += 1;
          if (fCheck.isDde) ddePayloadsStripped += 1;
        }
      }

      // 2. Column-level structured PII checks
      const normHeader = normalizeHeader(rawHeader);

      // Scientific notation precision-loss detection under SSN / Account / Card headers
      if (SCI_NOT_RE.test(trimmed) && (colRules.has('ssn') || colRules.has('account_number') || colRules.has('payment_card'))) {
        const ruleId = colRules.has('ssn') ? 'ssn' : colRules.has('account_number') ? 'account_number' : 'payment_card';
        const act = actions[ruleId];
        recordHit(ruleId, act !== 'keep', act);
        findings.push({ ruleId, sheet: sheetName, cell: coord, column: rawHeader });
        warnings.push({
          code: 'SCIENTIFIC_NOTATION_PRECISION_LOSS',
          severity: 'warn',
          sheet: sheetName,
          columnHeader: rawHeader.slice(0, 64),
          cellCoord: coord,
          message: `Excel scientific notation detected under ${rawHeader || ruleId}; original digits may already be truncated.`,
        });
        if (act !== 'keep') {
          cellValue = applyRuleAction(trimmed, ruleId, act);
          cellModified = true;
          fullReplaced = true;
        }
      }

      // Tax ID / EIN / SSN column disambiguation (TC08!)
      if (!fullReplaced && (colRules.has('ein') || colRules.has('ssn'))) {
        const digitsOnly = trimmed.replace(/\D/g, '');
        if (/^\d{2}-\d{7}$/.test(trimmed) && validateEinPrefix(trimmed)) {
          const act = actions.ein;
          recordHit('ein', act !== 'keep', act);
          findings.push({ ruleId: 'ein', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'ein', act);
            cellModified = true;
            fullReplaced = true;
          }
        } else if (/^\d{3}[-\s]\d{2}[-\s]\d{4}$/.test(trimmed) && validateSsnBounds(trimmed) && !isBlockedHeaderForRule(rawHeader, 'ssn')) {
          const act = actions.ssn;
          recordHit('ssn', act !== 'keep', act);
          findings.push({ ruleId: 'ssn', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'ssn', act);
            cellModified = true;
            fullReplaced = true;
          }
        } else if (colRules.has('ssn') && /^\d{7,9}$/.test(digitsOnly) && !isBlockedHeaderForRule(rawHeader, 'ssn')) {
          const padded = digitsOnly.padStart(9, '0');
          if (validateSsnBounds(padded) || validateItinBounds(padded)) {
            const act = actions.ssn;
            recordHit('ssn', act !== 'keep', act);
            findings.push({ ruleId: 'ssn', sheet: sheetName, cell: coord, column: rawHeader });
            if (digitsOnly.length < 9) {
              warnings.push({
                code: 'LEADING_ZERO_STRIPPED_SSN',
                severity: 'warn',
                sheet: sheetName,
                columnHeader: rawHeader.slice(0, 64),
                cellCoord: coord,
                message: 'Leading zero stripped by Excel on SSN value; left-padded for validation.',
              });
            }
            if (act !== 'keep') {
              cellValue = applyRuleAction(padded, 'ssn', act);
              cellModified = true;
              fullReplaced = true;
            }
          }
        } else if (colRules.has('ein') && !colRules.has('ssn') && /^\d{9}$/.test(digitsOnly) && validateEinPrefix(digitsOnly)) {
          const act = actions.ein;
          recordHit('ein', act !== 'keep', act);
          findings.push({ ruleId: 'ein', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(digitsOnly, 'ein', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // ABA Routing Number
      if (!fullReplaced && colRules.has('routing_number')) {
        const digitsOnly = trimmed.replace(/\D/g, '');
        if (/^\d{8,9}$/.test(digitsOnly)) {
          const padded = digitsOnly.padStart(9, '0');
          if (validateAbaRouting(padded)) {
            const act = actions.routing_number;
            recordHit('routing_number', act !== 'keep', act);
            findings.push({ ruleId: 'routing_number', sheet: sheetName, cell: coord, column: rawHeader });
            if (digitsOnly.length === 8) {
              warnings.push({
                code: 'LEADING_ZERO_STRIPPED_ABA',
                severity: 'warn',
                sheet: sheetName,
                columnHeader: rawHeader.slice(0, 64),
                cellCoord: coord,
                message: 'Leading zero stripped on ABA routing number; left-padded to 9 digits.',
              });
            }
            if (act !== 'keep') {
              cellValue = applyRuleAction(padded, 'routing_number', act);
              cellModified = true;
              fullReplaced = true;
            }
          }
        }
      }

      // Bank / Direct Deposit Account Number (header-gated, excludes GL accounts)
      if (!fullReplaced && colRules.has('account_number') && !isBlockedHeaderForRule(rawHeader, 'account_number')) {
        const digitsOnly = trimmed.replace(/[\s-]/g, '');
        if (/^\d{6,17}$/.test(digitsOnly)) {
          const act = actions.account_number;
          recordHit('account_number', act !== 'keep', act);
          findings.push({ ruleId: 'account_number', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(digitsOnly, 'account_number', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // Payment / Corporate Card (Luhn)
      if (!fullReplaced && colRules.has('payment_card')) {
        if (validateLuhn(trimmed)) {
          const act = actions.payment_card;
          recordHit('payment_card', act !== 'keep', act);
          findings.push({ ruleId: 'payment_card', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'payment_card', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // DOB (strictly header-gated, excludes posting/invoice/due dates)
      if (!fullReplaced && colRules.has('dob') && !isBlockedHeaderForRule(rawHeader, 'dob')) {
        const isSerial = /^\d{1,5}(?:\.\d+)?$/.test(trimmed) && Number(trimmed) >= 1 && Number(trimmed) <= 60000;
        if (validateDobCalendar(trimmed) || isSerial || isDateNumberFormat(meta.numFmtId, meta.numFmtCode)) {
          const act = actions.dob;
          recordHit('dob', act !== 'keep', act);
          findings.push({ ruleId: 'dob', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'dob', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // Home Address & ZIP (including 4-digit leading-zero-stripped ZIP)
      if (!fullReplaced && colRules.has('home_address')) {
        const isZipCol = /(?:^|_)(?:zip|zip_code|home_zip|postal_code)(?:_|$)/.test(normHeader);
        if (isZipCol && /^\d{4}$/.test(trimmed)) {
          warnings.push({
            code: 'LEADING_ZERO_STRIPPED_ZIP',
            severity: 'warn',
            sheet: sheetName,
            columnHeader: rawHeader.slice(0, 64),
            cellCoord: coord,
            message: 'Leading zero stripped by Excel on 5-digit US ZIP code.',
          });
        }
        const act = actions.home_address;
        recordHit('home_address', act !== 'keep', act);
        findings.push({ ruleId: 'home_address', sheet: sheetName, cell: coord, column: rawHeader });
        if (act !== 'keep') {
          cellValue = applyRuleAction(trimmed, 'home_address', act);
          cellModified = true;
          fullReplaced = true;
        }
      }

      // Employee / Payee Name (header-gated alphabetic)
      if (!fullReplaced && colRules.has('employee_name') && /[A-Za-z]{2,}/.test(trimmed)) {
        const act = actions.employee_name;
        recordHit('employee_name', act !== 'keep', act);
        findings.push({ ruleId: 'employee_name', sheet: sheetName, cell: coord, column: rawHeader });
        if (act !== 'keep') {
          cellValue = applyRuleAction(trimmed, 'employee_name', act);
          cellModified = true;
          fullReplaced = true;
        }
      }

      // Wages / Salary / Bonus (header-gated, default 'keep')
      if (!fullReplaced && colRules.has('wages_bonus') && /\d/.test(trimmed)) {
        const act = actions.wages_bonus;
        recordHit('wages_bonus', act !== 'keep', act);
        findings.push({ ruleId: 'wages_bonus', sheet: sheetName, cell: coord, column: rawHeader });
        if (act !== 'keep') {
          cellValue = applyRuleAction(trimmed, 'wages_bonus', act);
          cellModified = true;
          fullReplaced = true;
        }
      }

      // Phone column bare 10-digit
      if (!fullReplaced && colRules.has('phone')) {
        const digitsOnly = trimmed.replace(/\D/g, '');
        if (digitsOnly.length === 10 || (digitsOnly.length === 11 && digitsOnly.startsWith('1'))) {
          const act = actions.phone;
          recordHit('phone', act !== 'keep', act);
          findings.push({ ruleId: 'phone', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'phone', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // Email column check
      if (!fullReplaced && colRules.has('email') && trimmed.includes('@')) {
        INLINE_EMAIL_RE.lastIndex = 0;
        if (INLINE_EMAIL_RE.test(trimmed)) {
          const act = actions.email;
          recordHit('email', act !== 'keep', act);
          findings.push({ ruleId: 'email', sheet: sheetName, cell: coord, column: rawHeader });
          if (act !== 'keep') {
            cellValue = applyRuleAction(trimmed, 'email', act);
            cellModified = true;
            fullReplaced = true;
          }
        }
      }

      // 3. Free-text inline scanning (SSN/ITIN, EIN, Email, Phone) when NOT full-replaced and NOT a blocked column
      if (!fullReplaced && !fCheck.isDde) {
        // Inline SSN/ITIN
        if (!isBlockedHeaderForRule(rawHeader, 'ssn')) {
          INLINE_SSN_RE.lastIndex = 0;
          cellValue = cellValue.replace(INLINE_SSN_RE, (m) => {
            if (!validateSsnBounds(m) && !validateItinBounds(m)) return m;
            const act = actions.ssn;
            recordHit('ssn', act !== 'keep', act);
            findings.push({ ruleId: 'ssn', sheet: sheetName, cell: coord, column: rawHeader });
            if (act === 'keep') return m;
            cellModified = true;
            return applyRuleAction(m, 'ssn', act);
          });
        }

        // Inline EIN (only when not a GL code or SKU)
        if (!isBlockedHeaderForRule(rawHeader, 'account_number')) {
          INLINE_EIN_RE.lastIndex = 0;
          cellValue = cellValue.replace(INLINE_EIN_RE, (m) => {
            if (!validateEinPrefix(m)) return m;
            const act = actions.ein;
            recordHit('ein', act !== 'keep', act);
            findings.push({ ruleId: 'ein', sheet: sheetName, cell: coord, column: rawHeader });
            if (act === 'keep') return m;
            cellModified = true;
            return applyRuleAction(m, 'ein', act);
          });
        }

        // Inline Email
        INLINE_EMAIL_RE.lastIndex = 0;
        cellValue = cellValue.replace(INLINE_EMAIL_RE, (m) => {
          const act = actions.email;
          recordHit('email', act !== 'keep', act);
          findings.push({ ruleId: 'email', sheet: sheetName, cell: coord, column: rawHeader });
          if (act === 'keep') return m;
          cellModified = true;
          return applyRuleAction(m, 'email', act);
        });

        // Inline formatted Phone (excludes pure numbers)
        if (!colRules.has('phone')) {
          INLINE_PHONE_RE.lastIndex = 0;
          cellValue = cellValue.replace(INLINE_PHONE_RE, (m) => {
            const act = actions.phone;
            recordHit('phone', act !== 'keep', act);
            findings.push({ ruleId: 'phone', sheet: sheetName, cell: coord, column: rawHeader });
            if (act === 'keep') return m;
            cellModified = true;
            return applyRuleAction(m, 'phone', act);
          });
        }
      }

      if (cellModified) {
        cleanRows[r][c] = cellValue;
        cellsModified += 1;
      }
    }
  }

  void date1904;

  return {
    sheetName,
    headerRowIndex,
    headers,
    cleanRows,
    findings,
    warnings,
    countsByRuleId,
    cellsScanned,
    cellsModified,
    formulaStats: {
      prefixesNeutralized,
      ddePayloadsStripped,
      xlsxFormulaNodesFlattened: 0,
    },
  };
}

/**
 * Builds strict Zero-PII Audit Receipt conforming to clean_report_schema.json.
 */
export function buildAuditReceipt({
  fileType,
  isSyntheticDemo = false,
  inputBytes = 0,
  outputBytes = 0,
  sheetCount = 1,
  rowsScanned = 0,
  columnsScanned = 0,
  cellsScanned = 0,
  cellsModified = 0,
  xlsxOrphanStringsPurged = 0,
  countsByRuleId = {},
  hiddenXlsxPartsStripped = [],
  formulaNeutralization = { prefixesNeutralized: 0, ddePayloadsStripped: 0, xlsxFormulaNodesFlattened: 0 },
  warnings = [],
}) {
  let totalFindings = 0;
  let rulesTriggered = 0;
  const safeCounts = {};

  for (const [ruleId, entry] of Object.entries(countsByRuleId)) {
    const det = Math.max(0, Number(entry.detected) || 0);
    const mod = Math.max(0, Number(entry.modified) || 0);
    safeCounts[ruleId] = {
      detected: det,
      modified: mod,
      actionApplied: entry.actionApplied || 'keep',
    };
    totalFindings += det;
    if (det > 0) rulesTriggered += 1;
  }

  const safeWarnings = warnings.map((w) => {
    const obj = {
      code: w.code,
      severity: w.severity || 'warn',
      message: String(w.message || '').slice(0, 240),
    };
    if (w.sheet) obj.sheet = String(w.sheet).slice(0, 64);
    if (w.columnHeader) obj.columnHeader = String(w.columnHeader).slice(0, 64);
    if (w.cellCoord && /^[A-Z]{1,3}[1-9][0-9]*$/.test(w.cellCoord)) obj.cellCoord = w.cellCoord;
    return obj;
  });

  const uniqueStripped = [...new Set(hiddenXlsxPartsStripped)].filter((p) =>
    /^[A-Za-z0-9_./-]+(?:#orphans)?$/.test(p)
  );

  return {
    schemaVersion: '1.0.0',
    timestamp: new Date().toISOString(),
    zeroPiiAttestation: true,
    file: {
      fileType,
      isSyntheticDemo: Boolean(isSyntheticDemo),
      inputBytes: Math.max(0, Number(inputBytes) || 0),
      outputBytes: Math.max(0, Number(outputBytes) || 0),
      sheetCount: Math.max(1, Number(sheetCount) || 1),
      rowsScanned: Math.max(0, Number(rowsScanned) || 0),
      columnsScanned: Math.max(0, Number(columnsScanned) || 0),
    },
    summary: {
      cellsScanned: Math.max(0, Number(cellsScanned) || 0),
      cellsModified: Math.max(0, Number(cellsModified) || 0),
      totalFindings,
      rulesTriggered,
      xlsxOrphanStringsPurged: Math.max(0, Number(xlsxOrphanStringsPurged) || 0),
    },
    countsByRuleId: safeCounts,
    hiddenXlsxPartsStripped: uniqueStripped,
    formulaNeutralization: {
      prefixesNeutralized: Math.max(0, Number(formulaNeutralization.prefixesNeutralized) || 0),
      ddePayloadsStripped: Math.max(0, Number(formulaNeutralization.ddePayloadsStripped) || 0),
      xlsxFormulaNodesFlattened: Math.max(0, Number(formulaNeutralization.xlsxFormulaNodesFlattened) || 0),
    },
    warnings: safeWarnings,
  };
}
