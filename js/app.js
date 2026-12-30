/**
 * CleanSheet v1.0 — Zero-Upload CSV/TSV/XLSX Scrubber UI Controller
 * DOM builder APIs only, zero network egress, zero inline styles,
 * immediate raw-buffer nulling, BiDi-safe preview cap, 65s lazy Blob URL lifecycle.
 */

import { SCRUB_RULES, getDefaultRuleActions } from './scrub-rules.js';
import {
  parseCsvBytes,
  serializeCsvBytes,
} from './csv-engine.js';
import {
  buildAuditReceipt,
  colIndexToLetter,
  sanitizeFilename,
  scrubSheetMatrix,
  stripBidiControls,
} from './scrubber.js';
import {
  buildSyntheticPayrollXlsxBytes,
  scrubXlsxBytes,
} from './xlsx-scrub.js';

const MAX_PREVIEW_ROWS = 100;
const MAX_PREVIEW_COLS = 50;
const MAX_PREVIEW_CHARS = 200;

const MIME_BY_EXT = new Map([
  ['csv', 'text/csv;charset=utf-8'],
  ['tsv', 'text/tab-separated-values;charset=utf-8'],
  ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'],
]);

const ACTION_OPTIONS_BY_CAT = new Map([
  ['pii', [['redact', 'Redact'], ['last4', 'Last 4'], ['keep', 'Keep']]],
  ['header_heuristic', [['redact', 'Redact'], ['last4', 'Last 4'], ['keep', 'Keep']]],
  ['formula', [['neutralize', 'Neutralize'], ['strip_prefix', 'Strip + \''], ['keep', 'Keep']]],
  ['xlsx_metadata', [['strip_part', 'Strip Part']]],
]);

const els = {
  resetBtn: document.getElementById('resetBtn'),
  step1: document.getElementById('step1'),
  step2: document.getElementById('step2'),
  dropZone: document.getElementById('dropZone'),
  fileInput: document.getElementById('fileInput'),
  chooseFileBtn: document.getElementById('chooseFileBtn'),
  loadSampleBtn: document.getElementById('loadSampleBtn'),
  scrubProgress: document.getElementById('scrubProgress'),
  step1Error: document.getElementById('step1Error'),

  fileSummaryTitle: document.getElementById('fileSummaryTitle'),
  fileSummaryStats: document.getElementById('fileSummaryStats'),
  downloadBtn: document.getElementById('downloadBtn'),

  triggeredRuleCount: document.getElementById('triggeredRuleCount'),
  headerRowInput: document.getElementById('headerRowInput'),
  applyHeaderRowBtn: document.getElementById('applyHeaderRowBtn'),
  rulesList: document.getElementById('rulesList'),
  ghostPartsWrap: document.getElementById('ghostPartsWrap'),
  ghostPartsList: document.getElementById('ghostPartsList'),

  sheetSelect: document.getElementById('sheetSelect'),
  flaggedOnlyToggle: document.getElementById('flaggedOnlyToggle'),
  previewHead: document.getElementById('previewHead'),
  previewBody: document.getElementById('previewBody'),

  warningsPanel: document.getElementById('warningsPanel'),
  warningsCount: document.getElementById('warningsCount'),
  warningsList: document.getElementById('warningsList'),

  receiptBox: document.getElementById('receiptBox'),
  copyReceiptBtn: document.getElementById('copyReceiptBtn'),
  actionStatus: document.getElementById('actionStatus'),
};

let currentSession = null;
let ruleActions = getDefaultRuleActions();
let activeBlobUrl = null;
let blobRevokeTimer = null;

function revokeBlobUrl() {
  if (blobRevokeTimer !== null) {
    clearTimeout(blobRevokeTimer);
    blobRevokeTimer = null;
  }
  if (activeBlobUrl) {
    try {
      URL.revokeObjectURL(activeBlobUrl);
    } catch {
      // ignore
    }
    activeBlobUrl = null;
  }
}

window.addEventListener('pagehide', revokeBlobUrl);

function setError(msg) {
  if (!msg) {
    els.step1Error.textContent = '';
    els.step1Error.classList.add('hidden');
    return;
  }
  els.step1Error.textContent = msg;
  els.step1Error.classList.remove('hidden');
}

function setActionStatus(msg) {
  if (!msg) {
    els.actionStatus.textContent = '';
    els.actionStatus.classList.add('hidden');
    return;
  }
  els.actionStatus.textContent = msg;
  els.actionStatus.classList.remove('hidden');
}

function showStep(step) {
  if (step === 1) {
    els.step1.classList.remove('hidden');
    els.step2.classList.add('hidden');
    els.resetBtn.classList.add('hidden');
  } else {
    els.step1.classList.add('hidden');
    els.step2.classList.remove('hidden');
    els.resetBtn.classList.remove('hidden');
  }
}

function detectFileType(fileName) {
  const lower = String(fileName || '').toLowerCase();
  if (lower.endsWith('.xlsx') || lower.endsWith('.xlsm') || lower.endsWith('.xls')) return 'xlsx';
  if (lower.endsWith('.tsv')) return 'tsv';
  return 'csv';
}

function safePreviewCell(val) {
  const clean = stripBidiControls(String(val ?? ''));
  return clean.length > MAX_PREVIEW_CHARS ? `${clean.slice(0, MAX_PREVIEW_CHARS)}...` : clean;
}

function renderRulesPanel(receipt) {
  els.rulesList.replaceChildren();
  const counts = receipt.countsByRuleId || {};
  els.triggeredRuleCount.textContent = String(receipt.summary.rulesTriggered || 0);

  for (const rule of SCRUB_RULES.rules) {
    const stat = counts[rule.id] || { detected: 0, modified: 0, actionApplied: ruleActions[rule.id] };
    const row = document.createElement('div');
    row.className = stat.detected > 0 ? 'rule-row has-hits' : 'rule-row';

    const labelWrap = document.createElement('div');
    labelWrap.className = 'rule-label-wrap';

    const nameEl = document.createElement('span');
    nameEl.className = 'rule-name';
    nameEl.textContent = rule.label;

    const hitsEl = document.createElement('span');
    hitsEl.className = 'rule-hits';
    hitsEl.textContent = `${stat.detected} found · ${stat.modified} changed`;

    labelWrap.append(nameEl, hitsEl);

    const sel = document.createElement('select');
    sel.className = 'rule-action-select';
    sel.setAttribute('aria-label', `Action for ${rule.label}`);
    const opts = ACTION_OPTIONS_BY_CAT.get(rule.category) || [['redact', 'Redact'], ['keep', 'Keep']];
    for (const [val, text] of opts) {
      const opt = document.createElement('option');
      opt.value = val;
      opt.textContent = text;
      if ((ruleActions[rule.id] || rule.defaultAction) === val) opt.selected = true;
      sel.appendChild(opt);
    }
    if (opts.length <= 1) {
      sel.disabled = true;
    }
    sel.addEventListener('change', async () => {
      ruleActions[rule.id] = sel.value;
      await rerunCurrentScrub();
    });

    row.append(labelWrap, sel);
    els.rulesList.appendChild(row);
  }

  // Stripped XLSX ghost parts
  const stripped = receipt.hiddenXlsxPartsStripped || [];
  els.ghostPartsList.replaceChildren();
  if (stripped.length > 0) {
    els.ghostPartsWrap.classList.remove('hidden');
    for (const part of stripped) {
      const li = document.createElement('li');
      li.textContent = stripBidiControls(part);
      els.ghostPartsList.appendChild(li);
    }
  } else {
    els.ghostPartsWrap.classList.add('hidden');
  }
}

function renderPreviewTable() {
  els.previewHead.replaceChildren();
  els.previewBody.replaceChildren();
  if (!currentSession || currentSession.sheets.length === 0) return;

  const sheetIdx = Number(els.sheetSelect.value) || 0;
  const sheet = currentSession.sheets[Math.min(sheetIdx, currentSession.sheets.length - 1)];
  const flaggedOnly = els.flaggedOnlyToggle.checked;

  const maxCols = Math.min(
    MAX_PREVIEW_COLS,
    Math.max(sheet.headers.length, ...sheet.rows.slice(0, MAX_PREVIEW_ROWS).map((r) => r.length), 0)
  );

  // Build sticky header row
  const headTr = document.createElement('tr');
  const cornerTh = document.createElement('th');
  cornerTh.scope = 'col';
  cornerTh.textContent = 'Row';
  headTr.appendChild(cornerTh);

  for (let c = 0; c < maxCols; c += 1) {
    const th = document.createElement('th');
    th.scope = 'col';
    const letter = sheet.colLetters[c] || colIndexToLetter(c);
    const label = safePreviewCell(sheet.headers[c] || '');
    th.textContent = label ? `${letter}: ${label}` : letter;
    headTr.appendChild(th);
  }
  els.previewHead.appendChild(headTr);

  // Build capped body rows (<= 100 rows x 50 cols x 200 chars)
  const warnedCoords = new Set(
    (currentSession.receipt.warnings || [])
      .filter((w) => !w.sheet || w.sheet === sheet.name)
      .map((w) => w.cellCoord)
      .filter(Boolean)
  );

  let renderedCount = 0;
  for (let r = 0; r < sheet.rows.length && renderedCount < MAX_PREVIEW_ROWS; r += 1) {
    const row = sheet.rows[r];
    let rowHasFlag = false;
    for (let c = 0; c < maxCols; c += 1) {
      const coord = `${sheet.colLetters[c] || colIndexToLetter(c)}${r + 1}`;
      if (sheet.flaggedCoords.has(coord) || warnedCoords.has(coord)) {
        rowHasFlag = true;
        break;
      }
    }
    if (flaggedOnly && r !== sheet.headerRowIndex && !rowHasFlag) {
      continue;
    }

    const tr = document.createElement('tr');
    const rowTh = document.createElement('th');
    rowTh.scope = 'row';
    rowTh.textContent = String(r + 1);
    tr.appendChild(rowTh);

    for (let c = 0; c < maxCols; c += 1) {
      const td = document.createElement('td');
      const coord = `${sheet.colLetters[c] || colIndexToLetter(c)}${r + 1}`;
      if (warnedCoords.has(coord)) {
        td.className = 'cell-warn';
      } else if (sheet.flaggedCoords.has(coord)) {
        td.className = 'cell-flagged';
      }
      td.textContent = safePreviewCell(row[c] ?? '');
      tr.appendChild(td);
    }

    els.previewBody.appendChild(tr);
    renderedCount += 1;
  }
}

function renderSession() {
  if (!currentSession) return;
  const { receipt, sheets, outFilename } = currentSession;

  els.fileSummaryTitle.textContent = outFilename;
  els.fileSummaryStats.textContent =
    `${receipt.summary.cellsScanned} cells scanned · ${receipt.summary.cellsModified} modified · ` +
    `${receipt.formulaNeutralization.prefixesNeutralized + receipt.formulaNeutralization.xlsxFormulaNodesFlattened} formulas handled · ` +
    `${receipt.hiddenXlsxPartsStripped.length} XLSX ghosts stripped`;

  // Populate sheet selector
  els.sheetSelect.replaceChildren();
  sheets.forEach((sh, idx) => {
    const opt = document.createElement('option');
    opt.value = String(idx);
    opt.textContent = sh.state && sh.state !== 'visible' ? `${sh.name} (${sh.state})` : sh.name;
    els.sheetSelect.appendChild(opt);
  });
  els.sheetSelect.classList.toggle('hidden', sheets.length <= 1);

  const firstHeaderRow = sheets[0]?.headerRowIndex ?? 0;
  els.headerRowInput.value = String(firstHeaderRow + 1);

  renderRulesPanel(receipt);
  renderPreviewTable();

  // Warnings panel
  const warnings = receipt.warnings || [];
  els.warningsList.replaceChildren();
  els.warningsCount.textContent = String(warnings.length);
  if (warnings.length > 0) {
    els.warningsPanel.classList.remove('hidden');
    for (const w of warnings) {
      const li = document.createElement('li');
      const loc = w.cellCoord ? `${w.sheet ? `${w.sheet}!` : ''}${w.cellCoord}: ` : '';
      li.textContent = `${loc}${stripBidiControls(w.message)}`;
      els.warningsList.appendChild(li);
    }
  } else {
    els.warningsPanel.classList.add('hidden');
  }

  els.receiptBox.textContent = JSON.stringify(receipt, null, 2);
}

async function runCsvScrub({ rawRows, delimiter, inputLen, fileName, ext, isSyntheticDemo, headerRowOverride }) {
  const res = scrubSheetMatrix({
    sheetName: 'Sheet1',
    rows: rawRows,
    headerRowOverride,
    ruleActions,
  });

  const cleanBytes = serializeCsvBytes(res.cleanRows, delimiter);
  const receipt = buildAuditReceipt({
    fileType: ext,
    isSyntheticDemo,
    inputBytes: inputLen,
    outputBytes: cleanBytes.byteLength,
    sheetCount: 1,
    rowsScanned: rawRows.length,
    columnsScanned: Math.max(...rawRows.map((r) => r.length), 0),
    cellsScanned: res.cellsScanned,
    cellsModified: res.cellsModified,
    countsByRuleId: res.countsByRuleId,
    formulaNeutralization: res.formulaStats,
    warnings: res.warnings,
  });

  const colCount = Math.max(res.headers.length, ...res.cleanRows.map((r) => r.length), 0);
  return {
    ext,
    isSyntheticDemo,
    fileName,
    outFilename: sanitizeFilename(fileName, ext),
    inputLen,
    cleanBytes,
    receipt,
    rawCsvRows: rawRows,
    delimiter,
    rawXlsxBytes: null,
    sheets: [{
      name: 'Sheet1',
      state: 'visible',
      headerRowIndex: res.headerRowIndex,
      headers: res.headers,
      rows: res.cleanRows,
      flaggedCoords: new Set(
        res.findings.flatMap((f) => (f.cells ? f.cells : f.cell ? [f.cell] : []))
      ),
      colLetters: Array.from({ length: colCount }, (_, i) => colIndexToLetter(i)),
    }],
  };
}

async function rerunCurrentScrub() {
  if (!currentSession) return;
  revokeBlobUrl();
  const hrInput = Math.max(0, (Number(els.headerRowInput.value) || 1) - 1);

  if (currentSession.ext === 'xlsx' && currentSession.rawXlsxBytes) {
    const activeSheet = currentSession.sheets[Number(els.sheetSelect.value) || 0];
    const override = activeSheet ? { [activeSheet.name]: hrInput } : {};
    const out = await scrubXlsxBytes(currentSession.rawXlsxBytes, {
      ruleActions,
      isSyntheticDemo: currentSession.isSyntheticDemo,
      headerRowOverride: override,
    });
    currentSession.cleanBytes = out.cleanBytes;
    currentSession.receipt = out.receipt;
    currentSession.sheets = out.sheets;
    renderSession();
    setActionStatus('Updated preview & clean XLSX bytes in memory.');
  } else if (currentSession.rawCsvRows) {
    currentSession = await runCsvScrub({
      rawRows: currentSession.rawCsvRows,
      delimiter: currentSession.delimiter,
      inputLen: currentSession.inputLen,
      fileName: currentSession.fileName,
      ext: currentSession.ext,
      isSyntheticDemo: currentSession.isSyntheticDemo,
      headerRowOverride: hrInput,
    });
    renderSession();
    setActionStatus('Updated preview & clean file bytes in memory.');
  }
}

async function processFileBytes(rawArrayBuffer, fileName, isSyntheticDemo = false) {
  setError('');
  setActionStatus('');
  revokeBlobUrl();
  els.scrubProgress.classList.remove('hidden');

  try {
    const bytes = new Uint8Array(rawArrayBuffer);
    const inputLen = bytes.byteLength;
    const ext = detectFileType(fileName);
    ruleActions = getDefaultRuleActions();

    if (ext === 'xlsx') {
      const out = await scrubXlsxBytes(bytes, { ruleActions, isSyntheticDemo });
      currentSession = {
        ext: 'xlsx',
        isSyntheticDemo,
        fileName,
        outFilename: sanitizeFilename(fileName, 'xlsx'),
        inputLen,
        cleanBytes: out.cleanBytes,
        receipt: out.receipt,
        rawCsvRows: null,
        delimiter: ',',
        // Keep bytes only in-session for live rule re-toggle; cleared immediately on Reset
        rawXlsxBytes: bytes.slice(),
        sheets: out.sheets,
      };
    } else {
      const parsed = parseCsvBytes(bytes, ext === 'tsv' ? { delimiter: '\t' } : {});
      currentSession = await runCsvScrub({
        rawRows: parsed.rows,
        delimiter: parsed.delimiter,
        inputLen,
        fileName,
        ext,
        isSyntheticDemo,
        headerRowOverride: null,
      });
    }

    // Drop reference to caller's unscrubbed buffer immediately
    rawArrayBuffer = null;

    renderSession();
    showStep(2);
  } catch (err) {
    setError(err?.message || 'Unable to parse spreadsheet safely.');
    showStep(1);
  } finally {
    els.scrubProgress.classList.add('hidden');
  }
}

function downloadCleanOutput() {
  if (!currentSession || !currentSession.cleanBytes) return;
  revokeBlobUrl();
  const mime = MIME_BY_EXT.get(currentSession.ext) || 'application/octet-stream';
  const blob = new Blob([currentSession.cleanBytes], { type: mime });
  const url = URL.createObjectURL(blob);
  activeBlobUrl = url;

  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = currentSession.outFilename;
  anchor.rel = 'noopener';
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();

  blobRevokeTimer = setTimeout(revokeBlobUrl, 65_000);
  setActionStatus(`Downloaded ${currentSession.outFilename} (${Math.round(currentSession.cleanBytes.byteLength / 1024) || 1} KB).`);
}

function resetApp() {
  revokeBlobUrl();
  if (currentSession) {
    currentSession.rawXlsxBytes = null;
    currentSession.rawCsvRows = null;
    currentSession.cleanBytes = null;
  }
  currentSession = null;
  els.fileInput.value = '';
  els.flaggedOnlyToggle.checked = false;
  setError('');
  setActionStatus('');
  showStep(1);
}

function wireEvents() {
  els.chooseFileBtn.addEventListener('click', () => els.fileInput.click());

  els.fileInput.addEventListener('change', async () => {
    const file = els.fileInput.files?.[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    await processFileBytes(buf, file.name, false);
  });

  els.loadSampleBtn.addEventListener('click', async () => {
    const sampleBytes = await buildSyntheticPayrollXlsxBytes();
    await processFileBytes(sampleBytes.buffer, 'Synthetic_Payroll_Q4.xlsx', true);
  });

  els.dropZone.addEventListener('dragover', (e) => {
    e.preventDefault();
    els.dropZone.classList.add('drag-over');
  });
  els.dropZone.addEventListener('dragleave', () => {
    els.dropZone.classList.remove('drag-over');
  });
  els.dropZone.addEventListener('drop', async (e) => {
    e.preventDefault();
    els.dropZone.classList.remove('drag-over');
    const file = e.dataTransfer?.files?.[0];
    if (!file) return;
    const buf = await file.arrayBuffer();
    await processFileBytes(buf, file.name, false);
  });

  els.resetBtn.addEventListener('click', resetApp);
  els.downloadBtn.addEventListener('click', downloadCleanOutput);
  els.applyHeaderRowBtn.addEventListener('click', async () => {
    await rerunCurrentScrub();
  });
  els.sheetSelect.addEventListener('change', renderPreviewTable);
  els.flaggedOnlyToggle.addEventListener('change', renderPreviewTable);

  els.copyReceiptBtn.addEventListener('click', async () => {
    if (!currentSession) return;
    try {
      await navigator.clipboard.writeText(els.receiptBox.textContent);
      setActionStatus('Audit Receipt JSON copied (0 raw PII).');
    } catch {
      setActionStatus('Select the JSON box manually to copy.');
    }
  });
}

wireEvents();
showStep(1);
