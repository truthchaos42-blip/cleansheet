/**
 * CleanSheet v1.0 — Strict OPC-Allowlist XLSX Scrubber & Synthetic Payroll Generator
 * Shared pure-JS XML parser (identical across browser & Node), scrubs hidden/veryHidden sheets,
 * concatenates rich-text <r><t> split-runs before scrubbing, strips ALL <f> formulas,
 * rebuilds xl/sharedStrings.xml strictly from surviving cells, drops all non-allowlisted
 * ghost parts (pivotCache, customXml, persons, comments, externalLinks, printerSettings,
 * calcChain, drawings, tables, thumbnails), and prunes [Content_Types].xml & .rels.
 */

import { unzipStrict, zipEntries } from './xlsx-zip.js';
import {
  collectTextContent,
  createElement,
  createTextNode,
  findChild,
  findChildren,
  getLocalName,
  parseXmlStrict,
  serializeXml,
} from './xml-strict.js';
import {
  buildAuditReceipt,
  colIndexToLetter,
  scrubSheetMatrix,
} from './scrubber.js';
import { getDefaultRuleActions } from './scrub-rules.js';

const UTF8_DEC = new TextDecoder('utf-8');
const UTF8_ENC = new TextEncoder();

const WORKSHEET_STRIP_TAGS = new Set([
  'legacyDrawing',
  'legacyDrawingHF',
  'drawing',
  'tableParts',
  'hyperlinks',
  'extLst',
  'headerFooter',
  'dataValidations',
  'conditionalFormatting',
  'phoneticPr',
  'ignoredErrors',
]);

const WORKBOOK_STRIP_TAGS = new Set([
  'definedNames',
  'externalReferences',
  'extLst',
]);

function colLettersToIndex(letters) {
  let idx = 0;
  for (let i = 0; i < letters.length; i += 1) {
    idx = idx * 26 + (letters.charCodeAt(i) - 64);
  }
  return idx - 1;
}

function parseCellCoord(coord) {
  const m = /^([A-Z]{1,3})([1-9][0-9]*)$/.exec(String(coord || '').toUpperCase());
  if (!m) return null;
  return { col: colLettersToIndex(m[1]), row: parseInt(m[2], 10) - 1 };
}

function normalizeZipTarget(baseDir, target) {
  if (!target) return '';
  if (target.startsWith('/')) return target.slice(1);
  const combined = baseDir ? `${baseDir}/${target}` : target;
  const parts = combined.split('/');
  const resolved = [];
  for (const part of parts) {
    if (!part || part === '.') continue;
    if (part === '..') resolved.pop();
    else resolved.push(part);
  }
  return resolved.join('/');
}

function buildCaseInsensitiveMap(map) {
  const lookup = new Map();
  for (const [k, v] of map.entries()) {
    lookup.set(k.toLowerCase(), { name: k, bytes: v });
  }
  return lookup;
}

function readXmlFromZip(ciMap, path) {
  const entry = ciMap.get(path.toLowerCase());
  if (!entry) return null;
  return parseXmlStrict(UTF8_DEC.decode(entry.bytes));
}

function parseStyles(ciMap) {
  const numFmts = new Map();
  const xfList = [];
  const root = readXmlFromZip(ciMap, 'xl/styles.xml');
  if (!root) return { numFmts, xfList };

  const numFmtsNode = findChild(root, 'numFmts');
  if (numFmtsNode) {
    for (const nf of findChildren(numFmtsNode, 'numFmt')) {
      const id = Number(nf.attrs.numFmtId);
      if (Number.isInteger(id)) {
        numFmts.set(id, nf.attrs.formatCode || '');
      }
    }
  }

  const cellXfsNode = findChild(root, 'cellXfs');
  if (cellXfsNode) {
    for (const xf of findChildren(cellXfsNode, 'xf')) {
      const id = Number(xf.attrs.numFmtId ?? 0);
      xfList.push({
        numFmtId: Number.isInteger(id) ? id : 0,
        numFmtCode: numFmts.get(id) || '',
      });
    }
  }

  return { numFmts, xfList };
}

function parseSharedStrings(ciMap) {
  const root = readXmlFromZip(ciMap, 'xl/sharedStrings.xml');
  if (!root) return [];
  const list = [];
  for (const si of findChildren(root, 'si')) {
    list.push(collectTextContent(si));
  }
  return list;
}

function buildMinimalCoreXml() {
  const fixed = '1980-01-01T00:00:00Z';
  const root = createElement('cp:coreProperties', {
    'xmlns:cp': 'http://schemas.openxmlformats.org/package/2006/metadata/core-properties',
    'xmlns:dc': 'http://purl.org/dc/elements/1.1/',
    'xmlns:dcterms': 'http://purl.org/dc/terms/',
    'xmlns:xsi': 'http://www.w3.org/2001/XMLSchema-instance',
  }, [
    createElement('dc:creator', null, []),
    createElement('cp:lastModifiedBy', null, []),
    createElement('dcterms:created', { 'xsi:type': 'dcterms:W3CDTF' }, [createTextNode(fixed)]),
    createElement('dcterms:modified', { 'xsi:type': 'dcterms:W3CDTF' }, [createTextNode(fixed)]),
  ]);
  return UTF8_ENC.encode(serializeXml(root));
}

function buildMinimalAppXml() {
  const root = createElement('Properties', {
    xmlns: 'http://schemas.openxmlformats.org/officeDocument/2006/extended-properties',
  }, [
    createElement('Application', null, [createTextNode('CleanSheet')]),
  ]);
  return UTF8_ENC.encode(serializeXml(root));
}

function buildSharedStringsXml(strings) {
  const siNodes = strings.map((s) => createElement('si', null, [createElement('t', null, [createTextNode(s)])]));
  const root = createElement('sst', {
    xmlns: 'http://schemas.openxmlformats.org/spreadsheetml/2006/main',
    count: String(strings.length),
    uniqueCount: String(strings.length),
  }, siNodes);
  return UTF8_ENC.encode(serializeXml(root));
}

function mergeCounts(target, source) {
  for (const [k, v] of Object.entries(source)) {
    if (!target[k]) {
      target[k] = { detected: 0, modified: 0, actionApplied: v.actionApplied };
    }
    target[k].detected += v.detected;
    target[k].modified += v.modified;
  }
}

function classifyDroppedPartRule(path) {
  const lower = path.toLowerCase();
  if (/^xl\/(?:comments\d+\.xml|threadedcomments\/|persons\/)/.test(lower)) return 'xlsx_comments';
  if (/^docprops\/(?:core|app|custom)\.xml$/.test(lower)) return 'xlsx_doc_props';
  return 'xlsx_calc_chain';
}

export async function scrubXlsxBytes(inputBytes, options = {}) {
  const actions = { ...getDefaultRuleActions(), ...(options.ruleActions || {}) };
  const inputLen = inputBytes.byteLength ?? inputBytes.length ?? 0;

  const zipMap = await unzipStrict(inputBytes);
  const ciMap = buildCaseInsensitiveMap(zipMap);

  const wbRoot = readXmlFromZip(ciMap, 'xl/workbook.xml');
  if (!wbRoot) {
    throw new Error('ERR_INVALID_XLSX: missing xl/workbook.xml');
  }
  const wbRelsRoot = readXmlFromZip(ciMap, 'xl/_rels/workbook.xml.rels');
  const wbPr = findChild(wbRoot, 'workbookPr');
  const date1904 = wbPr?.attrs?.date1904 === '1' || wbPr?.attrs?.date1904 === 'true';

  const { xfList } = parseStyles(ciMap);
  const origSharedStrings = parseSharedStrings(ciMap);
  const referencedOrigSs = new Set();

  // Map rId -> target path from workbook.xml.rels
  const ridToTarget = new Map();
  if (wbRelsRoot) {
    for (const rel of findChildren(wbRelsRoot, 'Relationship')) {
      const id = rel.attrs.Id;
      const target = rel.attrs.Target || '';
      if (id && target) {
        ridToTarget.set(id, normalizeZipTarget('xl', target));
      }
    }
  }

  // Gather ALL sheets (including hidden & veryHidden!)
  const sheetsNode = findChild(wbRoot, 'sheets');
  const sheetDescriptors = [];
  if (sheetsNode) {
    for (const sh of findChildren(sheetsNode, 'sheet')) {
      const rid = sh.attrs['r:id'] || sh.attrs.id || '';
      const target = ridToTarget.get(rid);
      if (target && ciMap.has(target.toLowerCase())) {
        sheetDescriptors.push({
          name: sh.attrs.name || 'Sheet',
          state: sh.attrs.state || 'visible',
          path: ciMap.get(target.toLowerCase()).name,
        });
      }
    }
  }

  // Fallback: pick up any unlinked worksheet XML inside xl/worksheets/
  const listedPaths = new Set(sheetDescriptors.map((s) => s.path.toLowerCase()));
  for (const [entryName] of zipMap.entries()) {
    const lower = entryName.toLowerCase();
    if (/^xl\/worksheets\/sheet\d+\.xml$/.test(lower) && !listedPaths.has(lower)) {
      sheetDescriptors.push({ name: entryName.split('/').pop(), state: 'hidden', path: entryName });
    }
  }

  const outMap = new Map();
  const keptLower = new Set();
  const markKept = (path, bytes) => {
    outMap.set(path, bytes);
    keptLower.add(path.toLowerCase());
  };

  // Fresh sharedStrings pool built strictly from surviving cells
  const newSharedStrings = [];
  const newSsIndexByVal = new Map();
  const allocSharedString = (str) => {
    const existing = newSsIndexByVal.get(str);
    if (existing !== undefined) return existing;
    const idx = newSharedStrings.length;
    newSharedStrings.push(str);
    newSsIndexByVal.set(str, idx);
    return idx;
  };

  const previewSheets = [];
  const allFindings = [];
  const allWarnings = [];
  const allCounts = {};
  let totalRowsScanned = 0;
  let maxColsScanned = 0;
  let totalCellsScanned = 0;
  let totalCellsModified = 0;
  let totalPrefixesNeutralized = 0;
  let totalDdeStripped = 0;
  let totalFormulaNodesFlattened = 0;

  // Scrub every worksheet
  for (const desc of sheetDescriptors) {
    const wsRoot = readXmlFromZip(ciMap, desc.path);
    if (!wsRoot) continue;
    const sheetData = findChild(wsRoot, 'sheetData');
    if (!sheetData) {
      markKept(desc.path, UTF8_ENC.encode(serializeXml(wsRoot)));
      continue;
    }

    const rowNodes = findChildren(sheetData, 'row');
    const matrix = [];
    const cellMeta = new Map();
    const cellNodeByKey = new Map();
    const cellInfoByKey = new Map();
    let maxRow = -1;
    let maxCol = -1;

    for (let ri = 0; ri < rowNodes.length; ri += 1) {
      const rNode = rowNodes[ri];
      const rAttrNum = Number(rNode.attrs.r);
      const fallbackRowIdx = Number.isInteger(rAttrNum) && rAttrNum > 0 ? rAttrNum - 1 : ri;

      const cNodes = findChildren(rNode, 'c');
      for (let ci = 0; ci < cNodes.length; ci += 1) {
        const cNode = cNodes[ci];
        const parsedCoord = parseCellCoord(cNode.attrs.r);
        const rowIdx = parsedCoord ? parsedCoord.row : fallbackRowIdx;
        const colIdx = parsedCoord ? parsedCoord.col : ci;
        if (rowIdx > maxRow) maxRow = rowIdx;
        if (colIdx > maxCol) maxCol = colIdx;

        const tAttr = cNode.attrs.t || '';
        const sAttr = cNode.attrs.s;
        const xf = sAttr !== undefined ? xfList[Number(sAttr)] : null;
        const fNode = findChild(cNode, 'f');
        const vNode = findChild(cNode, 'v');
        const isNode = findChild(cNode, 'is');

        let logicalVal = '';
        if (tAttr === 's' && vNode) {
          const ssIdx = Number(collectTextContent(vNode).trim());
          if (Number.isInteger(ssIdx) && ssIdx >= 0 && ssIdx < origSharedStrings.length) {
            referencedOrigSs.add(ssIdx);
            logicalVal = origSharedStrings[ssIdx];
          }
        } else if (tAttr === 'inlineStr' && isNode) {
          logicalVal = collectTextContent(isNode);
        } else if (vNode) {
          logicalVal = collectTextContent(vNode);
        }

        while (matrix.length <= rowIdx) matrix.push([]);
        matrix[rowIdx][colIdx] = logicalVal;

        const key = `${rowIdx}:${colIdx}`;
        cellMeta.set(key, {
          numFmtId: xf?.numFmtId ?? null,
          numFmtCode: xf?.numFmtCode ?? '',
        });
        cellNodeByKey.set(key, cNode);
        cellInfoByKey.set(key, {
          tAttr,
          hadFormula: Boolean(fNode),
          originalVal: logicalVal,
        });
      }
    }

    // Pad rectangular matrix rows cleanly
    const colCount = maxCol + 1;
    for (let r = 0; r < matrix.length; r += 1) {
      if (!matrix[r]) matrix[r] = [];
      for (let c = 0; c < colCount; c += 1) {
        if (matrix[r][c] === undefined) matrix[r][c] = '';
      }
    }

    const res = scrubSheetMatrix({
      sheetName: desc.name,
      rows: matrix,
      cellMeta,
      headerRowOverride: options.headerRowOverride?.[desc.name] ?? null,
      ruleActions: actions,
      date1904,
    });

    totalRowsScanned += matrix.length;
    if (colCount > maxColsScanned) maxColsScanned = colCount;
    totalCellsScanned += res.cellsScanned;
    totalCellsModified += res.cellsModified;
    totalPrefixesNeutralized += res.formulaStats.prefixesNeutralized;
    totalDdeStripped += res.formulaStats.ddePayloadsStripped;
    mergeCounts(allCounts, res.countsByRuleId);
    allFindings.push(...res.findings);
    allWarnings.push(...res.warnings);

    // Rewrite every cell node in AST
    for (const [key, cNode] of cellNodeByKey.entries()) {
      const [rStr, cStr] = key.split(':');
      const rIdx = Number(rStr);
      const cIdx = Number(cStr);
      const info = cellInfoByKey.get(key);
      const scrubbed = res.cleanRows[rIdx]?.[cIdx] ?? '';
      const wasModified = scrubbed !== info.originalVal;

      // Strip cm attribute & ALL <f> formula nodes
      delete cNode.attrs.cm;
      const hadF = cNode.children.some((ch) => ch.type === 'element' && getLocalName(ch.name) === 'f');
      if (hadF) {
        totalFormulaNodesFlattened += 1;
      }

      const needsStringRewrite =
        wasModified ||
        info.tAttr === 's' ||
        info.tAttr === 'inlineStr' ||
        info.tAttr === 'str' ||
        hadF;

      if (needsStringRewrite) {
        // Ensure t="str" never survives without <f>
        if (!scrubbed) {
          delete cNode.attrs.t;
          cNode.children = [];
        } else if (
          !wasModified &&
          info.tAttr === '' &&
          !hadF &&
          /^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(scrubbed)
        ) {
          cNode.children = [createElement('v', null, [createTextNode(scrubbed)])];
        } else {
          const newIdx = allocSharedString(scrubbed);
          cNode.attrs.t = 's';
          cNode.children = [createElement('v', null, [createTextNode(String(newIdx))])];
        }
      }
    }

    // Remove unsafe / dangling worksheet nodes (<legacyDrawing>, <drawing>, <tableParts>, <hyperlinks>, <extLst>, <headerFooter>, etc.)
    wsRoot.children = wsRoot.children.filter(
      (ch) => !(ch.type === 'element' && WORKSHEET_STRIP_TAGS.has(getLocalName(ch.name)))
    );

    markKept(desc.path, UTF8_ENC.encode(serializeXml(wsRoot)));

    previewSheets.push({
      name: desc.name,
      state: desc.state,
      headerRowIndex: res.headerRowIndex,
      headers: res.headers,
      rows: res.cleanRows,
      flaggedCoords: new Set(
        res.findings.flatMap((f) => (f.cells ? f.cells : f.cell ? [f.cell] : []))
      ),
      colLetters: Array.from({ length: colCount }, (_, i) => colIndexToLetter(i)),
    });
  }

  // Compute orphaned sharedStrings purged
  const orphanCount = Math.max(0, origSharedStrings.length - referencedOrigSs.size);
  const hiddenXlsxPartsStripped = [];

  if (orphanCount > 0) {
    hiddenXlsxPartsStripped.push('xl/sharedStrings.xml#orphans');
    allWarnings.push({
      code: 'SHARED_STRINGS_ORPHAN_PURGED',
      severity: 'warn',
      message: `Purged ${orphanCount} unreferenced orphan string(s) from xl/sharedStrings.xml.`,
    });
    if (!allCounts.xlsx_shared_strings_orphan) {
      allCounts.xlsx_shared_strings_orphan = { detected: 0, modified: 0, actionApplied: 'strip_part' };
    }
    allCounts.xlsx_shared_strings_orphan.detected += orphanCount;
    allCounts.xlsx_shared_strings_orphan.modified += orphanCount;
  }

  // Always emit fresh rebuilt sharedStrings.xml, minimal core.xml, and minimal app.xml
  markKept('xl/sharedStrings.xml', buildSharedStringsXml(newSharedStrings));
  markKept('docProps/core.xml', buildMinimalCoreXml());
  markKept('docProps/app.xml', buildMinimalAppXml());

  // Scrub workbook.xml (<definedNames>, <externalReferences>, <extLst>)
  wbRoot.children = wbRoot.children.filter(
    (ch) => !(ch.type === 'element' && WORKBOOK_STRIP_TAGS.has(getLocalName(ch.name)))
  );
  markKept('xl/workbook.xml', UTF8_ENC.encode(serializeXml(wbRoot)));

  // Preserve allowlisted xl/styles.xml and xl/theme/*
  for (const [entryName, entryBytes] of zipMap.entries()) {
    const lower = entryName.toLowerCase();
    if (lower === 'xl/styles.xml' || lower.startsWith('xl/theme/')) {
      markKept(entryName, entryBytes);
    }
  }

  // Record every dropped non-allowlisted part (denylist replaced by strict OPC allowlist!)
  const ALWAYS_REWRITTEN = new Set([
    '[content_types].xml',
    '_rels/.rels',
    'xl/_rels/workbook.xml.rels',
    'xl/sharedstrings.xml',
  ]);
  for (const [entryName] of zipMap.entries()) {
    const lower = entryName.toLowerCase();
    if (lower === 'docprops/core.xml' || lower === 'docprops/app.xml') {
      hiddenXlsxPartsStripped.push(entryName);
      const rId = classifyDroppedPartRule(entryName);
      if (!allCounts[rId]) allCounts[rId] = { detected: 0, modified: 0, actionApplied: 'strip_part' };
      allCounts[rId].detected += 1;
      allCounts[rId].modified += 1;
      continue;
    }
    if (!keptLower.has(lower) && !ALWAYS_REWRITTEN.has(lower)) {
      hiddenXlsxPartsStripped.push(entryName);
      const rId = classifyDroppedPartRule(entryName);
      if (!allCounts[rId]) allCounts[rId] = { detected: 0, modified: 0, actionApplied: 'strip_part' };
      allCounts[rId].detected += 1;
      allCounts[rId].modified += 1;
    }
  }

  // Prune _rels/.rels strictly to kept parts
  const rootRels = createElement('Relationships', {
    xmlns: 'http://schemas.openxmlformats.org/package/2006/relationships',
  }, [
    createElement('Relationship', {
      Id: 'rId1',
      Type: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument',
      Target: 'xl/workbook.xml',
    }),
    createElement('Relationship', {
      Id: 'rId2',
      Type: 'http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties',
      Target: 'docProps/core.xml',
    }),
    createElement('Relationship', {
      Id: 'rId3',
      Type: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties',
      Target: 'docProps/app.xml',
    }),
  ]);
  markKept('_rels/.rels', UTF8_ENC.encode(serializeXml(rootRels)));

  // Prune xl/_rels/workbook.xml.rels strictly to kept parts + ensure sharedStrings rel
  const keptWbRels = [];
  let hasSsRel = false;
  let maxRelId = 1;
  if (wbRelsRoot) {
    for (const rel of findChildren(wbRelsRoot, 'Relationship')) {
      const target = normalizeZipTarget('xl', rel.attrs.Target || '');
      const mode = rel.attrs.TargetMode || '';
      if (mode === 'External') continue;
      if (!keptLower.has(target.toLowerCase())) continue;
      if (target.toLowerCase() === 'xl/sharedstrings.xml') hasSsRel = true;
      const m = /^rId(\d+)$/.exec(rel.attrs.Id || '');
      if (m) maxRelId = Math.max(maxRelId, Number(m[1]));
      keptWbRels.push(rel);
    }
  }
  if (!hasSsRel) {
    keptWbRels.push(createElement('Relationship', {
      Id: `rId${maxRelId + 1}`,
      Type: 'http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings',
      Target: 'sharedStrings.xml',
    }));
  }
  const cleanWbRels = createElement('Relationships', {
    xmlns: 'http://schemas.openxmlformats.org/package/2006/relationships',
  }, keptWbRels);
  markKept('xl/_rels/workbook.xml.rels', UTF8_ENC.encode(serializeXml(cleanWbRels)));

  // Rebuild [Content_Types].xml strictly from kept parts (zero dangling overrides!)
  const ctChildren = [
    createElement('Default', { Extension: 'rels', ContentType: 'application/vnd.openxmlformats-package.relationships+xml' }),
    createElement('Default', { Extension: 'xml', ContentType: 'application/xml' }),
    createElement('Override', { PartName: '/xl/workbook.xml', ContentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml' }),
    createElement('Override', { PartName: '/xl/sharedStrings.xml', ContentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml' }),
    createElement('Override', { PartName: '/docProps/core.xml', ContentType: 'application/vnd.openxmlformats-package.core-properties+xml' }),
    createElement('Override', { PartName: '/docProps/app.xml', ContentType: 'application/vnd.openxmlformats-officedocument.extended-properties+xml' }),
  ];
  for (const desc of sheetDescriptors) {
    ctChildren.push(createElement('Override', {
      PartName: `/${desc.path}`,
      ContentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml',
    }));
  }
  if (keptLower.has('xl/styles.xml')) {
    ctChildren.push(createElement('Override', {
      PartName: '/xl/styles.xml',
      ContentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml',
    }));
  }
  for (const path of outMap.keys()) {
    if (path.toLowerCase().startsWith('xl/theme/') && path.toLowerCase().endsWith('.xml')) {
      ctChildren.push(createElement('Override', {
        PartName: `/${path}`,
        ContentType: 'application/vnd.openxmlformats-officedocument.theme+xml',
      }));
    }
  }
  const ctRoot = createElement('Types', {
    xmlns: 'http://schemas.openxmlformats.org/package/2006/content-types',
  }, ctChildren);
  markKept('[Content_Types].xml', UTF8_ENC.encode(serializeXml(ctRoot)));

  const cleanBytes = await zipEntries(outMap);

  const receipt = buildAuditReceipt({
    fileType: 'xlsx',
    isSyntheticDemo: Boolean(options.isSyntheticDemo),
    inputBytes: inputLen,
    outputBytes: cleanBytes.byteLength,
    sheetCount: Math.max(1, sheetDescriptors.length),
    rowsScanned: totalRowsScanned,
    columnsScanned: maxColsScanned,
    cellsScanned: totalCellsScanned,
    cellsModified: totalCellsModified,
    xlsxOrphanStringsPurged: orphanCount,
    countsByRuleId: allCounts,
    hiddenXlsxPartsStripped,
    formulaNeutralization: {
      prefixesNeutralized: totalPrefixesNeutralized,
      ddePayloadsStripped: totalDdeStripped,
      xlsxFormulaNodesFlattened: totalFormulaNodesFlattened,
    },
    warnings: allWarnings,
  });

  return {
    cleanBytes,
    receipt,
    sheets: previewSheets,
    findings: allFindings,
  };
}

/**
 * Generates a realistic 2-sheet synthetic .xlsx payroll workbook in memory
 * (0 network bytes) packed with real PII quirks, formula injection, hidden sheets,
 * orphan sharedStrings, pivotCache, customXml, comments, calcChain, and author metadata.
 */
export async function buildSyntheticPayrollXlsxBytes() {
  const sharedStrings = [
    'Employee_Name', 'SSN', 'DOB', 'Routing_Number', 'Bank_Account', 'Gross_Wages', 'Adjustment', 'Memo',
    'Jordan Alvarez', '246-81-3579', '21000021', '1.23457E+11', '6450.00', '-$450.25', '=HYPERLINK("http://evil.invalid","Bonus")',
    'Morgan Vance', '1.23457E+08', '021000021', '9844120073', '5200.00', '($125.00)', 'Regular payroll',
    'ORPHAN_DELETED_SSN: 412-55-8891', 'ORPHAN_EMAIL: sarah.payroll@example.org',
    'Notes',
  ];

  const ssXml = buildSharedStringsXml(sharedStrings);

  // Sheet 1: Payroll_Q4 (includes t="s", numeric serial DOB numFmtId=14, <f> formula, <legacyDrawing>)
  const s1Xml = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
    '<sheetData>' +
    '<row r="1">' +
      '<c r="A1" t="s"><v>0</v></c>' +
      '<c r="B1" t="s"><v>1</v></c>' +
      '<c r="C1" t="s"><v>2</v></c>' +
      '<c r="D1" t="s"><v>3</v></c>' +
      '<c r="E1" t="s"><v>4</v></c>' +
      '<c r="F1" t="s"><v>5</v></c>' +
      '<c r="G1" t="s"><v>6</v></c>' +
      '<c r="H1" t="s"><v>7</v></c>' +
    '</row>' +
    '<row r="2">' +
      '<c r="A2" t="s"><v>8</v></c>' +
      '<c r="B2" t="s"><v>9</v></c>' +
      '<c r="C2" s="1"><v>31149</v></c>' +
      '<c r="D2"><v>21000021</v></c>' +
      '<c r="E2" t="s"><v>11</v></c>' +
      '<c r="F2"><v>6450.00</v></c>' +
      '<c r="G2" t="s"><v>13</v></c>' +
      '<c r="H2" t="str"><f>HYPERLINK("http://evil.invalid","Bonus")</f><v>=HYPERLINK("http://evil.invalid","Bonus")</v></c>' +
    '</row>' +
    '<row r="3">' +
      '<c r="A3" t="s"><v>15</v></c>' +
      '<c r="B3" t="s"><v>16</v></c>' +
      '<c r="C3" s="1"><v>32874</v></c>' +
      '<c r="D3" t="s"><v>17</v></c>' +
      '<c r="E3" t="s"><v>18</v></c>' +
      '<c r="F3"><v>5200.00</v></c>' +
      '<c r="G3" t="s"><v>20</v></c>' +
      '<c r="H3" t="s"><v>21</v></c>' +
    '</row>' +
    '</sheetData>' +
    '<legacyDrawing r:id="rId1"/>' +
    '</worksheet>'
  );

  // Sheet 2: veryHidden sheet with split-run rich-text SSN inside inlineStr!
  const s2Xml = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
    '<sheetData>' +
    '<row r="1"><c r="A1" t="s"><v>1</v></c><c r="B1" t="s"><v>24</v></c></row>' +
    '<row r="2"><c r="A2" t="inlineStr"><is><r><t>123-</t></r><r><t>45-6789</t></r></is></c><c r="B2" t="inlineStr"><is><t>_x003D_HYPERLINK("http://evil.invalid")</t></is></c></row>' +
    '</sheetData>' +
    '</worksheet>'
  );

  const wbXml = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
    '<sheets>' +
      '<sheet name="Payroll_Q4" sheetId="1" r:id="rId1"/>' +
      '<sheet name="HiddenSheet" sheetId="2" state="veryHidden" r:id="rId2"/>' +
    '</sheets>' +
    '<definedNames><definedName name="Secret">\'HiddenSheet\'!$A$2</definedName></definedNames>' +
    '</workbook>'
  );

  const wbRels = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
      '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
      '<Relationship Id="rId5" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/calcChain" Target="calcChain.xml"/>' +
    '</Relationships>'
  );

  const stylesXml = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
      '<cellXfs count="2">' +
        '<xf numFmtId="0"/>' +
        '<xf numFmtId="14"/>' +
      '</cellXfs>' +
    '</styleSheet>'
  );

  const rootRels = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>' +
    '</Relationships>'
  );

  const ctXml = UTF8_ENC.encode(
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
      '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
      '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
      '<Override PartName="/xl/calcChain.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.calcChain+xml"/>' +
      '<Override PartName="/xl/comments1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.comments+xml"/>' +
      '<Override PartName="/xl/pivotCache/pivotCacheRecords1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.pivotCacheRecords+xml"/>' +
      '<Override PartName="/xl/externalLinks/externalLink1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.externalLink+xml"/>' +
      '<Override PartName="/xl/printerSettings/printerSettings1.bin" ContentType="application/octet-stream"/>' +
    '</Types>'
  );

  const map = new Map([
    ['[Content_Types].xml', ctXml],
    ['_rels/.rels', rootRels],
    ['xl/workbook.xml', wbXml],
    ['xl/_rels/workbook.xml.rels', wbRels],
    ['xl/styles.xml', stylesXml],
    ['xl/sharedStrings.xml', ssXml],
    ['xl/worksheets/sheet1.xml', s1Xml],
    ['xl/worksheets/sheet2.xml', s2Xml],
    ['docProps/core.xml', UTF8_ENC.encode('<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/"><dc:creator>Sarah Payroll</dc:creator></cp:coreProperties>')],
    ['docProps/app.xml', UTF8_ENC.encode('<?xml version="1.0"?><Properties><Company>Aspen Demo LLC</Company><Manager>Confidential</Manager></Properties>')],
    ['xl/comments1.xml', UTF8_ENC.encode('<?xml version="1.0"?><comments><commentList><comment><text><t>Private SSN note 999-01-2345</t></text></comment></commentList></comments>')],
    ['xl/calcChain.xml', UTF8_ENC.encode('<?xml version="1.0"?><calcChain/>')],
    ['xl/pivotCache/pivotCacheRecords1.xml', UTF8_ENC.encode('<?xml version="1.0"?><pivotCacheRecords><r><s v="246-81-3579"/></r></pivotCacheRecords>')],
    ['customXml/item1.xml', UTF8_ENC.encode('<?xml version="1.0"?><DataMashup>secret-sql-conn</DataMashup>')],
    ['xl/persons/person.xml', UTF8_ENC.encode('<?xml version="1.0"?><personList><person displayName="Sarah" userId="sarah@example.org"/></personList>')],
    ['xl/externalLinks/externalLink1.xml', UTF8_ENC.encode('<?xml version="1.0"?><externalLink/>')],
    ['xl/printerSettings/printerSettings1.bin', new Uint8Array([0x55, 0x4e, 0x43, 0x00])],
  ]);

  return zipEntries(map);
}
