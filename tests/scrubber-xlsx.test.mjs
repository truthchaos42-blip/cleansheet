import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  sanitizeFilename,
  scrubCell,
  scrubSheetMatrix,
} from '../js/scrubber.js';
import {
  buildSyntheticPayrollXlsxBytes,
  scrubXlsxBytes,
} from '../js/xlsx-scrub.js';
import { unzipStrict } from '../js/xlsx-zip.js';

const corpus = JSON.parse(
  fs.readFileSync(new URL('./fixtures/spreadsheet_corpus.json', import.meta.url), 'utf8')
);
const dec = new TextDecoder('utf-8');

test('Masamune Excel numeric quirk assertions on scrubCell', () => {
  assert.equal(scrubCell({ col: 'DOB', raw: '31149', numFmtId: 14, mode: 'mask' }), '[REDACTED_DOB]');
  assert.equal(scrubCell({ col: 'ABA_Routing', raw: '21000021', mode: 'last4' }), '*****0021');
  assert.equal(scrubCell({ col: 'SSN', raw: '1.23457E+08', mode: 'mask' }), '[REDACTED_SSN]');
  assert.equal(scrubCell({ col: 'SSN', raw: '123', mode: 'last4' }), '***');
});

test('sanitizeFilename blocks traversal, BiDi override, and Windows reserved device names', () => {
  assert.equal(sanitizeFilename('../../\u202ECON.xlsx', 'xlsx'), 'file_CON-cleansheet.xlsx');
  assert.equal(sanitizeFilename('payroll.csv', 'csv'), 'payroll-cleansheet.csv');
  assert.equal(sanitizeFilename('NUL.tsv', 'tsv'), 'file_NUL-cleansheet.tsv');
});

test('OPC allowlist scrubXlsxBytes drops ghost parts, prunes XML refs, scrubs veryHidden split-run SSN, and emits zero-PII receipt', async () => {
  const synthBytes = await buildSyntheticPayrollXlsxBytes();
  const res = await scrubXlsxBytes(synthBytes, {
    isSyntheticDemo: true,
    ruleActions: { ssn: 'last4' },
  });

  const outZip = await unzipStrict(res.cleanBytes);

  // Ghost parts MUST be absent
  assert.equal(outZip.has('xl/pivotCache/pivotCacheRecords1.xml'), false);
  assert.equal(outZip.has('customXml/item1.xml'), false);
  assert.equal(outZip.has('xl/persons/person.xml'), false);
  assert.equal(outZip.has('xl/comments1.xml'), false);
  assert.equal(outZip.has('xl/calcChain.xml'), false);
  assert.equal(outZip.has('xl/externalLinks/externalLink1.xml'), false);
  assert.equal(outZip.has('xl/printerSettings/printerSettings1.bin'), false);

  const ctXml = dec.decode(outZip.get('[Content_Types].xml'));
  assert.doesNotMatch(ctXml, /calcChain|comments|pivotCache|externalLink|printerSettings/i);

  const s1Xml = dec.decode(outZip.get('xl/worksheets/sheet1.xml'));
  assert.doesNotMatch(s1Xml, /<legacyDrawing|<f[\s>]|t="str"/);

  // HiddenSheet split-run SSN (123- + 45-6789) must be masked in rebuilt sharedStrings!
  const outSs = dec.decode(outZip.get('xl/sharedStrings.xml'));
  assert.ok(outSs.includes('***-**-6789'), 'expected split-run SSN masked to ***-**-6789');
  assert.ok(!outSs.includes('123-45-6789'));
  assert.ok(!outSs.includes('ORPHAN_DELETED_SSN'));
  assert.ok(!outSs.includes('sarah.payroll@example.org'));
  assert.ok(outSs.includes("'=HYPERLINK") || outSs.includes("'HYPERLINK"));

  // Zero raw PII inside Audit Receipt JSON
  const receiptJson = JSON.stringify(res.receipt);
  assert.equal(res.receipt.zeroPiiAttestation, true);
  assert.ok(!receiptJson.includes('Jordan Alvarez'));
  assert.ok(!receiptJson.includes('246-81-3579'));
  assert.ok(!receiptJson.includes('9844120073'));
  assert.ok(!receiptJson.includes('sarah.payroll@example.org'));
  assert.ok(res.receipt.summary.xlsxOrphanStringsPurged >= 2);
});

test('all 14 spreadsheet_corpus.json cases pass (excluding archive-level TC07 tested above)', () => {
  assert.equal(corpus.length, 14);
  for (const tc of corpus) {
    if (tc.id === 'TC07_xlsx_shared_strings_orphan_and_ghosts') continue;
    const rows = [tc.headers, ...tc.rows];
    const res = scrubSheetMatrix({ sheetName: 'Sheet1', rows });
    const triggeredRules = new Set(Object.keys(res.countsByRuleId));

    for (const forbidden of tc.mustNotFlag || []) {
      assert.ok(!triggeredRules.has(forbidden), `${tc.id}: mustNotFlag triggered "${forbidden}"`);
    }

    for (const exp of tc.expectedFindings || []) {
      assert.ok(
        triggeredRules.has(exp.ruleId),
        `${tc.id}: expected rule "${exp.ruleId}" (got: ${[...triggeredRules].join(', ')})`
      );
      if (exp.warningCode) {
        const wCodes = new Set(res.warnings.map((w) => w.code));
        assert.ok(wCodes.has(exp.warningCode), `${tc.id}: expected warning ${exp.warningCode}`);
      }
    }

    if ((tc.expectedFindings || []).length === 0) {
      assert.equal(res.cellsModified, 0, `${tc.id}: benign case modified ${res.cellsModified} cells`);
    }
  }
});
