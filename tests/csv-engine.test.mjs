import test from 'node:test';
import assert from 'node:assert/strict';
import {
  neutralizeCell,
  parseCsvBytes,
  serializeCsvBytes,
} from '../js/csv-engine.js';

const enc = new TextEncoder();

function utf16LeBomBytes(str) {
  const out = new Uint8Array(2 + str.length * 2);
  out[0] = 0xff;
  out[1] = 0xfe;
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    out[2 + i * 2] = code & 0xff;
    out[2 + i * 2 + 1] = code >> 8;
  }
  return out;
}

test('neutralizes all Masamune formula-injection bypasses', () => {
  const evilList = [
    '=1+1',
    "  =cmd|'/C calc'!A0",
    '\uFEFF=1+1',
    '\t=1+1',
    '\n=1+1',
    '＝SUM(1)',
    '-450.25+cmd|x',
    '-450.25\n=1+1',
    '-(450.25)',
    '+1-555-234-5678',
  ];
  for (const evil of evilList) {
    assert.match(neutralizeCell(evil), /^'/, `expected leading quote for ${JSON.stringify(evil)}`);
  }
  assert.equal(neutralizeCell('safe\r=HYPERLINK(1)').includes('\r='), false);
});

test('exempts legitimate negative/positive accounting literals', () => {
  for (const ok of ['-450.25', '-$450.25', '-€1,234.56', '-0.05%', '-1.23E-04']) {
    assert.equal(neutralizeCell(ok), ok, `should not neutralize accounting literal ${ok}`);
  }
});

test('handles UTF-16 LE BOM, sep= directive, unclosed quotes, and UTF-8 BOM export', () => {
  const u16 = parseCsvBytes(utf16LeBomBytes('SSN,Name\r\n123-45-6789,Ana\r\n'));
  assert.deepEqual(u16.rows, [['SSN', 'Name'], ['123-45-6789', 'Ana']]);

  const sep = parseCsvBytes(enc.encode('sep=;\r\n"A,B";C\r\n1;2'));
  assert.equal(sep.delimiter, ';');
  assert.deepEqual(sep.rows, [['A,B', 'C'], ['1', '2']]);

  assert.throws(() => parseCsvBytes(enc.encode('"unclosed,quote')), /ERR_CSV_UNCLOSED_QUOTE/);

  const trailing = parseCsvBytes(enc.encode('a,b,\r\n1,2,3\r\n'));
  assert.deepEqual(trailing.rows, [['a', 'b', ''], ['1', '2', '3']]);

  const exported = serializeCsvBytes([['A', 'B'], ['1', '2']], ',');
  assert.equal(exported[0], 0xef);
  assert.equal(exported[1], 0xbb);
  assert.equal(exported[2], 0xbf);
});
