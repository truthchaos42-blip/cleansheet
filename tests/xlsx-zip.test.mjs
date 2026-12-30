import test from 'node:test';
import assert from 'node:assert/strict';
import {
  crc32,
  sniffAndUnzip,
  unzipStrict,
  zipEntries,
} from '../js/xlsx-zip.js';

const enc = new TextEncoder();

async function deflateBytes(raw) {
  const cs = new CompressionStream('deflate-raw');
  const w = cs.writable.getWriter();
  const r = cs.readable.getReader();
  const wp = (async () => { await w.write(raw); await w.close(); })();
  const chunks = [];
  let len = 0;
  while (true) {
    const { value, done } = await r.read();
    if (done) break;
    chunks.push(value);
    len += value.byteLength;
  }
  await wp;
  const out = new Uint8Array(len);
  let off = 0;
  for (const c of chunks) { out.set(c, off); off += c.byteLength; }
  return out;
}

function buildCustomZip(entries) {
  const locals = [];
  const cds = [];
  let off = 0;
  for (const e of entries) {
    const nb = enc.encode(e.name);
    const lfh = new Uint8Array(30 + nb.length);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, 0x04034b50, true);
    lv.setUint16(4, 20, true);
    lv.setUint16(6, e.gpFlags ?? 0x0800, true);
    lv.setUint16(8, e.method ?? 0, true);
    lv.setUint32(14, e.bit3 ? 0 : (e.crc ?? crc32(e.raw)), true);
    lv.setUint32(18, e.bit3 ? 0 : e.comp.length, true);
    lv.setUint32(22, e.bit3 ? 0 : e.raw.length, true);
    lv.setUint16(26, nb.length, true);
    lfh.set(nb, 30);

    const dd = e.bit3 ? new Uint8Array(16) : new Uint8Array(0);
    if (e.bit3) {
      const dv = new DataView(dd.buffer);
      dv.setUint32(0, 0x08074b50, true);
      dv.setUint32(4, e.crc ?? crc32(e.raw), true);
      dv.setUint32(8, e.comp.length, true);
      dv.setUint32(12, e.raw.length, true);
    }

    locals.push(lfh, e.comp, dd);

    const cd = new Uint8Array(46 + nb.length);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, e.gpFlags ?? 0x0800, true);
    cv.setUint16(10, e.method ?? 0, true);
    cv.setUint32(16, e.crc ?? crc32(e.raw), true);
    cv.setUint32(20, e.comp.length, true);
    cv.setUint32(24, e.raw.length, true);
    cv.setUint16(28, nb.length, true);
    cv.setUint32(42, off, true);
    cd.set(nb, 46);
    cds.push(cd);

    off += lfh.length + e.comp.length + dd.length;
  }
  const cdSize = cds.reduce((a, b) => a + b.length, 0);
  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, off, true);

  const total = off + cdSize + 22;
  const out = new Uint8Array(total);
  let p = 0;
  for (const part of [...locals, ...cds, eocd]) { out.set(part, p); p += part.length; }
  return out;
}

test('rejects 10KB-to-60MB deflate ZIP bomb cleanly via chunk limiter', async () => {
  const huge = new Uint8Array(60 * 1024 * 1024); // all zeros -> compresses tiny
  const comp = await deflateBytes(huge);
  const bomb = buildCustomZip([{
    name: 'xl/worksheets/sheet1.xml',
    method: 8,
    raw: huge,
    comp,
    crc: crc32(huge),
  }]);
  assert.ok(comp.byteLength < 100 * 1024, `expected tiny bomb compressed, got ${comp.byteLength}`);
  await assert.rejects(() => unzipStrict(bomb), /ERR_ZIP_BOMB/);
});

test('rejects Zip-Slip traversal and case-insensitive duplicate parts', async () => {
  const raw = enc.encode('<workbook/>');
  const slipZip = buildCustomZip([{ name: '../xl/workbook.xml', method: 0, raw, comp: raw }]);
  await assert.rejects(() => unzipStrict(slipZip), /ERR_ZIP_SLIP/);

  const dupZip = buildCustomZip([
    { name: 'xl/sharedStrings.xml', method: 0, raw, comp: raw },
    { name: 'xl/SharedStrings.xml', method: 0, raw, comp: raw },
  ]);
  await assert.rejects(() => unzipStrict(dupZip), /ERR_ZIP_DUP_PART/);
});

test('supports GP Bit 3 streaming Data Descriptor and Method 0 STORED entries', async () => {
  const raw = enc.encode('<sst/>');
  const bit3Zip = buildCustomZip([{
    name: 'xl/sharedStrings.xml',
    method: 0,
    gpFlags: 0x0808,
    bit3: true,
    raw,
    comp: raw,
  }]);
  const map = await unzipStrict(bit3Zip);
  assert.equal(new TextDecoder().decode(map.get('xl/sharedStrings.xml')), '<sst/>');
});

test('rejects OLE2 legacy/encrypted .xls and macro .xlsm workbooks', async () => {
  const ole2 = new Uint8Array([0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]);
  await assert.rejects(() => sniffAndUnzip(ole2), /ERR_ENCRYPTED_OR_LEGACY_XLS/);

  const raw = enc.encode('macro');
  const xlsm = buildCustomZip([{ name: 'xl/vbaProject.bin', method: 0, raw, comp: raw }]);
  await assert.rejects(() => unzipStrict(xlsm), /ERR_MACRO_WORKBOOK_UNSUPPORTED/);
});

test('zipEntries emits deterministic fixed DOS timestamp 1980-01-01 00:00:00', async () => {
  const z = await zipEntries(new Map([['a.xml', enc.encode('<ok/>')]]));
  const v = new DataView(z.buffer);
  assert.equal(v.getUint16(10, true), 0x0000); // DOS time
  assert.equal(v.getUint16(12, true), 0x0021); // DOS date 1980-01-01
  const back = await unzipStrict(z);
  assert.equal(new TextDecoder().decode(back.get('a.xml')), '<ok/>');
});
