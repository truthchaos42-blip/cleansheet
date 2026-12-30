/**
 * CleanSheet v1.0 — Strict Zero-Dependency ZIP Reader/Writer for OOXML (.xlsx)
 * Central-Directory authoritative, manual chunk-reading DecompressionStream bomb limiter,
 * GP Bit 3 streaming Data Descriptor support, case-insensitive dup guard,
 * OLE2/ZIP64/macro/Zip-Slip fail-closed, fixed DOS timestamp 1980-01-01 00:00:00.
 */

export const MAX_ARCHIVE_BYTES = 25 * 1024 * 1024;
export const MAX_ENTRIES = 1000;
export const MAX_ENTRY_BYTES = 50 * 1024 * 1024;
export const MAX_TOTAL_EXTRACTED = 100 * 1024 * 1024;
export const MAX_RATIO = 100;
const RATIO_MIN_COMPRESSED = 10 * 1024;

const SIG_EOCD = 0x06054b50;
const SIG_CD = 0x02014b50;
const SIG_LFH = 0x04034b50;

// Precomputed IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i += 1) {
  let c = i;
  for (let k = 0; k < 8; k += 1) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i += 1) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
const UTF8_ENC = new TextEncoder();

function toUint8(input) {
  if (input instanceof Uint8Array) return input;
  if (input instanceof ArrayBuffer) return new Uint8Array(input);
  throw new TypeError('Expected Uint8Array or ArrayBuffer');
}

function validateEntryPath(rawName) {
  if (!rawName || rawName.length === 0) {
    throw new Error('ERR_ZIP_SLIP: empty entry path');
  }
  if (rawName.startsWith('/') || rawName.startsWith('\\') || rawName.includes('\\')) {
    throw new Error(`ERR_ZIP_SLIP: invalid path separator in ${rawName}`);
  }
  for (let i = 0; i < rawName.length; i += 1) {
    const code = rawName.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      throw new Error('ERR_ZIP_SLIP: control character in entry path');
    }
  }
  const parts = rawName.split('/');
  for (const part of parts) {
    if (part === '..') {
      throw new Error(`ERR_ZIP_SLIP: parent traversal in ${rawName}`);
    }
  }
  return rawName;
}

function findEocdOffset(bytes) {
  const minOffset = Math.max(0, bytes.length - 65557);
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  for (let i = bytes.length - 22; i >= minOffset; i -= 1) {
    if (view.getUint32(i, true) === SIG_EOCD) {
      const commentLen = view.getUint16(i + 20, true);
      if (i + 22 + commentLen === bytes.length) {
        return i;
      }
    }
  }
  return -1;
}

function concatChunks(chunks, totalLen) {
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const ch of chunks) {
    out.set(ch, offset);
    offset += ch.byteLength;
  }
  return out;
}

async function inflateRawBounded(compBytes, state, expectedUncompSize, compSize) {
  const ds = new DecompressionStream('deflate-raw');
  const writer = ds.writable.getWriter();
  const reader = ds.readable.getReader();

  let cancelled = false;
  // Feed compressed bytes asynchronously so backpressure never deadlocks small bombs
  const writePromise = (async () => {
    try {
      await writer.write(compBytes);
      await writer.close();
    } catch {
      // Expected if reader aborted early due to bomb limit
    }
  })();

  const chunks = [];
  let entryBytes = 0;

  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      entryBytes += value.byteLength;
      state.totalExtracted += value.byteLength;

      const overEntry = entryBytes > MAX_ENTRY_BYTES;
      const overTotal = state.totalExtracted > MAX_TOTAL_EXTRACTED;
      const overRatio =
        compSize > RATIO_MIN_COMPRESSED && entryBytes > compSize * MAX_RATIO;
      // Also stop early if stream expands far past declared CD uncompressed size
      const overDeclared =
        expectedUncompSize >= 0 && entryBytes > Math.max(expectedUncompSize + 65536, compSize * MAX_RATIO);

      if (overEntry || overTotal || overRatio || overDeclared) {
        cancelled = true;
        await reader.cancel().catch(() => {});
        await writer.abort().catch(() => {});
        throw new Error('ERR_ZIP_BOMB: decompression limit exceeded');
      }

      chunks.push(value);
    }
  } finally {
    if (!cancelled) {
      reader.releaseLock();
    }
    await writePromise;
  }

  return concatChunks(chunks, entryBytes);
}

async function deflateRaw(rawBytes) {
  const cs = new CompressionStream('deflate-raw');
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  const writePromise = (async () => {
    await writer.write(rawBytes);
    await writer.close();
  })();

  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value && value.byteLength > 0) {
        chunks.push(value);
        total += value.byteLength;
      }
    }
  } finally {
    reader.releaseLock();
    await writePromise;
  }
  return concatChunks(chunks, total);
}

export async function unzipStrict(input) {
  const bytes = toUint8(input);
  if (bytes.byteLength > MAX_ARCHIVE_BYTES) {
    throw new Error('ERR_ARCHIVE_TOO_LARGE: archive exceeds 25 MB limit');
  }
  if (bytes.byteLength < 4) {
    throw new Error('ERR_INVALID_ZIP: file is too small to be an .xlsx archive');
  }

  // Sniff OLE2 magic bytes (legacy .xls or password-encrypted .xlsx)
  if (
    bytes[0] === 0xd0 &&
    bytes[1] === 0xcf &&
    bytes[2] === 0x11 &&
    bytes[3] === 0xe0
  ) {
    throw new Error('ERR_ENCRYPTED_OR_LEGACY_XLS: Password-encrypted .xlsx or legacy .xls files are not supported.');
  }

  const eocdOffset = findEocdOffset(bytes);
  if (eocdOffset === -1) {
    throw new Error('ERR_INVALID_ZIP: missing ZIP End of Central Directory');
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const diskNo = view.getUint16(eocdOffset + 4, true);
  const cdDisk = view.getUint16(eocdOffset + 6, true);
  const entryCountDisk = view.getUint16(eocdOffset + 8, true);
  const entryCountTotal = view.getUint16(eocdOffset + 10, true);
  const cdSize = view.getUint32(eocdOffset + 12, true);
  const cdOffset = view.getUint32(eocdOffset + 16, true);

  if (
    diskNo === 0xffff ||
    cdDisk === 0xffff ||
    entryCountDisk === 0xffff ||
    entryCountTotal === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff
  ) {
    throw new Error('ERR_ZIP64_UNSUPPORTED: ZIP64 archives are not supported');
  }
  if (diskNo !== 0 || cdDisk !== 0 || entryCountDisk !== entryCountTotal) {
    throw new Error('ERR_INVALID_ZIP: multi-disk archives are not supported');
  }
  if (cdOffset + cdSize !== eocdOffset) {
    throw new Error('ERR_ZIP_POLYGLOT: central directory offset/size mismatch');
  }
  if (entryCountTotal > MAX_ENTRIES) {
    throw new Error('ERR_ZIP_TOO_MANY_ENTRIES: archive exceeds 1000 entries');
  }

  // Parse Central Directory ONLY (authoritative even under GP Bit 3 streaming Data Descriptor)
  const cdEntries = [];
  const seenLower = new Set();
  let pos = cdOffset;

  for (let i = 0; i < entryCountTotal; i += 1) {
    if (pos + 46 > eocdOffset) {
      throw new Error('ERR_INVALID_ZIP: truncated central directory entry');
    }
    if (view.getUint32(pos, true) !== SIG_CD) {
      throw new Error('ERR_INVALID_ZIP: bad central directory signature');
    }

    const gpFlags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const entryCrc = view.getUint32(pos + 16, true);
    const compSize = view.getUint32(pos + 20, true);
    const uncompSize = view.getUint32(pos + 24, true);
    const nameLen = view.getUint16(pos + 28, true);
    const extraLen = view.getUint16(pos + 30, true);
    const commentLen = view.getUint16(pos + 32, true);
    const lfhOffset = view.getUint32(pos + 42, true);

    if (
      compSize === 0xffffffff ||
      uncompSize === 0xffffffff ||
      lfhOffset === 0xffffffff
    ) {
      throw new Error('ERR_ZIP64_UNSUPPORTED: ZIP64 entry sizes are not supported');
    }
    if ((gpFlags & 0x0001) !== 0) {
      throw new Error('ERR_ENCRYPTED_ZIP: encrypted ZIP entries are not supported');
    }
    if (method !== 0 && method !== 8) {
      throw new Error(`ERR_ZIP_METHOD: unsupported compression method ${method}`);
    }

    const nameEnd = pos + 46 + nameLen;
    if (nameEnd + extraLen + commentLen > eocdOffset) {
      throw new Error('ERR_INVALID_ZIP: truncated central directory metadata');
    }

    let rawName;
    try {
      rawName = UTF8_FATAL.decode(bytes.subarray(pos + 46, nameEnd));
    } catch {
      throw new Error('ERR_ZIP_ENCODING: invalid UTF-8 entry filename');
    }
    const name = validateEntryPath(rawName);
    const lower = name.toLowerCase();
    if (seenLower.has(lower)) {
      throw new Error(`ERR_ZIP_DUP_PART: duplicate case-insensitive part ${name}`);
    }
    seenLower.add(lower);

    if (lower === 'xl/vbaproject.bin') {
      throw new Error('ERR_MACRO_WORKBOOK_UNSUPPORTED: Macro-enabled workbooks (.xlsm) are not supported.');
    }

    cdEntries.push({
      name,
      gpFlags,
      method,
      crc32: entryCrc,
      compSize,
      uncompSize,
      lfhOffset,
    });

    pos = nameEnd + extraLen + commentLen;
  }

  if (pos !== eocdOffset) {
    throw new Error('ERR_ZIP_POLYGLOT: trailing bytes in central directory');
  }

  // Extract & verify each entry against LFH + CRC-32 + byte limiter
  const outMap = new Map();
  const state = { totalExtracted: 0 };

  for (const cd of cdEntries) {
    if (cd.lfhOffset + 30 > cdOffset) {
      throw new Error('ERR_ZIP_POLYGLOT: local file header out of bounds');
    }
    if (view.getUint32(cd.lfhOffset, true) !== SIG_LFH) {
      throw new Error('ERR_ZIP_POLYGLOT: bad local file header signature');
    }

    const lfhMethod = view.getUint16(cd.lfhOffset + 8, true);
    const lfhNameLen = view.getUint16(cd.lfhOffset + 26, true);
    const lfhExtraLen = view.getUint16(cd.lfhOffset + 28, true);
    const lfhNameStart = cd.lfhOffset + 30;
    const dataStart = lfhNameStart + lfhNameLen + lfhExtraLen;

    if (dataStart + cd.compSize > cdOffset) {
      throw new Error('ERR_ZIP_POLYGLOT: entry compressed data out of bounds');
    }

    let lfhName;
    try {
      lfhName = UTF8_FATAL.decode(bytes.subarray(lfhNameStart, lfhNameStart + lfhNameLen));
    } catch {
      throw new Error('ERR_ZIP_ENCODING: invalid UTF-8 local filename');
    }
    if (lfhName !== cd.name || lfhMethod !== cd.method) {
      throw new Error(`ERR_ZIP_POLYGLOT: LFH/CD mismatch for ${cd.name}`);
    }

    // Skip directory entries safely
    if (cd.name.endsWith('/')) continue;

    const compBytes = bytes.subarray(dataStart, dataStart + cd.compSize);
    let plainBytes;

    if (cd.method === 0) {
      if (cd.compSize !== cd.uncompSize) {
        throw new Error(`ERR_ZIP_POLYGLOT: stored size mismatch on ${cd.name}`);
      }
      if (
        cd.uncompSize > MAX_ENTRY_BYTES ||
        state.totalExtracted + cd.uncompSize > MAX_TOTAL_EXTRACTED
      ) {
        throw new Error('ERR_ZIP_BOMB: uncompressed stored size exceeds limit');
      }
      state.totalExtracted += cd.uncompSize;
      plainBytes = compBytes.slice();
    } else {
      if (cd.uncompSize > MAX_ENTRY_BYTES) {
        throw new Error('ERR_ZIP_BOMB: declared uncompressed entry exceeds 50 MB limit');
      }
      if (cd.compSize > RATIO_MIN_COMPRESSED && cd.uncompSize > cd.compSize * MAX_RATIO) {
        throw new Error('ERR_ZIP_BOMB: declared compression ratio exceeds 100:1');
      }
      plainBytes = await inflateRawBounded(compBytes, state, cd.uncompSize, cd.compSize);
    }

    if (plainBytes.byteLength !== cd.uncompSize) {
      throw new Error(`ERR_ZIP_BOMB: extracted size mismatch on ${cd.name}`);
    }
    const actualCrc = crc32(plainBytes);
    if (actualCrc !== cd.crc32) {
      throw new Error(`ERR_ZIP_CRC_MISMATCH: CRC failed for ${cd.name}`);
    }

    outMap.set(cd.name, plainBytes);
  }

  return outMap;
}

export async function sniffAndUnzip(input) {
  return unzipStrict(input);
}

/**
 * Packages a Map<string, Uint8Array> into a clean standard ZIP archive
 * with fixed DOS timestamp 1980-01-01 00:00:00 to eliminate file timestamps.
 */
export async function zipEntries(entriesMap) {
  const localParts = [];
  const cdParts = [];
  let offset = 0;

  // Deterministic fixed DOS timestamp: 1980-01-01 00:00:00
  const DOS_TIME = 0x0000;
  const DOS_DATE = 0x0021;
  const GP_UTF8 = 0x0800;

  const sortedNames = [...entriesMap.keys()].sort();

  for (const name of sortedNames) {
    const safeName = validateEntryPath(name);
    const nameBytes = UTF8_ENC.encode(safeName);
    const raw = toUint8(entriesMap.get(name));
    const entryCrc = crc32(raw);

    let method = 0;
    let payload = raw;
    if (raw.byteLength > 64) {
      const deflated = await deflateRaw(raw);
      if (deflated.byteLength < raw.byteLength) {
        method = 8;
        payload = deflated;
      }
    }

    // Local File Header (30 + nameLen bytes)
    const lfh = new Uint8Array(30 + nameBytes.byteLength);
    const lv = new DataView(lfh.buffer);
    lv.setUint32(0, SIG_LFH, true);
    lv.setUint16(4, 20, true); // version needed
    lv.setUint16(6, GP_UTF8, true);
    lv.setUint16(8, method, true);
    lv.setUint16(10, DOS_TIME, true);
    lv.setUint16(12, DOS_DATE, true);
    lv.setUint32(14, entryCrc, true);
    lv.setUint32(18, payload.byteLength, true);
    lv.setUint32(22, raw.byteLength, true);
    lv.setUint16(26, nameBytes.byteLength, true);
    lv.setUint16(28, 0, true);
    lfh.set(nameBytes, 30);

    localParts.push(lfh, payload);

    // Central Directory entry (46 + nameLen bytes)
    const cd = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(cd.buffer);
    cv.setUint32(0, SIG_CD, true);
    cv.setUint16(4, 20, true); // version made by
    cv.setUint16(6, 20, true); // version needed
    cv.setUint16(8, GP_UTF8, true);
    cv.setUint16(10, method, true);
    cv.setUint16(12, DOS_TIME, true);
    cv.setUint16(14, DOS_DATE, true);
    cv.setUint32(16, entryCrc, true);
    cv.setUint32(20, payload.byteLength, true);
    cv.setUint32(24, raw.byteLength, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint16(30, 0, true); // extra
    cv.setUint16(32, 0, true); // comment
    cv.setUint16(34, 0, true); // disk start
    cv.setUint16(36, 0, true); // int attrs
    cv.setUint32(38, 0, true); // ext attrs
    cv.setUint32(42, offset, true);
    cd.set(nameBytes, 46);

    cdParts.push(cd);
    offset += lfh.byteLength + payload.byteLength;
  }

  let cdSize = 0;
  for (const part of cdParts) cdSize += part.byteLength;

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, SIG_EOCD, true);
  ev.setUint16(4, 0, true);
  ev.setUint16(6, 0, true);
  ev.setUint16(8, sortedNames.length, true);
  ev.setUint16(10, sortedNames.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, 0, true);

  const allParts = [...localParts, ...cdParts, eocd];
  const totalBytes = offset + cdSize + 22;
  return concatChunks(allParts, totalBytes);
}
