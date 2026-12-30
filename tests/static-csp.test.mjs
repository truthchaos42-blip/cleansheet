import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CS_DIR = ROOT;
const JS_DIR = path.join(CS_DIR, 'js');

test('_headers protects /*, /cleansheet, /cleansheet/, and /cleansheet/* with strict CSP', () => {
  const headers = fs.readFileSync(path.join(ROOT, '_headers'), 'utf8');
  assert.match(headers, /^\/\*\r?\n/m);
  assert.match(headers, /^\/cleansheet\r?\n[\s\S]*^\/cleansheet\/\*\r?\n/m);
  const start = headers.indexOf('/cleansheet');
  const block = headers.slice(start);
  assert.ok(block.includes('! Content-Security-Policy'));
  assert.ok(block.includes("connect-src 'none'"));
  assert.ok(block.includes("style-src-attr 'none'"));
});

test('zero forbidden DOM sinks, inline styles, DOMParser, or fetch() in cleansheet', () => {
  const forbidden = [
    'innerHTML',
    'outerHTML',
    'insertAdjacentHTML',
    'document.write',
    'eval(',
    'DOMParser',
    "setAttribute('style'",
    'setAttribute("style"',
    '.style.',
    'style="',
    'fetch(',
  ];

  const targets = [
    path.join(CS_DIR, 'index.html'),
    ...fs
      .readdirSync(JS_DIR)
      .filter((f) => f.endsWith('.js'))
      .map((f) => path.join(JS_DIR, f)),
  ];

  for (const file of targets) {
    const src = fs.readFileSync(file, 'utf8');
    for (const token of forbidden) {
      assert.ok(!src.includes(token), `forbidden token "${token}" found in ${file}`);
    }
  }
});

test('Crack-Sealer UI wiring audit: every getElementById exists & every button is wired', () => {
  const html = fs.readFileSync(path.join(CS_DIR, 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(JS_DIR, 'app.js'), 'utf8');

  const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
  const appIds = [...appJs.matchAll(/getElementById\('([^']+)'\)/g)].map((m) => m[1]);
  for (const id of appIds) {
    assert.ok(htmlIds.has(id), `app.js references missing HTML id="${id}"`);
  }

  const buttonIds = [...html.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map((m) => m[1]);
  for (const bid of buttonIds) {
    assert.ok(appJs.includes(bid), `button id="${bid}" appears unwired in app.js`);
  }
});
