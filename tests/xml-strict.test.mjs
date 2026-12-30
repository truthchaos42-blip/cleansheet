import test from 'node:test';
import assert from 'node:assert/strict';
import {
  decodeOoxmlText,
  parseXmlStrict,
  serializeXml,
} from '../js/xml-strict.js';

test('rejects DTD / Billion Laughs entity expansion', () => {
  const billionLaughs =
    '<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY lol "lol"><!ENTITY lol2 "&lol;&lol;">]><root>&lol2;</root>';
  assert.throws(() => parseXmlStrict(billionLaughs), /ERR_XML_DTD_FORBIDDEN/);
});

test('rejects XML nesting depth > 64', () => {
  const deep = '<a>'.repeat(65) + 'x' + '</a>'.repeat(65);
  assert.throws(() => parseXmlStrict(deep), /ERR_XML_DEPTH/);
});

test('decodes OOXML _xHHHH_ escapes and preserves whitespace on serialize', () => {
  assert.equal(decodeOoxmlText('_x003D_HYPERLINK(1)'), '=HYPERLINK(1)');
  assert.equal(decodeOoxmlText('hi_x0009__x003D_1+1'), 'hi\t=1+1');

  const ast = parseXmlStrict('<sst><si><t>  leading &amp; trailing  </t></si></sst>');
  const out = serializeXml(ast, { xmlDeclaration: false });
  assert.ok(out.includes('xml:space="preserve"'));
  assert.ok(out.includes('  leading &amp; trailing  '));
});
