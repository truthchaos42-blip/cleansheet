/**
 * CleanSheet v1.0 — Shared Strict Pure-JS XML Parser & Serializer
 * Runs identically in browsers AND Node v26+ (no browser-only parser divergence).
 * Fail-closed on DTD/ENTITY declarations (ECMA-376 OPC §9.1), depth cap 64,
 * element count cap 1,000,000, and OOXML _xHHHH_ escape decoding.
 */

export const MAX_XML_DEPTH = 64;
export const MAX_XML_ELEMENTS = 1_000_000;

const DTD_FORBIDDEN_RE = /<!\s*(?:DOCTYPE|ENTITY)\b/i;

export function decodeXmlEntities(raw) {
  if (!raw || !raw.includes('&')) return raw;
  return raw.replace(/&(#x[0-9A-Fa-f]+|#[0-9]+|amp|lt|gt|quot|apos);/g, (full, ent) => {
    if (ent === 'amp') return '&';
    if (ent === 'lt') return '<';
    if (ent === 'gt') return '>';
    if (ent === 'quot') return '"';
    if (ent === 'apos') return "'";
    let cp;
    if (ent.startsWith('#x')) {
      cp = parseInt(ent.slice(2), 16);
    } else {
      cp = parseInt(ent.slice(1), 10);
    }
    if (!Number.isInteger(cp) || cp <= 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
      return '';
    }
    return String.fromCodePoint(cp);
  });
}

/**
 * Decodes OOXML escaped characters like _x003D_ -> "=" and _x0009_ -> "\t".
 */
export function decodeOoxmlText(str) {
  if (!str || !str.includes('_x')) return str;
  return str.replace(/_x([0-9A-Fa-f]{4})_/g, (_, hex) => {
    const cp = parseInt(hex, 16);
    if (cp === 0) return '';
    return String.fromCharCode(cp);
  });
}

function stripIllegalXmlControls(str) {
  let out = '';
  for (let i = 0; i < str.length; i += 1) {
    const code = str.charCodeAt(i);
    if (
      code === 0x09 ||
      code === 0x0a ||
      code === 0x0d ||
      code >= 0x20
    ) {
      out += str[i];
    }
  }
  return out;
}

export function encodeXmlText(raw) {
  const safe = stripIllegalXmlControls(String(raw ?? ''));
  return safe
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

export function encodeXmlAttr(raw) {
  return encodeXmlText(raw)
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function createElement(name, attrs = null, children = []) {
  const cleanAttrs = Object.create(null);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v !== undefined && v !== null) {
        cleanAttrs[k] = String(v);
      }
    }
  }
  return { type: 'element', name, attrs: cleanAttrs, children };
}

export function createTextNode(value) {
  return { type: 'text', value: String(value ?? '') };
}

function isWsChar(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function parseAttributes(rawAttrStr) {
  const attrs = Object.create(null);
  let i = 0;
  const len = rawAttrStr.length;

  while (i < len) {
    while (i < len && isWsChar(rawAttrStr.charCodeAt(i))) i += 1;
    if (i >= len) break;

    const nameStart = i;
    while (i < len) {
      const c = rawAttrStr.charCodeAt(i);
      if (c === 0x3d || isWsChar(c)) break;
      i += 1;
    }
    const attrName = rawAttrStr.slice(nameStart, i);
    if (!attrName) break;

    while (i < len && isWsChar(rawAttrStr.charCodeAt(i))) i += 1;
    if (i >= len || rawAttrStr.charCodeAt(i) !== 0x3d) {
      throw new Error(`ERR_XML_MALFORMED: expected '=' after attribute ${attrName}`);
    }
    i += 1; // skip '='
    while (i < len && isWsChar(rawAttrStr.charCodeAt(i))) i += 1;

    const quote = rawAttrStr[i];
    if (quote !== '"' && quote !== "'") {
      throw new Error(`ERR_XML_MALFORMED: unquoted attribute ${attrName}`);
    }
    i += 1;
    const valEnd = rawAttrStr.indexOf(quote, i);
    if (valEnd === -1) {
      throw new Error(`ERR_XML_MALFORMED: unterminated attribute ${attrName}`);
    }
    const rawVal = rawAttrStr.slice(i, valEnd);
    attrs[attrName] = decodeXmlEntities(rawVal);
    i = valEnd + 1;
  }

  return attrs;
}

export function parseXmlStrict(xmlText) {
  if (typeof xmlText !== 'string') {
    throw new TypeError('parseXmlStrict expects a string');
  }
  const src = xmlText.charCodeAt(0) === 0xfeff ? xmlText.slice(1) : xmlText;

  if (DTD_FORBIDDEN_RE.test(src)) {
    throw new Error('ERR_XML_DTD_FORBIDDEN: DTD and ENTITY declarations are forbidden in OOXML');
  }

  const stack = [];
  let root = null;
  let elementCount = 0;
  let i = 0;
  const len = src.length;

  while (i < len) {
    const lt = src.indexOf('<', i);
    if (lt === -1) {
      if (stack.length > 0) {
        const trailing = src.slice(i);
        if (trailing) {
          stack[stack.length - 1].children.push(createTextNode(decodeXmlEntities(trailing)));
        }
      }
      break;
    }

    if (lt > i && stack.length > 0) {
      const textChunk = src.slice(i, lt);
      if (textChunk) {
        stack[stack.length - 1].children.push(createTextNode(decodeXmlEntities(textChunk)));
      }
    }

    // Comment <!-- ... -->
    if (src.startsWith('<!--', lt)) {
      const end = src.indexOf('-->', lt + 4);
      if (end === -1) throw new Error('ERR_XML_MALFORMED: unterminated comment');
      i = end + 3;
      continue;
    }

    // CDATA <![CDATA[ ... ]]>
    if (src.startsWith('<![CDATA[', lt)) {
      const end = src.indexOf(']]>', lt + 9);
      if (end === -1) throw new Error('ERR_XML_MALFORMED: unterminated CDATA');
      if (stack.length > 0) {
        stack[stack.length - 1].children.push(createTextNode(src.slice(lt + 9, end)));
      }
      i = end + 3;
      continue;
    }

    // Processing instruction <? ... ?>
    if (src.startsWith('<?', lt)) {
      const end = src.indexOf('?>', lt + 2);
      if (end === -1) throw new Error('ERR_XML_MALFORMED: unterminated processing instruction');
      i = end + 2;
      continue;
    }

    // Reject any remaining <! declaration defensively
    if (src.startsWith('<!', lt)) {
      throw new Error('ERR_XML_DTD_FORBIDDEN: unexpected XML declaration');
    }

    // Find closing '>' outside quoted attribute values
    let gt = -1;
    let inQuote = '';
    for (let k = lt + 1; k < len; k += 1) {
      const ch = src[k];
      if (inQuote) {
        if (ch === inQuote) inQuote = '';
      } else if (ch === '"' || ch === "'") {
        inQuote = ch;
      } else if (ch === '>') {
        gt = k;
        break;
      }
    }
    if (gt === -1) {
      throw new Error('ERR_XML_MALFORMED: unterminated tag');
    }

    const inside = src.slice(lt + 1, gt).trim();
    i = gt + 1;
    if (!inside) {
      throw new Error('ERR_XML_MALFORMED: empty tag');
    }

    // Closing tag </name>
    if (inside.startsWith('/')) {
      const closeName = inside.slice(1).trim();
      if (stack.length === 0) {
        throw new Error(`ERR_XML_MALFORMED: unexpected closing tag </${closeName}>`);
      }
      const top = stack.pop();
      if (top.name !== closeName) {
        throw new Error(`ERR_XML_MALFORMED: mismatched </${closeName}> for <${top.name}>`);
      }
      continue;
    }

    const selfClosing = inside.endsWith('/');
    const tagBody = selfClosing ? inside.slice(0, -1).trim() : inside;

    let nameEnd = 0;
    while (nameEnd < tagBody.length && !isWsChar(tagBody.charCodeAt(nameEnd))) {
      nameEnd += 1;
    }
    const tagName = tagBody.slice(0, nameEnd);
    if (!tagName) {
      throw new Error('ERR_XML_MALFORMED: missing tag name');
    }
    const attrStr = tagBody.slice(nameEnd);
    const attrs = attrStr ? parseAttributes(attrStr) : Object.create(null);

    elementCount += 1;
    if (elementCount > MAX_XML_ELEMENTS) {
      throw new Error('ERR_XML_ELEMENT_LIMIT: XML exceeded 1,000,000 elements');
    }

    const node = { type: 'element', name: tagName, attrs, children: [] };

    if (stack.length > 0) {
      stack[stack.length - 1].children.push(node);
    } else {
      if (root !== null) {
        throw new Error('ERR_XML_MALFORMED: multiple root elements');
      }
      root = node;
    }

    if (!selfClosing) {
      if (stack.length + 1 > MAX_XML_DEPTH) {
        throw new Error('ERR_XML_DEPTH: XML nesting depth exceeded 64');
      }
      stack.push(node);
    }
  }

  if (stack.length > 0) {
    throw new Error(`ERR_XML_MALFORMED: unclosed tag <${stack[stack.length - 1].name}>`);
  }
  if (!root) {
    throw new Error('ERR_XML_MALFORMED: empty XML document');
  }
  return root;
}

export function getLocalName(tagName) {
  const idx = tagName.indexOf(':');
  return idx === -1 ? tagName : tagName.slice(idx + 1);
}

export function findChild(node, localName) {
  if (!node || !node.children) return null;
  for (const ch of node.children) {
    if (ch.type === 'element' && getLocalName(ch.name) === localName) {
      return ch;
    }
  }
  return null;
}

export function findChildren(node, localName) {
  const out = [];
  if (!node || !node.children) return out;
  for (const ch of node.children) {
    if (ch.type === 'element' && getLocalName(ch.name) === localName) {
      out.push(ch);
    }
  }
  return out;
}

export function collectTextContent(node) {
  if (!node) return '';
  if (node.type === 'text') return node.value;
  let out = '';
  for (const ch of node.children || []) {
    if (ch.type === 'text') {
      out += ch.value;
    } else if (ch.type === 'element' && getLocalName(ch.name) !== 'rPh') {
      // Skip phonetic hints (<rPh>) while concatenating rich-text <r><t> runs
      out += collectTextContent(ch);
    }
  }
  return decodeOoxmlText(out);
}

function serializeNode(node, parts) {
  if (node.type === 'text') {
    parts.push(encodeXmlText(node.value));
    return;
  }
  parts.push('<', node.name);

  // Preserve leading/trailing whitespace & newlines inside <t> elements
  const attrs = node.attrs || {};
  const isTextEl = getLocalName(node.name) === 't';
  let needsSpacePreserve = false;
  if (isTextEl && node.children.length === 1 && node.children[0].type === 'text') {
    const tv = node.children[0].value;
    if (/^\s|\s$|[\r\n\t]/.test(tv)) {
      needsSpacePreserve = true;
    }
  }

  for (const key of Object.keys(attrs)) {
    parts.push(' ', key, '="', encodeXmlAttr(attrs[key]), '"');
  }
  if (needsSpacePreserve && !Object.prototype.hasOwnProperty.call(attrs, 'xml:space')) {
    parts.push(' xml:space="preserve"');
  }

  if (!node.children || node.children.length === 0) {
    parts.push('/>');
    return;
  }

  parts.push('>');
  for (const ch of node.children) {
    serializeNode(ch, parts);
  }
  parts.push('</', node.name, '>');
}

export function serializeXml(rootNode, { xmlDeclaration = true } = {}) {
  const parts = [];
  if (xmlDeclaration) {
    parts.push('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>');
  }
  serializeNode(rootNode, parts);
  return parts.join('');
}
