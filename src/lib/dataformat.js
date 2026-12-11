// Data Format Operations - JSON, XML, CSV, YAML processing
// Implements CyberChef-style data formatting and manipulation

// === JSON OPERATIONS ===

import { parseYamlText } from './viewers/textFormats.js';
import { jsonErrorDetail } from './utils/jsonError.js';
import { trimLeadingBlankLinesAndEnd } from './util/trimEnd.js';

export function jsonBeautify(jsonString, indentSize = 2) {
  try {
    const parsed = JSON.parse(jsonString);
    return JSON.stringify(parsed, null, indentSize);
  } catch (error) {
    throw new Error(`Invalid JSON: ${jsonErrorDetail(jsonString) || error.message}`);
  }
}

export function jsonMinify(jsonString) {
  try {
    const parsed = JSON.parse(jsonString);
    return JSON.stringify(parsed);
  } catch (error) {
    throw new Error(`Invalid JSON: ${jsonErrorDetail(jsonString) || error.message}`);
  }
}

export function jsonValidate(jsonString) {
  try {
    JSON.parse(jsonString);
    return 'Valid JSON ✓';
  } catch (error) {
    return `Invalid JSON: ${jsonErrorDetail(jsonString) || error.message}`;
  }
}

export function jsonToXml(jsonString) {
  try {
    const obj = JSON.parse(jsonString);
    return objectToXml(obj, 'root');
  } catch (error) {
    throw new Error(`Invalid JSON: ${jsonErrorDetail(jsonString) || error.message}`);
  }
}

function objectToXml(obj, rootName = 'root') {
  let xml = `<?xml version="1.0" encoding="UTF-8"?>\n<${rootName}>`;
  
  function convertValue(value, key) {
    if (value === null || value === undefined) {
      return `<${key}></${key}>`;
    } else if (typeof value === 'object' && !Array.isArray(value)) {
      let result = `<${key}>`;
      for (const [subKey, subValue] of Object.entries(value)) {
        result += convertValue(subValue, subKey);
      }
      result += `</${key}>`;
      return result;
    } else if (Array.isArray(value)) {
      return value.map(item => convertValue(Array.isArray(item) ? { item } : item, key)).join('');
    } else {
      return `<${key}>${escapeXml(String(value))}</${key}>`;
    }
  }
  
  if (Array.isArray(obj)) {
    // A top-level array has no key to name its elements: each one is an <item>.
    for (const item of obj) xml += convertValue(Array.isArray(item) ? { item } : item, 'item');
  } else if (obj !== null && typeof obj === 'object') {
    for (const [key, value] of Object.entries(obj)) {
      xml += convertValue(value, key);
    }
  } else {
    xml += obj === null ? '' : escapeXml(String(obj));
  }
  
  xml += `</${rootName}>`;
  return xml;
}

export function jsonToCsv(jsonString) {
  try {
    const data = JSON.parse(jsonString);
    
    if (!Array.isArray(data)) {
      throw new Error('JSON must be an array of objects for CSV conversion');
    }
    
    if (data.length === 0) {
      return '';
    }
    
    // Get all unique keys
    const keys = [...new Set(data.flatMap(obj => Object.keys(obj)))];
    
    // Create CSV header
    let csv = keys.map(key => `"${key}"`).join(',') + '\n';
    
    // Add rows
    for (const row of data) {
      const values = keys.map(key => {
        const value = row[key];
        if (value === null || value === undefined) return '""';
        return `"${String(value).replace(/"/g, '""')}"`;
      });
      csv += values.join(',') + '\n';
    }
    
    return csv;
  } catch (error) {
    const detail = jsonErrorDetail(jsonString);
    throw new Error(detail ? `Invalid JSON: ${detail}` : error.message);
  }
}

// JPath query (simplified JSONPath)
export function jPathQuery(jsonString, path) {
  try {
    const data = JSON.parse(jsonString);
    const result = evaluateJPath(data, path);
    return JSON.stringify(result, null, 2);
  } catch (error) {
    throw new Error(`JPath query failed: ${error.message}`);
  }
}

function evaluateJPath(data, path) {
  if (path === '$') return data;
  
  // Simple path evaluation (not full JSONPath spec)
  const parts = path.replace(/^\$\.?/, '').split('.');
  let current = data;
  
  for (const part of parts) {
    if (part === '') continue;
    
    if (part.includes('[') && part.includes(']')) {
      const key = part.substring(0, part.indexOf('['));
      const indexMatch = part.match(/\[(\d+)\]/);
      
      if (key) current = current[key];
      if (indexMatch && Array.isArray(current)) {
        current = current[parseInt(indexMatch[1])];
      }
    } else if (part === '*') {
      if (Array.isArray(current)) {
        return current;
      } else if (typeof current === 'object') {
        return Object.values(current);
      }
    } else {
      current = current[part];
    }
    
    if (current === undefined) break;
  }
  
  return current;
}

// === XML OPERATIONS ===

const HTML_VOID = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);

// Tokenize markup into tags / text / comments etc. with their offsets.
function xmlTokens(src) {
  const toks = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const lt = src.indexOf('<', i);
    const textEnd = lt < 0 ? n : lt;
    if (lt >= 0 && !/[A-Za-z_:/!?]/.test(src[lt + 1] || '')) {
      // a lone "<" is text
      const nx = src.indexOf('<', lt + 1);
      toks.push({ kind: 'text', text: src.slice(i, nx < 0 ? n : nx), at: i });
      i = nx < 0 ? n : nx;
      continue;
    }
    if (textEnd > i) toks.push({ kind: 'text', text: src.slice(i, textEnd), at: i });
    if (lt < 0) break;
    const special = [['<!--', '-->', 'comment'], ['<![CDATA[', ']]>', 'cdata'], ['<?', '?>', 'pi']]
      .find(([open]) => src.startsWith(open, lt));
    if (special) {
      const end = src.indexOf(special[1], lt + special[0].length);
      if (end < 0) throw new Error(`unterminated ${special[2]} at offset ${lt}`);
      toks.push({ kind: 'other', text: src.slice(lt, end + special[1].length), at: lt });
      i = end + special[1].length;
      continue;
    }
    // tag: find ">" outside quotes
    let j = lt + 1;
    let q = '';
    for (; j < n; j++) {
      const c = src[j];
      if (q) { if (c === q) q = ''; } else if (c === '"' || c === "'") q = c; else if (c === '>') break;
    }
    if (j >= n) throw new Error(`unterminated tag at offset ${lt}`);
    const raw = src.slice(lt, j + 1);
    i = j + 1;
    if (raw.startsWith('<!')) { toks.push({ kind: 'other', text: raw, at: lt }); continue; }
    const close = raw.startsWith('</');
    const name = (raw.match(/^<\/?\s*([^\s/>]+)/) || [])[1] || '';
    const selfClose = !close && /\/\s*>$/.test(raw);
    toks.push({ kind: close ? 'close' : 'open', name, text: raw, at: lt, selfClose });
    // HTML raw-text elements: keep the body verbatim
    if (!close && !selfClose && /^(script|style)$/i.test(name)) {
      const m = src.slice(i).search(new RegExp(`</\\s*${name}\\s*>`, 'i'));
      if (m > 0) { toks.push({ kind: 'text', text: src.slice(i, i + m), at: i, raw: true }); i += m; }
    }
  }
  return toks;
}

const sameTag = (a, b) => a === b || a.toLowerCase() === b.toLowerCase();

export function xmlBeautify(xmlString, indentSize = 2) {
  const src = String(xmlString ?? '');
  const toks = xmlTokens(src);
  // Pass 1: match tags; report the first mismatch. Unclosed HTML void
  // elements (<br>, <img> ...) are treated as self-closing.
  const stack = [];
  for (const t of toks) {
    if (t.kind === 'open' && !t.selfClose) stack.push(t);
    else if (t.kind === 'close') {
      while (stack.length && !sameTag(stack[stack.length - 1].name, t.name) && HTML_VOID.has(stack[stack.length - 1].name.toLowerCase())) {
        stack.pop().selfClose = true;
      }
      const top = stack.pop();
      if (!top) throw new Error(`unexpected closing tag ${t.text} at offset ${t.at}`);
      if (!sameTag(top.name, t.name)) throw new Error(`mismatched tag: ${t.text} at offset ${t.at} closes <${top.name}> (opened at offset ${top.at})`);
      top.match = t;
    }
  }
  for (const t of stack.reverse()) {
    if (HTML_VOID.has(t.name.toLowerCase())) t.selfClose = true;
    else throw new Error(`unclosed tag <${t.name}> (opened at offset ${t.at})`);
  }
  // Pass 2: print.
  const out = [];
  const pad = d => ' '.repeat(Math.max(0, d) * indentSize);
  let depth = 0;
  for (let k = 0; k < toks.length; k++) {
    const t = toks[k];
    if (t.kind === 'text') {
      const txt = t.raw ? trimLeadingBlankLinesAndEnd(t.text) : t.text.trim();
      if (txt) out.push(t.raw ? txt : pad(depth) + txt);
    } else if (t.kind === 'other') {
      out.push(pad(depth) + t.text);
    } else if (t.kind === 'open') {
      if (t.selfClose) { out.push(pad(depth) + t.text); continue; }
      const nx = toks[k + 1];
      const nx2 = toks[k + 2];
      if (nx && nx === t.match) { out.push(pad(depth) + t.text + nx.text); k += 1; continue; }
      if (nx && nx.kind === 'text' && !nx.raw && !nx.text.includes('\n') && nx2 === t.match) {
        out.push(pad(depth) + t.text + nx.text.trim() + nx2.text); k += 2; continue;
      }
      out.push(pad(depth) + t.text);
      depth++;
    } else {
      depth--;
      out.push(pad(depth) + t.text);
    }
  }
  return out.join('\n');
}

export function xmlMinify(xmlString) {
  return xmlString
    .replace(/>\s+</g, '><')
    .replace(/\n\s*/g, '')
    .trim();
}

// Without DOMParser (Web Worker, Node): strict tag matching, then a markup
// tree converted to the same shape as the DOM path below.
function xmlToJsonNoDom(src, parseMarkup) {
  const toks = xmlTokens(src);
  const stack = []; let roots = 0;
  for (const t of toks) {
    if (t.kind === 'open') { if (!stack.length) roots++; if (!t.selfClose) stack.push(t); }
    else if (t.kind === 'close') {
      const top = stack.pop();
      if (!top) throw new Error('Invalid XML');
      if (top.name !== t.name) throw new Error('Invalid XML');
    }
  }
  if (stack.length || roots !== 1) throw new Error('Invalid XML');
  const tree = parseMarkup(src, { html: false });
  const rootEl = tree.children.find((c) => c.type === 'element');
  const conv = (node) => {
    const obj = {};
    const names = Object.keys(node.attrs || {});
    if (names.length) { obj['@attributes'] = {}; for (const n of names) obj['@attributes'][n] = node.attrs[n]; }
    for (const child of node.children) {
      if (child.type === 'text') { const text = child.value.trim(); if (text) obj['#text'] = text; }
      else if (child.type === 'element') {
        const c = conv(child);
        if (obj[child.name]) { if (!Array.isArray(obj[child.name])) obj[child.name] = [obj[child.name]]; obj[child.name].push(c); }
        else obj[child.name] = c;
      }
    }
    return obj;
  };
  return conv(rootEl);
}

export function xmlToJson(xmlString) {
  try {
    if (typeof DOMParser === 'undefined') {
      // No DOM (execution worker): strict markup parser, loaded on first use.
      return import('./query/queryOps.js')
        .then((m) => JSON.stringify(xmlToJsonNoDom(String(xmlString ?? ''), m.parseMarkup), null, 2))
        .catch((error) => { throw new Error(`XML to JSON conversion failed: ${error.message}`); });
    }
    // Simple XML to JSON conversion (basic implementation)
    const parser = new DOMParser();
    const xmlDoc = parser.parseFromString(xmlString, 'text/xml');
    
    if (xmlDoc.getElementsByTagName('parsererror').length > 0) {
      throw new Error('Invalid XML');
    }
    
    const result = xmlNodeToObject(xmlDoc.documentElement);
    return JSON.stringify(result, null, 2);
  } catch (error) {
    throw new Error(`XML to JSON conversion failed: ${error.message}`);
  }
}

function xmlNodeToObject(node) {
  const obj = {};
  
  // Add attributes
  if (node.attributes && node.attributes.length > 0) {
    obj['@attributes'] = {};
    for (const attr of node.attributes) {
      obj['@attributes'][attr.name] = attr.value;
    }
  }
  
  // Add child nodes
  if (node.childNodes.length > 0) {
    for (const child of node.childNodes) {
      if (child.nodeType === Node.TEXT_NODE) {
        const text = child.textContent.trim();
        if (text) {
          obj['#text'] = text;
        }
      } else if (child.nodeType === Node.ELEMENT_NODE) {
        const childName = child.nodeName;
        const childObj = xmlNodeToObject(child);
        
        if (obj[childName]) {
          if (!Array.isArray(obj[childName])) {
            obj[childName] = [obj[childName]];
          }
          obj[childName].push(childObj);
        } else {
          obj[childName] = childObj;
        }
      }
    }
  }
  
  return obj;
}

export function xmlValidate(xmlString) {
  try {
    const parser = new DOMParser();
    const xmlDoc = parser.parseFromString(xmlString, 'text/xml');
    
    if (xmlDoc.getElementsByTagName('parsererror').length > 0) {
      return 'Invalid XML: Parse error';
    }
    
    return 'Valid XML ✓';
  } catch (error) {
    return `Invalid XML: ${error.message}`;
  }
}

// XPath query (simplified)
export function xPathQuery(xmlString, xpath) {
  try {
    const parser = new DOMParser();
    const xmlDoc = parser.parseFromString(xmlString, 'text/xml');
    
    if (xmlDoc.getElementsByTagName('parsererror').length > 0) {
      throw new Error('Invalid XML');
    }
    
    // Simple XPath evaluation (limited implementation)
    const result = evaluateXPath(xmlDoc, xpath);
    return result;
  } catch (error) {
    throw new Error(`XPath query failed: ${error.message}`);
  }
}

function evaluateXPath(xmlDoc, xpath) {
  // Very basic XPath evaluation - just element selection
  if (xpath.startsWith('//')) {
    const elementName = xpath.substring(2);
    const elements = xmlDoc.getElementsByTagName(elementName);
    const results = [];
    
    for (const element of elements) {
      results.push(element.textContent);
    }
    
    return results.join('\n');
  } else if (xpath.startsWith('/')) {
    const path = xpath.substring(1).split('/');
    let current = xmlDoc.documentElement;
    
    for (const part of path) {
      if (part === '') continue;
      const child = current.getElementsByTagName(part)[0];
      if (!child) return '';
      current = child;
    }
    
    return current.textContent;
  }
  
  return 'XPath query not supported';
}

// === CSV OPERATIONS ===

export function csvToJson(csvString) {
  try {
    const lines = csvString.trim().split('\n');
    if (lines.length < 2) {
      throw new Error('CSV must have at least header and one data row');
    }
    
    const headers = parseCSVLine(lines[0]);
    const result = [];
    
    for (let i = 1; i < lines.length; i++) {
      const values = parseCSVLine(lines[i]);
      const obj = {};
      
      for (let j = 0; j < headers.length; j++) {
        obj[headers[j]] = values[j] || '';
      }
      
      result.push(obj);
    }
    
    return JSON.stringify(result, null, 2);
  } catch (error) {
    throw new Error(`CSV parsing failed: ${error.message}`);
  }
}

function parseCSVLine(line) {
  const result = [];
  let current = '';
  let inQuotes = false;
  
  for (let i = 0; i < line.length; i++) {
    const char = line[i];
    
    if (char === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++; // Skip next quote
      } else {
        inQuotes = !inQuotes;
      }
    } else if (char === ',' && !inQuotes) {
      result.push(current);
      current = '';
    } else {
      current += char;
    }
  }
  
  result.push(current);
  return result;
}

export function csvValidate(csvString) {
  try {
    const lines = csvString.trim().split('\n');
    if (lines.length === 0) {
      return 'Empty CSV';
    }
    
    const headerCount = parseCSVLine(lines[0]).length;
    
    for (let i = 1; i < lines.length; i++) {
      const values = parseCSVLine(lines[i]);
      if (values.length !== headerCount) {
        return `Row ${i + 1} has ${values.length} columns, expected ${headerCount}`;
      }
    }
    
    return `Valid CSV ✓ (${lines.length} rows, ${headerCount} columns)`;
  } catch (error) {
    return `Invalid CSV: ${error.message}`;
  }
}

// === YAML OPERATIONS (Basic) ===

export function yamlToJson(yamlString) {
  // Full block / flow YAML through the Data view's parser: nested mappings,
  // sequences, typed scalars, anchors and several documents.
  const text = String(yamlString ?? '');
  if (!text.trim()) return '{}';
  let parsed;
  try {
    parsed = parseYamlText(text);
  } catch (error) {
    throw new Error(`YAML parsing failed: ${error.message}`);
  }
  const seen = new Set();
  const toValue = (nd) => {
    if (!nd) return null;
    if (nd.type === 'alias') {
      const target = parsed.anchorNodes.get(nd.alias);
      if (!target || seen.has(target)) return null; // unknown or cyclic alias
      seen.add(target);
      const v = toValue(target);
      seen.delete(target);
      return v;
    }
    if (nd.type === 'mapping') {
      const o = {};
      for (const c of nd.children || []) o[c.key] = toValue(c);
      return o;
    }
    if (nd.type === 'sequence') return (nd.children || []).map(toValue);
    if (nd.type === 'null') return null;
    if (nd.type === 'boolean') return /^(true|yes|on)$/i.test(String(nd.value));
    if (nd.type === 'integer' || nd.type === 'float') {
      const n = Number(String(nd.value).replace(/_/g, ''));
      return Number.isFinite(n) ? n : nd.value;
    }
    return nd.value === undefined ? null : nd.value;
  };
  const docs = parsed.docs.map(toValue);
  return JSON.stringify(docs.length === 1 ? docs[0] : docs, null, 2);
}

// === UTILITY FUNCTIONS ===

function escapeXml(text) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Export all operations
export const dataFormat = {
  json: {
    beautify: jsonBeautify,
    minify: jsonMinify,
    validate: jsonValidate,
    toXml: jsonToXml,
    toCsv: jsonToCsv,
    jPath: jPathQuery
  },
  xml: {
    beautify: xmlBeautify,
    minify: xmlMinify,
    toJson: xmlToJson,
    validate: xmlValidate,
    xPath: xPathQuery
  },
  csv: {
    toJson: csvToJson,
    validate: csvValidate
  },
  yaml: {
    toJson: yamlToJson
  }
};