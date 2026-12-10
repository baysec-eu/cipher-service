// Query box: JSONPath over the decoded tree (jsonpath-plus on the plain JSON
// form), XPath over the canonical text for XML.
import React, { useMemo, useState } from 'react';
import { JSONPath } from 'jsonpath-plus';
import { X } from 'lucide-react';
import { toPlain, idFromPointer } from './treeModel.js';
import { jsonValue, isExact, projectionReady, idFromPointerExact } from './projection.js';

const LIMIT = 5000;

function short(v) {
  const s = typeof v === 'string' ? v : JSON.stringify(v);
  return s === undefined ? 'undefined' : s.length > 400 ? `${s.slice(0, 400)}... (${s.length.toLocaleString()} chars)` : s;
}

export default function QueryPane({ model, tree, xmlText, onSelect, onClose }) {
  const [exact, setExact] = useState(isExact());
  React.useEffect(() => { projectionReady.then((x) => setExact(!!x)); }, []);
  const [q, setQ] = useState('$..*');
  const [lang, setLang] = useState('jsonpath');
  const [run, setRun] = useState(null);
  const plain = useMemo(() => (lang === 'jsonpath' ? (exact ? jsonValue(tree) : toPlain(tree)) : null), [tree, lang, exact]);

  const exec = () => {
    try {
      if (lang === 'xpath') {
        const doc = new DOMParser().parseFromString(xmlText || '', 'application/xml');
        const perr = doc.getElementsByTagName('parsererror')[0];
        if (perr) throw new Error('The canonical text is not well-formed XML');
        const r = doc.evaluate(q, doc, doc.createNSResolver ? doc.createNSResolver(doc.documentElement) : null, XPathResult.ANY_TYPE, null);
        const out = [];
        if (r.resultType === XPathResult.NUMBER_TYPE) out.push({ path: 'number', value: String(r.numberValue) });
        else if (r.resultType === XPathResult.STRING_TYPE) out.push({ path: 'string', value: r.stringValue });
        else if (r.resultType === XPathResult.BOOLEAN_TYPE) out.push({ path: 'boolean', value: String(r.booleanValue) });
        else {
          let n;
          const ser = new XMLSerializer();
          while ((n = r.iterateNext()) && out.length < LIMIT) {
            const val = n.nodeType === 1 ? ser.serializeToString(n) : n.nodeValue;
            out.push({ path: n.nodeType === 2 ? `@${n.nodeName}` : n.nodeName, value: short(val || '') });
          }
        }
        setRun({ items: out, error: '' });
        return;
      }
      const res = JSONPath({ path: q, json: plain, resultType: 'all', wrap: true, eval: false }) || [];
      const items = res.slice(0, LIMIT).map((r) => ({ path: r.path, value: short(r.value), id: exact ? idFromPointerExact(model, r.pointer) : idFromPointer(model, r.pointer) }));
      setRun({ items, total: res.length, error: '' });
    } catch (e) {
      setRun({ items: [], error: e.message || String(e) });
    }
  };

  return (
    <section className="sv-query">
      <div className="sv-sec-head">
        <h3>Query</h3>
        <div className="sv-seg">
          <button type="button" className={lang === 'jsonpath' ? 'on' : ''} onClick={() => setLang('jsonpath')} title="JSONPath over the decoded tree, e.g. $..kid or $.payload[?(@.exp)]">JSONPath</button>
          {xmlText != null && <button type="button" className={lang === 'xpath' ? 'on' : ''} onClick={() => { setLang('xpath'); if (q.startsWith('$')) setQ('//*'); }} title="XPath 1.0 over the XML text">XPath</button>}
        </div>
        <input className="sv-qin" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && exec()} aria-label="Query" spellCheck={false} />
        <button type="button" className="sv-btn primary" onClick={exec}>Run</button>
        {lang === 'jsonpath' && !exact && <span className="sv-approx" title="Runs on a JSON form of the tree: numbers are re-encoded, duplicate keys get a #n suffix, decoder types become JSON strings">approximate</span>}
        {run && !run.error && <span className="sv-dim">{`${(run.total ?? run.items.length).toLocaleString()} results${(run.total || 0) > LIMIT ? `, first ${LIMIT}` : ''}`}</span>}
        <button type="button" className="sv-ibtn" onClick={onClose} title="Close query"><X size={14} /></button>
      </div>
      {run && run.error && <div className="sv-warn">{run.error}</div>}
      {run && run.items.length > 0 && (
        <div className="sv-qres">
          {run.items.map((it, i) => (
            <button key={i} type="button" className="sv-qrow" disabled={!(it.id > 0)} onClick={() => it.id > 0 && onSelect(it.id)}>
              <span className="sv-qpath">{it.path}</span>
              <span className="sv-qval">{it.value}</span>
            </button>
          ))}
        </div>
      )}
    </section>
  );
}
