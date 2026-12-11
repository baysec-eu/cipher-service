// "Identify" chip for the workbench Input panel: runs the identify engine in a
// worker on demand and shows the top 3 hypotheses with a one-click next step.
//
// Props:
//   value     - the Input panel value: a string, or a bytes value { bytes: Uint8Array }
//   onSuggest - (next, hypothesis) => void. next is one of
//                 { kind: 'op', id, params?, inputFormat? }   add / run this operation
//                 { kind: 'recipe', ops: [id, ...] }          add these operations in order
//                 { kind: 'view', id, viewer?, inputFormat? } open a view (substitution, binary, structured)
//   disabled  - optional
import React, { useEffect, useRef, useState } from 'react';
import { identifyInWorker } from '../lib/analysis/identify/client.js';
import { getOperation as getCatalogOp } from '../lib/opCatalog.js';
import './IdentifyChip.css';

const NEXT_LABEL = {
  substitution: 'Substitution view', binary: 'Files view', structured: 'Data view',
  caesar: 'Caesar', rot13: 'ROT13', atbash: 'Atbash', atbash_polish: 'Atbash (Polish)', affine_decode: 'Affine decode', caesar_bruteforce: 'Caesar brute force',
  solve_substitution: 'Solve substitution', solve_vigenere: 'Solve Vigenere', autokey_decode: 'Autokey decode', runningkey_decode: 'Running key decode',
  detect_transposition_period: 'Transposition period', playfair_decode: 'Playfair decode', hill_decode: 'Hill decode', foursquare_decode: 'Four-square decode',
  bifid_decode: 'Bifid decode', trifid_decode: 'Trifid decode', adfgx_decode: 'ADFGX decode', fractionated_morse_decode: 'Fractionated Morse decode',
  solve_homophonic: 'Solve homophonic', polybius_decode: 'Polybius decode', nihilist_decode: 'Nihilist decode', identify_hash: 'Identify hash',
  verify_password_hash: 'Verify password', openssl_enc_decrypt: 'OpenSSL decrypt', crypto_detect: 'Crypto detect',
  base64_decode: 'Base64 decode', base64_url_decode: 'Base64URL decode', hex_decode: 'Hex decode', base32_decode: 'Base32 decode',
  base58_decode: 'Base58 decode', ascii85_decode: 'Ascii85 decode', binary_decode: 'Binary decode', octal_decode: 'Octal decode',
  decimal_decode: 'Decimal decode', a1z26_decode: 'A1Z26 decode', url_decode: 'URL decode', html_entities_decode: 'HTML entities decode',
  unescape_string: 'Unescape', quoted_printable_decode: 'Quoted-printable decode', morse_decode: 'Morse decode',
  gzip_decompress: 'Gzip decompress', deflate_decompress: 'Zlib decompress', zstd_decompress: 'Zstandard decompress',
  powershell_encodedcommand_decode: 'Decode EncodedCommand', from_unix_timestamp: 'Convert timestamp', from_windows_filetime: 'Convert FILETIME',
  parse_datetime: 'Parse date', parse_hexdump: 'Parse hex dump', refang_url: 'Refang', refang_ip: 'Refang', vbe_decode: 'Decode VBE / JSE',
  ps_char_array_decode: 'Decode char array', js_fromcharcode_decode: 'Decode fromCharCode', zero_width_decode: 'Decode zero-width',
  unicode_tags_decode: 'Decode Unicode Tags', vs_smuggle_decode: 'Decode variation selectors', bidi_trojan_detect: 'Inspect bidi controls',
  confusables_detect: 'Inspect lookalikes', parse_http_headers: 'Parse headers', parse_email_headers: 'Parse e-mail headers',
};
// catalogue name as the fallback label for any other operation
const opText = (id) => NEXT_LABEL[id] || (getCatalogOp(id) || {}).name || id;
const stepId = (o) => (typeof o === 'string' ? o : o.id);
// parameters worth showing on the chip: short values only (a unit, a format), never patterns or hashes
const shortParams = (p) => Object.entries(p || {}).filter(([, v]) => String(v).length <= 12 && !/[\\[(]/.test(String(v))).map(([, v]) => String(v));
const nextText = (n) => {
  if (!n) return '';
  if (n.kind === 'recipe') {
    const ids = n.ops.map(stepId);
    if (ids[0] === 'regex_extract') return ids.length === 1 ? 'Extract value' : `Extract and decode (${ids.length} steps)`;
    return ids.length === 1 ? opText(ids[0]) : `Decode ${ids.length} layers`;
  }
  const params = shortParams(n.params);
  return opText(n.id) + (params.length ? ' (' + params.join(', ') + ')' : '') + (n.inputFormat && n.inputFormat !== 'Text' ? ` (${n.inputFormat})` : '');
};
const nextTitle = (n) => (n.kind === 'recipe' ? n.ops.map(o => opText(stepId(o))).join(' > ') : opText(n.id));
const pct = (p) => (p == null ? '' : p >= 0.995 ? '>99%' : p < 0.005 ? '<1%' : `${Math.round(p * 100)}%`);

function evidenceRows(h) {
  const e = h && h.evidence; if (!e) return [];
  if (h.head === 'classical') {
    return [['letters', e.letters], ['IC', `${e.ic} (EN ${e.icEnglish}, PL ${e.icPolish})`], ['period', `${e.bestPeriod} (IC ${e.bestPeriodIC})`],
      ['digraph IC', e.digraphIC], ['fit EN / PL', `${e.fitEnglish} / ${e.fitPolish}`], ['best shift fit', e.bestShiftFit], ['periodic fit', e.periodicFit],
      ['doubles', e.doubledLetters], ['has J', String(e.hasJ)]];
  }
  const rows = [];
  for (const [k, v] of Object.entries(e)) {
    if (v == null || v === '' || (Array.isArray(v) && !v.length)) continue;
    if (Array.isArray(v)) rows.push([k, v.map(x => (typeof x === 'object' ? Object.values(x).join(' -> ') : x)).join('; ')]);
    else if (typeof v === 'object') for (const [a, b] of Object.entries(v)) rows.push([a, String(b)]);
    else rows.push([k, String(v)]);
  }
  return rows.slice(0, 10);
}

export default function IdentifyChip({ value, onSuggest, disabled }) {
  const [state, setState] = useState({ status: 'idle' });
  const [showEvidence, setShowEvidence] = useState(false);
  const [showSources, setShowSources] = useState(false);
  const runRef = useRef(0);
  const input = value && value.bytes instanceof Uint8Array ? value.bytes : (typeof value === 'string' ? value : '');
  const empty = input instanceof Uint8Array ? input.length === 0 : !String(input).trim();

  // a new input invalidates the shown result
  useEffect(() => { setState({ status: 'idle' }); setShowEvidence(false); }, [value]);

  const run = () => {
    if (state.status === 'done' || state.status === 'busy') { setState({ status: 'idle' }); return; }
    const id = ++runRef.current;
    setState({ status: 'busy' });
    const arg = input instanceof Uint8Array ? input : String(input).slice(0, 200000);
    identifyInWorker(arg).then(
      (r) => { if (id === runRef.current) setState({ status: 'done', r }); },
      (e) => { if (id === runRef.current) setState({ status: 'error', message: String((e && e.message) || e) }); },
    );
  };

  const r = state.r;
  // rows below 2% add nothing to a one-glance answer
  const top3 = r ? r.hypotheses.filter((h, i) => i === 0 || h.p == null || h.p >= 0.02).slice(0, 3) : [];
  return (
    <div className="idc">
      <button type="button" className={`pio-btn idc-btn${state.status === 'done' ? ' idc-on' : ''}`} onClick={run} disabled={disabled || empty}
        aria-expanded={state.status === 'done'} title="What is this input, and what to open next">
        {state.status === 'busy' ? 'Identifying...' : 'Identify'}
      </button>
      {state.status === 'error' && <div className="idc-panel" role="status"><span className="idc-bad">Identify failed: {state.message}</span></div>}
      {state.status === 'done' && (
        <div className="idc-panel" role="region" aria-label="Identify result">
          {r.verdict === 'insufficient' && <div className="idc-row idc-muted">Not enough data: {r.insufficient.letters} symbols, {r.insufficient.needed} needed</div>}
          {r.verdict !== 'insufficient' && !top3.length && <div className="idc-row idc-muted">Nothing recognized</div>}
          {top3.map((h, i) => (
            <div className="idc-row" key={i}>
              <span className="idc-p">{h.p == null ? '-' : pct(h.p)}</span>
              <span className="idc-label" title={h.label}>{h.label}</span>
              {h.next && h.next[0] && onSuggest && (
                <button type="button" className="idc-next" onClick={() => onSuggest(h.next[0], h)} title={nextTitle(h.next[0])}>
                  {nextText(h.next[0])}
                </button>
              )}
            </div>
          ))}
          {r.verdict === 'uncertain' && top3.length > 0 && <div className="idc-row idc-muted">Low confidence</div>}
          <div className="idc-foot">
            {top3.length > 0 && <button type="button" className="idc-link" onClick={() => setShowEvidence(v => !v)} aria-expanded={showEvidence}>Evidence</button>}
            <button type="button" className="idc-link" onClick={() => setShowSources(v => !v)} aria-expanded={showSources}>Data sources</button>
            <span className="idc-ms">{r.ms} ms</span>
          </div>
          {showEvidence && top3[0] && (
            <dl className="idc-ev">
              {evidenceRows(top3[0]).map(([k, v]) => (<React.Fragment key={k}><dt>{k}</dt><dd>{String(v)}</dd></React.Fragment>))}
            </dl>
          )}
          {showSources && (
            <div className="idc-sources">
              Letter statistics and the cipher-type model are built from public-domain books: Project Gutenberg (English) and Wolne Lektury (Polish). Everything runs in this browser.
            </div>
          )}
        </div>
      )}
    </div>
  );
}
