// Token layout for JWT / JWS: coloured segments linked to the decoded panes,
// claims with plain explanations and times, lifetime bar, verify and sign.
import React, { useEffect, useMemo, useRef, useState } from 'react';
import { ShieldCheck, ShieldAlert, ShieldQuestion, Paperclip, PenLine, Copy, Check, Layers } from 'lucide-react';
import {
  splitToken, CLAIMS, HEADER_FIELDS, isTimeClaim, utc, timeNote, relTime, timeState,
  verifyToken, signToken, SIGN_ALGS, resolveKeys, compactJson, prettyJson, setHeaderAlg,
} from './jwtTools.js';
import { layoutLabels } from './timeline.js';

const SEG = ['header', 'payload', 'signature'];

function show(v, raw) {
  if (typeof v === 'string') return v;
  return raw !== undefined ? raw : JSON.stringify(v);
}

/** Raw text of every top-level member of a JSON object (number lexemes kept). */
function rawMembers(text) {
  const out = {};
  if (typeof text !== 'string') return out;
  const t = text;
  let i = t.indexOf('{');
  if (i < 0) return out;
  i++;
  const skipWs = () => { while (i < t.length && /\s/.test(t[i])) i++; };
  const readStr = () => { const s0 = i; i++; while (i < t.length && t[i] !== '"') { if (t[i] === '\\') i++; i++; } i++; return t.slice(s0, i); };
  const readVal = () => {
    const s0 = i;
    let depth = 0;
    while (i < t.length) {
      const c = t[i];
      if (c === '"') { readStr(); continue; }
      if (c === '{' || c === '[') depth++;
      else if (c === '}' || c === ']') { if (depth === 0) break; depth--; }
      else if (c === ',' && depth === 0) break;
      i++;
    }
    return t.slice(s0, i).trim();
  };
  for (let guard = 0; guard < 10000 && i < t.length; guard++) {
    skipWs();
    if (t[i] !== '"') break;
    let k;
    try { k = JSON.parse(readStr()); } catch { break; }
    skipWs();
    if (t[i] !== ':') break;
    i++;
    skipWs();
    out[k] = readVal();
    skipWs();
    if (t[i] === ',') i++; else break;
  }
  return out;
}

function CopyMini({ text, title = 'Copy' }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="sv-ibtn" title={title} onClick={async () => { try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 1100); } catch { /* clipboard unavailable */ } }}>
      {done ? <Check size={12} /> : <Copy size={12} />}
    </button>
  );
}

function LongValue({ text }) {
  const [all, setAll] = useState(false);
  if (text.length <= 160 || all) return <span className="sv-cvv">{text}</span>;
  return (
    <span className="sv-cvv">{text.slice(0, 120)}
      <button type="button" className="sv-more-inline" onClick={(e) => { e.stopPropagation(); setAll(true); }}>{`show all (+${(text.length - 120).toLocaleString()})`}</button>
    </span>
  );
}

function FieldTable({ obj, raw, dict, time, onPick }) {
  const now = Date.now() / 1000;
  const keys = Object.keys(obj || {});
  if (!keys.length) return <div className="sv-dim">empty</div>;
  return (
    <table className="sv-claims">
      <tbody>
        {keys.map((k) => {
          const v = obj[k];
          const meta = dict[k];
          const isT = time && ['exp', 'nbf', 'iat', 'auth_time'].includes(k);
          const ts = isT ? timeState({ [k]: v }, now) : null;
          const sane = isT && isTimeClaim(k, v) && ts.state !== 'bad';
          const bad = isT && (!sane || (k === 'exp' && v < now) || (k === 'nbf' && v > now) || (k === 'iat' && v > now + 60));
          return (
            <tr key={k} onClick={() => onPick && onPick(k)}>
              <td className="sv-ck" title={meta ? meta[1] : 'Custom claim'}>{k}</td>
              <td className="sv-cv">
                <LongValue text={show(v, raw && raw[k])} />
                {isT && sane && <span className={`sv-ct ${bad ? 'bad' : ''}`}>{`${utc(v)} - ${timeNote(k, v, now)}`}</span>}
                {isT && !sane && <span className="sv-ct bad">{ts.problems[0] || 'not a NumericDate'}</span>}
              </td>
              <td className="sv-cm" title={meta ? meta[1] : ''}>{meta ? meta[0] : ''}</td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

function Lifetime({ p }) {
  const barRef = useRef(null);
  const [barW, setBarW] = useState(360);
  useEffect(() => {
    const el = barRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const ro = new ResizeObserver(() => setBarW(el.clientWidth || 360));
    ro.observe(el);
    setBarW(el.clientWidth || 360);
    return () => ro.disconnect();
  }, [p]);
  const now = Date.now() / 1000;
  const ts = timeState(p, now);
  if (!('exp' in p) && !('nbf' in p) && !('iat' in p)) return null;
  if (ts.state === 'bad') {
    return (
      <div className="sv-life">
        <div className="sv-life-head"><span className="sv-life-state expired">Time claims invalid</span></div>
        <ul className="sv-life-problems">{ts.problems.map((x, i) => <li key={i}>{x}</li>)}</ul>
      </div>
    );
  }
  const iat = typeof p.iat === 'number' ? p.iat : null;
  const nbf = typeof p.nbf === 'number' ? p.nbf : null;
  const exp = typeof p.exp === 'number' ? p.exp : null;
  const start0 = Math.min(...[iat, nbf].filter((x) => x != null), exp ?? Infinity);
  const end0 = exp ?? Math.max(...[iat, nbf].filter((x) => x != null));
  let lo = Math.min(start0, now);
  let hi = Math.max(end0, now);
  if (hi - lo < 1) hi = lo + 1;
  const pad = (hi - lo) * 0.04;
  lo -= pad; hi += pad;
  const x = (t) => `${((t - lo) / (hi - lo)) * 100}%`;
  const validFrom = nbf ?? iat ?? lo;
  const validTo = exp ?? hi;
  const state = ts.state === 'expired' ? 'expired' : ts.state === 'notyet' ? 'pending' : 'valid';
  const total = exp != null && (nbf ?? iat) != null ? exp - (nbf ?? iat) : null;
  const pos = (t) => (t - lo) / (hi - lo);
  const marks = [['iat', iat], ['nbf', nbf], ['exp', exp]].filter(([, v]) => v != null);
  // Labels sit in rows under the bar (siblings of the marks, so they read
  // against the panel background); a label moves down a row instead of overlapping.
  const labels = layoutLabels([...marks.map(([k, v]) => ({ k, at: pos(v), text: k, cls: '' })), { k: 'now', at: pos(now), text: 'now', cls: 'now' }], barW);
  const rows = labels.reduce((n, l) => Math.max(n, l.row + 1), 1);
  return (
    <div className="sv-life">
      <div className="sv-life-head">
        <span className={`sv-life-state ${state}`}>{state === 'expired' ? `Expired ${relTime(exp, now)}` : state === 'pending' ? `Not yet valid, starts ${relTime(nbf, now)}` : exp != null ? `Expires ${relTime(exp, now)}` : 'No expiry'}</span>
        {total != null && total >= 0 && <span className="sv-dim">{`lifetime ${relTime(total, 0).replace(/^in /, '')}`}</span>}
      </div>
      <div className="sv-life-bar" ref={barRef}>
        {iat != null && nbf != null && nbf > iat && <span className="sv-life-seg wait" style={{ left: x(iat), width: `calc(${x(nbf)} - ${x(iat)})` }} />}
        <span className={`sv-life-seg ok ${state}`} style={{ left: x(validFrom), width: `calc(${x(validTo)} - ${x(validFrom)})` }} />
        {exp != null && <span className="sv-life-seg late" style={{ left: x(exp), right: 0 }} />}
        {marks.map(([k, v]) => <span key={k} className="sv-life-mark" style={{ left: x(v) }} title={`${k} ${utc(v)}`} />)}
        <span className="sv-life-now" style={{ left: x(now) }} title={`now ${utc(now)}`} />
      </div>
      <div className="sv-life-labels" style={{ height: `${rows * 1.35}rem` }} aria-hidden="true">
        {labels.map((l) => (
          <span key={l.k} className={`sv-life-label ${l.cls}`} style={{ left: `${l.left * 100}%`, top: `${l.row * 1.35}rem`, transform: `translateX(${l.shift}%)` }}>{l.text}</span>
        ))}
      </div>
    </div>
  );
}

/** Text files as text; binary key files as a data: URL the key loader reads. */
export function readKeyFile(file, cb) {
  if (!file) return;
  const r = new FileReader();
  r.onload = () => {
    const b = new Uint8Array(r.result);
    let t = null;
    if (!b.includes(0)) { try { t = new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { t = null; } }
    if (t != null) { cb(t); return; }
    let bin = '';
    for (let i = 0; i < b.length; i += 0x8000) bin += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
    cb(`data:application/octet-stream;base64,${btoa(bin)}`);
  };
  r.readAsArrayBuffer(file);
}

function KeyInput({ value, onChange, encoding, onEncoding, placeholder, info, passphrase, onPassphrase, needPass }) {
  const fileRef = useRef(null);
  const t = value.trim();
  const isSecret = t && !/^[{[]/.test(t) && !/-----BEGIN /.test(t) && !/^data:/.test(t) && !/^(ssh-|ecdsa-sha2-)/.test(t);
  return (
    <div className="sv-keyin">
      <textarea
        className="sv-keyarea"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        spellCheck={false}
        autoComplete="off"
        onDragOver={(e) => e.preventDefault()}
        onDrop={(e) => { e.preventDefault(); readKeyFile(e.dataTransfer.files && e.dataTransfer.files[0], onChange); }}
      />
      <div className="sv-keybar">
        <input ref={fileRef} type="file" hidden onChange={(e) => { readKeyFile(e.target.files && e.target.files[0], onChange); e.target.value = ''; }} />
        <button type="button" className="sv-btn" onClick={() => fileRef.current && fileRef.current.click()} title="Attach a key, certificate, JWK or JWKS file (never stored)"><Paperclip size={13} /> Attach</button>
        <div className="sv-seg" title="How the shared secret is written">
          {[['text', 'Text'], ['base64', 'Base64'], ['hex', 'Hex']].map(([k, l]) => (
            <button key={k} type="button" className={encoding === k ? 'on' : ''} disabled={!isSecret} onClick={() => onEncoding(k)}>{l}</button>
          ))}
        </div>
        {needPass && <input className="sv-pass" type="text" spellCheck={false} value={passphrase} onChange={(e) => onPassphrase(e.target.value)} placeholder="Key passphrase" autoComplete="off" aria-label="Key passphrase" />}
        {info && <span className="sv-keyinfo">{info}</span>}
      </div>
    </div>
  );
}

const VERDICT = {
  valid: 'Signature verified',
  expired: 'Signature verified, token expired',
  notyet: 'Signature verified, token not yet valid',
  badtime: 'Signature verified, time claims invalid',
  invalid: 'Not verified',
  unsigned: 'Unsigned token',
  error: 'Cannot verify',
};

function useKeyInfo(material, enc, pass) {
  const [info, setInfo] = useState({ label: '', encrypted: false });
  useEffect(() => {
    let live = true;
    if (!material.trim()) { setInfo({ label: '', encrypted: false }); return undefined; }
    const t = setTimeout(async () => {
      const r = await resolveKeys(material, enc, pass);
      if (live) setInfo({ label: r.keys.length ? r.label : r.error || '', encrypted: r.encrypted || /encrypted/i.test(r.label || '') });
    }, 200);
    return () => { live = false; clearTimeout(t); };
  }, [material, enc, pass]);
  return info;
}

// hideToken: the token is already shown in the input above (not shown twice).
export default function JwtLayout({ token, onFocusSegment, onOpenToken, onKey, hideToken = false }) {
  const sp = useMemo(() => splitToken(token), [token]);
  const [active, setActive] = useState(null);
  const [key, setKey] = useState('');
  const [enc, setEnc] = useState('text');
  const [pass, setPass] = useState('');
  const [useX5c, setUseX5c] = useState(false);
  const [vres, setVres] = useState(null);
  const keyInfo = useKeyInfo(useX5c ? '' : key, enc, pass);
  const header = sp.header.json || {};
  const payload = sp.payload.json && typeof sp.payload.json === 'object' ? sp.payload.json : {};
  const rawHeader = useMemo(() => rawMembers(sp.header.text), [sp]);
  const rawPayload = useMemo(() => rawMembers(sp.payload.text), [sp]);
  const x5c = Array.isArray(header.x5c) && header.x5c.length ? header.x5c : null;

  // editor: the text is signed exactly as written
  const [editOpen, setEditOpen] = useState(false);
  const [eh, setEh] = useState('');
  const [ep, setEp] = useState('');
  const [ekey, setEkey] = useState('');
  const [eenc, setEenc] = useState('text');
  const [epass, setEpass] = useState('');
  const ekeyInfo = useKeyInfo(ekey, eenc, epass);
  const [signed, setSigned] = useState(null);
  const [signErr, setSignErr] = useState('');

  useEffect(() => {
    setEh(sp.header.text != null ? sp.header.text : '{"alg":"HS256","typ":"JWT"}');
    setEp(sp.payload.text != null ? sp.payload.text : '{}');
    setSigned(null);
    setSignErr('');
    setVres(null);
    setUseX5c(false);
  }, [token]); // eslint-disable-line react-hooks/exhaustive-deps

  // verify on every change of key or token (debounced)
  useEffect(() => {
    let live = true;
    if (!key.trim() && !useX5c) { setVres(null); if (onKey) onKey(''); return undefined; }
    const t = setTimeout(async () => {
      const res = await verifyToken(token, key, { encoding: enc, x5c: useX5c ? x5c : null, passphrase: pass });
      if (live) setVres(res);
      if (live && onKey && !useX5c && enc === 'text') onKey(key);
    }, 250);
    return () => { live = false; clearTimeout(t); };
  }, [key, enc, pass, token, useX5c, x5c]); // eslint-disable-line react-hooks/exhaustive-deps

  const jsonErr = (t) => { try { JSON.parse(t); return ''; } catch (e) { return e.message; } };
  const ehErr = jsonErr(eh);
  const epErr = jsonErr(ep);
  const ealg = useMemo(() => { try { const h = JSON.parse(eh); return h && typeof h === 'object' ? String(h.alg ?? '') : ''; } catch { return ''; } }, [eh]);

  const doSign = async () => {
    setSignErr('');
    setSigned(null);
    try { setSigned(await signToken(eh, ep, ekey, { encoding: eenc, passphrase: epass })); } catch (e) { setSignErr(e.message || String(e)); }
  };

  const pick = (s) => { setActive(s); if (onFocusSegment) onFocusSegment(s); };
  const parts = sp.parts;
  const verdictIcon = !vres ? null : vres.verdict === 'valid' ? <ShieldCheck size={16} /> : vres.verdict === 'error' ? <ShieldQuestion size={16} /> : <ShieldAlert size={16} />;
  const sigHex = sp.sig ? Array.from(sp.sig.subarray(0, 512), (b) => b.toString(16).padStart(2, '0')) : [];

  return (
    <section className="sv-jwt">
      {!hideToken && <div className="sv-jwt-token" aria-label="Token segments">
        {SEG.map((s, i) => (
          <React.Fragment key={s}>
            {i > 0 && <span className="sv-dot">.</span>}
            <span
              className={`sv-tseg t-${s} ${active === s ? 'on' : ''}`}
              onMouseEnter={() => setActive(s)}
              onMouseLeave={() => setActive(null)}
              onClick={() => pick(s)}
              title={`${s}: click to select it in the tree`}
            >{parts[i] || (s === 'signature' ? '' : '?')}</span>
          </React.Fragment>
        ))}
        <span className="sv-jwt-tokacts"><CopyMini text={sp.token} title="Copy token" /></span>
      </div>}

      <div className="sv-jwt-panes">
        <div className={`sv-jpane t-header ${active === 'header' ? 'on' : ''}`} onMouseEnter={() => setActive('header')} onMouseLeave={() => setActive(null)}>
          <h4 onClick={() => pick('header')}>Header{header.alg !== undefined && <span className={`sv-alg ${/^none$/i.test(header.alg) ? 'bad' : ''}`}>{String(header.alg)}</span>}</h4>
          {sp.header.error ? <div className="sv-bad">{`Header is ${sp.header.error}`}</div> : <FieldTable obj={header} raw={rawHeader} dict={HEADER_FIELDS} onPick={() => pick('header')} />}
        </div>
        <div className={`sv-jpane t-payload ${active === 'payload' ? 'on' : ''}`} onMouseEnter={() => setActive('payload')} onMouseLeave={() => setActive(null)}>
          <h4 onClick={() => pick('payload')}>Payload<span className="sv-dim">{`${Object.keys(payload).length} claims`}</span></h4>
          {sp.payload.error ? <div className="sv-bad">{`Payload is ${sp.payload.error}`}</div> : <FieldTable obj={payload} raw={rawPayload} dict={CLAIMS} time onPick={() => pick('payload')} />}
          <Lifetime p={payload} />
        </div>
        <div className={`sv-jpane t-signature ${active === 'signature' ? 'on' : ''}`} onMouseEnter={() => setActive('signature')} onMouseLeave={() => setActive(null)}>
          <h4 onClick={() => pick('signature')}>Signature<span className="sv-dim">{sp.sig ? `${sp.sig.length} bytes` : 'none'}</span></h4>
          {sp.sig && <div className="sv-sighex">{sigHex.map((h, i) => <span key={i}>{h}</span>)}{sp.sig.length > 512 ? <span>{`+${sp.sig.length - 512}`}</span> : null}</div>}
          {header.cty && /jwt/i.test(header.cty) && onOpenToken && sp.payload.text && <button type="button" className="sv-btn" onClick={() => onOpenToken(sp.payload.text, 'nested token')}><Layers size={13} /> Open nested token</button>}
        </div>
      </div>

      <div className="sv-jwt-tools">
        <div className="sv-verify">
          <h4>Verify</h4>
          <KeyInput
            value={useX5c ? '' : key}
            onChange={(v) => { setUseX5c(false); setKey(v); }}
            encoding={enc}
            onEncoding={setEnc}
            passphrase={pass}
            onPassphrase={setPass}
            needPass={keyInfo.encrypted}
            placeholder={useX5c ? 'Using the x5c certificate from the header' : 'Secret, public key, certificate, JWK or JWKS'}
            info={useX5c ? 'x5c leaf certificate' : keyInfo.label}
          />
          {x5c && (
            <label className="sv-check" title="Checks the token against its own embedded certificate. This proves the token matches that certificate, not that the certificate is trusted.">
              <input type="checkbox" checked={useX5c} onChange={(e) => setUseX5c(e.target.checked)} /> Use x5c from header
            </label>
          )}
          {vres && (
            <div className={`sv-verdict ${vres.verdict}`}>
              <div className="sv-verdict-head">{verdictIcon}{VERDICT[vres.verdict]}</div>
              <ul>
                {vres.checks.map((c, i) => <li key={i} className={c.ok === true ? 'ok' : c.ok === false ? 'bad' : 'neutral'}>{c.text}</li>)}
              </ul>
            </div>
          )}
        </div>
        <div className="sv-sign">
          <h4>
            <button type="button" className={`sv-btn ${editOpen ? 'on' : ''}`} onClick={() => setEditOpen((o) => !o)} title="Change header and payload and sign again with your own key. The text is signed byte for byte as written."><PenLine size={13} /> Edit and sign</button>
          </h4>
          {editOpen && (
            <div className="sv-editor">
              <div className="sv-edit-cols">
                <label className="sv-edit-col t-header"><span>Header{ehErr && <em className="sv-bad">{ehErr}</em>}</span><textarea value={eh} onChange={(e) => setEh(e.target.value)} spellCheck={false} /></label>
                <label className="sv-edit-col t-payload"><span>Payload{epErr && <em className="sv-bad">{epErr}</em>}</span><textarea value={ep} onChange={(e) => setEp(e.target.value)} spellCheck={false} /></label>
              </div>
              <div className="sv-edit-row">
                <label className="sv-lab">Algorithm
                  <select value={SIGN_ALGS.includes(ealg) ? ealg : ''} onChange={(e) => setEh((h) => setHeaderAlg(h, e.target.value))} title="Sets &quot;alg&quot; in the header text">
                    {!SIGN_ALGS.includes(ealg) && <option value="">{ealg ? `${ealg} (unsupported)` : 'none set'}</option>}
                    {SIGN_ALGS.map((a) => <option key={a} value={a}>{a}</option>)}
                  </select>
                </label>
                <button type="button" className="sv-btn" onClick={() => { setEh(compactJson(eh)); setEp(compactJson(ep)); }} title="Remove whitespace outside strings; values stay exactly as written">Compact</button>
                <button type="button" className="sv-btn" onClick={() => { setEh(prettyJson(eh)); setEp(prettyJson(ep)); }} title="Indent; values stay exactly as written (the whitespace is signed too)">Indent</button>
              </div>
              {ealg !== 'none' && (
                <KeyInput value={ekey} onChange={setEkey} encoding={eenc} onEncoding={setEenc} passphrase={epass} onPassphrase={setEpass} needPass={ekeyInfo.encrypted} info={ekeyInfo.label} placeholder={/^HS/.test(ealg) ? 'Shared secret or JWK (kty oct)' : 'Private key: PEM (PKCS#8, PKCS#1, SEC1), OpenSSH or private JWK'} />
              )}
              <div className="sv-edit-row">
                <button type="button" className="sv-btn primary" onClick={doSign} disabled={!!ehErr || !!epErr}><PenLine size={13} /> Sign</button>
                {signErr && <span className="sv-bad">{signErr}</span>}
              </div>
              {signed && (
                <div className="sv-signed">
                  <code className="sv-signed-token">{signed.token}</code>
                  <div className="sv-signed-bytes" title="The exact bytes that were base64url-encoded and signed">
                    <span className="sv-lab">Signed header</span><code>{new TextDecoder().decode(signed.headerBytes)}</code>
                    <span className="sv-lab">Signed payload</span><code>{new TextDecoder().decode(signed.payloadBytes)}</code>
                    <span className="sv-lab">Bytes</span><code>{`${signed.headerBytes.length} + ${signed.payloadBytes.length}${signed.key ? `, ${signed.key}` : ''}`}</code>
                  </div>
                  <div className="sv-edit-row">
                    <CopyMini text={signed.token} title="Copy token" />
                    {onOpenToken && <button type="button" className="sv-btn" onClick={() => onOpenToken(signed.token, 'signed token')}><Layers size={13} /> Open</button>}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
