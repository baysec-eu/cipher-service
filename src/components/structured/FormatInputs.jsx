// Inputs a decoder can use (key, password, secret, challenge ...). Values live
// only in memory for the current level and are passed to the decoder as opts.
import React, { useEffect, useRef, useState } from 'react';
import { Paperclip } from 'lucide-react';
import { readKeyFile } from './JwtLayout.jsx';

// Until the registry declares inputs per viewer (viewer.inputs), this map does.
const STATIC = {
  jwe: [{ name: 'key', label: 'Decryption key', type: 'key', placeholder: 'Shared secret, JWK or private key PEM' }],
  jwks: [{ name: 'token', label: 'Token to check against the set', type: 'text' }],
  paseto: [{ name: 'key', label: 'Key', type: 'key', placeholder: 'Local: 32-byte key (hex / base64); public: public key' }, { name: 'implicit', label: 'Implicit assertion', type: 'text' }],
  fernet: [{ name: 'key', label: 'Fernet key', type: 'secret', placeholder: '32-byte url-safe base64 key' }, { name: 'ttl', label: 'TTL (seconds)', type: 'number' }],
  macaroon: [{ name: 'key', label: 'Root key', type: 'secret' }],
  'signed-cookie': [
    { name: 'secret', label: 'Secret key', type: 'secret', placeholder: 'SECRET_KEY / secret_key_base / cookie secret' },
    { name: 'salt', label: 'Salt', type: 'text', placeholder: 'empty tries the framework defaults' },
    { name: 'framework', label: 'Framework', type: 'select', options: ['auto', 'django', 'rails', 'flask', 'express'] },
  ],
  'aws-sigv4': [{ name: 'secret', label: 'Secret access key', type: 'secret' }, { name: 'canonical', label: 'Canonical request', type: 'textarea' }],
  pkcs12: [{ name: 'password', label: 'Password', type: 'password' }],
  pkcs8: [{ name: 'password', label: 'Passphrase', type: 'password' }],
  ntlm: [{ name: 'type2', label: 'Type 2 server challenge', type: 'text', placeholder: '8-byte hex, or the base64 Type 2 message' }],
};

// Key material is always shown (StructuredViewer passes showKeys: true), so no "Show keys" switch.
export function inputsFor(viewerId, formats) {
  const f = (formats || []).find((x) => x.id === viewerId);
  const list = f && Array.isArray(f.inputs) && f.inputs.length ? f.inputs : STATIC[viewerId] || [];
  return list.filter((i) => i.name !== 'showKeys');
}

// NTLM wants the 8-byte challenge; a full base64 Type 2 message is reduced to it.
function normalise(name, value) {
  if (name !== 'type2') return value;
  const c = String(value || '').trim();
  if (/^[A-Za-z0-9+/=]{40,}$/.test(c) && c.length % 4 === 0) {
    try {
      const d = Uint8Array.from(atob(c), (ch) => ch.charCodeAt(0));
      if (d.length >= 32 && String.fromCharCode(...d.subarray(0, 7)) === 'NTLMSSP' && d[8] === 2) return Array.from(d.subarray(24, 32), (b) => b.toString(16).padStart(2, '0')).join('');
    } catch { /* keep */ }
  }
  return c;
}

export default function FormatInputs({ inputs, values, onChange }) {
  const [draft, setDraft] = useState(() => ({ ...values }));
  const timer = useRef(null);
  const fileRefs = useRef({});
  useEffect(() => () => clearTimeout(timer.current), []);
  const set = (name, v, now) => {
    const next = { ...draft, [name]: v };
    setDraft(next);
    clearTimeout(timer.current);
    const out = {};
    for (const i of inputs) {
      const x = next[i.name];
      if (x === undefined || x === '' || x === false) continue;
      out[i.name] = i.type === 'number' ? Number(x) : normalise(i.name, x);
    }
    timer.current = setTimeout(() => onChange(out), now ? 0 : 400);
  };
  return (
    <div className="sv-inputs" role="group" aria-label="Inputs for this format">
      <h4 title="Used only for this decode; never stored">Inputs for this format</h4>
      {inputs.map((i) => {
        const v = draft[i.name] ?? (i.type === 'select' ? (i.options || [])[0] : '');
        if (i.type === 'checkbox') {
          return <label key={i.name} className="sv-check"><input type="checkbox" checked={!!draft[i.name]} onChange={(e) => set(i.name, e.target.checked, true)} /> {i.label}</label>;
        }
        if (i.type === 'select') {
          return (
            <label key={i.name} className="sv-in">{i.label}
              <select value={v} onChange={(e) => set(i.name, e.target.value, true)}>{(i.options || []).map((o) => <option key={o} value={o}>{o}</option>)}</select>
            </label>
          );
        }
        const secret = i.type === 'password' || i.type === 'secret' || i.type === 'key';
        return (
          <label key={i.name} className="sv-in">{i.label}
            <span className="sv-in-row">
              {i.type === 'textarea' || i.type === 'key'
                ? <textarea value={v} onChange={(e) => set(i.name, e.target.value)} spellCheck={false} placeholder={i.placeholder || ''} />
                : <input type={i.type === 'number' ? 'number' : 'text'} value={v} onChange={(e) => set(i.name, e.target.value)} spellCheck={false} autoComplete="off" placeholder={i.placeholder || ''} />}
              {secret && (
                <>
                  <input ref={(el) => { fileRefs.current[i.name] = el; }} type="file" hidden onChange={(e) => { readKeyFile(e.target.files && e.target.files[0], (t) => set(i.name, t, true)); e.target.value = ''; }} />
                  <button type="button" className="sv-ibtn" title="Attach a file (never stored)" onClick={() => fileRefs.current[i.name] && fileRefs.current[i.name].click()}><Paperclip size={13} /></button>
                </>
              )}
            </span>
          </label>
        );
      })}
    </div>
  );
}
