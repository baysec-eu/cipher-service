/**
 * Automatic signal detection for the Signals tab (pure, worker friendly):
 * DTMF, Morse, two-tone modems and PSK31 on one mono PCM buffer, each with a
 * plausibility check so noise is reported as "nothing" rather than a finding.
 */
import { detectDtmf, decodeMorse, detectFsk, demodFsk, decodePsk31, decodeSstv, audioTimelineData } from '../stegaudio/index.js';
import { verifiedText, dictionaryScore } from './sniff.js';

const printableShare = (t) => { if (!t) return 0; let p = 0; for (const c of t) { const x = c.charCodeAt(0); if (x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127)) p++; } return p / t.length; };

export function dtmfPlausible(r) {
  const t = r && r.tones ? r.tones : [];
  if (t.length < 3) return { ok: false, why: t.length ? `${t.length === 1 ? 'one isolated tone' : `${t.length} tones`} (3 or more with regular timing needed)` : 'no keypad tones' };
  const d = t.map((x) => x.duration).sort((a, b) => a - b);
  const med = d[d.length >> 1];
  if (med < 0.03 || med > 0.8) return { ok: false, why: `tone length ${Math.round(med * 1000)} ms is not keypad-like` };
  const odd = t.filter((x) => x.duration < med / 3 || x.duration > med * 3).length;
  if (odd / t.length > 0.34) return { ok: false, why: 'irregular tone lengths' };
  return { ok: true };
}

export function morsePlausible(m) {
  if (!m || !m.characters || m.characters.length < 4) return false;
  const valid = m.characters.filter((c) => c.char !== '?').length / m.characters.length;
  const conf = m.characters.reduce((a, c) => a + (c.confidence || 0), 0) / m.characters.length;
  return /[A-Z0-9]{3,}/.test(m.text) && m.wpm >= 4 && m.wpm <= 60 && valid > 0.8 && conf > 0.7;
}

/** Demodulated modem output counts only with valid checksums (framed protocols) or readable text. */
export function modemPlausible(r) {
  if (!r) return { ok: false };
  if (r.ax25 && r.ax25.length && r.ax25.some((f) => f.fcsOk)) return { ok: true, why: `${r.ax25.length} AX.25 frame(s) with valid checksum` };
  if (r.callerId && (Array.isArray(r.callerId) ? r.callerId.some((m) => m.checksumOk) : r.callerId.checksumOk)) return { ok: true, why: 'Caller ID with valid checksum' };
  if (r.same && (Array.isArray(r.same) ? r.same.length : r.same)) return { ok: true, why: 'SAME header' };
  const t = (r.text || '').trim();
  // Readable means words, not just printable bytes (noise demodulates to printable junk too).
  if (t.length >= 8 && printableShare(t) > 0.95) { const v = verifiedText(t); const d = dictionaryScore(t); if (v.ok || (d.words >= 2 && d.ratio >= 0.4)) return { ok: true, why: v.ok ? `readable text (${v.why})` : 'readable text' }; }
  return { ok: false, why: t ? 'decoded bytes are not readable' : 'no data' };
}

export function signalsScan(pcm, rate) {
  const out = {};
  try { out.timeline = audioTimelineData ? audioTimelineData(pcm, rate) : null; } catch (e) { out.timeline = null; }
  try { out.dtmf = detectDtmf(pcm, rate); out.dtmfCheck = dtmfPlausible(out.dtmf); } catch (e) { out.dtmf = { error: e.message }; out.dtmfCheck = { ok: false, why: e.message }; }
  try { out.morse = decodeMorse(pcm, rate); out.morseOk = morsePlausible(out.morse); out.morseVerified = out.morseOk && verifiedText(out.morse.text).ok; } catch (e) { out.morse = { error: e.message }; }
  try {
    const d = detectFsk(pcm, rate);
    out.fskDetect = d;
    if (d.kind === 'fsk') {
      const near = (a, b) => Math.abs(a - b) < 60;
      const bell202 = (near(d.mark, 1200) && near(d.space, 2200)) || (near(d.mark, 2200) && near(d.space, 1200));
      const tries = bell202 ? [{ preset: 'ax25' }, { preset: 'callerid' }, { preset: 'bell202' }] : [{ mark: d.mark, space: d.space, baud: d.baud, auto: true }];
      for (const t of tries) {
        let r; try { r = demodFsk(pcm, rate, t); } catch (e) { continue; }
        const ok = modemPlausible(r);
        if (ok.ok) { out.fsk = { ...r, used: t.preset || 'detected parameters', why: ok.why }; break; }
      }
      if (!out.fsk) out.fskWhy = 'tones found, but nothing decodes into checksummed frames or readable text';
    }
  } catch (e) { out.fskDetect = { error: e.message }; }
  try {
    const p = decodePsk31(pcm, rate);
    const t = (p.text || '').trim();
    out.psk = p; out.pskOk = p.ok && t.length >= 6 && printableShare(t) > 0.9 && (verifiedText(t).ok || dictionaryScore(t).words >= 2);
  } catch (e) { out.psk = { error: e.message }; }
  return out;
}

/** SSTV with a plausibility check: a VIS header, or (without one) strong line-sync periodicity. */
export function sstvScan(pcm, rate, opts = {}) {
  const r = decodeSstv(pcm, rate, opts);
  if (!r || !r.ok) return { ...r, plausible: false };
  const fromVis = /^(VIS|manual)/.test(r.modeSource || '') && !/parity error/.test(r.modeSource || '');
  const syncShare = r.syncPulses ? (r.syncInliers || 0) / r.syncPulses : 0;
  const lines = r.height ? (r.linesDecoded || 0) / r.height : 0;
  const plausible = fromVis || (syncShare > 0.7 && lines > 0.5 && (r.syncPulses || 0) >= 40);
  return { ...r, plausible, syncShare };
}
