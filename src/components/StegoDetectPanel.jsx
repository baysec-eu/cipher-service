/**
 * Statistical LSB detection for images: chi-square attack, RS analysis,
 * sample pair analysis and the combined detector, as verdict cards with the
 * estimated embedding rate, a plot where one exists, and plain explanations.
 */

import React, { useEffect, useState } from 'react';
import { Play, Eye } from 'lucide-react';
import { chiSquareAttackData, rsAnalysisData, samplePairData, stegoDetectData } from '../lib/steganography/steganalysis.js';
import { planeFilterRGBA } from '../lib/steganography/stegFilters.js';
import { useTool, yieldUI, ToolCard, Verdict, Chart, CopyButton, DownloadButton, downloadText, HowTo } from './StegoShared.jsx';

const pct = (v) => `${(v * 100).toFixed(1)}%`;
// statistics only: at most Worth a look; the text is the observation next to the chip
const LEVEL_TEXT = { detected: 'LSB embedding signature', possible: 'elevated estimate', inconclusive: 'inconclusive statistic', clean: 'no LSB signature' };
const asStat = (lvl) => (lvl === 'detected' ? 'possible' : lvl === 'possible' ? 'inconclusive' : lvl);
// Single-test rate estimates of clean photographs commonly reach 5-10%, so only >10% is "elevated".
const rateLvl = (avg) => (avg > 0.15 ? 'detected' : avg > 0.10 ? 'possible' : 'clean');

function RateBars({ r, g, b, avg }) {
  const rows = [['R', r, '#e05a5a'], ['G', g, '#4fbf6a'], ['B', b, '#5a7fe0'], ['Combined', avg, '#9d7be0']];
  return (
    <div className="sa-rates">
      {rows.map(([k, v, c]) => (
        <div className="sa-rate" key={k}>
          <span className="sa-rate-k">{k}</span>
          <div className="sa-rate-track"><div style={{ width: `${Math.min(100, v * 100)}%`, background: c }} /></div>
          <span className="sa-rate-v">{pct(v)}</span>
        </div>
      ))}
    </div>
  );
}

function buildReport(res, dims) {
  const lines = [`Statistical LSB detection - ${dims}`, ''];
  if (res.ens) lines.push('Combined detector', `  fusion score ${res.ens.score}/6 -> ${LEVEL_TEXT[res.ens.level]}`, `  chi-square p ${res.ens.chi.toFixed(4)}, RS ${pct(res.ens.rs)}, SPA ${pct(res.ens.spa)}, estimated rate ${pct(res.ens.combinedRate)}`, `  LSB-plane entropy ${res.ens.ent.toFixed(4)}, tile density variance ${res.ens.varc.toFixed(5)}`, '');
  if (res.chi) lines.push('Chi-square attack', `  whole image p = ${res.chi.p.toFixed(4)} (chi^2 ${res.chi.chi.toFixed(1)}, df ${res.chi.df}), control p ${res.chi.pControl.toFixed(4)}${res.chi.evidence ? `, peak prefix p ${res.chi.peak.toFixed(4)} over the first ~${Math.round(res.chi.leadFrac * 100)}%` : ''} -> ${LEVEL_TEXT[res.chi.level]}`, `  prefix curve: ${res.chi.curve.map((p) => p.toFixed(3)).join(' ')}`, '');
  if (res.rs) lines.push('RS analysis', `  R ${pct(res.rs.r)}  G ${pct(res.rs.g)}  B ${pct(res.rs.b)}  combined ${pct(res.rs.avg)} -> ${LEVEL_TEXT[res.rs.level]}`, '');
  if (res.spa) lines.push('Sample pair analysis', `  R ${pct(res.spa.r)}  G ${pct(res.spa.g)}  B ${pct(res.spa.b)}  combined ${pct(res.spa.avg)} -> ${LEVEL_TEXT[res.spa.level]}`, '');
  return lines.join('\n');
}

export default function StegoDetectPanel({ img, name, onShowImage }) {
  const tool = useTool();
  const [res, setRes] = useState(null);

  const run = () => tool.run(async (progress) => {
    const out = {};
    progress(0, 4, 'Chi-square attack');
    out.chi = chiSquareAttackData(img); setRes({ ...out }); await yieldUI();
    progress(1, 4, 'RS analysis');
    out.rs = rsAnalysisData(img); setRes({ ...out }); await yieldUI();
    progress(2, 4, 'Sample pair analysis');
    out.spa = samplePairData(img); setRes({ ...out }); await yieldUI();
    progress(3, 4, 'Combined detector');
    out.ens = stegoDetectData(img); setRes({ ...out });
  });

  useEffect(() => { run(); }, [img]); // eslint-disable-line react-hooks/exhaustive-deps
  const showLsbPlane = () => onShowImage({ data: planeFilterRGBA(img, 'all', 0), width: img.width, height: img.height }, 'LSB plane (bit 0 of R, G or B)');
  const report = res ? buildReport(res, `${img.width} x ${img.height}`) : '';

  return (
    <div className="sa-stack">
      <ToolCard title="Statistical detection" tool={tool}
        desc="Four classic tests for LSB replacement. They estimate how much of the least significant bits were overwritten; none of them can read the message."
        actions={(
          <>
            <button type="button" className="sa-btn" onClick={showLsbPlane}><Eye size={13} /> View LSB plane</button>
            <button type="button" className="sa-btn primary" onClick={run} disabled={tool.busy}><Play size={13} /> Run all</button>
          </>
        )}>
        {res && (
          <div className="sa-detect-line">
            <span className="sa-gap" />
            <CopyButton small text={report} label="Copy report" />
            <DownloadButton small onClick={() => downloadText(report, `${name}_detection.txt`)} />
          </div>
        )}
        <div className="sa-verdicts">
          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5>Combined detector</h5>{res?.ens && <Verdict level={asStat(res.ens.level)}>{LEVEL_TEXT[res.ens.level]}</Verdict>}</div>
            {res?.ens ? (
              <>
                <div className="sa-big">{res.ens.score}<small>/6</small></div>
                <p className="sa-vline">Estimated embedding rate <strong>{pct(res.ens.combinedRate)}</strong> (mean of RS and SPA)</p>
                <p className="sa-vline sa-muted">Chi-square p {res.ens.chi.toFixed(4)} - LSB entropy {res.ens.ent.toFixed(4)} - tile variance {res.ens.varc.toFixed(5)}</p>
              </>
            ) : <p className="sa-muted">Not run yet.</p>}
            <HowTo>Fuses the tests below: chi-square adds up to 2 points, the RS/SPA rate up to 2, and a perfectly flat, random-looking LSB plane 1. Three or more points is a strong signal. It only models sequential or random LSB replacement in lossless images.</HowTo>
          </div>

          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5>Chi-square attack</h5>{res?.chi && <Verdict level={asStat(res.chi.level)}>{res.chi.level === 'detected' && res.chi.leadFrac > 0 && !(res.chi.p > 0.5) ? `Likely LSB embedding (first ~${Math.round(res.chi.leadFrac * 100)}% of pixels)` : LEVEL_TEXT[res.chi.level]}</Verdict>}</div>
            {res?.chi ? (
              <>
                {res.chi.evidence
                  ? <div className="sa-big">{res.chi.peak.toFixed(3)}<small> peak p over the first ~{Math.round(Math.max(res.chi.leadFrac, 0.05) * 100)}%</small></div>
                  : <div className="sa-big">{res.chi.p.toFixed(3)}<small> p (whole image)</small></div>}
                <p className="sa-vline">Whole image p {res.chi.p.toFixed(4)} (chi^2 {res.chi.chi.toFixed(1)}, {res.chi.df} df) - control p {res.chi.pControl.toFixed(4)}</p>
                {!res.chi.evidence && res.chi.leadFrac > 0 && <p className="sa-vline sa-muted">The first ~{Math.round(res.chi.leadFrac * 100)}% of pixels score high, but the control pairs are just as balanced there, which points to a naturally smooth or noisy region rather than embedding.</p>}
                <Chart kind="line" height={90} yMax={1} series={[{ values: res.chi.curve, color: '#9d7be0', label: 'p' }, { values: res.chi.control, color: '#ff6b35', label: 'control' }]} markers={[{ value: 0.5, color: 'rgba(255,255,255,0.3)' }]}
                  xLabel={(i) => `first ${(i + 1) * 5}% of pixels`} yLabel="p (purple) and shifted-pair control (orange) over a growing share of the image" />
              </>
            ) : <p className="sa-muted">Not run yet.</p>}
            <HowTo>Overwriting LSBs with random bits makes each pair of values (2k, 2k+1) equally frequent. The test measures how close the histogram is to that. A curve that starts high and then drops shows a message written from the first pixel onward. It only counts where the control (pairs 2k+1, 2k+2, which embedding leaves alone) stays low, so smooth or noisy areas are not mistaken for data. Weak against randomly scattered or low-rate embedding.</HowTo>
          </div>

          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5>RS analysis</h5>{res?.rs && <Verdict level={asStat(rateLvl(res.rs.avg))}>{LEVEL_TEXT[rateLvl(res.rs.avg)]}</Verdict>}</div>
            {res?.rs ? <RateBars {...res.rs} /> : <p className="sa-muted">Not run yet.</p>}
            <HowTo>Splits each channel into small pixel groups and measures how flipping LSBs changes their smoothness (regular vs singular groups). Natural images react asymmetrically; embedding erodes that asymmetry, which yields an estimate of the share of pixels carrying data. Noisy or heavily processed images can give false positives of a few percent.</HowTo>
          </div>

          <div className="sa-vcard">
            <div className="sa-vcard-head"><h5>Sample pair analysis</h5>{res?.spa && <Verdict level={asStat(rateLvl(res.spa.avg))}>{LEVEL_TEXT[rateLvl(res.spa.avg)]}</Verdict>}</div>
            {res?.spa ? <RateBars {...res.spa} /> : <p className="sa-muted">Not run yet.</p>}
            <HowTo>Looks at pairs of neighbouring samples and how LSB replacement moves them between trace sets, then solves for the embedding rate. Usually the most precise rate estimate for LSB replacement; it does not detect LSB matching (plus/minus one) or frequency-domain techniques.</HowTo>
          </div>
        </div>
      </ToolCard>
    </div>
  );
}
