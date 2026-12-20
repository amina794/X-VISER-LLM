import { useState, useEffect } from 'react';
import api from '../services/api';

const num = (v, d = 3) => (v == null || isNaN(Number(v)) ? '-' : Number(v).toFixed(d));
const pct = (v) => (v == null || isNaN(Number(v)) ? '-' : (Number(v) <= 1 ? Number(v) * 100 : Number(v)).toFixed(1) + '%');
const clean = (t) => String(t == null ? '' : t)
  .replace(/Module ?2/g, 'the rule engine')
  .replace(/\s*\(?\b(?:Module ?\d+|FE-\d+|SRS [0-9.]+)\b\)?/g, '')
  .replace(/\s{2,}/g, ' ')
  .trim();
const frac = (v) => (v == null || isNaN(Number(v)) ? 0 : Math.max(0, Math.min(1, Number(v))));

const GREEN = '#2BE37C';
const AMBER = '#FFD166';
const RED = '#FF5A6A';
const BLUE = '#4DA3FF';

const TABS = [
  ['detection', 'Detection'],
  ['patches', 'Patch Validation'],
  ['klee', 'Exploitability'],
  ['benchmark', 'Benchmark'],
  ['srs', 'Requirements'],
];

const BENCH = [
  ['Detection (Juliet)', 'X-VISER (this work)', 'F1', '0.703', 'This work', true],
  ['Detection (Juliet)', 'ReVeal', 'F1', '0.729', 'Published study (arXiv 2512.10485)', false],
  ['Detection (Juliet)', 'Devign model', 'F1', '0.701', 'Published study (arXiv 2512.10485)', false],
  ['Detection (Juliet)', 'LineVul / VulBERTa', 'F1', '0.945 / 0.941', 'Published study (arXiv 2512.10485)', false],
  ['Real-world code (Juliet-trained)', 'X-VISER on Devign', 'F1', '0.498', 'This work', true],
  ['Real-world code (Devign-trained)', 'X-VISER GraphGPS retrained on Devign', 'AUC / F1', '0.621 / 0.641', 'This work', true],
  ['Real-world code (Juliet-trained)', 'ReVeal / Devign / LineVul / VulBERTa', 'F1', '0.570 / 0.389 / 0.540 / 0.593', 'Published study (arXiv 2512.10485)', false],
  ['Patch repair', 'X-VISER', 'Compile rate', '99.2%', 'This work', true],
  ['Patch repair', 'VulRepair / CRepair', 'Exact match', '44% / 52%', 'Published papers', false],
];

function Pn({ n, title, right, children }) {
  return (
    <div className="xve-pn">
      <div className="xve-pt">
        <span><b>{n}</b>&nbsp;&nbsp;{title}</span>
        {right}
      </div>
      <div className="xve-pb">{children}</div>
    </div>
  );
}

function Kpi({ label, value, sub }) {
  return (
    <div className="xve-kpi">
      <b>{value}</b>
      <span>{label}</span>
      {sub && <small>{sub}</small>}
    </div>
  );
}

function StackBar({ items }) {
  const total = items.reduce((s, i) => s + Number(i.value || 0), 0) || 1;
  return (
    <div>
      <div className="xve-sb">
        {items.map((i, k) => (
          <i key={k} title={i.label + ': ' + i.value} style={{ width: (100 * Number(i.value || 0) / total) + '%', background: i.color }} />
        ))}
      </div>
      <div className="xve-lg">
        {items.map((i, k) => (
          <span key={k}><i style={{ background: i.color }} />{i.label}<b>{i.value}</b></span>
        ))}
      </div>
    </div>
  );
}

function Chip({ children }) {
  return <span className="xve-chip">{children}</span>;
}

function MetricBar({ label, full, sub }) {
  return (
    <div className="xve-mb">
      <div className="xve-mbr"><span>{label}</span><b>{num(full)} <em>|</em> {num(sub)}</b></div>
      <div className="xve-mbt"><i style={{ width: frac(full) * 100 + '%', background: GREEN }} /></div>
      <div className="xve-mbt"><i style={{ width: frac(sub) * 100 + '%', background: BLUE }} /></div>
    </div>
  );
}

function RocCurve({ roc, auc }) {
  if (!roc || roc.length < 2) return null;
  const pts = roc.map((p) => (40 + Number(p.fpr) * 220).toFixed(1) + ',' + (250 - Number(p.tpr) * 220).toFixed(1)).join(' ');
  return (
    <svg className="xve-roc" width="300" height="290" viewBox="0 0 300 290">
      <line x1="40" y1="250" x2="260" y2="250" stroke="#3d5246" />
      <line x1="40" y1="30" x2="40" y2="250" stroke="#3d5246" />
      <line x1="40" y1="250" x2="260" y2="30" stroke="#123A27" strokeDasharray="4 4" />
      <polyline points={pts} fill="none" stroke={GREEN} strokeWidth="2.4" />
      <text x="150" y="274" fontSize="10" fill="#6f8478" textAnchor="middle">False positive rate</text>
      <text x="12" y="140" fontSize="10" fill="#6f8478" textAnchor="middle" transform="rotate(-90 12 140)">True positive rate</text>
      <text x="255" y="235" fontSize="12" fill="#ffffff" textAnchor="end" fontWeight="700">{'AUC ' + num(auc)}</text>
    </svg>
  );
}

function Err({ data }) {
  if (data && data.error) return <p className="xve-err">Could not load this section: {data.error}</p>;
  return null;
}

export default function EvaluationPage() {
  const [data, setData] = useState(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState('detection');

  useEffect(() => {
    let alive = true;
    api.getModule7Summary()
      .then((d) => { if (alive) setData(d); })
      .catch((e) => { if (alive) setError(e && e.message ? e.message : 'Failed to load evaluation data'); });
    return () => { alive = false; };
  }, []);

  const head = (
    <div className="xve-head">
      <div className="xve-eyebrow">Analysis</div>
      <h1 className="xve-title">Evaluation and <span>Benchmarking</span></h1>
      <div className="xve-rule" />
      <p className="xve-sub">Frozen detector, held-out evaluation · hybrid detection: rules locate the line, model score feeds a hybrid score</p>
    </div>
  );

  if (error) return <div className="xve"><style>{CSS}</style>{head}<div className="xve-errbox">{error}</div></div>;
  if (!data) return <div className="xve"><style>{CSS}</style>{head}<div className="xve-loading">Loading evaluation results…</div></div>;

  const j = data.juliet || {};
  const jf = data.juliet_full || {};
  const c = jf.confusion || j.confusion || {};
  const dv = data.devign || {};
  const dt = data.devign_trained || {};
  const ab = data.ffipn_ablation || {};
  const ps = data.patch_stats || {};
  const kl = data.klee || {};
  const srs = data.srs || [];
  const vd = ps.verdicts || {};

  return (
    <div className="xve">
      <style>{CSS}</style>
      {head}

      <div className="xve-kpis">
        <Kpi label="Detector AUC" value={num(jf.auc != null ? jf.auc : j.auc_test)} sub={'full test split, n = ' + (jf.n || j.n_test)} />
        <Kpi label="Detector F1" value={num(jf.f1 != null ? jf.f1 : j.f1)} sub={'full test split, n = ' + (jf.n || j.n_test)} />
        <Kpi label="Patch compile rate" value={pct(ps.compile_rate)} sub={ps.records + ' patches'} />
        <Kpi label="Trustworthy patches" value={vd['Trustworthy'] != null ? vd['Trustworthy'] : '-'} sub={'of ' + ps.records + ' validated'} />
        <Kpi label="KLEE confirmed" value={kl.available ? (kl.status && kl.status['Exploitable'] != null ? kl.status['Exploitable'] : 0) + ' / ' + kl.total : '-'} sub="exploitable findings" />
      </div>

      <div className="xve-layout">
        <div className="xve-nav" role="tablist">
          {TABS.map(([id, label], i) => (
            <button key={id} type="button" role="tab" aria-selected={tab === id} className={'xve-ni' + (tab === id ? ' on' : '')} onClick={() => setTab(id)}>
              <i>{String(i + 1).padStart(2, '0')}</i>
              <span>{label}</span>
            </button>
          ))}
        </div>

        <div className="xve-body">
          {tab === 'detection' && (
            <>
              <Pn n="01" title="GraphGPS detector on Juliet">
                <Err data={j} />
                <div className="xve-det">
                  <RocCurve roc={jf.roc || j.roc} auc={jf.auc != null ? jf.auc : j.auc_test} />
                  <div className="xve-metrics">
                    <div className="xve-cap">
                      Metrics · <span style={{ color: GREEN }}>■</span> full test split (n = {jf.n}) &nbsp; <span style={{ color: BLUE }}>■</span> scored subset (n = {j.n_test})
                    </div>
                    <div className="xve-auc">
                      <span>AUC</span>
                      <b>full: {jf.auc != null ? num(jf.auc) : 'n/a'} <em>|</em> subset: {num(j.auc_test)}</b>
                    </div>
                    <MetricBar label="F1" full={jf.f1} sub={j.f1} />
                    <MetricBar label="Precision" full={jf.precision} sub={j.precision} />
                    <MetricBar label="Recall" full={jf.recall} sub={j.recall} />
                    <MetricBar label="Accuracy" full={jf.accuracy} sub={j.accuracy} />
                  </div>
                </div>
                <p className="xve-note">Full split: official held-out test set (threshold {j.threshold} chosen on validation, not on test). Scored subset: random sample of {j.n_test} test functions run through the live scoring pipeline; the headline AUC and ROC curve above come from scoring the entire full test split with the same frozen model.</p>
              </Pn>

              <Pn n="02" title="Confusion matrix (full test split)">
                <div className="xve-cm">
                  <div className="xve-cmh" />
                  <div className="xve-cmh">Pred. vulnerable</div>
                  <div className="xve-cmh">Pred. safe</div>
                  <div className="xve-cmh side">Vulnerable</div>
                  <div className="xve-cmc good"><small>True positive</small><b>TP {c.tp}</b></div>
                  <div className="xve-cmc"><small>False negative</small><b>FN {c.fn}</b></div>
                  <div className="xve-cmh side">Safe</div>
                  <div className="xve-cmc"><small>False positive</small><b>FP {c.fp}</b></div>
                  <div className="xve-cmc good"><small>True negative</small><b>TN {c.tn}</b></div>
                </div>
              </Pn>

              <Pn n="03" title="Juliet-trained model on real-world code (Devign)">
                <div className="xve-two">
                  <Kpi label="AUC" value={num(dv.auc)} sub="Devign test, n = 198 (94 vuln, 104 safe)" />
                  <Kpi label="F1" value={num(dv.f1)} sub="threshold 0.56, no Devign training" />
                </div>
                <p className="xve-note">Close to chance level: the Juliet-trained model does not transfer to real-world code.</p>
              </Pn>

              {dt && dt.available && (
                <Pn n="04" title="GraphGPS trained on Devign (real-world C)">
                  <div className="xve-three">
                    <Kpi label="AUC" value={num(dt.auc)} sub={'held-out Devign test, n = ' + dt.n_test} />
                    <Kpi label="F1" value={num(dt.f1)} sub={'precision ' + num(dt.precision) + ', recall ' + num(dt.recall)} />
                    <Kpi label="Accuracy" value={num(dt.accuracy)} sub={'threshold ' + dt.threshold + ' (chosen on validation)'} />
                  </div>
                  <table className="xve-t" style={{ marginTop: 18 }}>
                    <thead><tr><th /><th>System</th><th>F1</th><th>AUC</th></tr></thead>
                    <tbody>
                      {(dt.comparison || []).map((r, i) => (
                        <tr key={i} className={r.highlight ? 'hl' : ''}>
                          <td>{String(i + 1).padStart(2, '0')}</td>
                          <td>{r.name}</td>
                          <td className="m">{num(r.f1)}</td>
                          <td className="m">{r.auc == null ? '-' : num(r.auc)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="xve-note">{dt.note}</p>
                </Pn>
              )}
            </>
          )}

          {tab === 'patches' && (
            <>
              <Pn n="01" title={`Patch verdicts (${ps.records} patches)`}>
                <Err data={ps} />
                <StackBar items={[
                  { label: 'Trustworthy', value: vd['Trustworthy'] || 0, color: GREEN },
                  { label: 'Needs Review', value: vd['Needs Review'] || 0, color: AMBER },
                  { label: 'Reject', value: vd['Reject'] || 0, color: RED },
                ]} />
                {ps.dimensions && (
                  <table className="xve-t" style={{ marginTop: 18 }}>
                    <thead><tr><th /><th>Validation dimension</th><th>Outcome counts</th></tr></thead>
                    <tbody>
                      {Object.entries(ps.dimensions).map(([k, v], i) => (
                        <tr key={k}>
                          <td>{String(i + 1).padStart(2, '0')}</td>
                          <td style={{ textTransform: 'capitalize', whiteSpace: 'nowrap' }}>{k}</td>
                          <td>
                            {v !== null && typeof v === 'object'
                              ? Object.entries(v).map(([a, b]) => <Chip key={a}>{clean(a)}: <b>{String(b)}</b></Chip>)
                              : String(v)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Pn>

              <Pn n="02" title={`FFIPN ablation (${ab.n} labelled patches: ${ab.good} good, ${ab.bad} bad)`}>
                <Err data={ab} />
                <table className="xve-t">
                  <thead><tr><th /><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1</th><th>AUC</th></tr></thead>
                  <tbody>
                    {(ab.results || []).map((r, i) => {
                      const full = String(r.model).indexOf('all 14') >= 0;
                      return (
                        <tr key={i} className={full ? 'hl' : ''}>
                          <td>{String(i + 1).padStart(2, '0')}</td>
                          <td>{r.model}</td>
                          <td className="m">{num(r.acc)}</td><td className="m">{num(r.precision)}</td>
                          <td className="m">{num(r.recall)}</td><td className="m">{num(r.f1)}</td><td className="m">{num(r.auc)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <p className="xve-note">Labels are rubric-based, so the comparison is indicative.</p>
              </Pn>
            </>
          )}

          {tab === 'klee' && (
            <Pn n="01" title="Exploitability confirmation (KLEE)">
              <Err data={kl} />
              {kl.available ? (
                <div>
                  <StackBar items={[
                    { label: 'Exploitable', value: (kl.status || {})['Exploitable'] || 0, color: RED },
                    { label: 'Potential', value: (kl.status || {})['Potential'] || 0, color: AMBER },
                    { label: 'Non-Exploitable', value: (kl.status || {})['Non-Exploitable'] || 0, color: GREEN },
                  ]} />
                  <div className="xve-three">
                    <Kpi label="Findings validated" value={kl.total} sub={kl.scans + ' scans'} />
                    <Kpi label="Exploit confirmation" value={kl.exploit_confirmation_rate + '%'} />
                    <Kpi label="False-positive reduction" value={kl.false_positive_reduction + '%'} />
                  </div>
                  <p className="xve-note">Small sample (n = {kl.total}); results are indicative.</p>
                </div>
              ) : <p className="xve-note" style={{ marginTop: 0 }}>KLEE results not available.</p>}
            </Pn>
          )}

          {tab === 'benchmark' && (
            <Pn n="01" title="Comparison with published work">
              <table className="xve-t">
                <thead><tr><th /><th>Task</th><th>System</th><th>Metric</th><th>Value</th><th>Source</th></tr></thead>
                <tbody>
                  {BENCH.map((r, i) => (
                    <tr key={i} className={r[5] ? 'hl' : ''}>
                      <td>{String(i + 1).padStart(2, '0')}</td>
                      <td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td className="m" style={{ minWidth: 92 }}>{r[3]}</td><td>{r[4]}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p className="xve-note">
                Indirect comparison: datasets, splits and metrics differ between studies. X-VISER contributes an end-to-end pipeline
                (detection, symbolic verification, patch generation, multi-dimension validation, reporting), not state-of-the-art accuracy.
                References and details are in the report.
              </p>
            </Pn>
          )}

          {tab === 'srs' && (
            <Pn n="01" title="Requirement coverage">
              <table className="xve-t">
                <thead><tr><th /><th>Requirement</th><th>Status</th><th>Evidence</th></tr></thead>
                <tbody>
                  {srs.map((r, i) => (
                    <tr key={i}>
                      <td>{String(i + 1).padStart(2, '0')}</td>
                      <td>{clean(r.title)}</td>
                      <td><span className={'xve-st' + (r.status === 'Done' ? ' done' : '')}>{r.status}</span></td>
                      <td>{clean(r.evidence)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Pn>
          )}
        </div>
      </div>

      <div className="xve-lim">
        <h5>Limitations</h5>
        <ul>
          <li>Detector precision is about 0.57 at recall 0.91 (full test split). The Juliet-trained model does not generalise to real-world code (Devign AUC {num(dv.auc)}); retraining on Devign gives only a weak signal (AUC {num(dt.auc)}), so the models are combined with the rules only through a heuristic hybrid score.</li>
          <li>The patch safety check for newly introduced vulnerabilities is conservative and flags many patches.</li>
          <li>KLEE validation and FFIPN labels cover small samples; results are indicative.</li>
        </ul>
      </div>
    </div>
  );
}

const CSS = `
.xve { font-family: var(--sans); color: #fff; --hair: #0b1a12; --soft: #6f8478; }
.xve p, .xve h1, .xve h5, .xve ul { margin: 0; }
.xve button { font-family: inherit; color: inherit; }
.xve button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xve-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xve-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xve-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xve-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xve-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; max-width: 860px; line-height: 1.55; }
.xve-loading { color: var(--g); font-size: 13px; text-align: center; padding: 40px 0; }
.xve-errbox { margin-top: 18px; padding: 12px 14px; border: 1px solid rgba(255,90,106,.5); background: rgba(255,90,106,.07); color: #FF8A94; font-size: 13px; }
.xve-err { color: #FF8A94; font-size: 13px; margin-bottom: 10px !important; }

.xve-kpis { display: grid; grid-template-columns: repeat(5, minmax(0,1fr)); gap: 10px; margin-top: 20px; }
.xve-kpi { border: 1px solid var(--g-dim); background: #030705; padding: 14px 16px; min-width: 0; }
.xve-kpi b { display: block; font-size: 30px; line-height: 1; color: transparent; -webkit-text-stroke: 1.2px var(--g); margin-bottom: 6px; font-weight: 700; }
.xve-kpi span { display: block; font-family: var(--mono); font-size: 10px; letter-spacing: .06em; text-transform: uppercase; color: var(--mute); }
.xve-kpi small { display: block; font-size: 11px; color: #5d7266; margin-top: 4px; }

.xve-layout { display: grid; grid-template-columns: 200px minmax(0,1fr); gap: 14px; margin-top: 20px; align-items: start; }
.xve-nav { display: flex; flex-direction: column; gap: 6px; }
.xve-ni { display: grid; grid-template-columns: 28px 1fr; align-items: center; text-align: left; padding: 14px; border: 1px solid var(--g-dim); background: #030705; font-size: 13px; color: #B8C7BF; cursor: pointer; }
.xve-ni i { font-style: normal; font-family: var(--mono); font-size: 11px; color: #3d5246; padding-top: 1px; }
.xve-ni small { display: block; font-family: var(--mono); font-size: 9.5px; letter-spacing: .14em; color: #5d7266; text-transform: uppercase; margin-top: 3px; }
.xve-ni:hover { background: #0A2A1A; }
.xve-ni.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); border-color: var(--g); color: #fff; }
.xve-ni.on i { color: var(--g); }

.xve-body { min-width: 0; }
.xve-pn { background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); margin-bottom: 14px; }
.xve-pt { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 13px 16px; border-bottom: 1px solid var(--hair); font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); }
.xve-pt b { color: var(--g); }
.xve-pb { padding: 18px; }
.xve-note { font-size: 12px; color: var(--soft); line-height: 1.6; margin-top: 14px !important; }

.xve-det { display: flex; gap: 26px; flex-wrap: wrap; align-items: flex-start; }
.xve-roc { background: #030705; border: 1px solid var(--g-dim); flex: none; max-width: 100%; }
.xve-metrics { flex: 1 1 200px; min-width: 0; }
.xve-cap { font-family: var(--mono); font-size: 10.5px; letter-spacing: .1em; text-transform: uppercase; color: var(--soft); margin-bottom: 14px; line-height: 1.7; }
.xve-auc { display: flex; justify-content: space-between; font-size: 12px; color: #B8C7BF; padding: 0 0 12px; margin-bottom: 14px; border-bottom: 1px solid var(--hair); }
.xve-auc b, .xve-mbr b { font-family: var(--mono); color: #fff; font-weight: 700; }
.xve-auc em, .xve-mbr em { font-style: normal; color: #3d5246; margin: 0 4px; }
.xve-mb { margin-bottom: 16px; }
.xve-mbr { display: flex; justify-content: space-between; font-size: 12.5px; color: #B8C7BF; margin-bottom: 6px; }
.xve-mbt { height: 7px; background: var(--hair); margin-bottom: 3px; }
.xve-mbt i { display: block; height: 100%; transition: width .4s; }

.xve-cm { display: grid; grid-template-columns: 130px 1fr 1fr; gap: 8px; }
.xve-cmh { font-family: var(--mono); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: var(--soft); display: flex; align-items: center; padding: 2px 4px; }
.xve-cmh.side { color: var(--mute); }
.xve-cmc { border: 1px solid var(--g-dim); background: #030705; padding: 16px 18px; }
.xve-cmc.good { background: #0A2A1A; }
.xve-cmc small { display: block; font-family: var(--mono); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: var(--soft); }
.xve-cmc b { display: block; font-size: 24px; margin-top: 6px; font-weight: 700; }
.xve-two { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.xve-three { display: grid; grid-template-columns: repeat(3, minmax(0,1fr)); gap: 10px; margin-top: 18px; }

.xve-sb { display: flex; height: 14px; background: var(--hair); }
.xve-sb i { display: block; height: 100%; }
.xve-lg { display: flex; gap: 20px; flex-wrap: wrap; margin-top: 10px; font-size: 12px; color: #C8D6CE; }
.xve-lg i { display: inline-block; width: 9px; height: 9px; margin-right: 7px; }
.xve-lg b { margin-left: 6px; color: #fff; }

.xve-t { width: 100%; border-collapse: collapse; }
.xve-t th { text-align: left; font-family: var(--mono); font-size: 10px; letter-spacing: .1em; text-transform: uppercase; color: var(--soft); padding: 9px 9px; border-bottom: 1px solid var(--g-dim); font-weight: 400; }
.xve-t td { padding: 11px 9px; font-size: 13px; border-top: 1px solid var(--hair); color: #DCE6E0; vertical-align: top; }
.xve-t td:first-child { font-family: var(--mono); font-size: 11px; color: #3d5246; white-space: nowrap; }
.xve-t td.m { font-family: var(--mono); }
.xve-t td.id { color: var(--g); font-weight: 700; }
.xve-t tbody tr:hover td { background: #07140D; }
.xve-t tr.hl td { background: #0A2A1A; color: #fff; font-weight: 700; }
.xve-t tr.hl td:first-child { color: var(--g); box-shadow: inset 3px 0 0 var(--g); }
.xve-chip { display: inline-block; font-family: var(--mono); font-size: 11px; border: 1px solid var(--g-dim); padding: 3px 9px; margin: 2px 6px 2px 0; color: #B8C7BF; }
.xve-chip b { color: #fff; }
.xve-st { display: inline-flex; align-items: center; justify-content: center; font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; border: 1px solid #4DA3FF; color: #4DA3FF; height: 24px; min-width: 70px; padding: 0 8px; box-sizing: border-box; white-space: nowrap; }
.xve-st.done { border-color: var(--g); color: var(--g); }

.xve-lim { margin-top: 4px; border: 1px solid var(--g-dim); background: #030705; padding: 14px 18px; }
.xve-lim h5 { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); font-weight: 400; margin-bottom: 8px !important; }
.xve-lim ul { padding-left: 18px; font-size: 12px; color: var(--mute); line-height: 1.8; }

@media screen and (max-width: 900px) {
  .xve-kpis { grid-template-columns: repeat(3, minmax(0,1fr)); }
  .xve-layout { grid-template-columns: 1fr; }
  .xve-nav { flex-direction: row; flex-wrap: wrap; }
  .xve-ni { flex: 1 1 150px; }
  .xve-cm { grid-template-columns: 90px 1fr 1fr; }
  .xve-two, .xve-three { grid-template-columns: 1fr; }
  .xve-body { overflow-x: auto; }
}
`;