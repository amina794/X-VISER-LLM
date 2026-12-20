import ScanSelect from './ScanSelect';
import { useState, useEffect, useCallback } from 'react';
import api from '../services/api';

const ICONS = {
  chevron: 'M6 9l6 6 6-6',
  print: 'M12 3v12m0 0l-4-4m4 4l4-4M4 21h16',
  proof: 'M9 11l3 3L22 4M21 12v7a2 2 0 01-2 2H5a2 2 0 01-2-2V5a2 2 0 012-2h11',
};

function Ico({ d, size = 14, sw = 1.8 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={sw} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

const DIM_ORDER = ['syntax', 'semantic', 'dependency', 'symbolic', 'fuzz'];
const DIM_SHORT = { syntax: 'Syntax', semantic: 'Semantics', dependency: 'Dependencies', symbolic: 'Symbolic', fuzz: 'Dynamic' };

function riskVar(risk) {
  const r = (risk || '').toUpperCase();
  if (r === 'CRITICAL') return 'var(--crit)';
  if (r === 'HIGH') return 'var(--high)';
  if (r === 'MEDIUM') return 'var(--med)';
  return 'var(--low)';
}
const exploitVar = (s) => (s === 'Exploitable' ? 'var(--crit)' : s === 'Potential' ? 'var(--high)' : 'var(--ok)');
const verdictVar = (v) => (v === 'Trustworthy' ? 'var(--ok)' : v === 'Needs Review' ? 'var(--med)' : v === 'Reject' ? 'var(--crit)' : 'var(--mute)');
const dimVar = (dim) => (!dim || !dim.available ? 'var(--mute)' : dim.score >= 0.7 ? 'var(--ok)' : dim.score >= 0.4 ? 'var(--med)' : 'var(--crit)');

function shortPaths(t) {
  return String(t || '').replace(/[A-Za-z]:\\(?:[^\\\s]+\\)*([^\\\s]+)/g, '$1');
}

function Donut({ data, centerLabel }) {
  const total = data.reduce((a, d) => a + d.value, 0) || 1;
  const r = 38;
  const c = 2 * Math.PI * r;
  let acc = 0;
  return (
    <div className="xvt-donutwrap">
      <svg width="112" height="112" viewBox="0 0 112 112">
        <g transform="rotate(-90 56 56)">
          <circle cx="56" cy="56" r={r} fill="none" style={{ stroke: 'var(--track)' }} strokeWidth="14" />
          {data.map((d) => {
            const len = (d.value / total) * c;
            const el = (
              <circle key={d.label} cx="56" cy="56" r={r} fill="none" strokeWidth="14"
                style={{ stroke: d.color }} strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-acc} />
            );
            acc += len;
            return el;
          })}
        </g>
        <text x="56" y="56" textAnchor="middle" style={{ fill: 'var(--tx)' }} fontSize="20" fontWeight="700">{total}</text>
        <text x="56" y="71" textAnchor="middle" style={{ fill: 'var(--mute)' }} fontSize="8.5" letterSpacing="1">{centerLabel}</text>
      </svg>
      <div className="xvt-legend">
        {data.map((d) => (
          <div key={d.label}><i style={{ background: d.color }} />{d.label}<b>{d.value}</b></div>
        ))}
      </div>
    </div>
  );
}

function SeverityDonut({ breakdown }) {
  const map = [['critical', 'Critical', 'var(--crit)'], ['high', 'High', 'var(--high)'], ['medium', 'Medium', 'var(--med)'], ['low', 'Low', 'var(--low)']];
  const data = map.map(([k, l, c]) => ({ label: l, value: breakdown?.[k] || 0, color: c })).filter((d) => d.value > 0);
  if (data.length === 0) return <p className="xvt-empty">No findings to break down.</p>;
  return <Donut data={data} centerLabel="FINDINGS" />;
}

function ExploitabilityDonut({ findings }) {
  const validated = findings.filter((f) => f.validation);
  if (validated.length === 0) {
    return (
      <div className="xvt-noklee">
        <span><Ico d={ICONS.proof} size={18} /></span>
        <p>No findings have been run through KLEE yet. Validate them in the <strong>Exploit Validation</strong> page to see an exploitability breakdown here.</p>
      </div>
    );
  }
  const counts = { Exploitable: 0, Potential: 0, 'Non-Exploitable': 0 };
  validated.forEach((f) => { const st = f.validation.exploitability_status; if (counts[st] !== undefined) counts[st] += 1; });
  const data = Object.entries(counts).filter(([, v]) => v > 0).map(([label, value]) => ({ label, value, color: exploitVar(label) }));
  return <Donut data={data} centerLabel="VALIDATED" />;
}

function PipelineCoverage({ findings }) {
  const total = findings.length || 1;
  const stages = [
    ['Detected', findings.length],
    ['Risk highlights available', findings.filter((f) => f.heatmap_entry).length],
    ['Exploit validated', findings.filter((f) => f.validation).length],
    ['Patch accepted', findings.filter((f) => f.accepted_patch).length],
    ['FFIPN scored', findings.filter((f) => f.ffipn_result).length],
  ];
  return (
    <div className="xvt-pipe">
      {stages.map(([label, count]) => (
        <div key={label}>
          <div className="xvt-pipeh"><span>{label}</span><b>{count} / {findings.length}</b></div>
          <div className="xvt-bar"><i style={{ width: `${Math.max((count / total) * 100, count > 0 ? 4 : 0)}%` }} /></div>
        </div>
      ))}
    </div>
  );
}

function Ev({ title, mod, available, empty, wide, children }) {
  return (
    <div className={'xvt-ev' + (available ? '' : ' off') + (wide ? ' wide' : '')}>
      <div className="xvt-evh">
        <div>
          <h4>{title}</h4>
          <small>{mod}</small>
        </div>
        {available && <span className="xvt-evok">✓</span>}
      </div>
      {available ? <div className="xvt-evb">{children}</div> : <p className="xvt-evempty">{empty}</p>}
    </div>
  );
}

function ScoreRing({ value, color }) {
  const size = 60;
  const stroke = 6;
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  return (
    <div className="xvt-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" style={{ stroke: 'var(--track)' }} strokeWidth={stroke} />
        <circle cx={size / 2} cy={size / 2} r={r} fill="none" strokeWidth={stroke} style={{ stroke: color }}
          strokeDasharray={c} strokeDashoffset={c * (1 - Math.max(0, Math.min(1, value)))} />
      </svg>
      <span style={{ color }}>{Math.round(value * 100)}</span>
    </div>
  );
}

function FindingRow({ index, finding, expanded, onToggle }) {
  const v = finding.vulnerability;
  const col = riskVar(v.risk_level);
  const validation = finding.validation;
  const patch = finding.accepted_patch;
  const ffipn = finding.ffipn_result;
  const fuzz = ffipn?.dimensions?.fuzz;
  const fuzzLines = (fuzz?.details || []).slice(0, 2).map(shortPaths);

  return (
    <div className={'xvt-f' + (expanded ? ' open' : '')}>
      <button type="button" className="xvt-fh" onClick={onToggle} aria-expanded={expanded}>
        <span className="xvt-n">{String(index + 1).padStart(2, '0')}</span>
        <span className="xvt-tg2" style={{ color: col }}>{(v.risk_level || 'MEDIUM').toUpperCase()}</span>
        <span className="xvt-ft"><b>{v.vulnerability_type}</b><em>Line {v.line}</em></span>
        <span className="xvt-tg2 st" style={{ color: validation ? exploitVar(validation.exploitability_status) : 'var(--soft)' }}>
          {validation ? validation.exploitability_status.toUpperCase() : 'NOT VALIDATED'}
        </span>
        <span className="xvt-tg2 ff" style={{ color: ffipn ? verdictVar(ffipn.verdict) : 'var(--soft)' }}>
          {ffipn ? `FFIPN ${Math.round(ffipn.trust_score)}` : 'NO FFIPN'}
        </span>
        <span className="xvt-car report-noprint"><Ico d={ICONS.chevron} size={14} sw={2} /></span>
      </button>

      <div className={expanded ? 'xvt-fb' : 'xvt-fb xvt-collapsed'}>
        <pre className="xvt-code">{v.code}</pre>

        <div className="xvt-evgrid">
          <Ev title="Risk Highlights" mod="Rule-based analysis"
            available={!!finding.heatmap_entry} empty="No risk-highlight data recorded for this line.">
            {finding.heatmap_entry && (
              <p>Rule-based risk score: <strong className="acc">{((finding.heatmap_entry.importance || 0) * 100).toFixed(0)}%</strong>. Risk is assigned by the detection rules (the model score below is supporting evidence only).</p>
            )}
            {v.model_probability != null && (
              <p style={{ marginTop: 8 }}>GraphGPS model score (evidence only): <strong className="acc">{(Number(v.model_probability) * 100).toFixed(0)}%</strong>
                {v.model_function ? ' on function ' + v.model_function : ''}. Final detection is rule-based.</p>
            )}
          </Ev>

          <Ev title="Symbolic Proof and Failing Input" mod="KLEE symbolic execution"
            available={!!validation} empty="Not yet validated. Run this finding through the Exploit Validation page.">
            {validation && (
              <>
                <p>Status: <strong style={{ color: exploitVar(validation.exploitability_status) }}>{validation.exploitability_status}</strong> (confidence {Math.round((validation.confidence || 0) * 100)}%)</p>
                {validation.concrete_input && (
                  <p className="xvt-mono">Failing input: {JSON.stringify(validation.concrete_input)}</p>
                )}
                {validation.path_constraints?.length > 0 && (
                  <ul className="xvt-ul">
                    {validation.path_constraints.slice(0, 3).map((pc, i) => <li key={i}>{pc}</li>)}
                  </ul>
                )}
              </>
            )}
          </Ev>

          <Ev title="LLM-Generated Patch" mod="Local LLM"
            available={!!patch}
            empty={finding.candidates_generated > 0 ? `${finding.candidates_generated} candidate(s) generated but none accepted yet.` : 'No patches generated yet.'}>
            {patch && (
              <>
                <p><strong className="acc">{patch.strategy_label}</strong> · {patch.confidence}% LLM confidence. {patch.description}</p>
                <div className="xvt-ba">
                  <div><small>Before</small><pre className="xvt-diff rm">{patch.original_code}</pre></div>
                  <div><small>After</small><pre className="xvt-diff ad">{patch.patched_code}</pre></div>
                </div>
              </>
            )}
          </Ev>

          <Ev title="Dynamic Testing / Fuzz Results" mod="Randomized runtime testing"
            available={!!fuzz?.available}
            empty={!ffipn ? 'Not applicable: no FFIPN validation run yet.' : fuzz ? (shortPaths(fuzz.status) || 'Not run for this patch.') : 'Fuzz dimension data not present in this result.'}>
            {fuzz?.available && (
              <>
                <p>Status: <strong style={{ color: dimVar(fuzz) }}>{fuzz.status}</strong></p>
                {fuzzLines.map((ln, i) => <p key={i} className="xvt-mono">{ln}</p>)}
              </>
            )}
          </Ev>

          <Ev wide title="FFIPN Trustworthiness Score" mod="Hybrid patch validation"
            available={!!ffipn}
            empty={patch ? 'Accepted, but not yet run through FFIPN. See the Patch Validation page.' : 'Not applicable: no accepted patch yet.'}>
            {ffipn && (
              <div className="xvt-ff">
                <ScoreRing value={ffipn.trust_score / 100} color={verdictVar(ffipn.verdict)} />
                <div>
                  <div className="xvt-verdict" style={{ color: verdictVar(ffipn.verdict) }}>{ffipn.verdict}</div>
                  <div className="xvt-dims">
                    {DIM_ORDER.map((k) => {
                      const dim = ffipn.dimensions?.[k];
                      if (!dim) return null;
                      return (
                        <span key={k} style={{ color: dimVar(dim) }}>
                          {DIM_SHORT[k]}: {dim.available ? `${Math.round(dim.score * 100)}%` : 'N/A'}
                        </span>
                      );
                    })}
                  </div>
                </div>
              </div>
            )}
          </Ev>
        </div>
      </div>
    </div>
  );
}

export default function ReportsPage({ scans }) {
  const [selectedScanId, setSelectedScanId] = useState('');
  const [report, setReport] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [expanded, setExpanded] = useState({});

  const loadReport = useCallback(async (scanId) => {
    if (!scanId) { setReport(null); return; }
    setLoading(true);
    setError(null);
    try {
      const data = await api.getScanReport(scanId);
      setReport(data);
      setExpanded({ 0: true });
    } catch (e) {
      setReport(null);
      setError(e.message || 'Could not load report for this scan.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadReport(selectedScanId); }, [selectedScanId, loadReport]);

  const toggleFinding = (i) => setExpanded((prev) => ({ ...prev, [i]: !prev[i] }));
  const setAll = (val) => {
    const all = {};
    (report?.findings || []).forEach((_, i) => { all[i] = val; });
    setExpanded(all);
  };

  const handleDownloadPdf = () => {
    if (report) setAll(true);
    setTimeout(() => window.print(), 150);
  };

  const s = report?.summary;
  const n = report?.findings?.length || 0;
  const kpis = s ? [
    ['Total findings', s.total_vulnerabilities],
    ['Validated', s.validated_count],
    ['Exploitable', s.exploitable_count],
    ['Patches accepted', s.accepted_patch_count],
    ['FFIPN trustworthy', s.trustworthy_patch_count],
    ['Avg trust score', s.average_trust_score !== null && s.average_trust_score !== undefined ? s.average_trust_score : '—'],
  ] : [];

  return (
    <div className="xvt">
      <style>{CSS}</style>

      <div className="xvt-head report-noprint">
        <div>
          <div className="xvt-eyebrow">Documentation</div>
          <h1 className="xvt-title">Scan <span>Reports</span></h1>
          <div className="xvt-rule" />
          <p className="xvt-sub">One consolidated, exportable report per scan: detection, exploit proof, patch and FFIPN score in one place.</p>
        </div>
        {report && (
          <button type="button" className="xvt-btn" onClick={handleDownloadPdf}>
            Download PDF <Ico d={ICONS.print} size={15} sw={2} />
          </button>
        )}
      </div>

      <div className="report-noprint" style={{ marginTop: 18 }}>
        <ScanSelect
          items={[...(scans || [])].reverse().slice(0, 20).map((sc) => ({
            id: sc.scan_id,
            label: (sc.scan_id || '').replace('SCAN-', ''),
            count: sc.total_vulnerabilities || 0,
          }))}
          value={selectedScanId}
          onChange={(id) => setSelectedScanId(id)}
        />
      </div>

      {loading && <div className="xvt-loading report-noprint">Building report…</div>}
      {error && <div className="xvt-errbox report-noprint">{error}</div>}
      {!selectedScanId && !loading && (
        <div className="xvt-none report-noprint">Select a scan above to build its report.</div>
      )}

      {report && s && (
        <div className="xvt-sheet">
          <div className="xvt-cover">
            <div>
              <div className="xvt-covk">X-VISER SECURITY ASSESSMENT REPORT</div>
              <div className="xvt-covf">{s.file_name}</div>
              <div className="xvt-covm">
                {s.scan_id} · {s.timestamp ? new Date(s.timestamp).toLocaleString() : ''} · {s.scan_mode} scan mode
              </div>
            </div>
            <div className="xvt-wm">{String(s.total_vulnerabilities).padStart(2, '0')}</div>
          </div>

          <div className="xvt-lbl"><b>00</b>&nbsp;&nbsp;Executive summary</div>
          <div className="xvt-kpis">
            {kpis.map(([label, value]) => (
              <div key={label}><b>{value}</b><span>{label}</span></div>
            ))}
          </div>

          <div className="xvt-charts">
            <div className="xvt-pn">
              <div className="xvt-pt"><span><b>01</b>&nbsp;&nbsp;Severity</span></div>
              <div className="xvt-pb"><SeverityDonut breakdown={s.severity_breakdown} /></div>
            </div>
            <div className="xvt-pn">
              <div className="xvt-pt"><span><b>02</b>&nbsp;&nbsp;Exploitability</span></div>
              <div className="xvt-pb"><ExploitabilityDonut findings={report.findings} /></div>
            </div>
            <div className="xvt-pn">
              <div className="xvt-pt"><span><b>03</b>&nbsp;&nbsp;Pipeline coverage</span></div>
              <div className="xvt-pb"><PipelineCoverage findings={report.findings} /></div>
            </div>
          </div>

          <div className="xvt-pn xvt-fpn">
            <div className="xvt-pt">
              <span><b>04</b>&nbsp;&nbsp;Findings and evidence ({n})</span>
              <div className="report-noprint xvt-tg">
                <button type="button" onClick={() => setAll(true)}>Expand all</button>
                <button type="button" onClick={() => setAll(false)}>Collapse all</button>
              </div>
            </div>
            <div className="xvt-flist">
              {report.findings.map((f, i) => (
                <FindingRow key={i} index={i} finding={f} expanded={!!expanded[i]} onToggle={() => toggleFinding(i)} />
              ))}
            </div>
          </div>

          <div className="xvt-foot">
            Generated by X-VISER, Explainable Vulnerability Intelligence System · {new Date().toLocaleString()}
          </div>
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvt { font-family: var(--sans); color: #fff; }
.xvt p, .xvt h1, .xvt h4, .xvt pre { margin: 0; }
.xvt button { font-family: inherit; color: inherit; }
.xvt button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvt-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvt-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvt-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvt-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvt-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; max-width: 760px; line-height: 1.55; }
.xvt-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvt-head > div:first-child { flex: 1 1 420px; min-width: 0; }
.xvt-btn { flex: none; display: inline-flex; align-items: center; gap: 10px; height: 42px; padding: 0 20px; border: 1px solid var(--g); background: #04150C; color: var(--g) !important; font-family: var(--mono); font-size: 12px; font-weight: 700; letter-spacing: .16em; text-transform: uppercase; cursor: pointer; }
.xvt-btn:hover { background: #06281A; }
.xvt-loading { color: var(--g); font-size: 13px; text-align: center; padding: 22px 0; }
.xvt-errbox { margin-top: 14px; padding: 12px 14px; border: 1px solid rgba(255,90,106,.5); background: rgba(255,90,106,.07); color: #FF8A94; font-size: 13px; }
.xvt-none { color: var(--mute); font-size: 13.5px; text-align: center; padding: 48px 20px; }

/* ── the report sheet (this is what gets printed) ── */
.xvt-sheet {
  --crit: #FF5A6A; --high: #FF9F43; --med: #FFD166; --low: #4DA3FF; --ok: #2BE37C;
  --tx: #ffffff; --tx2: #C8D6CE; --hair: #0b1a12; --track: #0b1a12; --codebg: #030705; --soft: #6f8478; --pnl: #050A07; --bx: #030705;
  margin-top: 22px;
  -webkit-print-color-adjust: exact; print-color-adjust: exact;
}
.xvt-cover { display: flex; justify-content: space-between; align-items: center; gap: 20px; padding: 24px 28px; background: var(--bx); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
.xvt-covk { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; color: var(--g); }
.xvt-covf { font-size: 24px; font-weight: 700; margin: 8px 0 6px; word-break: break-all; }
.xvt-covm { font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: .04em; }
.xvt-wm { font-size: 96px; font-weight: 700; line-height: 1; color: transparent; -webkit-text-stroke: 1.2px #123A27; font-family: var(--sans); }
.xvt-lbl { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); margin: 24px 0 12px; }
.xvt-lbl b { color: var(--g); font-weight: 700; }

.xvt-kpis { display: grid; grid-template-columns: repeat(6, 1fr); gap: 10px; }
.xvt-kpis > div { padding: 16px 18px; background: var(--bx); border: 1px solid var(--g-dim); }
.xvt-kpis b { display: block; font-size: 34px; line-height: 1; color: transparent; -webkit-text-stroke: 1.3px var(--g); margin-bottom: 8px; font-weight: 700; }
.xvt-kpis span { font-family: var(--mono); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); }

.xvt-pn { background: var(--pnl); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
.xvt-pt { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 13px 16px; border-bottom: 1px solid var(--hair); font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); }
.xvt-pt b { color: var(--g); }
.xvt-pb { padding: 18px 18px 20px; }
.xvt-charts { display: grid; grid-template-columns: 1fr 1fr 1.3fr; gap: 12px; margin-top: 12px; }
.xvt-donutwrap { display: flex; align-items: center; gap: 18px; }
.xvt-legend > div { white-space: nowrap; }
.xvt-legend { display: flex; flex-direction: column; gap: 7px; font-size: 12px; color: var(--tx2); }
.xvt-legend i { display: inline-block; width: 8px; height: 8px; margin-right: 8px; }
.xvt-legend b { margin-left: 8px; color: var(--tx); }
.xvt-empty { color: var(--soft); font-size: 12px; font-style: italic; }
.xvt-noklee { display: flex; gap: 12px; align-items: flex-start; color: var(--mute); font-size: 12px; line-height: 1.6; }
.xvt-noklee > span { color: var(--soft); flex-shrink: 0; margin-top: 2px; }
.xvt-noklee strong { color: var(--g); font-weight: 600; }
.xvt-pipe { display: flex; flex-direction: column; gap: 11px; }
.xvt-pipeh { display: flex; justify-content: space-between; font-size: 11.5px; margin-bottom: 4px; color: var(--mute); }
.xvt-pipeh b { color: var(--tx); font-family: var(--mono); font-weight: 700; }
.xvt-bar { height: 5px; background: var(--track); }
.xvt-bar i { display: block; height: 100%; background: var(--g); transition: width .4s; }

.xvt-fpn { margin-top: 12px; }
.xvt-tg { display: flex; gap: 8px; }
.xvt-tg button { background: none; border: 1px solid var(--g-dim); color: var(--mute) !important; font-family: var(--mono); font-size: 10.5px; letter-spacing: .12em; text-transform: uppercase; height: 30px; padding: 0 12px; cursor: pointer; }
.xvt-tg button:hover { border-color: var(--g); color: var(--g) !important; }
.xvt-f { border-top: 1px solid var(--hair); }
.xvt-fh { width: 100%; display: grid; grid-template-columns: 30px 92px minmax(0,1fr) 158px 108px 18px; gap: 12px; align-items: center; padding: 15px 16px; background: none; border: 0; text-align: left; cursor: pointer; }
.xvt-fh:hover, .xvt-f.open .xvt-fh { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvt-f.open { background: #040C08; }
.xvt-n { font-family: var(--mono); font-size: 11px; color: #3d5246; }
.xvt-f.open .xvt-n { color: var(--g); }
.xvt-tg2 { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; border: 1px solid currentColor; height: 24px; display: inline-flex; align-items: center; justify-content: center; box-sizing: border-box; white-space: nowrap; }
.xvt-ft { display: flex; align-items: baseline; gap: 10px; min-width: 0; flex-wrap: wrap; }
.xvt-ft b { font-size: 14.5px; font-weight: 600; }
.xvt-ft em { font-style: normal; font-size: 12px; color: var(--soft); font-family: var(--mono); }
.xvt-car { color: #3d5246; display: inline-flex; transition: transform .15s; }
.xvt-f.open .xvt-car { transform: rotate(180deg); color: var(--g); }

.xvt-collapsed { display: none; }
.xvt-fb { padding: 6px 20px 22px 58px; }
.xvt-code { background: var(--codebg); border: 1px solid var(--g-dim); padding: 11px 14px; font-family: var(--mono); font-size: 12px; color: var(--tx2); overflow-x: auto; white-space: pre; margin: 6px 0 12px !important; }
.xvt-evgrid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
.xvt-ev { border: 1px solid var(--g-dim); background: var(--bx); padding: 14px 16px 16px; min-width: 0; }
.xvt-ev.wide { grid-column: 1 / -1; }
.xvt-evh { display: flex; justify-content: space-between; gap: 10px; margin-bottom: 10px; }
.xvt-evh h4 { font-size: 13.5px; font-weight: 600; color: var(--g); }
.xvt-evh small { display: block; font-family: var(--mono); font-size: 10px; letter-spacing: .14em; text-transform: uppercase; color: var(--soft); margin-top: 3px; }
.xvt-evok { color: var(--ok); font-size: 13px; }
.xvt-ev.off .xvt-evh h4 { color: var(--soft); }
.xvt-ev.off { background: transparent; }
.xvt-evempty { font-size: 12px; color: var(--soft); font-style: italic; line-height: 1.55; }
.xvt-evb p { font-size: 12.5px; color: var(--mute); line-height: 1.65; }
.xvt-evb strong.acc { color: var(--g); }
.xvt-mono { font-family: var(--mono); font-size: 11px !important; color: var(--soft) !important; word-break: break-all; margin-top: 6px !important; }
.xvt-ul { margin: 6px 0 0; padding-left: 18px; color: var(--soft); font-size: 11.5px; line-height: 1.6; }
.xvt-ba { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 10px; }
.xvt-ba small { display: block; font-family: var(--mono); font-size: 9.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--soft); margin-bottom: 4px; }
.xvt-diff { background: var(--codebg); border: 1px solid var(--g-dim); padding: 8px 10px; font-family: var(--mono); font-size: 11px; white-space: pre-wrap; max-height: 150px; overflow-y: auto; word-break: break-word; }
.xvt-diff.rm { color: #FF8A94; }
.xvt-diff.ad { color: #7fd99b; }
.xvt-ff { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
.xvt-ring { position: relative; flex-shrink: 0; }
.xvt-ring span { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-family: var(--mono); font-weight: 700; font-size: 15px; }
.xvt-verdict { font-weight: 700; font-size: 14px; }
.xvt-dims { display: flex; gap: 16px; flex-wrap: wrap; margin-top: 6px; font-family: var(--mono); font-size: 11px; font-weight: 700; }
.xvt-foot { text-align: center; color: var(--soft); font-size: 11px; margin-top: 18px; padding: 14px 0 6px; }

@media screen and (max-width: 1000px) {
  .xvt-kpis { grid-template-columns: repeat(3, 1fr); }
  .xvt-charts { grid-template-columns: 1fr; }
  .xvt-evgrid { grid-template-columns: 1fr; }
  .xvt-fh { grid-template-columns: 28px 76px minmax(0,1fr) 18px; }
  .xvt-fh .xvt-tg2.st, .xvt-fh .xvt-tg2.ff { display: none; }
  .xvt-fb { padding-left: 10px; }
}

/* ── PDF: light paper, navy cover ── */
@media print {
  @page { size: A4; margin: 12mm; }
  html, body, .xvs-root, #app-main { background: #ffffff !important; }
  #app-sidebar, #app-header, .report-noprint { display: none !important; }
  #app-main { padding: 0 !important; max-width: none !important; margin: 0 !important; overflow: visible !important; }
  .xvt-collapsed { display: block !important; }
  .xvt { color: #0f172a; }
  .xvt-sheet {
    --g: #0e7490; --g-dim: #cbd5e1; --mute: #475569; --tx: #0f172a; --tx2: #334155; --hair: #e2e8f0; --track: #e2e8f0; --codebg: #f1f5f9; --soft: #64748b; --pnl: #ffffff; --bx: #ffffff;
    --crit: #dc2626; --high: #ea580c; --med: #ca8a04; --low: #2563eb; --ok: #16a34a;
    margin-top: 0; color: #0f172a;
  }
  .xvt-cover { background: #0f172a; border: 0; border-bottom: 3px solid #0e7490; color: #fff; --mute: #94a3b8; --g: #38bdf8; }
  .xvt-covf { color: #fff; }
  .xvt-wm { -webkit-text-stroke: 1.2px #334155; }
  .xvt-kpis b { -webkit-text-stroke: 1.3px #0e7490; }
  .xvt-fh:hover, .xvt-f.open .xvt-fh, .xvt-f.open { background: none; box-shadow: none; }
  .xvt-pt, .xvt-fh, .xvt-lbl { break-after: avoid; }
  .xvt-ev, .xvt-cover, .xvt-kpis, .xvt-pn:not(.xvt-fpn) { break-inside: avoid; }
  .xvt-code, .xvt-diff { color: #0f172a; }
  .xvt-diff.rm { color: #b91c1c; }
  .xvt-diff.ad { color: #15803d; }
  .xvt-fb { padding: 6px 12px 16px 12px; }
  .xvt-charts { gap: 8px; }
  .xvt-pb { padding: 12px; }
  .xvt-donutwrap { flex-wrap: wrap; gap: 8px; }
  .xvt-kpis { gap: 6px; }
  .xvt-kpis > div { padding: 10px 10px; }
  .xvt-kpis b { font-size: 26px; }
  .xvt-fh { grid-template-columns: 24px 74px minmax(0,1fr) 128px 92px; gap: 8px; padding: 12px 10px; }
  .xvt-diff { max-height: none !important; overflow: visible !important; }
  .xvt-code { overflow: visible !important; white-space: pre-wrap !important; }
}
`;