import { useEffect, useMemo, useState } from 'react';
import api from '../services/api';

const SEV = { critical: '#FF5A6A', high: '#FF9F43', medium: '#FFD166', low: '#4DA3FF' };
const pad2 = (n) => String(n).padStart(2, '0');

/* ---------- Pipeline ke asli numbers (backend se) ---------- */
function usePipelineCounts(scans) {
  const [state, setState] = useState({ loading: true, failed: false, validated: 0, patched: 0, scored: 0, reports: 0, checked: 0 });
  const key = scans.map((s) => s.scan_id || s.id).join('|');

  useEffect(() => {
    let cancelled = false;
    const ids = scans.slice(-20).map((s) => s.scan_id || s.id).filter(Boolean);
    if (ids.length === 0) { setState({ loading: false, failed: false, validated: 0, patched: 0, scored: 0, reports: 0, checked: 0 }); return undefined; }
    setState((p) => ({ ...p, loading: true }));
    Promise.allSettled(ids.map((id) => api.getScanReport(id))).then((results) => {
      if (cancelled) return;
      let validated = 0, patched = 0, scored = 0, reports = 0;
      results.forEach((r) => {
        if (r.status !== 'fulfilled' || !r.value) return;
        const f = r.value.findings || [];
        reports += 1;
        validated += f.filter((x) => x.validation).length;
        patched += f.filter((x) => x.accepted_patch).length;
        scored += f.filter((x) => x.ffipn_result).length;
      });
      setState({ loading: false, failed: reports === 0, validated, patched, scored, reports, checked: ids.length });
    });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  return state;
}

/* ---------- Donut (Vulnerability Distribution) ---------- */
function Donut({ critical, high, medium, low }) {
  const data = [
    { label: 'Critical', value: critical, color: SEV.critical },
    { label: 'High', value: high, color: SEV.high },
    { label: 'Medium', value: medium, color: SEV.medium },
    { label: 'Low', value: low, color: SEV.low },
  ];
  const total = critical + high + medium + low;
  let off = 0;
  return (
    <div className="xvd-donutrow">
      <svg width="170" height="170" viewBox="0 0 42 42" role="img" aria-label="Vulnerability distribution">
        <circle cx="21" cy="21" r="15.9" fill="none" stroke="#0b1a12" strokeWidth="5" />
        {total > 0 && data.map((d) => {
          const p = (d.value / total) * 100;
          const el = d.value > 0 ? (
            <circle key={d.label} cx="21" cy="21" r="15.9" fill="none" stroke={d.color} strokeWidth="5"
              strokeDasharray={`${Math.max(p - 0.5, 0.1)} ${100 - p + 0.5}`} strokeDashoffset={-off}
              transform="rotate(-90 21 21)" />
          ) : null;
          off += p;
          return el;
        })}
        <text x="21" y="22.5" textAnchor="middle" fill="#fff" fontSize="8" fontWeight="700">{total}</text>
        <text x="21" y="27" textAnchor="middle" fill="#8FA399" fontSize="2.3">TOTAL</text>
      </svg>
      <div className="xvd-legend">
        {data.map((d) => (
          <div key={d.label} className="xvd-legrow">
            <i style={{ background: d.color }} />
            <span>{d.label}</span>
            <b>{d.value}</b>
          </div>
        ))}
      </div>
    </div>
  );
}

/* ---------- Top Vulnerability Types ---------- */
function TypeBars({ scans }) {
  const counts = {};
  scans.forEach((sc) => (sc.vulnerabilities || []).forEach((v) => {
    const t = v.vulnerability_type || 'Unknown';
    counts[t] = (counts[t] || 0) + 1;
  }));
  const sorted = Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const max = sorted[0]?.[1] || 1;
  if (sorted.length === 0) {
    return <p className="xvd-empty">Run a scan to see<br />vulnerability type breakdown</p>;
  }
  return (
    <div>
      {sorted.map(([type, n], i) => (
        <div key={type} className="xvd-typerow">
          <div className="xvd-typetop">
            <span><em>{pad2(i + 1)}</em>{type.length > 30 ? type.slice(0, 28) + '…' : type}</span>
            <b>{n}</b>
          </div>
          <div className="xvd-bar"><i style={{ width: `${Math.round((n / max) * 100)}%` }} /></div>
        </div>
      ))}
    </div>
  );
}

const STEP_INFO = [
  { title: 'Detect', page: 'results', pageName: 'Detection Results', desc: 'Rule-based detection with GraphGPS model evidence, localised to the exact line.' },
  { title: 'Validate', page: 'validation', pageName: 'Exploit Validation', desc: 'Symbolic execution (KLEE) checks whether each finding is really exploitable.' },
  { title: 'Patch', page: 'patch', pageName: 'Patch Generation', desc: 'LLM-generated patches for validated findings, ready for review and acceptance.' },
  { title: 'Verify', page: 'ffipn', pageName: 'Patch Validation', desc: 'Every accepted patch is trust-scored so you know which fixes to rely on.' },
  { title: 'Report', page: 'reports', pageName: 'Reports', desc: 'Evidence-based reports per scan, exportable as PDF.' },
];

export default function DashboardHome({ scans, user, stats, onNewScan, onStatClick, onOpenPage }) {
  const pipe = usePipelineCounts(scans);
  const recent = useMemo(() => [...scans].reverse().slice(0, 10), [scans]);
  const name = user?.fullName || 'User';
  const [step, setStep] = useState(0);
  const [chart, setChart] = useState('dist');

  const num = (n) => (pipe.loading ? '…' : n);
  const live = [
    `${stats.total} findings in ${scans.length} scan${scans.length === 1 ? '' : 's'}`,
    pipe.failed ? null : `${num(pipe.validated)} of ${stats.total} exploit-validated`,
    pipe.failed ? null : `${num(pipe.patched)} patches accepted`,
    pipe.failed ? null : `${num(pipe.scored)} patches trust-scored`,
    pipe.failed ? null : `${num(pipe.reports)} of ${pipe.checked} reports ready`,
  ];
  const steps = STEP_INFO.map((s, i) => ({ ...s, n: pad2(i + 1), live: live[i] }));
  const cur = steps[step];

  const rowsStat = [
    { label: 'Critical', value: stats.critical, color: SEV.critical, filter: 'critical', ratio: stats.total ? stats.critical / stats.total : 0 },
    { label: 'High Severity', value: stats.high, color: SEV.high, filter: 'high', ratio: stats.total ? stats.high / stats.total : 0 },
    { label: 'Total Vulnerabilities', value: stats.total, color: '#2BE37C', filter: 'total', ratio: stats.total ? 1 : 0 },
    { label: 'Scans Today', value: stats.scansToday, color: '#FFFFFF', filter: null, ratio: scans.length ? Math.min(1, stats.scansToday / scans.length) : 0 },
  ];

  return (
    <div className="xvd">
      <style>{CSS}</style>

      {/* Header */}
      <div className="xvd-head">
        <div>
          <div className="xvd-eyebrow">Overview</div>
          <p className="xvd-welcome">Welcome back,</p>
          <h1 className="xvd-name">{name}</h1>
          <div className="xvd-rule" />
        </div>
        <div className="xvd-headr">
          <div className="xvd-cnt">{pad2(scans.length)} {scans.length === 1 ? 'Scan' : 'Scans'}</div>
          <button type="button" className="xvd-btn" onClick={onNewScan}>New Scan <span aria-hidden="true">↗</span></button>
        </div>
      </div>

      {/* Hero: totals + clickable stat rows */}
      <div className="xvd-hero">
        <div className="xvd-herogrid">
          <div>
            <div className="xvd-cnt xvd-green">Findings</div>
            <div className="xvd-bigrow">
              <div className="xvd-big">{pad2(stats.total)}</div>
              <div className="xvd-lbl">total<br />vulnerabilities</div>
            </div>
            <div className="xvd-quote">
              Across <b>{scans.length}</b> scan(s) <i>·</i> <b>{stats.scansToday}</b> today
            </div>
          </div>
          <div>
            <div className="xvd-lbl" style={{ marginBottom: 6 }}>Severity at a glance</div>
            {rowsStat.map((r, i) => {
              const clickable = !!r.filter;
              const inner = (
                <>
                  <span className="xvd-sn">{pad2(i + 1)}</span>
                  <span className="xvd-sl">{r.label}{clickable && <em>View →</em>}</span>
                  <div className="xvd-sbar"><u style={{ width: `${Math.round(r.ratio * 100)}%`, background: r.color }} /></div>
                  <span className="xvd-sv" style={{ color: r.color }}>{r.value}</span>
                </>
              );
              return clickable ? (
                <button type="button" key={r.label} className="xvd-srow click" onClick={() => onStatClick(r.filter)}>{inner}</button>
              ) : (
                <div key={r.label} className="xvd-srow">{inner}</div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Pipeline: list + detail panel */}
      <div className="xvd-secbar"><span><b>01 / 03</b>&nbsp;&nbsp; Pipeline</span><span>5 stages</span></div>
      <h2 className="xvd-h2">What X-VISER <span>delivers.</span></h2>
      <div className="xvd-pipe">
        <div className="xvd-plist">
          {steps.map((s, i) => (
            <button
              type="button" key={s.n}
              className={'xvd-prow' + (i === step ? ' on' : '')}
              onMouseEnter={() => setStep(i)} onFocus={() => setStep(i)} onClick={() => setStep(i)}
            >
              <span className="xvd-pn">{s.n}</span>
              <span className="xvd-pt">{s.title}</span>
              <span className="xvd-parr">→</span>
            </button>
          ))}
        </div>
        <div className="xvd-pdetail">
          <div className="xvd-wm">{cur.n}</div>
          <div className="xvd-pdin">
            <div className="xvd-cnt">{cur.n} / 05</div>
            <div className="xvd-ptitle">{cur.title}</div>
            <p className="xvd-pdesc">{cur.desc}</p>
            <div className="xvd-plive">
              <span className="xvd-lbl">Live</span>
              <b>{cur.live || `Open ${cur.pageName}`}</b>
            </div>
            <button type="button" className="xvd-btn xvd-btn-sm" onClick={() => onOpenPage(cur.page)}>Open {cur.pageName} <span aria-hidden="true">↗</span></button>
          </div>
        </div>
      </div>
      {pipe.failed && !pipe.loading && scans.length > 0 && (
        <p className="xvd-note">Live pipeline numbers need the backend to be running.</p>
      )}

      {/* Analytics: toggle */}
      <div className="xvd-secbar" style={{ marginTop: 26 }}><span><b>02 / 03</b>&nbsp;&nbsp; Analytics</span><span>{stats.total} findings</span></div>
      <div className="xvd-tabs">
        <button type="button" className={chart === 'dist' ? 'on' : ''} onClick={() => setChart('dist')}><i>01</i>Vulnerability Distribution</button>
        <button type="button" className={chart === 'types' ? 'on' : ''} onClick={() => setChart('types')}><i>02</i>Top Vulnerability Types</button>
      </div>
      <div className="xvd-card">
        {chart === 'dist' ? (
          <>
            <p className="xvd-sub"><b>Probability Scoring &amp; Thresholding:</b> Confidence-based risk classification</p>
            <Donut critical={stats.critical} high={stats.high} medium={stats.medium} low={stats.low} />
          </>
        ) : (
          <>
            <p className="xvd-sub"><b>Pattern Analysis:</b> Most frequent vulnerability types across all scans</p>
            <TypeBars scans={scans} />
          </>
        )}
      </div>

      {/* Recent scans */}
      <div className="xvd-secbar" style={{ marginTop: 26 }}><span><b>03 / 03</b>&nbsp;&nbsp; Recent Scans</span><span>{scans.length} total</span></div>
      {scans.length === 0 ? (
        <div className="xvd-card"><p className="xvd-empty">No scans yet — run your first scan!</p></div>
      ) : (
        <div className="xvd-wrap">
          <div className="xvd-table">
            <div className="xvd-row xvd-rowh">
              <span>#</span><span>Scan ID</span><span>File</span><span>Mode</span><span>Vulnerabilities</span><span>Critical</span><span>Status</span><span />
            </div>
            {recent.map((sc, i) => {
              const crit = sc.severity_breakdown?.critical || 0;
              const total = sc.total_vulnerabilities || 0;
              return (
                <button type="button" className="xvd-row xvd-rowb" key={sc.scan_id || sc.id || i} onClick={() => onOpenPage('results')}>
                  <span className="xvd-no">{pad2(i + 1)}</span>
                  <span className="xvd-id">{sc.scan_id || sc.id || `SCAN-${String(i + 1).padStart(3, '0')}`}</span>
                  <span className="xvd-file">{sc.file_name || sc.fileName || '—'}</span>
                  <span><span className="xvd-pill">{sc.scan_mode || 'fast'}</span></span>
                  <span style={{ color: total > 0 ? SEV.critical : '#2BE37C', fontWeight: 700 }}>{total}</span>
                  <span style={{ color: crit > 0 ? SEV.critical : '#52645a', fontWeight: crit > 0 ? 700 : 400 }}>{crit > 0 ? crit : '—'}</span>
                  <span><span className="xvd-pill">Complete</span></span>
                  <span className="xvd-arr">→</span>
                </button>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvd { font-family: var(--sans); color: #fff; }
.xvd p, .xvd h1, .xvd h2 { margin: 0; }
.xvd button { font-family: inherit; color: inherit; }
.xvd-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvd-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); font-weight: 700; line-height: 1.5; }
.xvd-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }
.xvd-green { color: var(--g); }
.xvd-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 20px; flex-wrap: wrap; }
.xvd-welcome { color: var(--mute); margin-top: 10px !important; font-size: 13.5px; }
.xvd-name { font-size: 30px; font-weight: 700; letter-spacing: -.01em; color: var(--g); margin-top: 2px !important; }
.xvd-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvd-headr { display: flex; align-items: center; gap: 18px; }
.xvd-btn { display: inline-flex; align-items: center; gap: 10px; background: #04150C; color: var(--g) !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 12px; letter-spacing: .16em; text-transform: uppercase; padding: 11px 18px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.xvd-btn:hover { background: #072A1A; box-shadow: 0 0 18px rgba(43,227,124,.28); }
.xvd-btn-sm { font-size: 11px; padding: 10px 14px; letter-spacing: .12em; }
.xvd button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }

.xvd-hero { margin-top: 22px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
.xvd-herogrid { display: grid; grid-template-columns: 1fr 1.15fr; gap: 30px; padding: 24px 26px; align-items: center; }
@media (max-width: 1000px) { .xvd-herogrid { grid-template-columns: 1fr; } }
.xvd-bigrow { display: flex; align-items: flex-end; gap: 16px; margin-top: 10px; }
.xvd-big { font-size: 84px; font-weight: 700; color: transparent; -webkit-text-stroke: 1.5px var(--g); line-height: 1; letter-spacing: -.03em; }
.xvd-bigrow .xvd-lbl { padding-bottom: 10px; }
.xvd-quote { border-left: 2px solid var(--g); padding: 2px 0 2px 14px; margin-top: 20px; font-size: 14px; color: #B8C7BF; }
.xvd-quote b { color: #fff; }
.xvd-quote i { font-style: normal; color: #3d5246; margin: 0 6px; }
.xvd-srow { display: grid; grid-template-columns: 34px 1fr 100px 44px; align-items: center; gap: 12px; padding: 13px 8px; border: none; border-bottom: 1px solid #0b1a12; background: transparent; font-size: 14.5px; width: 100%; text-align: left; transition: background .15s; }
.xvd-srow.click { cursor: pointer; }
.xvd-srow.click:hover { background: #0A2A1A; }
.xvd-sn { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvd-sl em { font-style: normal; font-family: var(--mono); font-size: 10px; letter-spacing: .12em; text-transform: uppercase; color: #3d5246; margin-left: 12px; }
.xvd-srow.click:hover .xvd-sl em { color: var(--g); }
.xvd-sbar { height: 5px; background: #0b1a12; }
.xvd-sbar u { display: block; height: 100%; }
.xvd-sv { font-weight: 700; font-size: 20px; text-align: right; }

.xvd-secbar { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; padding: 10px 0; color: var(--mute); margin-top: 28px; }
.xvd-secbar b { color: var(--g); }
.xvd-h2 { font-size: 22px; font-weight: 700; text-transform: uppercase; letter-spacing: 0; margin: 2px 0 14px !important; }
.xvd-h2 span { color: transparent; -webkit-text-stroke: 1.2px var(--g); }

.xvd-pipe { display: grid; grid-template-columns: 300px 1fr; gap: 0; background: var(--panel); border: 1px solid var(--g-dim); }
@media (max-width: 900px) { .xvd-pipe { grid-template-columns: 1fr; } }
.xvd-plist { border-right: 1px solid var(--g-dim); }
.xvd-prow { display: grid; grid-template-columns: 38px 1fr 20px; align-items: center; width: 100%; text-align: left; padding: 16px 18px; background: transparent; border: none; border-bottom: 1px solid #0b1a12; cursor: pointer; transition: background .15s; }
.xvd-prow:last-child { border-bottom: none; }
.xvd-pn { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvd-pt { font-size: 17px; font-weight: 600; color: #B8C7BF; }
.xvd-parr { color: #3d5246; }
.xvd-prow.on { background: #0A2A1A; }
.xvd-prow.on .xvd-pt { color: #fff; }
.xvd-prow.on .xvd-parr { color: var(--g); }
.xvd-pdetail { position: relative; overflow: hidden; min-height: 250px; }
.xvd-wm { position: absolute; right: 18px; bottom: -34px; font-size: 190px; font-weight: 700; color: transparent; -webkit-text-stroke: 1px rgba(43,227,124,.16); line-height: 1; letter-spacing: -.04em; pointer-events: none; }
.xvd-pdin { position: relative; padding: 24px 28px; }
.xvd-ptitle { font-size: 32px; font-weight: 700; color: var(--g); margin-top: 8px; letter-spacing: -.01em; }
.xvd-pdesc { font-size: 14px; color: #B8C7BF; line-height: 1.6; max-width: 480px; margin-top: 8px !important; }
.xvd-plive { display: inline-flex; align-items: center; gap: 12px; border: 1px solid var(--g-dim); background: #030705; padding: 10px 14px; margin: 18px 0 16px; }
.xvd-plive b { font-size: 14px; }
.xvd-note { font-size: 12.5px; color: var(--mute); margin-top: 10px !important; }

.xvd-tabs { display: flex; gap: 8px; flex-wrap: wrap; }
.xvd-tabs button { font-family: var(--mono) !important; font-size: 11.5px; letter-spacing: .16em; text-transform: uppercase; color: var(--mute) !important; padding: 10px 16px; border: 1px solid transparent; background: transparent; display: flex; gap: 10px; align-items: center; cursor: pointer; }
.xvd-tabs button i { font-style: normal; color: #3d5246; }
.xvd-tabs button:hover { color: #fff !important; }
.xvd-tabs button.on { color: var(--g) !important; background: #06281A; border-color: var(--g); box-shadow: 0 0 0 2px rgba(43,227,124,.18); }
.xvd-tabs button.on i { color: var(--g); }
.xvd-card { background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); padding: 22px 24px; margin-top: 12px; }
.xvd-sub { font-size: 12.5px; color: var(--mute); margin: 0 0 18px !important; }
.xvd-sub b { color: #D8E6DE; font-weight: 700; }
.xvd-donutrow { display: flex; align-items: center; gap: 40px; flex-wrap: wrap; }
.xvd-legend { min-width: 240px; flex: 1; max-width: 420px; }
.xvd-legrow { display: flex; align-items: center; gap: 12px; font-size: 14px; padding: 9px 0; border-bottom: 1px solid #0b1a12; }
.xvd-legrow i { width: 11px; height: 11px; display: block; }
.xvd-legrow b { margin-left: auto; font-family: var(--mono); }
.xvd-typerow { margin-bottom: 14px; max-width: 640px; }
.xvd-typetop { display: flex; justify-content: space-between; font-size: 13.5px; margin-bottom: 6px; }
.xvd-typetop em { font-style: normal; font-family: var(--mono); font-size: 11px; color: var(--g); margin-right: 12px; }
.xvd-typetop b { font-family: var(--mono); }
.xvd-bar { height: 6px; background: #0b1a12; }
.xvd-bar i { display: block; height: 100%; background: var(--g); }
.xvd-empty { color: var(--mute); font-size: 13px; text-align: center; padding: 22px 0; line-height: 1.6; }

.xvd-wrap { overflow-x: auto; }
.xvd-table { min-width: 900px; background: var(--panel); border: 1px solid var(--g-dim); }
.xvd-row { display: grid; grid-template-columns: 34px 1.2fr 1.3fr 100px 1fr 80px 110px 20px; gap: 12px; align-items: center; padding: 14px; border-bottom: 1px solid #0b1a12; font-size: 13px; width: 100%; text-align: left; background: transparent; border-left: none; border-right: none; border-top: none; }
.xvd-row:last-child { border-bottom: none; }
.xvd-rowh { padding: 10px 14px; font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); }
.xvd-rowb { cursor: pointer; transition: background .15s; }
.xvd-rowb:hover { background: #0A2A1A; }
.xvd-rowb:hover .xvd-arr { color: var(--g); }
.xvd-no { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvd-id { font-family: var(--mono); color: var(--g); font-size: 12px; }
.xvd-file { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.xvd-arr { color: #3d5246; }
.xvd-pill { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--g); border: 1px solid rgba(43,227,124,.45); padding: 3px 8px; display: inline-block; }
`;