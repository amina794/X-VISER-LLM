import ScanSelect from './ScanSelect';
import { useState, useEffect } from 'react';
import { useScans } from '../context/ScanContext';

const RISK = {
  CRITICAL: { cls: 'crit', color: '#FF5A6A' },
  HIGH: { cls: 'high', color: '#FF9F43' },
  MEDIUM: { cls: 'med', color: '#FFD166' },
  LOW: { cls: 'low', color: '#4DA3FF' },
};

const confColor = (c) => (c >= 0.8 ? '#FF5A6A' : c >= 0.6 ? '#FF9F43' : '#4DA3FF');
const heatColor = (i) => (i >= 0.8 ? ['#FF5A6A', '255,90,106'] : i >= 0.6 ? ['#FF9F43', '255,159,67'] : i >= 0.4 ? ['#FFD166', '255,209,102'] : ['#4DA3FF', '77,163,255']);
const pad2 = (n) => String(n).padStart(2, '0');

const I = {
  trash: <path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3" />,
  check: <><circle cx="12" cy="12" r="9" /><path d="M8 12l3 3 5-6" /></>,
  pin: <><path d="M12 21s7-6.2 7-11a7 7 0 10-14 0c0 4.8 7 11 7 11z" /><circle cx="12" cy="10" r="2.5" /></>,
  fire: <path d="M12 3c1 4 5 5 5 10a5 5 0 01-10 0c0-2 1-3 2-4 0 2 1 3 2 3 0-3-1-5 1-9z" />,
  doc: <><path d="M9 3h6l1 2h3v16H5V5h3z" /><path d="M9 12h6M9 16h4" /></>,
};
function Ico({ name, size = 15 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="xvx-ico">
      {I[name]}
    </svg>
  );
}

export default function NewDetectionResults({ scans, focusScanId }) {
  const { clearScans } = useScans();

  // Auto-select: if focusScanId provided pick that scan, else pick latest
  const initialSel = focusScanId
    ? scans.find((s) => s.scan_id === focusScanId) || scans[scans.length - 1]
    : scans[scans.length - 1];

  const [sel, setSel] = useState(initialSel || null);
  const [tab, setTab] = useState('vulns');

  // When focusScanId changes (new scan done), switch to that scan
  useEffect(() => {
    if (focusScanId) {
      const found = scans.find((s) => s.scan_id === focusScanId);
      if (found) setSel(found);
    }
  }, [focusScanId, scans]);

  // Fallback: if sel is null but scans exist, pick latest
  useEffect(() => {
    if (!sel && scans.length > 0) setSel(scans[scans.length - 1]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scans]);

  if (scans.length === 0) {
    return (
      <div className="xvx">
        <style>{CSS}</style>
        <div className="xvx-emptybox">
          <Ico name="doc" size={34} />
          <div className="xvx-emptytitle">No Detection Results</div>
          <p>Run a scan from <b>New Scan</b> page.</p>
        </div>
      </div>
    );
  }

  const d = sel || scans[scans.length - 1];
  const vulns = d.vulnerabilities || [];
  const heat = d.heatmap || [];
  const sb = d.severity_breakdown || {};
  const total = d.total_vulnerabilities || 0;
  const sev = [
    { l: 'Total', v: total, c: '#2BE37C' },
    { l: 'Critical', v: sb.critical || 0, c: '#FF5A6A' },
    { l: 'High', v: sb.high || 0, c: '#FF9F43' },
    { l: 'Medium', v: sb.medium || 0, c: '#FFD166' },
  ];
  const fileName = d.file_name || d.fileName;
  const mode = d.scan_mode || 'fast';

  return (
    <div className="xvx">
      <style>{CSS}</style>

      {/* Header */}
      <div className="xvx-head">
        <div>
          <div className="xvx-eyebrow">Analysis</div>
          <h1 className="xvx-h1">Detection <span>Results</span></h1>
          <div className="xvx-rule" />
        </div>
        <div className="xvx-headr">
          <div className="xvx-cnt">{pad2(scans.length)} {scans.length === 1 ? 'Scan' : 'Scans'}</div>
          <button type="button" className="xvx-clear" onClick={clearScans}><Ico name="trash" />Clear All</button>
        </div>
      </div>

      {/* Scan selector — newest first, with NEW badge on latest */}
      <div className="xvx-selwrap" style={{ margin: '18px 0 4px' }}>
        <ScanSelect
          items={[...scans].reverse().slice(0, 15).map((scan, i) => ({
            id: scan.scan_id || scan.id,
            label: (scan.scan_id || scan.id || '').slice(-12),
            count: scan.total_vulnerabilities || 0,
            badge: i === 0 ? 'NEW' : null,
          }))}
          value={d.scan_id || d.id}
          onChange={(id) => setSel(scans.find((s) => (s.scan_id || s.id) === id))}
        />
      </div>

      {/* Hero: scan info + severity */}
      <div className="xvx-hero">
        <div className="xvx-herogrid">
          <div>
            <div className="xvx-cnt xvx-green">Findings</div>
            <div className="xvx-bigrow">
              <div className="xvx-big">{pad2(total)}</div>
              <div className="xvx-lbl">vulnerabilities<br />found</div>
            </div>
            <div className="xvx-quote">
              <div className="xvx-qtitle"><Ico name="check" size={16} />Scan Complete</div>
              <div className="xvx-meta">
                <span className="xvx-id">{d.scan_id}</span>
                <i>·</i><span>{fileName}</span>
                <i>·</i><span>{d.processing_time || '?'}s</span>
                <i>·</i><span className="xvx-pill">{mode}</span>
              </div>
            </div>
          </div>
          <div>
            <div className="xvx-lbl" style={{ marginBottom: 6 }}>Severity breakdown</div>
            {sev.map((x, i) => (
              <div className="xvx-srow" key={x.l}>
                <span className="xvx-sn">{pad2(i + 1)}</span>
                <span>{x.l}</span>
                <div className="xvx-sbar"><u style={{ width: `${total > 0 ? Math.min(100, (x.v / total) * 100) : 0}%`, background: x.c }} /></div>
                <span className="xvx-sv" style={{ color: x.c }}>{x.v}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Tabs */}
      <div className="xvx-secbar">
        <span><b>{tab === 'vulns' ? '01' : '02'} / 02</b>&nbsp;&nbsp; {tab === 'vulns' ? 'Findings' : 'Risk Highlights'}</span>
        <span>{fileName}</span>
      </div>
      <div className="xvx-tabs">
        <button type="button" className={tab === 'vulns' ? 'on' : ''} onClick={() => setTab('vulns')}><i>01</i>Vulnerabilities</button>
        <button type="button" className={tab === 'heatmap' ? 'on' : ''} onClick={() => setTab('heatmap')}><i>02</i>Risk Highlights</button>
      </div>

      {/* Vulnerabilities */}
      {tab === 'vulns' && (
        <>
          <p className="xvx-note"><Ico name="pin" /><b>Vulnerability Localization</b> — Rules locate the exact line; the hybrid score combines rule confidence (70%) with the GraphGPS model score (30%), heuristic weights, and is used for prioritisation</p>
          {vulns.length === 0 ? (
            <div className="xvx-none xvx-good">No vulnerabilities detected</div>
          ) : (
            <div className="xvx-tablewrap">
              <div className="xvx-table">
                <div className="xvx-row xvx-rowh">
                  <span>#</span><span>Line</span><span>Vulnerability Type</span><span>Risk Level</span><span>Confidence</span><span>Model / Hybrid</span><span>Suggested Fix</span><span />
                </div>
                {vulns.map((v, i) => {
                  const risk = (v.risk_level || '').toUpperCase();
                  const r = RISK[risk] || RISK.MEDIUM;
                  const conf = v.confidence_score || 0;
                  const cc = confColor(conf);
                  return (
                    <div className="xvx-row" key={i}>
                      <span className="xvx-no">{pad2(i + 1)}</span>
                      <span className="xvx-line">:{v.line}</span>
                      <span className="xvx-type">{v.vulnerability_type}</span>
                      <span><span className={'xvx-badge ' + r.cls}>{risk || 'MEDIUM'}</span></span>
                      <div className="xvx-conf">
                        <i><u style={{ width: `${conf * 100}%`, background: cc }} /></i>
                        <b style={{ color: cc }}>{(conf * 100).toFixed(0)}%</b>
                      </div>
                      <span className="xvx-model">
                        {v.model_probability != null ? <b>{(Number(v.model_probability) * 100).toFixed(0)}%</b> : '-'}
                        {v.model_function ? <em>{v.model_function}</em> : null}
                        {v.hybrid_score != null && v.model_probability != null ? <em>{'hybrid ' + (Number(v.hybrid_score) * 100).toFixed(0) + '%'}</em> : null}
                      </span>
                      <span className="xvx-fix">{v.suggested_fix || 'Review code'}</span>
                      <span className="xvx-arr">→</span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </>
      )}

      {/* Heatmap */}
      {tab === 'heatmap' && (
        <div className="xvx-card">
          <p className="xvx-note xvx-n0"><Ico name="fire" /><b>Risk Highlights</b> — Color intensity shows rule-based risk per line.</p>
          <div className="xvx-legend">
            {[['#FF5A6A', '≥80% Critical'], ['#FF9F43', '60-79% High'], ['#FFD166', '40-59% Medium'], ['#4DA3FF', '<40% Low']].map(([c, l]) => (
              <span key={l}><i style={{ background: c }} />{l}</span>
            ))}
          </div>
          {heat.length === 0 ? (
            <p className="xvx-none">No risk-highlight data for this scan</p>
          ) : (
            <div className="xvx-code">
              {heat.slice(0, 30).map((h, i) => {
                const imp = h.importance || 0;
                const [col, rgb] = heatColor(imp);
                const w = Math.max(imp * 100, 3);
                return (
                  <div className="xvx-crow" key={i}>
                    <span className="xvx-g">L{h.line}</span>
                    <span className="xvx-t" style={{ background: `linear-gradient(90deg, rgba(${rgb},.28) ${w}%, transparent ${w}%)`, borderLeft: `2px solid ${col}` }}>
                      {(h.code || '').substring(0, 60)}
                    </span>
                    <span className="xvx-p" style={{ color: col }}>{(imp * 100).toFixed(0)}%</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvx { font-family: var(--sans); color: #fff; }
.xvx p, .xvx h1 { margin: 0; }
.xvx button { font-family: inherit; }
.xvx-ico { vertical-align: -3px; margin-right: 6px; flex: none; }
.xvx-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvx-h1 { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvx-h1 span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvx-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvx-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvx-headr { display: flex; align-items: center; gap: 18px; }
.xvx-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }
.xvx-green { color: var(--g); }
.xvx-clear { display: inline-flex; align-items: center; gap: 4px; border: 1px solid rgba(255,90,106,.5); color: #FF8A94; background: rgba(255,90,106,.06); font-family: var(--mono); font-size: 11px; font-weight: 700; letter-spacing: .12em; text-transform: uppercase; padding: 9px 14px; cursor: pointer; }
.xvx-clear .xvx-ico { margin-right: 4px; }
.xvx-clear:hover { background: rgba(255,90,106,.14); }
.xvx-tags { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 20px; }
.xvx-tag { position: relative; font-family: var(--mono); font-size: 11.5px; border: 1px solid var(--g-dim); padding: 8px 13px; color: var(--mute); background: var(--panel); cursor: pointer; display: inline-flex; gap: 9px; transition: border-color .15s; }
.xvx-tag:hover { border-color: rgba(43,227,124,.5); }
.xvx-tag.on { border-color: var(--g); color: var(--g); background: #06150D; }
.xvx-tag b.r { color: #FF5A6A; } .xvx-tag b.g { color: var(--g); }
.xvx-new { position: absolute; top: -7px; right: -7px; background: var(--g); color: #02110A; font-size: 8.5px; font-weight: 700; padding: 1px 5px; }
.xvx-hero { margin-top: 16px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
.xvx-herogrid { display: grid; grid-template-columns: 1.1fr 1fr; gap: 30px; padding: 24px 26px; }
@media (max-width: 1000px) { .xvx-herogrid { grid-template-columns: 1fr; } }
.xvx-bigrow { display: flex; align-items: flex-end; gap: 16px; margin-top: 10px; }
.xvx-big { font-size: 84px; font-weight: 700; color: transparent; -webkit-text-stroke: 1.5px var(--g); line-height: 1; letter-spacing: -.03em; }
.xvx-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); font-weight: 700; padding-bottom: 8px; line-height: 1.5; }
.xvx-herogrid .xvx-lbl { padding-bottom: 0; }
.xvx-bigrow .xvx-lbl { padding-bottom: 10px; }
.xvx-quote { border-left: 2px solid var(--g); padding: 2px 0 2px 16px; margin-top: 20px; }
.xvx-qtitle { display: flex; align-items: center; gap: 6px; font-weight: 700; color: var(--g); font-size: 14.5px; }
.xvx-qtitle .xvx-ico { margin-right: 0; }
.xvx-meta { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 8px; font-size: 13px; }
.xvx-meta i { font-style: normal; color: #3d5246; }
.xvx-id { font-family: var(--mono); color: var(--g); font-size: 12px; }
.xvx-pill { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--g); border: 1px solid rgba(43,227,124,.45); padding: 3px 8px; }
.xvx-srow { display: grid; grid-template-columns: 34px 1fr 90px 40px; align-items: center; gap: 12px; padding: 13px 4px; border-bottom: 1px solid #0b1a12; font-size: 14.5px; }
.xvx-sn { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvx-sbar { height: 5px; background: #0b1a12; }
.xvx-sbar u { display: block; height: 100%; }
.xvx-sv { font-weight: 700; font-size: 18px; text-align: right; }
.xvx-secbar { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; padding: 10px 0; color: var(--mute); margin-top: 16px; }
.xvx-secbar b { color: var(--g); }
.xvx-tabs { display: flex; gap: 8px; flex-wrap: wrap; }
.xvx-tabs button { font-family: var(--mono); font-size: 11.5px; letter-spacing: .16em; text-transform: uppercase; color: var(--mute); padding: 10px 16px; border: 1px solid transparent; background: transparent; display: flex; gap: 10px; align-items: center; cursor: pointer; }
.xvx-tabs button i { font-style: normal; color: #3d5246; }
.xvx-tabs button:hover { color: #fff; }
.xvx-tabs button.on { color: var(--g); background: #06281A; border-color: var(--g); box-shadow: 0 0 0 2px rgba(43,227,124,.18); }
.xvx-tabs button.on i { color: var(--g); }
.xvx-tabs button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvx-note { font-size: 12px; color: var(--mute); line-height: 1.5; margin: 14px 0 4px !important; }
.xvx-note b { color: #D8E6DE; }
.xvx-n0 { margin-top: 0 !important; }
.xvx-tablewrap { overflow-x: auto; margin-top: 8px; }
.xvx-table { min-width: 940px; background: var(--panel); border: 1px solid var(--g-dim); }
.xvx-row { display: grid; grid-template-columns: 34px 56px 1.25fr 100px 1.05fr 1.05fr 1.35fr 20px; gap: 12px; align-items: center; padding: 15px 14px; border-bottom: 1px solid #0b1a12; font-size: 13px; transition: background .15s; }
.xvx-row:last-child { border-bottom: none; }
.xvx-rowh { padding: 10px 14px; font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); }
.xvx-row:not(.xvx-rowh):hover { background: #0A2A1A; }
.xvx-row:not(.xvx-rowh):hover .xvx-arr { color: var(--g); }
.xvx-no { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvx-line { font-family: var(--mono); color: var(--g); font-weight: 700; }
.xvx-type { font-size: 15px; font-weight: 600; }
.xvx-badge { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; border: 1px solid; padding: 3px 8px; display: inline-block; }
.xvx-badge.crit { color: #FF5A6A; border-color: rgba(255,90,106,.5); background: rgba(255,90,106,.08); }
.xvx-badge.high { color: #FF9F43; border-color: rgba(255,159,67,.5); background: rgba(255,159,67,.08); }
.xvx-badge.med { color: #FFD166; border-color: rgba(255,209,102,.5); background: rgba(255,209,102,.08); }
.xvx-badge.low { color: #4DA3FF; border-color: rgba(77,163,255,.5); background: rgba(77,163,255,.08); }
.xvx-conf { display: flex; align-items: center; gap: 10px; min-width: 120px; }
.xvx-conf i { flex: 1; height: 6px; background: #0b1a12; display: block; }
.xvx-conf u { display: block; height: 100%; }
.xvx-conf b { font-size: 12.5px; min-width: 36px; text-align: right; }
.xvx-model { min-width: 90px; }
.xvx-model b { display: block; }
.xvx-model em { display: block; font-style: normal; font-family: var(--mono); font-size: 10.5px; color: #6f8478; }
.xvx-fix { color: var(--g); font-size: 12.5px; }
.xvx-arr { color: #3d5246; }
.xvx-card { background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); padding: 18px 20px; margin-top: 12px; }
.xvx-legend { display: flex; gap: 22px; flex-wrap: wrap; margin: 12px 0 16px; }
.xvx-legend span { display: flex; align-items: center; gap: 8px; font-size: 12px; color: #B8C7BF; }
.xvx-legend i { width: 11px; height: 11px; display: block; }
.xvx-code { background: #030705; border: 1px solid #0b1a12; padding: 6px 14px; }
.xvx-crow { font-family: var(--mono); font-size: 12.5px; display: flex; align-items: center; gap: 14px; padding: 5px 0; border-bottom: 1px solid #0b1a12; }
.xvx-crow:last-child { border-bottom: none; }
.xvx-g { color: #4b6355; min-width: 38px; text-align: right; }
.xvx-t { flex: 1; padding: 4px 10px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.xvx-p { min-width: 40px; text-align: right; font-weight: 700; }
.xvx-none { text-align: center; color: var(--mute); font-size: 13px; padding: 26px; background: var(--panel); border: 1px solid var(--g-dim); margin-top: 8px; }
.xvx-good { color: var(--g); font-size: 14.5px; font-weight: 700; }
.xvx-emptybox { text-align: center; padding: 60px 20px; border: 1px solid var(--g-dim); background: var(--panel); color: var(--g); }
.xvx-emptytitle { font-size: 20px; font-weight: 700; color: #fff; margin-top: 12px; }
.xvx-emptybox p { color: var(--mute); font-size: 13.5px; margin-top: 6px !important; }
.xvx-emptybox b { color: var(--g); }
`;