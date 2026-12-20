const COLORS = { critical: '#FF5A6A', high: '#FF9F43', medium: '#FFD166', low: '#4DA3FF', total: '#2BE37C' };
const LABELS = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', total: 'All' };
const RISK_CLS = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low' };
const confColor = (c) => (c >= 0.8 ? '#FF5A6A' : c >= 0.6 ? '#FF9F43' : '#4DA3FF');
const pad2 = (n) => String(n).padStart(2, '0');

function FileIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d="M6 2h9l5 5v15H6z" /><path d="M14 2v6h6" />
    </svg>
  );
}

// Shown when a stat card on the Dashboard is clicked.
// filter: 'critical' | 'high' | 'medium' | 'low' | 'total'
export default function NewFilteredView({ filter, scans, onBack }) {
  // Collect all matching vulnerabilities with file info
  const rows = [];
  scans.forEach((scan) => {
    (scan.vulnerabilities || []).forEach((v) => {
      const risk = (v.risk_level || '').toLowerCase();
      if (filter === 'total' || risk === filter) {
        rows.push({
          ...v,
          file_name: scan.file_name || scan.fileName || 'Unknown file',
          scan_id: scan.scan_id || scan.id || '—',
        });
      }
    });
  });

  // Group by file for summary
  const fileMap = {};
  rows.forEach((r) => {
    if (!fileMap[r.file_name]) fileMap[r.file_name] = 0;
    fileMap[r.file_name]++;
  });

  const color = COLORS[filter] || COLORS.total;
  const label = LABELS[filter] || 'All';
  const fileCount = Object.keys(fileMap).length;

  return (
    <div className="xvf">
      <style>{CSS}</style>

      <div className="xvf-head">
        <div>
          <div className="xvf-eyebrow">Detection / Filter</div>
          <h1 className="xvf-h1">{label} <span>Vulnerabilities</span></h1>
          <div className="xvf-rule" />
        </div>
        <button type="button" className="xvf-back" onClick={onBack}>← Back</button>
      </div>

      <div className="xvf-hero" style={{ borderBottomColor: color }}>
        <div className="xvf-big" style={{ WebkitTextStrokeColor: color }}>{pad2(rows.length)}</div>
        <div>
          <div className="xvf-lbl">{label.toLowerCase()} vulnerabilities</div>
          <div className="xvf-quote" style={{ borderLeftColor: color }}>
            Across <b>{fileCount}</b> file(s) <i>·</i> <b>{scans.length}</b> total scan(s)
          </div>
        </div>
      </div>

      {/* File summary tags */}
      {fileCount > 0 && (
        <div className="xvf-tags">
          {Object.entries(fileMap).map(([fname, cnt]) => (
            <div key={fname} className="xvf-tag" style={{ borderLeftColor: color }}>
              <span style={{ color }}><FileIcon /></span>
              <span className="xvf-tn">{fname}</span>
              <b style={{ color }}>{cnt} {filter === 'total' ? '' : label.toLowerCase() + ' '}vuln{cnt !== 1 ? 's' : ''}</b>
            </div>
          ))}
        </div>
      )}

      {/* Vulnerabilities table */}
      {rows.length === 0 ? (
        <div className="xvf-none">No {label.toLowerCase()} vulnerabilities found</div>
      ) : (
        <div className="xvf-wrap">
          <div className="xvf-table">
            <div className="xvf-row xvf-rowh">
              <span>#</span><span>File</span><span>Line</span><span>Vulnerability Type</span><span>Risk</span><span>Confidence</span><span>Fix Suggestion</span><span />
            </div>
            {rows.map((v, i) => {
              const risk = (v.risk_level || '').toUpperCase();
              const conf = v.confidence_score || 0;
              const cc = confColor(conf);
              return (
                <div className="xvf-row" key={i}>
                  <span className="xvf-no">{pad2(i + 1)}</span>
                  <span className="xvf-file">{v.file_name}</span>
                  <span className="xvf-line">:{v.line}</span>
                  <span className="xvf-type">{v.vulnerability_type}</span>
                  <span><span className={'xvf-badge ' + (RISK_CLS[risk] || 'med')}>{risk || 'MEDIUM'}</span></span>
                  <div className="xvf-conf">
                    <i><u style={{ width: `${conf * 100}%`, background: cc }} /></i>
                    <b style={{ color: cc }}>{(conf * 100).toFixed(0)}%</b>
                  </div>
                  <span className="xvf-fix">{v.suggested_fix || 'Review code'}</span>
                  <span className="xvf-arr">→</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvf { font-family: var(--sans); color: #fff; }
.xvf p, .xvf h1 { margin: 0; }
.xvf-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvf-h1 { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvf-h1 span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvf-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvf-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvf-back { font-family: var(--mono); font-size: 11.5px; font-weight: 700; letter-spacing: .14em; text-transform: uppercase; color: var(--g); background: #04150C; border: 1px solid var(--g); padding: 10px 16px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.xvf-back:hover { background: #072A1A; box-shadow: 0 0 18px rgba(43,227,124,.28); }
.xvf-back:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvf-hero { margin-top: 20px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); padding: 22px 26px; display: flex; align-items: center; gap: 28px; flex-wrap: wrap; }
.xvf-big { font-size: 76px; font-weight: 700; color: transparent; -webkit-text-stroke: 1.5px var(--g); line-height: 1; letter-spacing: -.03em; }
.xvf-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); font-weight: 700; }
.xvf-quote { border-left: 2px solid var(--g); padding: 2px 0 2px 14px; margin-top: 12px; font-size: 14px; color: #B8C7BF; }
.xvf-quote b { color: #fff; }
.xvf-quote i { font-style: normal; color: #3d5246; margin: 0 6px; }
.xvf-tags { display: flex; gap: 10px; flex-wrap: wrap; margin-top: 16px; }
.xvf-tag { display: flex; align-items: center; gap: 10px; background: var(--panel); border: 1px solid var(--g-dim); border-left: 3px solid var(--g); padding: 9px 14px; font-size: 12.5px; }
.xvf-tn { font-family: var(--mono); font-size: 12px; color: #D8E6DE; }
.xvf-tag b { font-family: var(--mono); font-size: 11px; font-weight: 700; }
.xvf-wrap { overflow-x: auto; margin-top: 16px; }
.xvf-table { min-width: 940px; background: var(--panel); border: 1px solid var(--g-dim); }
.xvf-row { display: grid; grid-template-columns: 34px 1.1fr 56px 1.3fr 100px 1.1fr 1.4fr 20px; gap: 12px; align-items: center; padding: 15px 14px; border-bottom: 1px solid #0b1a12; font-size: 13px; transition: background .15s; }
.xvf-row:last-child { border-bottom: none; }
.xvf-rowh { padding: 10px 14px; font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); }
.xvf-row:not(.xvf-rowh):hover { background: #0A2A1A; }
.xvf-row:not(.xvf-rowh):hover .xvf-arr { color: var(--g); }
.xvf-no { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvf-file { font-family: var(--mono); font-size: 11.5px; color: #B8C7BF; word-break: break-all; }
.xvf-line { font-family: var(--mono); color: var(--g); font-weight: 700; }
.xvf-type { font-size: 15px; font-weight: 600; }
.xvf-badge { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; border: 1px solid; padding: 3px 8px; display: inline-block; }
.xvf-badge.crit { color: #FF5A6A; border-color: rgba(255,90,106,.5); background: rgba(255,90,106,.08); }
.xvf-badge.high { color: #FF9F43; border-color: rgba(255,159,67,.5); background: rgba(255,159,67,.08); }
.xvf-badge.med { color: #FFD166; border-color: rgba(255,209,102,.5); background: rgba(255,209,102,.08); }
.xvf-badge.low { color: #4DA3FF; border-color: rgba(77,163,255,.5); background: rgba(77,163,255,.08); }
.xvf-conf { display: flex; align-items: center; gap: 10px; min-width: 120px; }
.xvf-conf i { flex: 1; height: 6px; background: #0b1a12; display: block; }
.xvf-conf u { display: block; height: 100%; }
.xvf-conf b { font-size: 12.5px; min-width: 36px; text-align: right; }
.xvf-fix { color: var(--g); font-size: 12.5px; }
.xvf-arr { color: #3d5246; }
.xvf-none { margin-top: 16px; text-align: center; padding: 34px; background: var(--panel); border: 1px solid var(--g-dim); color: var(--g); font-size: 14.5px; font-weight: 700; }
`;