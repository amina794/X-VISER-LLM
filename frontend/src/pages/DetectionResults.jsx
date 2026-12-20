import { useState } from 'react';
import { useScans } from '../context/ScanContext';

export default function DetectionResults() {
  const { scans, clearScans } = useScans();
  const [sel, setSel] = useState(scans[0] || null);
  const [tab, setTab] = useState('vulns');

  if (scans.length === 0) {
    return (
      <div style={{ textAlign: 'center', padding: 80, color: '#7a8a9e' }}>
        <div style={{ fontSize: 48, marginBottom: 16 }}>📋</div>
        <h2 style={{ color: '#e0e8f0', fontSize: 20, margin: '0 0 8px' }}>No Detection Results</h2>
        <p style={{ fontSize: 14, maxWidth: 400, margin: '0 auto', lineHeight: 1.6 }}>
          Run a scan from <strong style={{ color: '#00d4ff' }}>New Scan</strong> page. Results will appear here automatically.
        </p>
      </div>
    );
  }

  const d = sel || scans[0];
  const vulns = d.vulnerabilities || [];
  const heat = d.heatmap || [];

  return (
    <div style={{ maxWidth: 980, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20, flexWrap: 'wrap', gap: 12 }}>
        <div>
          <h1 style={{ color: '#fff', fontSize: 22, fontWeight: 700, margin: 0 }}>Detection Results</h1>
          <p style={{ color: '#7a8a9e', fontSize: 13, margin: '4px 0 0' }}>{scans.length} scans saved • Select to view details</p>
        </div>
        <button onClick={clearScans} style={{ padding: '8px 16px', borderRadius: 8, border: '1px solid rgba(255,71,87,0.3)', background: 'rgba(255,71,87,0.06)', color: '#ff4757', cursor: 'pointer', fontSize: 12, fontWeight: 500 }}>
          🗑 Clear All
        </button>
      </div>

      {/* Scan Selector */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 20, flexWrap: 'wrap', padding: 12, background: '#0d1117', borderRadius: 10, border: '1px solid #1a1f2b' }}>
        {scans.slice(0, 15).map((scan, i) => (
          <button key={i} onClick={() => setSel(scan)} style={{
            padding: '8px 14px', borderRadius: 8, fontSize: 11, fontWeight: 500, cursor: 'pointer',
            border: sel?.id === scan.id ? '2px solid #00d4ff' : '1px solid #1e2d3d',
            background: sel?.id === scan.id ? 'rgba(0,212,255,0.08)' : '#111922',
            color: sel?.id === scan.id ? '#00d4ff' : '#8a9ab0', transition: 'all 0.15s',
          }}>
            <span style={{ fontFamily: 'monospace' }}>{scan.scan_id?.slice(-12) || scan.id?.slice(-12)}</span>
            <span style={{ marginLeft: 8, fontWeight: 700, color: (scan.total_vulnerabilities || 0) > 0 ? '#ff4757' : '#2ed573' }}>{scan.total_vulnerabilities || 0}</span>
          </button>
        ))}
      </div>

      {/* Scan Info */}
      <div style={{ background: '#111922', border: '1px solid #1e2d3d', borderLeft: '4px solid #2ed573', borderRadius: 10, padding: 16, marginBottom: 16 }}>
        <h3 style={{ color: '#2ed573', margin: 0, fontSize: 15, fontWeight: 700 }}>✅ Scan Complete</h3>
        <p style={{ color: '#7a8a9e', fontSize: 12, margin: '6px 0 0' }}>
          <span style={{ color: '#00d4ff', fontFamily: 'monospace' }}>{d.scan_id}</span>
          <span style={{ margin: '0 8px' }}>·</span>
          {d.file_name}
          <span style={{ margin: '0 8px' }}>·</span>
          {d.processing_time || '?'}s
          <span style={{ margin: '0 8px' }}>·</span>
          <span style={{ textTransform: 'capitalize', padding: '2px 8px', borderRadius: 4, background: 'rgba(0,212,255,0.1)', color: '#00d4ff', fontSize: 11 }}>{d.scan_mode || 'fast'}</span>
        </p>
      </div>

      {/* Stats Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 10, marginBottom: 16 }}>
        {[
          { l: 'Total', v: d.total_vulnerabilities || 0, c: '#00d4ff' },
          { l: 'Critical', v: (d.severity_breakdown || {}).critical || 0, c: '#ff4757' },
          { l: 'High', v: (d.severity_breakdown || {}).high || 0, c: '#ffa502' },
          { l: 'Medium', v: (d.severity_breakdown || {}).medium || 0, c: '#ffd700' },
        ].map(x => (
          <div key={x.l} style={{ background: '#111922', border: '1px solid #1e2d3d', borderTop: `3px solid ${x.c}`, borderRadius: 8, padding: '14px 16px', textAlign: 'center' }}>
            <p style={{ color: '#7a8a9e', fontSize: 10, textTransform: 'uppercase', letterSpacing: 0.5, margin: '0 0 6px' }}>{x.l}</p>
            <p style={{ color: x.c, fontSize: 28, fontWeight: 700, margin: 0 }}>{x.v}</p>
          </div>
        ))}
      </div>

      {/* Tabs */}
      <div style={{ display: 'flex', borderBottom: '1px solid #1e2d3d', marginBottom: 16 }}>
        {['vulns', 'heatmap'].map(t => (
          <button key={t} onClick={() => setTab(t)} style={{
            padding: '12px 24px', background: 'none', border: 'none', borderBottom: tab === t ? '2px solid #00d4ff' : '2px solid transparent',
            color: tab === t ? '#00d4ff' : '#7a8a9e', fontWeight: 600, fontSize: 13, cursor: 'pointer', transition: 'all 0.15s',
          }}>{t === 'vulns' ? '🔍 Vulnerabilities' : '🔥 Risk Highlights'}</button>
        ))}
      </div>

      {/* Vulnerabilities */}
      {tab === 'vulns' && (
        <div style={{ background: '#111922', border: '1px solid #1e2d3d', borderRadius: 10, padding: 20, overflowX: 'auto' }}>
          <p style={{ color: '#7a8a9e', fontSize: 11, marginBottom: 16 }}>
            📍 <strong style={{ color: '#b0c0d0' }}>Vulnerability Localization</strong> — Rule-based detection + GraphGPS model evidence (model score is evidence only; final detection is rule-based)
          </p>
          {vulns.length === 0 ? (
            <div style={{ textAlign: 'center', padding: 30 }}><p style={{ color: '#2ed573', fontSize: 15 }}>✅ No vulnerabilities detected</p></div>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ borderBottom: '2px solid #1e2d3d' }}>
                  {['#', 'Line', 'Vulnerability Type', 'Risk Level', 'Confidence', 'Model score', 'Suggested Fix'].map(h => (
                    <th key={h} style={{ textAlign: 'left', padding: '10px 12px', color: '#6a7a8e', fontSize: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: 0.5 }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {vulns.map((v, i) => {
                  const risk = (v.risk_level || '').toUpperCase();
                  const conf = v.confidence_score || 0;
                  return (
                    <tr key={i} style={{ borderBottom: '1px solid #1a1f2b', ...(conf >= 0.8 ? { background: 'rgba(255,71,87,0.03)' } : {}) }}>
                      <td style={{ padding: '10px 12px', color: '#5a6a7e', fontSize: 12 }}>{i + 1}</td>
                      <td style={{ padding: '10px 12px', color: '#00d4ff', fontFamily: "'Fira Code', 'Consolas', monospace", fontWeight: 600, fontSize: 13 }}>:{v.line}</td>
                      <td style={{ padding: '10px 12px', color: '#e0e8f0', fontWeight: 500, fontSize: 13 }}>{v.vulnerability_type}</td>
                      <td style={{ padding: '10px 12px' }}>
                        <span style={{
                          padding: '4px 10px', borderRadius: 5, fontSize: 11, fontWeight: 700,
                          background: risk === 'CRITICAL' ? 'rgba(255,71,87,0.15)' : risk === 'HIGH' ? 'rgba(255,165,2,0.15)' : 'rgba(0,212,255,0.12)',
                          color: risk === 'CRITICAL' ? '#ff4757' : risk === 'HIGH' ? '#ffa502' : '#00d4ff',
                        }}>{risk || 'MEDIUM'}</span>
                      </td>
                      <td style={{ padding: '10px 12px', minWidth: 140 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                          <div style={{ flex: 1, height: 6, background: '#1a1f2b', borderRadius: 3, overflow: 'hidden' }}>
                            <div style={{ height: '100%', width: `${conf * 100}%`, background: conf >= 0.8 ? '#ff4757' : conf >= 0.6 ? '#ffa502' : '#00d4ff', borderRadius: 3, transition: 'width 0.5s' }} />
                          </div>
                          <span style={{ fontWeight: 700, color: conf >= 0.8 ? '#ff4757' : conf >= 0.6 ? '#ffa502' : '#00d4ff', fontSize: 13, minWidth: 40, textAlign: 'right' }}>
                            {(conf * 100).toFixed(0)}%
                          </span>
                        </div>
                      </td>
                      <td style={{ padding: '10px 12px', fontSize: 12, color: '#b0c0d0', minWidth: 110 }}>
                        {v.model_probability != null ? (<span style={{ fontWeight: 700 }}>{(Number(v.model_probability) * 100).toFixed(0)}%</span>) : '-'}
                        {v.model_function ? (<div style={{ color: '#6a7a8e', fontSize: 10 }}>{v.model_function}</div>) : null}
                      </td>
                      <td style={{ padding: '10px 12px', color: '#2ed573', fontSize: 12, maxWidth: 220 }}>{v.suggested_fix || 'Review code'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* Heatmap */}
      {tab === 'heatmap' && (
        <div style={{ background: '#111922', border: '1px solid #1e2d3d', borderRadius: 10, padding: 20 }}>
          <p style={{ color: '#7a8a9e', fontSize: 11, marginBottom: 16 }}>
            🔥 <strong style={{ color: '#b0c0d0' }}>Risk Highlights</strong> — Color intensity shows rule-based risk per code line. Model score is evidence only; final detection is rule-based.
          </p>
          <div style={{ display: 'flex', gap: 24, marginBottom: 18, flexWrap: 'wrap' }}>
            {[
              { c: '#ff4757', l: '≥80% Critical', w: 'High risk' },
              { c: '#ffa502', l: '60-79% High', w: 'Needs attention' },
              { c: '#ffd700', l: '40-59% Medium', w: 'Monitor' },
              { c: '#00d4ff', l: '<40% Low', w: 'Safe' },
            ].map(x => (
              <div key={x.l} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ width: 16, height: 16, borderRadius: 4, background: x.c }} />
                <div>
                  <span style={{ color: '#b0c0d0', fontSize: 11, fontWeight: 500 }}>{x.l}</span>
                  <p style={{ color: '#6a7a8e', fontSize: 10, margin: '1px 0 0' }}>{x.w}</p>
                </div>
              </div>
            ))}
          </div>
          {heat.length === 0 ? (
            <p style={{ color: '#7a8a9e', textAlign: 'center', padding: 30 }}>No risk-highlight data available for this scan</p>
          ) : (
            <div style={{ background: '#0d1117', borderRadius: 8, padding: '8px 12px' }}>
              {heat.slice(0, 30).map((h, i) => {
                const imp = h.importance || 0;
                const color = imp >= 0.8 ? '#ff4757' : imp >= 0.6 ? '#ffa502' : imp >= 0.4 ? '#ffd700' : '#00d4ff';
                return (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '6px 4px', borderBottom: i < heat.length - 1 ? '1px solid #1a1f2b' : 'none' }}>
                    <span style={{ color: '#5a6a7e', fontSize: 11, fontFamily: "'Fira Code', monospace", fontWeight: 600, minWidth: 30 }}>L{h.line}</span>
                    <div style={{ flex: 1, height: 10, background: '#1a1f2b', borderRadius: 5, overflow: 'hidden' }}>
                      <div style={{ height: '100%', width: `${Math.max(imp * 100, 3)}%`, background: color, borderRadius: 5, transition: 'width 0.4s' }} />
                    </div>
                    <span style={{ color, fontSize: 12, fontWeight: 700, minWidth: 38, textAlign: 'right' }}>{(imp * 100).toFixed(0)}%</span>
                    <span style={{ color: '#b0c0d0', fontSize: 11, fontFamily: "'Fira Code', monospace", flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {(h.code || '').substring(0, 45)}
                    </span>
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