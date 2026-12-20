import { useState, useEffect } from 'react';
import { useScans } from '../context/ScanContext';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import api from '../services/api';
import ValidationPage from './ValidationPage';
import PatchGenerationPage from './PatchGenerationPage';
import PatchValidationPage from './PatchValidationPage';
import ReportsPage from './ReportsPage';
import EvaluationPage from './EvaluationPage';

import SettingsPage from './SettingsPage';
import ScanProgressPage from './ScanProgressPage';
import AppShell from './AppShell';
import DashboardHome from './DashboardHome';
import NewScanPage from './NewScanPage';
import NewDetectionResults from './NewDetectionResults';
import NewFilteredView from './NewFilteredView';

// ─── Icons ────────────────────────────────────────────────────
const Icon = ({ d, size = 18, color }) => (
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke={color || 'currentColor'} strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
    <path d={d} />
  </svg>
);

const icons = {
  dashboard: "M3 3h7v7H3zM14 3h7v7h-7zM14 14h7v7h-7zM3 14h7v7H3z",
  scan: "M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z",
  graph: "M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z",
  logout: "M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9",
  alert: "M10.29 3.86L1.82 18a2 2 0 001.71 3h16.94a2 2 0 001.71-3L13.71 3.86a2 2 0 00-3.42 0zM12 9v4M12 17h.01",
  upload: "M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12",
  shield: "M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z",
  chevron: "M9 18l6-6-6-6",
  zap: "M13 2L3 14h9l-1 8 10-12h-9l1-8z",
  clock: "M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10zM12 6v6l4 2",
  check: "M9 12l2 2 4-4",
  target: "M12 22c5.523 0 10-4.477 10-10S17.523 2 12 2 2 6.477 2 12s4.477 10 10 10zM12 18a6 6 0 100-12 6 6 0 000 12zM12 14a2 2 0 100-4 2 2 0 000 4z",
  pie: "M21.21 15.89A10 10 0 118 2.83M22 12A10 10 0 0012 2v10z",
  eye: "M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8zM12 9a3 3 0 100 6 3 3 0 000-6z",
  bar: "M18 20V10M12 20V4M6 20v-6",
  layers: "M12 2L2 7l10 5 10-5-10-5zM2 17l10 5 10-5M2 12l10 5 10-5",
  x: "M18 6L6 18M6 6l12 12",
  file: "M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6",
  flask: "M9 2v6.5L3.5 18a2 2 0 001.7 3h13.6a2 2 0 001.7-3L15 8.5V2M9 2h6M9 15h6",
  report: "M9 12h6M9 16h6M9 8h1M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8zM14 2v6h6",
};

const navItems = [
  { id: 'dashboard', label: 'Dashboard', icon: 'dashboard' },
  
  { id: 'scan', label: 'New Scan', icon: 'scan' },
  { id: 'progress', label: 'Scan Progress', icon: 'progress' },
  { id: 'results', label: 'Detection Results', icon: 'graph' },
  { id: 'validation', label: 'Exploit Validation', icon: 'shield' },
  { id: 'patch', label: 'Patch Generation', icon: 'zap' },
  { id: 'ffipn', label: 'Patch Validation', icon: 'flask' },
  { id: 'reports', label: 'Reports', icon: 'report' },
  { id: 'evaluation', label: 'Evaluation', icon: 'bar' },
  { id: 'settings', label: 'Profile & Settings', icon: 'bar' },
];

// ─── PIE CHART COMPONENT ───────────────────────────────────────
// eslint-disable-next-line no-unused-vars
function PieChart({ critical, high, medium, low }) {
  const total = critical + high + medium + low || 1;
  const data = [
    { label: 'Critical', value: critical, color: '#ff4757' },
    { label: 'High', value: high, color: '#ffa502' },
    { label: 'Medium', value: medium, color: '#00d4ff' },
    { label: 'Low', value: low, color: '#2ed573' },
  ];

  let cumulative = 0;
  const slices = data.map(d => {
    const start = cumulative;
    cumulative += (d.value / total) * 360;
    return { ...d, start, end: cumulative };
  });

  const polarToCartesian = (cx, cy, r, angle) => {
    const rad = (angle - 90) * Math.PI / 180;
    return { x: cx + r * Math.cos(rad), y: cy + r * Math.sin(rad) };
  };

  const describeArc = (cx, cy, r, startAngle, endAngle) => {
    if (endAngle - startAngle >= 360) {
      const s = polarToCartesian(cx, cy, r, 0);
      const e = polarToCartesian(cx, cy, r, 359.9);
      return `M ${cx} ${cy} L ${s.x} ${s.y} A ${r} ${r} 0 1 1 ${e.x} ${e.y} Z`;
    }
    const s = polarToCartesian(cx, cy, r, startAngle);
    const e = polarToCartesian(cx, cy, r, endAngle);
    const largeArc = endAngle - startAngle > 180 ? 1 : 0;
    return `M ${cx} ${cy} L ${s.x} ${s.y} A ${r} ${r} 0 ${largeArc} 1 ${e.x} ${e.y} Z`;
  };

  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 24, justifyContent: 'center' }}>
      <svg width="140" height="140" viewBox="0 0 140 140">
        {slices.map((s, i) => (
          <path key={i} d={describeArc(70, 70, 60, s.start, s.end)} fill={s.color} opacity="0.9" />
        ))}
        <circle cx="70" cy="70" r="35" fill="#0d1117" />
        <text x="70" y="66" textAnchor="middle" fill="#fff" fontSize="16" fontWeight="700">{critical + high + medium + low}</text>
        <text x="70" y="82" textAnchor="middle" fill="#7a8a9e" fontSize="10">Total</text>
      </svg>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        {data.map(d => (
          <div key={d.label} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <div style={{ width: 10, height: 10, borderRadius: 2, background: d.color }} />
            <span style={{ color: '#7a8a9e', fontSize: 12 }}>{d.label}</span>
            <span style={{ color: d.color, fontWeight: 700, fontSize: 14, marginLeft: 'auto' }}>{d.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── VULNERABILITY TYPE BREAKDOWN (replaces broken heatmap preview) ────────────
// Aggregates vulnerability types from ALL scans and shows a ranked bar chart.
// This is far more useful: shows WHAT kinds of bugs your codebase has most.
// eslint-disable-next-line no-unused-vars
function VulnTypeBreakdown({ scans }) {
  // Count each vulnerability type across all scans
  const typeCounts = {};
  scans.forEach(scan => {
    (scan.vulnerabilities || []).forEach(v => {
      const t = v.vulnerability_type || 'Unknown';
      typeCounts[t] = (typeCounts[t] || 0) + 1;
    });
  });

  const sorted = Object.entries(typeCounts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6); // top 6 types

  const maxVal = sorted[0]?.[1] || 1;

  // Color by rank
  const rankColors = ['#ff4757', '#ffa502', '#ffd700', '#00d4ff', '#2ed573', '#a29bfe'];

  if (sorted.length === 0) {
    return (
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: 140, gap: 8 }}>
        <svg width="32" height="32" viewBox="0 0 24 24" fill="none" stroke="#1e2d3d" strokeWidth="1.5">
          <path d="M18 20V10M12 20V4M6 20v-6" />
        </svg>
        <p style={{ color: '#3a4a5e', fontSize: 12, textAlign: 'center' }}>
          Run a scan to see<br />vulnerability type breakdown
        </p>
      </div>
    );
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
      {sorted.map(([type, count], i) => {
        const pct = Math.round((count / maxVal) * 100);
        const color = rankColors[i] || '#7a8a9e';
        // Shorten long type names
        const label = type.length > 28 ? type.slice(0, 26) + '…' : type;
        return (
          <div key={type} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            {/* Rank badge */}
            <span style={{
              minWidth: 18, height: 18, borderRadius: 4,
              background: `${color}20`, color, fontSize: 9, fontWeight: 700,
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>#{i + 1}</span>

            {/* Bar */}
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 3 }}>
                <span style={{ color: '#b0c0d0', fontSize: 10, fontWeight: 500 }}>{label}</span>
                <span style={{ color, fontSize: 10, fontWeight: 700 }}>{count}x</span>
              </div>
              <div style={{ height: 5, background: '#1a1f2b', borderRadius: 3, overflow: 'hidden' }}>
                <div style={{
                  height: '100%',
                  width: `${pct}%`,
                  background: color,
                  borderRadius: 3,
                  transition: 'width 0.6s ease',
                }} />
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}

// ─── SCAN PAGE ──────────────────────────────────────────────────
// onScanComplete(scanData) — parent calls this to navigate to Detection Results
// eslint-disable-next-line no-unused-vars
function ScanPage({ onScanComplete }) {
  const { addScan } = useScans();
  const [scanMode, setScanMode] = useState('fast');
  const [file, setFile] = useState(null);
  const [dragActive, setDragActive] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  // Brief success flash before redirect
  const [scanDone, setScanDone] = useState(false);

  const handleDrag = (e) => { e.preventDefault(); e.stopPropagation(); setDragActive(e.type === 'dragenter' || e.type === 'dragover'); };
  const handleDrop = (e) => {
    e.preventDefault(); e.stopPropagation(); setDragActive(false);
    if (e.dataTransfer.files?.[0]) { setFile(e.dataTransfer.files[0]); setError(null); setScanDone(false); }
  };
  const handleFileSelect = (e) => {
    if (e.target.files?.[0]) { setFile(e.target.files[0]); setError(null); setScanDone(false); }
  };

  const handleScan = async () => {
    if (!file) { setError('Please select a file'); return; }
    setLoading(true); setError(null); setScanDone(false);
    try {
      const data = await api.uploadAndAnalyze(file, scanMode);
      // Save to context (persists to localStorage via ScanContext)
      addScan(data);
      setScanDone(true);
      // Short delay so user sees success flash, then navigate to Detection Results
      setTimeout(() => {
        if (onScanComplete) onScanComplete(data);
      }, 900);
    } catch (err) {
      setError(err.message || 'Scan failed');
    } finally { setLoading(false); }
  };

  return (
    <div style={{ maxWidth: 900, margin: '0 auto' }}>
      <div style={{ marginBottom: 24 }}>
        <h1 style={st.pageTitle}>New Scan</h1>
        <p style={st.pageSubtitle}>Upload C/C++ file</p>
      </div>

      {/* Upload */}
      <div onDragEnter={handleDrag} onDragLeave={handleDrag} onDragOver={handleDrag} onDrop={handleDrop}
        style={{ ...st.uploadArea, borderColor: dragActive ? '#00d4ff' : file ? '#2ed573' : '#1e2d3d' }}>
        <input type="file" accept=".c,.cpp,.h,.hpp,.zip" onChange={handleFileSelect} style={{ display: 'none' }} id="fileInput" />
        <label htmlFor="fileInput" style={{ cursor: 'pointer', textAlign: 'center', display: 'block' }}>
          <Icon d={icons.upload} size={40} color="#00d4ff" />
          {file ? (
            <>
              <p style={{ color: '#2ed573', fontWeight: 600, marginTop: 12 }}>{file.name}</p>
              <p style={{ color: '#7a8a9e', fontSize: 13 }}>{(file.size / 1024).toFixed(1)} KB</p>
            </>
          ) : (
            <>
              <p style={{ color: '#fff', fontWeight: 600, marginTop: 12 }}>Drop your C/C++ file here</p>
              <p style={{ color: '#7a8a9e', fontSize: 13 }}>.c .cpp .h .zip supported</p>
            </>
          )}
        </label>
      </div>

      {/* Scan Mode */}
      <div style={{ marginTop: 20 }}>
        <p style={st.sectionLabel}>Scan Mode</p>
        <div style={{ display: 'flex', gap: 10 }}>
          {[
            { id: 'fast', label: 'Fast', desc: 'AST only — quickest scan', icon: 'zap' },
            { id: 'standard', label: 'Standard', desc: '+ PDG — full graph-based detection', icon: 'clock' },
            { id: 'deep', label: 'Deep', desc: '+ Auto exploit validation & patch generation', icon: 'shield' },
          ].map(m => (
            <div key={m.id} onClick={() => setScanMode(m.id)} style={{
              flex: 1, padding: 14, borderRadius: 10, cursor: 'pointer',
              border: scanMode === m.id ? '2px solid #00d4ff' : '1px solid #1e2d3d',
              background: scanMode === m.id ? 'rgba(0,212,255,0.08)' : '#111922',
            }}>
              <Icon d={icons[m.icon]} size={18} color={scanMode === m.id ? '#00d4ff' : '#7a8a9e'} />
              <p style={{ color: '#fff', fontWeight: 600, fontSize: 14, margin: '8px 0 2px' }}>{m.label}</p>
              <p style={{ color: '#7a8a9e', fontSize: 12 }}>{m.desc}</p>
            </div>
          ))}
        </div>
      </div>

      <button onClick={handleScan} disabled={loading || !file || scanDone} style={{ ...st.btnPrimary, marginTop: 20, opacity: loading || !file || scanDone ? 0.5 : 1 }}>
        {loading ? '⏳ Analyzing...' : scanDone ? '✅ Done! Redirecting…' : 'Start Analysis'}
      </button>

      {error && <div style={st.errorBox}>⚠ {error}</div>}

      {/* Success flash — shown for ~0.9s before redirect */}
      {scanDone && (
        <div style={{
          marginTop: 20, padding: '18px 20px', borderRadius: 12,
          background: 'rgba(46,213,115,0.08)', border: '1px solid rgba(46,213,115,0.3)',
          display: 'flex', alignItems: 'center', gap: 14,
        }}>
          <div style={{ width: 36, height: 36, borderRadius: '50%', background: 'rgba(46,213,115,0.15)', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: 18 }}>✅</div>
          <div>
            <p style={{ color: '#2ed573', fontWeight: 700, fontSize: 15, margin: 0 }}>Scan Complete!</p>
            <p style={{ color: '#7a8a9e', fontSize: 12, margin: '2px 0 0' }}>Opening Detection Results…</p>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── FILTERED DETECTION VIEW (shown when stat card clicked) ─────
// eslint-disable-next-line no-unused-vars
function FilteredDetectionView({ filter, scans, onBack }) {
  // filter: 'critical' | 'high' | 'medium' | 'low' | 'total'
  const filterLabel = {
    critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', total: 'All',
  };
  const filterColor = {
    critical: '#ff4757', high: '#ffa502', medium: '#ffd700', low: '#2ed573', total: '#00d4ff',
  };

  // Collect all matching vulnerabilities with file info
  const rows = [];
  scans.forEach(scan => {
    (scan.vulnerabilities || []).forEach(v => {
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
  rows.forEach(r => {
    if (!fileMap[r.file_name]) fileMap[r.file_name] = 0;
    fileMap[r.file_name]++;
  });

  const color = filterColor[filter] || '#00d4ff';
  const label = filterLabel[filter] || 'All';

  return (
    <div style={{ maxWidth: 980, margin: '0 auto' }}>
      {/* Header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 24 }}>
        <button onClick={onBack} style={{
          background: '#111922', border: '1px solid #1e2d3d', borderRadius: 8,
          color: '#7a8a9e', cursor: 'pointer', padding: '6px 12px', fontSize: 12,
          display: 'flex', alignItems: 'center', gap: 6,
        }}>
          ← Back
        </button>
        <div>
          <h1 style={{ ...st.pageTitle, display: 'flex', alignItems: 'center', gap: 10 }}>
            <span style={{ color, fontSize: 28, fontWeight: 800 }}>{rows.length}</span>
            <span style={{ color: '#fff' }}>{label} Vulnerabilities</span>
          </h1>
          <p style={st.pageSubtitle}>
            Across {Object.keys(fileMap).length} file(s) · {scans.length} total scan(s)
          </p>
        </div>
      </div>

      {/* File Summary Cards */}
      {Object.keys(fileMap).length > 0 && (
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 20 }}>
          {Object.entries(fileMap).map(([fname, cnt]) => (
            <div key={fname} style={{
              background: '#111922', border: `1px solid ${color}40`, borderRadius: 10,
              padding: '10px 16px', display: 'flex', alignItems: 'center', gap: 10,
            }}>
              <Icon d={icons.file} size={14} color={color} />
              <div>
                <p style={{ color: '#e0e8f0', fontSize: 12, fontWeight: 600, margin: 0 }}>{fname}</p>
                <p style={{ color, fontSize: 11, margin: '2px 0 0' }}>{cnt} {label.toLowerCase()} vuln{cnt !== 1 ? 's' : ''}</p>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Vulnerabilities Table */}
      <div style={st.card}>
        {rows.length === 0 ? (
          <div style={{ textAlign: 'center', padding: 40 }}>
            <p style={{ color: '#2ed573', fontSize: 15 }}>✅ No {label.toLowerCase()} vulnerabilities found</p>
          </div>
        ) : (
          <div style={{ overflowX: 'auto' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ borderBottom: '2px solid #1e2d3d' }}>
                  {['#', 'File', 'Line', 'Vulnerability Type', 'Risk', 'Confidence', 'Fix Suggestion'].map(h => (
                    <th key={h} style={st.th}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((v, i) => {
                  const risk = (v.risk_level || '').toUpperCase();
                  const conf = v.confidence_score || 0;
                  const rColor = risk === 'CRITICAL' ? '#ff4757' : risk === 'HIGH' ? '#ffa502' : risk === 'MEDIUM' ? '#ffd700' : '#2ed573';
                  return (
                    <tr key={i} style={{ borderBottom: '1px solid #1a1f2b' }}>
                      <td style={{ ...st.td, color: '#5a6a7e' }}>{i + 1}</td>
                      <td style={{ ...st.td, color: '#00d4ff', fontFamily: 'monospace', fontSize: 11 }}>{v.file_name}</td>
                      <td style={{ ...st.td, color: '#00d4ff', fontFamily: 'monospace' }}>:{v.line}</td>
                      <td style={{ ...st.td, color: '#e0e8f0', fontWeight: 500 }}>{v.vulnerability_type}</td>
                      <td style={st.td}>
                        <span style={{
                          padding: '3px 10px', borderRadius: 4, fontSize: 11, fontWeight: 700,
                          background: `${rColor}20`, color: rColor,
                        }}>{risk || 'MEDIUM'}</span>
                      </td>
                      <td style={{ ...st.td, minWidth: 130 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <div style={{ flex: 1, height: 5, background: '#1a1f2b', borderRadius: 2 }}>
                            <div style={{ height: '100%', width: `${conf * 100}%`, background: conf >= 0.8 ? '#ff4757' : '#ffa502', borderRadius: 2 }} />
                          </div>
                          <span style={{ color: conf >= 0.8 ? '#ff4757' : '#ffa502', fontWeight: 700, fontSize: 12, minWidth: 36 }}>
                            {(conf * 100).toFixed(0)}%
                          </span>
                        </div>
                      </td>
                      <td style={{ ...st.td, color: '#2ed573', fontSize: 11 }}>{v.suggested_fix || 'Review code'}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// ─── MAIN DASHBOARD ─────────────────────────────────────────────
export default function Dashboard() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  // ✅ FIX: Get scans from ScanContext — single source of truth
  const { scans } = useScans();
  const [active, setActive] = useState('dashboard');
  const [collapsed, setCollapsed] = useState(false);
  const [statFilter, setStatFilter] = useState(null);
  // Tracks which scan_id to auto-select when Detection Results opens
  const [focusScanId, setFocusScanId] = useState(null);
  const [pendingFinding, setPendingFinding] = useState(null);
  const [validationFocus, setValidationFocus] = useState(null); // {scan_id, vulnerability_index} — set by "Validate this patch" in Patch Generation

  // ✅ FIX: Compute stats live from ScanContext, not from api.getStats()
  const stats = {
    critical: scans.reduce((acc, s) => acc + (s.severity_breakdown?.critical || 0), 0),
    high: scans.reduce((acc, s) => acc + (s.severity_breakdown?.high || 0), 0),
    medium: scans.reduce((acc, s) => acc + (s.severity_breakdown?.medium || 0), 0),
    low: scans.reduce((acc, s) => acc + (s.severity_breakdown?.low || 0), 0),
    total: scans.reduce((acc, s) => acc + (s.total_vulnerabilities || 0), 0),
    scansToday: scans.length,
  };

  useEffect(() => {
    const go = () => setActive('progress');
    window.addEventListener('xviser:scan-start', go);
    return () => window.removeEventListener('xviser:scan-start', go);
  }, []);
  window.__xvActive = active;

  const handleLogout = () => { logout(); navigate('/login'); };

  // Called by ScanPage after successful scan → jump to Detection Results, auto-select latest
  const handleScanComplete = (scanData) => {
    setFocusScanId(scanData.scan_id || null);
    setStatFilter(null);
    if (window.__xvActive !== 'progress') setActive('results');
  };

  // When a stat card is clicked → go to dashboard with filter active
  const handleStatClick = (filterKey) => {
    setStatFilter(filterKey);
    setActive('dashboard');
  };

  const renderContent = () => {
    // If a stat card was clicked, show filtered detection view inside dashboard
    if (active === 'dashboard' && statFilter) {
      return (
        <NewFilteredView
          filter={statFilter}
          scans={scans}
          onBack={() => setStatFilter(null)}
        />
      );
    }

    switch (active) {
      case 'dashboard':
        return (
          <DashboardHome
            scans={scans}
            user={user}
            stats={stats}
            onNewScan={() => setActive('scan')}
            onStatClick={handleStatClick}
            onOpenPage={(id) => { setStatFilter(null); setActive(id); }}
          />
        );
      
      case 'scan': return <NewScanPage onScanComplete={handleScanComplete} />;
      case 'progress': return <ScanProgressPage onNewScan={() => setActive('scan')} onViewResults={(id) => { setFocusScanId(id || null); setStatFilter(null); setActive('results'); }} />;
      case 'results': return <NewDetectionResults scans={scans} focusScanId={focusScanId} />;
      case 'validation':
        return (
          <ValidationPage
            scans={scans}
            focusScanId={focusScanId}
            onProceedToPatch={(finding) => { setPendingFinding(finding); setActive('patch'); }}
          />
        );
      case 'patch':
        return (
          <PatchGenerationPage
            scans={scans}
            pendingFinding={pendingFinding}
            onFindingConsumed={() => setPendingFinding(null)}
            onProceedToValidation={(scanId, vulnIndex) => {
              setValidationFocus({ scan_id: scanId, vulnerability_index: vulnIndex });
              setActive('ffipn');
            }}
          />
        );
      case 'ffipn':
        return (
          <PatchValidationPage
            scans={scans}
            focusPatch={validationFocus}
            onFocusConsumed={() => setValidationFocus(null)}
            onSendForRefinement={(scanId, vulnIndex) => {
              setPendingFinding({ scan_id: scanId, vulnerability_index: vulnIndex });
              setActive('patch');
            }}
          />
        );
      case 'reports':
        return <ReportsPage scans={scans} />;
      case 'evaluation': return <EvaluationPage />;
      case 'settings': return <SettingsPage user={user} />;
      default: return <NewScanPage onScanComplete={handleScanComplete} />;
    }
  };

  const pageTitle = statFilter
    ? `Detection Results — ${statFilter.charAt(0).toUpperCase() + statFilter.slice(1)}`
    : navItems.find(n => n.id === active)?.label || 'Dashboard';

  return (
    <AppShell
      navItems={navItems}
      active={active}
      title={pageTitle}
      collapsed={collapsed}
      onToggle={() => setCollapsed(!collapsed)}
      onSelect={(id) => { setActive(id); setStatFilter(null); }}
      user={user}
      onLogout={handleLogout}
    >
      {renderContent()}
    </AppShell>
  );
}

// ─── INLINE DETECTION RESULTS PAGE ──────────────────────────────
// eslint-disable-next-line no-unused-vars
function DetectionResultsPage({ scans, focusScanId }) {
  const { clearScans } = useScans();

  // Auto-select: if focusScanId provided pick that scan, else pick latest
  const initialSel = focusScanId
    ? scans.find(s => s.scan_id === focusScanId) || scans[scans.length - 1]
    : scans[scans.length - 1];

  const [sel, setSel] = useState(initialSel || null);
  const [tab, setTab] = useState('vulns');

  // When focusScanId changes (new scan done), switch to that scan
  useEffect(() => {
    if (focusScanId) {
      const found = scans.find(s => s.scan_id === focusScanId);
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
      <div style={{ textAlign: 'center', padding: 80, color: '#7a8a9e' }}>
        <div style={{ fontSize: 48, marginBottom: 16 }}>📋</div>
        <h2 style={{ color: '#e0e8f0', fontSize: 20, margin: '0 0 8px' }}>No Detection Results</h2>
        <p style={{ fontSize: 14, maxWidth: 400, margin: '0 auto', lineHeight: 1.6 }}>
          Run a scan from <strong style={{ color: '#00d4ff' }}>New Scan</strong> page.
        </p>
      </div>
    );
  }

  const d = sel || scans[scans.length - 1];
  const vulns = d.vulnerabilities || [];
  const heat = d.heatmap || [];

  return (
    <div style={{ maxWidth: 980, margin: '0 auto' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 style={{ color: '#fff', fontSize: 22, fontWeight: 700, margin: 0 }}>Detection Results</h1>
          <p style={{ color: '#7a8a9e', fontSize: 13, margin: '4px 0 0' }}>{scans.length} scan(s) · Select to view details</p>
        </div>
        <button onClick={clearScans} style={{
          padding: '8px 16px', borderRadius: 8, border: '1px solid rgba(255,71,87,0.3)',
          background: 'rgba(255,71,87,0.06)', color: '#ff4757', cursor: 'pointer', fontSize: 12, fontWeight: 500,
        }}>🗑 Clear All</button>
      </div>

      {/* Scan selector — newest first, with NEW badge on latest */}
      <div style={{ display: 'flex', gap: 6, marginBottom: 20, flexWrap: 'wrap', padding: 12, background: '#0d1117', borderRadius: 10, border: '1px solid #1a1f2b' }}>
        {[...scans].reverse().slice(0, 15).map((scan, i) => {
          const isSelected = sel?.scan_id === scan.scan_id;
          const isLatest = i === 0;
          return (
            <button key={scan.scan_id || i} onClick={() => setSel(scan)} style={{
              padding: '8px 14px', borderRadius: 8, fontSize: 11, fontWeight: 500, cursor: 'pointer',
              border: isSelected ? '2px solid #00d4ff' : '1px solid #1e2d3d',
              background: isSelected ? 'rgba(0,212,255,0.08)' : '#111922',
              color: isSelected ? '#00d4ff' : '#8a9ab0',
              position: 'relative',
            }}>
              {isLatest && (
                <span style={{
                  position: 'absolute', top: -7, right: -7,
                  background: '#2ed573', color: '#000', fontSize: 8, fontWeight: 800,
                  padding: '1px 5px', borderRadius: 4, letterSpacing: 0.5,
                }}>NEW</span>
              )}
              <span style={{ fontFamily: 'monospace' }}>{(scan.scan_id || scan.id || '').slice(-12)}</span>
              <span style={{ marginLeft: 8, fontWeight: 700, color: (scan.total_vulnerabilities || 0) > 0 ? '#ff4757' : '#2ed573' }}>
                {scan.total_vulnerabilities || 0}
              </span>
            </button>
          );
        })}
      </div>

      {/* Scan info */}
      <div style={{ background: '#111922', border: '1px solid #1e2d3d', borderLeft: '4px solid #2ed573', borderRadius: 10, padding: 16, marginBottom: 16 }}>
        <h3 style={{ color: '#2ed573', margin: 0, fontSize: 15 }}>✅ Scan Complete</h3>
        <p style={{ color: '#7a8a9e', fontSize: 12, margin: '6px 0 0' }}>
          <span style={{ color: '#00d4ff', fontFamily: 'monospace' }}>{d.scan_id}</span>
          <span style={{ margin: '0 8px' }}>·</span>
          {d.file_name || d.fileName}
          <span style={{ margin: '0 8px' }}>·</span>
          {d.processing_time || '?'}s
          <span style={{ margin: '0 8px' }}>·</span>
          <span style={{ textTransform: 'capitalize', padding: '2px 8px', borderRadius: 4, background: 'rgba(0,212,255,0.1)', color: '#00d4ff', fontSize: 11 }}>{d.scan_mode || 'fast'}</span>
        </p>
      </div>

      {/* Stats */}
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
            padding: '12px 24px', background: 'none', border: 'none',
            borderBottom: tab === t ? '2px solid #00d4ff' : '2px solid transparent',
            color: tab === t ? '#00d4ff' : '#7a8a9e', fontWeight: 600, fontSize: 13, cursor: 'pointer',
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
                    <tr key={i} style={{ borderBottom: '1px solid #1a1f2b' }}>
                      <td style={{ padding: '10px 12px', color: '#5a6a7e', fontSize: 12 }}>{i + 1}</td>
                      <td style={{ padding: '10px 12px', color: '#00d4ff', fontFamily: 'monospace', fontWeight: 600, fontSize: 13 }}>:{v.line}</td>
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
                          <div style={{ flex: 1, height: 6, background: '#1a1f2b', borderRadius: 3 }}>
                            <div style={{ height: '100%', width: `${conf * 100}%`, background: conf >= 0.8 ? '#ff4757' : conf >= 0.6 ? '#ffa502' : '#00d4ff', borderRadius: 3 }} />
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
            🔥 <strong style={{ color: '#b0c0d0' }}>Risk Highlights</strong> — Color intensity shows rule-based risk per line. Model score is evidence only; final detection is rule-based.
          </p>
          <div style={{ display: 'flex', gap: 24, marginBottom: 18, flexWrap: 'wrap' }}>
            {[
              { c: '#ff4757', l: '≥80% Critical' }, { c: '#ffa502', l: '60-79% High' },
              { c: '#ffd700', l: '40-59% Medium' }, { c: '#00d4ff', l: '<40% Low' },
            ].map(x => (
              <div key={x.l} style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <div style={{ width: 16, height: 16, borderRadius: 4, background: x.c }} />
                <span style={{ color: '#b0c0d0', fontSize: 11, fontWeight: 500 }}>{x.l}</span>
              </div>
            ))}
          </div>
          {heat.length === 0 ? (
            <p style={{ color: '#7a8a9e', textAlign: 'center', padding: 30 }}>No risk-highlight data for this scan</p>
          ) : (
            <div style={{ background: '#0d1117', borderRadius: 8, padding: '8px 12px' }}>
              {heat.slice(0, 30).map((h, i) => {
                const imp = h.importance || 0;
                const color = imp >= 0.8 ? '#ff4757' : imp >= 0.6 ? '#ffa502' : imp >= 0.4 ? '#ffd700' : '#00d4ff';
                return (
                  <div key={i} style={{ display: 'flex', alignItems: 'center', gap: 12, padding: '6px 4px', borderBottom: i < heat.length - 1 ? '1px solid #1a1f2b' : 'none' }}>
                    <span style={{ color: '#5a6a7e', fontSize: 11, fontFamily: 'monospace', fontWeight: 600, minWidth: 30 }}>L{h.line}</span>
                    <div style={{ flex: 1, height: 10, background: '#1a1f2b', borderRadius: 5, overflow: 'hidden' }}>
                      <div style={{ height: '100%', width: `${Math.max(imp * 100, 3)}%`, background: color, borderRadius: 5, transition: 'width 0.4s' }} />
                    </div>
                    <span style={{ color, fontSize: 12, fontWeight: 700, minWidth: 38, textAlign: 'right' }}>{(imp * 100).toFixed(0)}%</span>
                    <span style={{ color: '#b0c0d0', fontSize: 11, fontFamily: 'monospace', flex: 1, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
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

// ─── Styles ──────────────────────────────────────────────────────
const st = {
  pageTitle: { fontSize: 26, fontWeight: 700, color: '#ffffff', margin: 0, letterSpacing: '-0.3px' },
  pageSubtitle: { fontSize: 13, color: '#7a8a9e', margin: '2px 0 0' },
  sectionLabel: { color: '#b0c0d0', fontWeight: 600, fontSize: 13, marginBottom: 10 },
  statCard: { background: '#111922', border: '1px solid #1e2d3d', borderRadius: 12, padding: '16px 18px' },
  statLabel: { fontSize: 10, color: '#7a8a9e', fontWeight: 500, margin: '0 0 4px', textTransform: 'uppercase', letterSpacing: 0.5 },
  statValue: { fontSize: 26, fontWeight: 700, margin: 0 },
  card: { background: '#111922', border: '1px solid #1e2d3d', borderRadius: 12, padding: 20 },
  cardTitle: { color: '#fff', fontSize: 15, fontWeight: 600, margin: '0 0 4px', display: 'flex', alignItems: 'center', gap: 8 },
  miniCard: { background: '#111922', border: '1px solid #1e2d3d', borderRadius: 10, padding: '12px 14px', textAlign: 'center' },
  btnPrimary: { display: 'inline-flex', alignItems: 'center', gap: 6, padding: '9px 18px', background: '#00d4ff', color: '#000', border: 'none', borderRadius: 8, fontWeight: 600, fontSize: 13, cursor: 'pointer' },
  uploadArea: { border: '2px dashed #1e2d3d', borderRadius: 12, padding: '36px 20px', textAlign: 'center', background: '#111922', transition: 'all 0.2s' },
  errorBox: { padding: '10px 14px', color: '#ff4757', background: 'rgba(255,71,87,0.08)', border: '1px solid rgba(255,71,87,0.25)', borderRadius: 8, marginTop: 12, fontSize: 12 },
  th: { textAlign: 'left', padding: '8px 10px', color: '#7a8a9e', fontSize: 10, fontWeight: 600, textTransform: 'uppercase', letterSpacing: 0.5 },
  td: { padding: '8px 10px', color: '#b0c0d0', fontSize: 12 },
};
