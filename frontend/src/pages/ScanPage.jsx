import { useState } from 'react';
import api from '../services/api';
import { useScans } from '../context/ScanContext';

export default function ScanPage({ onNavigate }) {
  const { addScan } = useScans();
  const [mode, setMode] = useState('fast');
  const [file, setFile] = useState(null);
  const [drag, setDrag] = useState(false);
  const [loading, setLoading] = useState(false);
  const [msg, setMsg] = useState(null);

  const handleDrop = (e) => {
    e.preventDefault(); e.stopPropagation(); setDrag(false);
    if (e.dataTransfer.files?.[0]) { setFile(e.dataTransfer.files[0]); setMsg(null); }
  };

  const doScan = async () => {
    if (!file) return setMsg({ type: 'error', text: 'Please select a file' });
    setLoading(true); setMsg(null);
    try {
      const data = await api.uploadAndAnalyze(file, mode);
      addScan(data);
      setMsg({ type: 'success', text: `✅ "${file.name}" scanned! ${data.total_vulnerabilities || 0} vulnerabilities found.` });
      setFile(null);
    } catch (err) {
      setMsg({ type: 'error', text: err.message || 'Scan failed' });
    } finally { setLoading(false); }
  };

  return (
    <div style={{ maxWidth: 580, margin: '0 auto' }}>
      <h1 style={s.h1}>New Scan</h1>
      <p style={s.sub}>Upload C/C++ file for vulnerability analysis</p>

      {/* Upload */}
      <div
        onDragEnter={e => { e.preventDefault(); setDrag(true); }}
        onDragLeave={e => { e.preventDefault(); setDrag(false); }}
        onDragOver={e => e.preventDefault()}
        onDrop={handleDrop}
        style={{ ...s.upload, borderColor: drag ? '#00d4ff' : file ? '#2ed573' : '#1e2d3d', background: drag ? 'rgba(0,212,255,0.03)' : '#111922' }}>
        <input type="file" accept=".c,.cpp,.h,.hpp,.zip" onChange={e => { if (e.target.files?.[0]) { setFile(e.target.files[0]); setMsg(null); } }} style={{ display: 'none' }} id="fup" />
        <label htmlFor="fup" style={{ cursor: 'pointer', display: 'block', textAlign: 'center' }}>
          <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke={file ? '#2ed573' : '#00d4ff'} strokeWidth="1.5"><path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12"/></svg>
          {file ? (
            <>
              <p style={{ color: '#2ed573', fontWeight: 600, marginTop: 12 }}>{file.name}</p>
              <p style={{ color: '#7a8a9e', fontSize: 12, marginTop: 2 }}>{(file.size / 1024).toFixed(1)} KB</p>
            </>
          ) : (
            <>
              <p style={{ color: '#e0e8f0', fontWeight: 600, marginTop: 12 }}>Drop your C/C++ file here</p>
              <p style={{ color: '#6a7a8e', fontSize: 12, marginTop: 2 }}>.c .cpp .h .zip supported</p>
            </>
          )}
        </label>
      </div>

      {/* Mode */}
      <p style={s.label}>Scan Mode</p>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8 }}>
        {[
          { id: 'fast', n: 'Fast', t: '~1s', c: '#2ed573' },
          { id: 'standard', n: 'Standard', t: '~3s', c: '#00d4ff' },
          { id: 'deep', n: 'Deep', t: '~5s', c: '#ffa502' },
        ].map(m => (
          <div key={m.id} onClick={() => setMode(m.id)} style={{
            padding: 14, borderRadius: 8, textAlign: 'center', cursor: 'pointer',
            border: mode === m.id ? `2px solid ${m.c}` : '1px solid #1e2d3d',
            background: mode === m.id ? `${m.c}10` : '#111922',
          }}>
            <p style={{ color: '#fff', fontWeight: 600, fontSize: 14, margin: 0 }}>{m.n}</p>
            <p style={{ color: '#7a8a9e', fontSize: 11, margin: '2px 0 0' }}>{m.t}</p>
          </div>
        ))}
      </div>

      {/* Button */}
      <button onClick={doScan} disabled={loading || !file} style={{ ...s.btn, opacity: loading || !file ? 0.5 : 1, background: loading ? '#1e2d3d' : '#00d4ff', color: loading ? '#6a7a8e' : '#000' }}>
        {loading ? '⏳ Analyzing...' : '🔍 Start Analysis'}
      </button>

      {/* Messages */}
      {msg && (
        <div style={{ marginTop: 16, padding: 14, borderRadius: 8, border: `1px solid ${msg.type === 'error' ? 'rgba(255,71,87,0.3)' : 'rgba(46,213,115,0.3)'}`, background: msg.type === 'error' ? 'rgba(255,71,87,0.06)' : 'rgba(46,213,115,0.06)', color: msg.type === 'error' ? '#ff4757' : '#2ed573', fontSize: 14, display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span>{msg.text}</span>
          {msg.type === 'success' && onNavigate && (
            <button onClick={() => onNavigate('results')} style={{ padding: '6px 14px', borderRadius: 6, border: '1px solid #2ed573', background: 'transparent', color: '#2ed573', cursor: 'pointer', fontSize: 12, fontWeight: 600, whiteSpace: 'nowrap' }}>
              View Results →
            </button>
          )}
        </div>
      )}
    </div>
  );
}

const s = {
  h1: { color: '#fff', fontSize: 22, fontWeight: 700, margin: '0 0 4px' },
  sub: { color: '#7a8a9e', fontSize: 13, margin: '0 0 22px' },
  label: { color: '#b0c0d0', fontWeight: 600, fontSize: 11, textTransform: 'uppercase', letterSpacing: 0.5, margin: '20px 0 8px' },
  upload: { border: '2px dashed #1e2d3d', borderRadius: 10, padding: '40px 20px', transition: 'all 0.2s', cursor: 'pointer' },
  btn: { width: '100%', marginTop: 20, padding: '14px', borderRadius: 10, border: 'none', fontWeight: 600, fontSize: 15, cursor: 'pointer', transition: 'all 0.2s' },
};