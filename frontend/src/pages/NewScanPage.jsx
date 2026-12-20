import { useState } from 'react';
import api from '../services/api';
import { useScans } from '../context/ScanContext';

const ICONS = {
  upload: <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4M17 8l-5-5-5 5M12 3v12" />,
  fast: <path d="M13 2L4 14h7l-1 8 9-12h-7z" />,
  standard: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
  deep: <path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z" />,
  check: <path d="M5 12l5 5 9-10" />,
  warn: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18v.01" /></>,
};

function Ico({ name, size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

const MODES = [
  { id: 'fast', label: 'Fast', desc: 'AST only — quickest scan', icon: 'fast', stages: 1 },
  { id: 'standard', label: 'Standard', desc: '+ PDG — full graph-based detection', icon: 'standard', stages: 2 },
  { id: 'deep', label: 'Deep', desc: '+ Auto exploit validation & patch generation', icon: 'deep', stages: 4 },
];

const STAGES = [
  { n: '01', t: 'AST analysis', d: 'Syntax tree rules' },
  { n: '02', t: 'PDG detection', d: 'Graph-based detection' },
  { n: '03', t: 'Exploit validation', d: 'Automatic validation' },
  { n: '04', t: 'Patch generation', d: 'Automatic patches' },
];

const pad2 = (n) => String(n).padStart(2, '0');

// onScanComplete(scanData) — parent navigates to Detection Results
export default function NewScanPage({ onScanComplete }) {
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

  const disabled = loading || !file || scanDone;
  const mode = MODES.find((m) => m.id === scanMode) || MODES[0];

  return (
    <div className="xvn">
      <style>{CSS}</style>

      <div className="xvn-head">
        <div>
          <div className="xvn-eyebrow">Upload</div>
          <h1 className="xvn-title">New <span>Scan</span></h1>
          <div className="xvn-rule" />
          <p className="xvn-sub">Upload C/C++ file</p>
        </div>
        <div className="xvn-cnt">03 Scan Modes</div>
      </div>

      <div className="xvn-grid">
        {/* 01 Upload */}
        <div className="xvn-panel xvn-left">
          <div className="xvn-ptop"><span><b>01</b>&nbsp;&nbsp; Upload file</span><span>.c .cpp .h .zip</span></div>
          <div
            className={'xvn-drop' + (dragActive ? ' drag' : '') + (file ? ' has' : '')}
            onDragEnter={handleDrag} onDragLeave={handleDrag} onDragOver={handleDrag} onDrop={handleDrop}
          >
            <input type="file" accept=".c,.cpp,.h,.hpp,.zip" onChange={handleFileSelect} style={{ display: 'none' }} id="fileInput" />
            <label htmlFor="fileInput" className="xvn-droplabel">
              <span className="xvn-upicon"><Ico name="upload" size={38} /></span>
              {file ? (
                <>
                  <span className="xvn-fname">{file.name}</span>
                  <span className="xvn-fsize">{(file.size / 1024).toFixed(1)} KB</span>
                </>
              ) : (
                <span className="xvn-fname xvn-white">Drop your C/C++ file here</span>
              )}
              <span className="xvn-hint">.c .cpp .h .zip supported</span>
            </label>
          </div>
        </div>

        {/* 02 Scan mode */}
        <div className="xvn-panel xvn-right">
          <div className="xvn-ptop"><span><b>02</b>&nbsp;&nbsp; Scan Mode</span><span>Select one</span></div>
          <div className="xvn-modes">
            {MODES.map((m, i) => (
              <button
                type="button" key={m.id}
                className={'xvn-mode' + (scanMode === m.id ? ' on' : '')}
                aria-pressed={scanMode === m.id}
                onClick={() => setScanMode(m.id)}
              >
                <span className="xvn-mnum">{pad2(i + 1)}</span>
                <span className="xvn-mico"><Ico name={m.icon} size={18} /></span>
                <span className="xvn-mtext">
                  <span className="xvn-mn">{m.label}</span>
                  <span className="xvn-md">{m.desc}</span>
                </span>
                <span className="xvn-radio" />
              </button>
            ))}
          </div>
          <button type="button" className="xvn-btn" onClick={handleScan} disabled={disabled}>
            {loading ? 'Analyzing…' : scanDone ? 'Done! Redirecting…' : <>Start Analysis <span aria-hidden="true">↗</span></>}
          </button>
        </div>
      </div>

      {/* 03 What will run — changes with the selected mode */}
      <div className="xvn-panel xvn-flow">
        <div className="xvn-ptop"><span><b>03</b>&nbsp;&nbsp; What will run</span><span>{mode.label} mode</span></div>
        <div className="xvn-stages">
          {STAGES.map((s, i) => {
            const on = i < mode.stages;
            return (
              <div key={s.n} className={'xvn-stage' + (on ? ' on' : '')}>
                <span className="xvn-sn">{s.n}</span>
                <span className="xvn-st">{s.t}</span>
                <span className="xvn-sd">{on ? s.d : 'Not in this mode'}</span>
              </div>
            );
          })}
        </div>
      </div>

      {error && (
        <div className="xvn-err" role="alert"><Ico name="warn" size={16} /><span>{error}</span></div>
      )}

      {/* Success flash — shown for ~0.9s before redirect */}
      {scanDone && (
        <div className="xvn-ok" role="status">
          <span className="xvn-okc"><Ico name="check" size={16} /></span>
          <span>
            <b>Scan Complete!</b>
            <i>Opening Detection Results…</i>
          </span>
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvn { font-family: var(--sans); color: #fff; }
.xvn p, .xvn h1 { margin: 0; }
.xvn button { font-family: inherit; color: inherit; }
.xvn-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvn-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvn-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvn-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvn-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; }
.xvn-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvn-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }
.xvn-grid { display: grid; grid-template-columns: 1.2fr 1fr; gap: 14px; margin-top: 20px; }
@media (max-width: 900px) { .xvn-grid { grid-template-columns: 1fr; } }
.xvn-panel { background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); padding: 0 16px 16px; display: flex; flex-direction: column; }
.xvn-ptop { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); padding: 14px 0 12px; }
.xvn-ptop b { color: var(--g); }
.xvn-drop { flex: 1; min-height: 270px; border: 1px dashed rgba(43,227,124,.55); background: rgba(43,227,124,.03); display: flex; transition: background .15s, box-shadow .15s, border-color .15s; }
.xvn-drop.drag { border-color: var(--g); background: rgba(43,227,124,.10); box-shadow: 0 0 22px rgba(43,227,124,.18); }
.xvn-drop.has { background: #06150D; }
.xvn-droplabel { flex: 1; display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 7px; text-align: center; cursor: pointer; padding: 24px; }
.xvn-upicon { color: var(--g); display: flex; }
.xvn-fname { font-weight: 700; font-size: 15px; color: var(--g); word-break: break-all; }
.xvn-fname.xvn-white { color: #fff; }
.xvn-fsize { font-family: var(--mono); font-size: 11.5px; color: var(--mute); }
.xvn-hint { font-family: var(--mono); font-size: 11px; color: #6f8478; }
.xvn-modes { border: 1px solid var(--g-dim); background: #030705; margin-bottom: 14px; }
.xvn-mode { display: grid; grid-template-columns: 30px 30px 1fr 16px; align-items: center; gap: 10px; width: 100%; text-align: left; padding: 15px 14px; background: transparent; border: none; border-bottom: 1px solid #0b1a12; cursor: pointer; transition: background .15s; }
.xvn-mode:last-child { border-bottom: none; }
.xvn-mnum { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvn-mico { color: var(--mute); display: flex; }
.xvn-mtext { display: flex; flex-direction: column; gap: 3px; }
.xvn-mn { font-size: 16px; font-weight: 700; color: #B8C7BF; }
.xvn-md { font-size: 12.5px; color: var(--mute); line-height: 1.4; }
.xvn-radio { width: 12px; height: 12px; border: 1px solid #3d5246; border-radius: 50%; }
.xvn-mode:hover { background: rgba(43,227,124,.05); }
.xvn-mode.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvn-mode.on .xvn-mn { color: #fff; }
.xvn-mode.on .xvn-mico { color: var(--g); }
.xvn-mode.on .xvn-md { color: #B8C7BF; }
.xvn-mode.on .xvn-radio { background: var(--g); border-color: var(--g); box-shadow: 0 0 10px rgba(43,227,124,.6); }
.xvn-btn { margin-top: auto; width: 100%; display: inline-flex; align-items: center; justify-content: center; gap: 10px; background: #04150C; color: var(--g) !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 12px; letter-spacing: .16em; text-transform: uppercase; padding: 13px 20px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.xvn-btn:hover:not(:disabled) { background: #072A1A; box-shadow: 0 0 18px rgba(43,227,124,.28); }
.xvn-btn:disabled { opacity: .45; cursor: not-allowed; }
.xvn button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvn-flow { margin-top: 14px; }
.xvn-stages { display: grid; grid-template-columns: repeat(4, 1fr); gap: 0; border: 1px solid var(--g-dim); background: #030705; }
@media (max-width: 900px) { .xvn-stages { grid-template-columns: repeat(2, 1fr); } }
.xvn-stage { padding: 14px 16px; border-right: 1px solid var(--g-dim); display: flex; flex-direction: column; gap: 4px; opacity: .38; transition: opacity .2s, background .2s; position: relative; }
.xvn-stage:last-child { border-right: none; }
.xvn-stage.on { opacity: 1; background: #06150D; }
.xvn-stage.on:after { content: ''; position: absolute; left: 0; right: 0; bottom: 0; height: 2px; background: var(--g); }
.xvn-sn { font-size: 26px; font-weight: 700; color: transparent; -webkit-text-stroke: 1.1px var(--g); line-height: 1; }
.xvn-st { font-size: 14px; font-weight: 700; margin-top: 6px; }
.xvn-sd { font-size: 12px; color: var(--mute); }
.xvn-err { margin-top: 14px; border: 1px solid rgba(255,90,106,.45); background: rgba(255,90,106,.07); color: #FF8A94; padding: 11px 14px; font-size: 13.5px; display: flex; align-items: center; gap: 10px; }
.xvn-ok { margin-top: 14px; border: 1px solid rgba(43,227,124,.4); background: rgba(43,227,124,.06); padding: 14px 16px; display: flex; align-items: center; gap: 14px; }
.xvn-okc { width: 34px; height: 34px; border: 1px solid rgba(43,227,124,.5); border-radius: 50%; display: flex; align-items: center; justify-content: center; color: var(--g); flex: none; }
.xvn-ok b { display: block; color: var(--g); font-size: 14.5px; }
.xvn-ok i { display: block; font-style: normal; color: var(--mute); font-size: 12.5px; margin-top: 2px; }
`;