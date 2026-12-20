import { useState, useEffect, useRef } from 'react';
import api from '../services/api';

const DONE = ['completed', 'failed', 'cancelled'];

const fmt = (sec) => {
  if (sec == null || isNaN(sec)) return '-';
  const s = Math.max(0, Math.round(sec));
  const m = Math.floor(s / 60);
  return m > 0 ? m + 'm ' + String(s % 60).padStart(2, '0') + 's' : s + 's';
};
const stamp = (t) => {
  const s = Math.max(0, Number(t) || 0);
  const m = Math.floor(s / 60);
  return String(m).padStart(2, '0') + ':' + (s - m * 60).toFixed(1).padStart(4, '0');
};
const readJob = () => {
  try { return JSON.parse(localStorage.getItem('xviser_active_job') || 'null'); } catch (e) { return null; }
};
const STATUS_TEXT = {
  running: 'Running', paused: 'Paused', completed: 'Completed', failed: 'Failed', cancelled: 'Stopped',
};

export default function ScanProgressPage({ onViewResults, onNewScan }) {
  const [job, setJob] = useState(readJob);
  const [snap, setSnap] = useState(null);
  const [logs, setLogs] = useState([]);
  const [err, setErr] = useState('');
  const [askStop, setAskStop] = useState(false);
  const [busy, setBusy] = useState(false);
  const nextRef = useRef(0);
  const boxRef = useRef(null);
  const stick = useRef(true);
  const miss = useRef(0);

  useEffect(() => {
    const h = () => setJob(readJob());
    window.addEventListener('xviser:scan-start', h);
    return () => window.removeEventListener('xviser:scan-start', h);
  }, []);

  useEffect(() => {
    if (!job) return undefined;
    let alive = true;
    miss.current = 0;
    let timer = null;
    nextRef.current = 0;
    setLogs([]);
    setSnap(null);
    setErr('');
    const tick = async () => {
      try {
        const s = await api.getScanProgress(job.jobId, nextRef.current);
        if (!alive) return;
        if (!s) { miss.current += 1; if (miss.current >= 6) { try { localStorage.removeItem('xviser_active_job'); } catch (e2) {} setJob(null); } }
        if (s) {
          miss.current = 0;
          setSnap(s);
          if (s.logs && s.logs.length) setLogs((prev) => prev.concat(s.logs));
          nextRef.current = s.next;
          setErr('');
          if (DONE.indexOf(s.status) >= 0 && timer) { clearInterval(timer); timer = null; }
        }
      } catch (e) {
        if (alive) setErr(e.message || 'Could not reach the backend');
      }
    };
    tick();
    timer = setInterval(tick, 1000);
    return () => { alive = false; if (timer) clearInterval(timer); };
  }, [job]);

  useEffect(() => {
    const el = boxRef.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [logs]);

  const onScroll = () => {
    const el = boxRef.current;
    if (el) stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 30;
  };

  const control = async (action) => {
    if (!job) return;
    setBusy(true);
    try { await api.controlScan(job.jobId, action); setErr(''); }
    catch (e) { setErr(e.message || 'Action failed'); }
    setBusy(false);
    setAskStop(false);
  };

  const head = (
    <div className="xvp-head">
      <div className="xvp-eyebrow">Live</div>
      <h1 className="xvp-title">Scan <span>Progress</span></h1>
      <div className="xvp-rule" />
      <p className="xvp-sub">Follow the running scan stage by stage, read the live log and pause or stop the scan.</p>
    </div>
  );

  if (!job) {
    return (
      <div className="xvp">
        <style>{CSS}</style>
        {head}
        <div className="xvp-card">
          <h3 className="xvp-empty-h">No scan is running</h3>
          <p className="xvp-mute">Start a scan on the New Scan page. Its progress and log appear here while it runs.</p>
          <div className="xvp-empty-actions"><button type="button" className="xvp-btn" onClick={onNewScan}>Go to New Scan</button></div>
        </div>
      </div>
    );
  }

  const status = snap ? snap.status : 'running';
  const running = status === 'running' || status === 'paused';
  const pct = snap ? snap.progress : 0;
  const mode = snap ? snap.mode : job.mode;
  const eta = !snap ? null : status === 'paused' ? 'paused' : fmt(snap.eta_seconds);

  return (
    <div className="xvp">
      <style>{CSS}</style>
      {head}

      <div className="xvp-card">
        <div className="xvp-top">
          <div>
            <div className="xvp-file">{(snap && snap.file_name) || job.file}</div>
            <div className="xvp-chips">
              <span className="xvp-chip">{String(mode || '').toUpperCase()} MODE</span>
              <span className={'xvp-chip xvp-st-' + status}>{STATUS_TEXT[status] || status}</span>
            </div>
          </div>
          <div className="xvp-stats">
            <div><b>{fmt(snap && snap.elapsed_seconds)}</b><span>Elapsed</span></div>
            <div><b>{running ? eta : '-'}</b><span>{running ? 'Estimated remaining' : 'Remaining'}</span></div>
          </div>
        </div>

        <div className="xvp-pct">{Math.round(pct)}%</div>
        <div className="xvp-bar"><i style={{ width: pct + '%' }} className={running && status !== 'paused' ? 'live' : ''} /></div>

        <div className="xvp-actions">
          {running && mode === 'deep' && (
            status === 'paused'
              ? <button type="button" className="xvp-btn" disabled={busy} onClick={() => control('resume')}>Resume</button>
              : <button type="button" className="xvp-btn" disabled={busy} onClick={() => control('pause')}>Pause</button>
          )}
          {running && !askStop && (
            <button type="button" className="xvp-btn xvp-red" disabled={busy} onClick={() => setAskStop(true)}>Stop scan</button>
          )}
          {running && askStop && (
            <span className="xvp-ask">
              Stop this scan? Results found so far may be saved.
              <button type="button" className="xvp-btn xvp-red" disabled={busy} onClick={() => control('cancel')}>Yes, stop</button>
              <button type="button" className="xvp-btn" onClick={() => setAskStop(false)}>Keep running</button>
            </span>
          )}
          {status === 'completed' && (
            <>
              <button type="button" className="xvp-btn xvp-solid" onClick={() => onViewResults(snap.scan_id)}>View detection results</button>
              <button type="button" className="xvp-btn" onClick={onNewScan}>New scan</button>
              {snap.partial && <span className="xvp-note">Stopped early - partial results saved.</span>}
            </>
          )}
          {(status === 'failed' || status === 'cancelled') && (
            <>
              <button type="button" className="xvp-btn" onClick={onNewScan}>New scan</button>
              <span className="xvp-note xvp-bad">{status === 'failed' ? ((snap && snap.error) || 'The scan failed.') : 'The scan was stopped before any result was saved.'}</span>
            </>
          )}
        </div>
        {running && mode === 'deep' && <p className="xvp-hint">Pause and stop take effect after the current step finishes.</p>}
        {err && <p className="xvp-err">{err}</p>}
        {!snap && !err && <p className="xvp-mute">Waiting for the backend to start the scan...</p>}
      </div>

      <div className="xvp-grid">
        <div className="xvp-card">
          <h3>Stages</h3>
          <ol className="xvp-stages">
            {(snap ? snap.stages : []).map((s) => (
              <li key={s.key} className={'xvp-stage s-' + s.status}>
                <span className="xvp-dot" />
                <div>
                  <b>{s.label}</b>
                  <small>{s.detail || (s.status === 'pending' ? 'Waiting' : '')}</small>
                </div>
                <em>{s.status === 'running' ? 'In progress' : s.status === 'done' ? 'Done' : s.status === 'skipped' ? 'Skipped' : s.status === 'failed' ? 'Failed' : s.status === 'cancelled' ? 'Stopped' : ''}</em>
              </li>
            ))}
          </ol>
        </div>

        <div className="xvp-card">
          <h3>Live log</h3>
          <div className="xvp-log" ref={boxRef} onScroll={onScroll}>
            {logs.length === 0 && <div className="xvp-mute">No log lines yet.</div>}
            {logs.map((l) => (
              <div key={l.i} className={'xvp-line lv-' + l.level}>
                <span className="t">{stamp(l.t)}</span>
                <span className="l">{l.level}</span>
                <span className="m">{l.msg}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}

const CSS = `
.xvp { font-family: var(--sans, 'Segoe UI', sans-serif); color: #fff; }
.xvp-eyebrow { font-family: var(--mono, Consolas, monospace); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g, #2BE37C); }
.xvp-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; color: #fff; }
.xvp-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g, #2BE37C); }
.xvp-rule { width: 120px; height: 2px; background: var(--g, #2BE37C); margin-top: 14px; }
.xvp-sub { color: var(--mute, #8FA399); font-size: 13.5px; margin-top: 12px !important; max-width: 860px; line-height: 1.55; }
.xvp-head { margin-bottom: 22px; }
.xvp-card { background: var(--panel, #050A07); border: 1px solid var(--g-dim, #123A27); border-bottom: 2px solid var(--g, #2BE37C); border-radius: 10px; padding: 18px 20px; margin-bottom: 16px; transition: box-shadow .2s, transform .2s; }
.xvp-card:hover { box-shadow: 0 0 0 1px rgba(43,227,124,.25), 0 8px 28px rgba(43,227,124,.10); transform: translateY(-2px); }
.xvp-card h3 { font-size: 14px; font-weight: 700; margin: 0 0 12px; color: #fff; }
.xvp-mute { color: var(--mute, #8FA399); font-size: 12.5px; margin: 6px 0 0; }
.xvp-top { display: flex; justify-content: space-between; gap: 20px; flex-wrap: wrap; }
.xvp-file { font-size: 16px; font-weight: 700; word-break: break-all; }
.xvp-chips { margin-top: 8px; display: flex; gap: 8px; flex-wrap: wrap; }
.xvp-chip { font-family: var(--mono, Consolas, monospace); font-size: 10.5px; letter-spacing: .1em; text-transform: uppercase; border: 1px solid var(--g-dim, #123A27); padding: 3px 9px; color: #B8C7BF; }
.xvp-st-running { color: #4DA3FF; border-color: #4DA3FF; }
.xvp-st-paused { color: #FFD166; border-color: #FFD166; }
.xvp-st-completed { color: #2BE37C; border-color: #2BE37C; }
.xvp-st-failed, .xvp-st-cancelled { color: #FF5A6A; border-color: #FF5A6A; }
.xvp-stats { display: flex; gap: 28px; }
.xvp-stats div { text-align: right; }
.xvp-stats b { display: block; font-family: var(--mono, Consolas, monospace); font-size: 20px; }
.xvp-stats span { font-family: var(--mono, Consolas, monospace); font-size: 10px; letter-spacing: .1em; text-transform: uppercase; color: var(--mute, #8FA399); }
.xvp-pct { font-size: 44px; font-weight: 700; line-height: 1; margin-top: 18px; color: transparent; -webkit-text-stroke: 1.2px var(--g, #2BE37C); }
.xvp-bar { height: 10px; background: #0b1a12; border-radius: 5px; overflow: hidden; margin-top: 10px; }
.xvp-bar i { display: block; height: 100%; background: var(--g, #2BE37C); border-radius: 5px; transition: width .6s ease; }
.xvp-bar i.live { background-image: linear-gradient(90deg, #1fb862, #2BE37C, #1fb862); background-size: 200% 100%; animation: xvpflow 1.6s linear infinite; }
@keyframes xvpflow { to { background-position: -200% 0; } }
.xvp-actions { margin-top: 16px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.xvp-btn { background: transparent; color: var(--g, #2BE37C); border: 1px solid var(--g, #2BE37C); border-radius: 6px; padding: 8px 18px; font-size: 12.5px; font-weight: 600; cursor: pointer; font-family: inherit; transition: background .2s, box-shadow .2s, transform .15s; }
.xvp-btn:hover:not(:disabled) { background: rgba(43,227,124,.14); box-shadow: 0 0 14px rgba(43,227,124,.35); transform: translateY(-1px); }
.xvp-btn:disabled { opacity: .5; cursor: default; }
.xvp-solid { background: var(--g, #2BE37C); color: #021008; }
.xvp-solid:hover:not(:disabled) { background: #5cf0a0; }
.xvp-red { color: #ff5d6c; border-color: #ff5d6c; }
.xvp-red:hover:not(:disabled) { background: rgba(255,93,108,.14); box-shadow: 0 0 14px rgba(255,93,108,.35); }
.xvp-ask { display: inline-flex; gap: 10px; align-items: center; flex-wrap: wrap; font-size: 12.5px; color: #FFD166; }
.xvp-note { font-size: 12.5px; color: var(--g, #2BE37C); }
.xvp-bad, .xvp-err { color: #ff5d6c; }
.xvp-err { font-size: 12.5px; margin: 12px 0 0; }
.xvp-hint { font-size: 11.5px; color: var(--mute, #8FA399); margin: 12px 0 0; }
.xvp-grid { display: grid; grid-template-columns: 1fr 1.5fr; gap: 16px; }
@media (max-width: 1000px) { .xvp-grid { grid-template-columns: 1fr; } }
.xvp-stages { list-style: none; margin: 0; padding: 0; }
.xvp-stage { display: grid; grid-template-columns: 18px 1fr auto; gap: 12px; align-items: start; padding: 11px 0; border-bottom: 1px solid #0b1a12; }
.xvp-stage:last-child { border-bottom: none; }
.xvp-stage b { display: block; font-size: 13.5px; }
.xvp-stage small { display: block; font-size: 11.5px; color: var(--mute, #8FA399); margin-top: 3px; }
.xvp-stage em { font-style: normal; font-family: var(--mono, Consolas, monospace); font-size: 10px; letter-spacing: .1em; text-transform: uppercase; color: var(--mute, #8FA399); padding-top: 3px; }
.xvp-dot { width: 12px; height: 12px; border-radius: 50%; border: 2px solid #3d5246; margin-top: 3px; box-sizing: border-box; }
.s-running .xvp-dot { border-color: #4DA3FF; background: #4DA3FF; animation: xvppulse 1.2s ease-in-out infinite; }
.s-done .xvp-dot { border-color: #2BE37C; background: #2BE37C; }
.s-skipped .xvp-dot { border-color: #3d5246; background: #3d5246; }
.s-failed .xvp-dot, .s-cancelled .xvp-dot { border-color: #FF5A6A; background: #FF5A6A; }
.s-running em { color: #4DA3FF; }
.s-done em { color: #2BE37C; }
.s-failed em, .s-cancelled em { color: #FF5A6A; }
@keyframes xvppulse { 50% { box-shadow: 0 0 0 5px rgba(77,163,255,.25); } }
.xvp-log { background: #020403; border: 1px solid var(--g-dim, #123A27); border-radius: 6px; height: 330px; overflow-y: auto; padding: 10px 12px; font-family: var(--mono, Consolas, monospace); font-size: 12px; line-height: 1.7; }
.xvp-line { display: grid; grid-template-columns: 52px 50px 1fr; gap: 8px; }
.xvp-line .t { color: #5d7266; }
.xvp-line .l { color: #8FA399; }
.xvp-line .m { color: #B8C7BF; word-break: break-word; }
.lv-WARN .l, .lv-WARN .m { color: #FFD166; }
.lv-ERROR .l, .lv-ERROR .m { color: #FF5A6A; }
.xvp-card:has(.xvp-empty-h) { padding: 34px 32px 36px; }
.xvp-card h3.xvp-empty-h { font-size: 19px; margin: 0 0 12px; }
.xvp-card:has(.xvp-empty-h) .xvp-mute { font-size: 13.5px; line-height: 1.6; max-width: 640px; margin: 0; }
.xvp-empty-actions { margin-top: 26px; }
`;