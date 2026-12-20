import ScanSelect from './ScanSelect';
import { useState, useEffect } from 'react';
import api from '../services/api';

const ICONS = {
  check: <path d="M5 12l5 5 9-10" />,
  clock: <><circle cx="12" cy="12" r="9" /><path d="M12 7v5l3 2" /></>,
  warn: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18v.01" /></>,
};

function Ico({ name, size = 16 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

const STATUS_STYLE = {
  Exploitable: { color: '#FF5A6A', label: 'Exploitable', cls: 'c' },
  Potential: { color: '#FFD166', label: 'Potential', cls: 'p' },
  'Non-Exploitable': { color: '#2BE37C', label: 'Non-Exploitable', cls: 'n' },
};

const SECTIONS = [
  { key: 'input', label: 'Input' },
  { key: 'constraints', label: 'Constraints' },
  { key: 'variables', label: 'Variables' },
  { key: 'path', label: 'Path' },
  { key: 'dynamic', label: 'Dynamic' },
];

const pad2 = (n) => String(n).padStart(2, '0');

function replayLooksLikeCrash(dynamicTestResult) {
  return typeof dynamicTestResult === 'string' && dynamicTestResult.startsWith('Crash observed');
}

function replayContradicts(dynamicTestResult) {
  if (!dynamicTestResult) return false;
  return !replayLooksLikeCrash(dynamicTestResult);
}

function StatusPill({ status }) {
  const s = STATUS_STYLE[status] || STATUS_STYLE.Potential;
  return <span className={'xvv-pill ' + s.cls}>{s.label}</span>;
}

function Empty({ children }) {
  return <p className="xvv-none">{children}</p>;
}

function Detail({ result, index, onProceedToPatch }) {
  const [section, setSection] = useState('input');
  // New finding selected -> start again from the first section
  useEffect(() => { setSection('input'); }, [result]);

  const showPatchButton = result.exploitability_status === 'Exploitable';
  const showReviewWarning = showPatchButton && replayContradicts(result.dynamic_test_result);

  return (
    <div className="xvv-detail">
      <div className="xvv-dtop">
        <div className="xvv-dl">
          <span className="xvv-did" title={result.vulnerability_id}>{result.vulnerability_id} · Line {result.file_line}</span>
          <span className="xvv-dname">{result.vulnerability_type}</span>
        </div>
        <StatusPill status={result.exploitability_status} />
      </div>

      <div className="xvv-sects" role="tablist">
        {SECTIONS.map((s) => (
          <button
            type="button" role="tab" key={s.key}
            aria-selected={section === s.key}
            className={section === s.key ? 'on' : ''}
            onClick={() => setSection(s.key)}
          >
            {s.label}
          </button>
        ))}
      </div>

      <div className="xvv-body">
        <div className="xvv-wm" aria-hidden="true">{pad2(index + 1)}</div>
        <div className="xvv-bodyin">
          {section === 'input' && (
            result.concrete_input ? (
              <>
                <div className="xvv-lbl">Concrete input example <span>· KLEE Symbolic Execution Engine (STP solver)</span></div>
                <pre className="xvv-pre">{result.concrete_input.value}</pre>
                <div className="xvv-lbl xvv-mt6">Length: {result.concrete_input.length_bytes} bytes</div>
              </>
            ) : <Empty>No concrete input was produced for this finding.</Empty>
          )}

          {section === 'constraints' && (
            result.path_constraints?.length > 0 ? (
              <>
                <div className="xvv-lbl">Path constraints <span>· Symbolic Execution</span></div>
                <ol className="xvv-ol">
                  {result.path_constraints.map((c, i) => <li key={i}>{c}</li>)}
                </ol>
              </>
            ) : <Empty>No path constraints recorded.</Empty>
          )}

          {section === 'variables' && (
            result.symbolic_variables?.length > 0 ? (
              <>
                <div className="xvv-lbl">Symbolic variables</div>
                <table className="xvv-table">
                  <thead>
                    <tr><th>Variable</th><th>Type</th><th>Constraints</th></tr>
                  </thead>
                  <tbody>
                    {result.symbolic_variables.map((v, i) => (
                      <tr key={i}>
                        <td className="w">{v.variable}</td>
                        <td>{v.type}</td>
                        <td>{v.constraints}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </>
            ) : <Empty>No symbolic variables recorded.</Empty>
          )}

          {section === 'path' && (
            result.execution_path?.length > 0 ? (
              <>
                <div className="xvv-lbl">Execution path</div>
                <div className="xvv-path">
                  {result.execution_path.map((step, i) => (
                    <div key={i} className={step.is_vulnerable_line ? 'v' : ''}>
                      L{step.line}: {step.code} {step.is_vulnerable_line && '← vulnerable statement'}
                    </div>
                  ))}
                </div>
              </>
            ) : <Empty>No execution path recorded.</Empty>
          )}

          {section === 'dynamic' && (
            result.dynamic_test_result ? (
              <>
                <div className="xvv-lbl">Dynamic test result <span>· Native replay of KLEE's concrete input</span></div>
                <div className={'xvv-replay ' + (replayLooksLikeCrash(result.dynamic_test_result) ? 'crash' : 'nocrash')}>
                  {result.dynamic_test_result}
                </div>
                {result.analysis_notes && <div className="xvv-notes">{result.analysis_notes}</div>}
              </>
            ) : <Empty>No dynamic test was run for this finding.</Empty>
          )}
        </div>
      </div>

      {(showReviewWarning || showPatchButton) && (
        <div className="xvv-foot">
          {showReviewWarning && (
            <div className="xvv-warn" role="alert">
              <Ico name="warn" size={16} />
              <span>Native replay did not clearly reproduce this crash on the current system — review manually before patching.</span>
            </div>
          )}
          {showPatchButton && (
            <button type="button" className="xvv-go" onClick={() => onProceedToPatch(result)}>
              Proceed to Patch Generation <span aria-hidden="true">→</span>
            </button>
          )}
        </div>
      )}
    </div>
  );
}

export default function ValidationPage({ scans, focusScanId, onProceedToPatch }) {
  const [selectedScanId, setSelectedScanId] = useState(focusScanId || '');
  const [results, setResults] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [statusFilter, setStatusFilter] = useState(null); // null | 'Exploitable' | 'Potential' | 'Non-Exploitable'
  const [selIdx, setSelIdx] = useState(0);

  const sel = scans?.find((s) => s.scan_id === selectedScanId);

  useEffect(() => {
    if (focusScanId) setSelectedScanId(focusScanId);
    else if (!selectedScanId && scans?.length > 0) setSelectedScanId(scans[scans.length - 1].scan_id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusScanId, scans]);

  useEffect(() => {
    if (sel?.validation_results?.length > 0) {
      setResults(sel.validation_results);
    } else {
      setResults([]);
    }
    setError(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [sel]);

  // Whenever the visible list changes, go back to the first finding
  useEffect(() => { setSelIdx(0); }, [results, statusFilter, selectedScanId]);

  const runValidation = async () => {
    if (!selectedScanId) return;
    setLoading(true);
    setError(null);
    try {
      const data = await api.validateAllFindings(selectedScanId, 5);
      setResults(data.results || []);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const alreadyValidated = results.length > 0;

  const visibleResults = statusFilter
    ? results.filter((r) => r.exploitability_status === statusFilter)
    : results;
  const current = visibleResults[selIdx] || visibleResults[0];

  return (
    <div className="xvv">
      <style>{CSS}</style>

      <div className="xvv-head">
        <div>
          <div className="xvv-eyebrow">Analysis</div>
          <h1 className="xvv-title">Exploit <span>Validation</span></h1>
          <div className="xvv-rule" />
          <p className="xvv-sub">Symbolic execution (KLEE) confirms which findings are truly exploitable</p>
        </div>
        <div className="xvv-cnt">{pad2(scans?.length || 0)} {(scans?.length || 0) === 1 ? 'Scan' : 'Scans'}</div>
      </div>

      {/* Filter tabs */}
      <div className="xvv-tabs">
        {Object.entries(STATUS_STYLE).map(([key, s], i) => {
          const active = statusFilter === key;
          return (
            <button
              type="button" key={key}
              className={'xvv-tab ' + s.cls + (active ? ' on' : '')}
              aria-pressed={active}
              onClick={() => setStatusFilter(active ? null : key)}
            >
              <i>{pad2(i + 1)}</i>{s.label}
            </button>
          );
        })}
      </div>

      {/* Scan selector */}
      <div style={{ marginTop: 14 }}>
        <ScanSelect
          items={[...(scans || [])].reverse().slice(0, 20).map((s) => ({
            id: s.scan_id,
            label: (s.scan_id || '').replace('SCAN-', ''),
            count: s.total_vulnerabilities || 0,
          }))}
          value={selectedScanId}
          onChange={(id) => { setSelectedScanId(id); setStatusFilter(null); }}
        />
      </div>

      {sel && (
        <div className="xvv-strip">
          <span className="xvv-sid">{sel.scan_id}</span>
          <span className="xvv-dot">·</span>
          <span>{sel.file_name}</span>
          <span className="xvv-dot">·</span>
          <span>{sel.total_vulnerabilities || 0} vulnerabilities detected</span>
          <span className="xvv-dot">·</span>
          <span className="xvv-mode">{sel.scan_mode || 'fast'} Mode</span>
          {sel?.validation_results?.length > 0 && (
            <span className="xvv-auto"><Ico name="check" size={14} /> auto-validated during scan</span>
          )}
          <button type="button" className="xvv-btn" onClick={runValidation} disabled={!selectedScanId || loading}>
            {loading ? 'Running…' : alreadyValidated ? <>↻ Re-run Validation</> : <>Validate All Findings <span aria-hidden="true">↗</span></>}
          </button>
        </div>
      )}

      {loading && (
        <div className="xvv-loading" role="status">
          <div className="xvv-lt"><Ico name="clock" size={18} /> Running KLEE symbolic execution…</div>
          <p>Running real symbolic execution via KLEE inside Docker — this can take up to a minute per finding, please wait…</p>
          <div className="xvv-prog"><i /></div>
        </div>
      )}

      {error && (
        <div className="xvv-err" role="alert"><Ico name="warn" size={16} /><span>{error}</span></div>
      )}

      {!selectedScanId && !loading && (
        <div className="xvv-empty">Select a scan above to view or run exploit validation.</div>
      )}

      {selectedScanId && results.length === 0 && !loading && !error && (
        <div className="xvv-empty">Click "Validate All Findings" to run KLEE symbolic execution on this scan's top findings.</div>
      )}

      {!loading && results.length > 0 && visibleResults.length === 0 && (
        <div className="xvv-empty">No findings match this filter.</div>
      )}

      {!loading && visibleResults.length > 0 && (
        <div className="xvv-panel">
          <div className="xvv-list">
            <div className="xvv-ptop"><span><b>01</b>&nbsp;&nbsp; Findings</span><span>{visibleResults.length} {visibleResults.length === 1 ? 'result' : 'results'}</span></div>
            {visibleResults.map((r, i) => {
              const s = STATUS_STYLE[r.exploitability_status] || STATUS_STYLE.Potential;
              return (
                <button
                  type="button" key={i}
                  className={'xvv-row' + (current === r ? ' on' : '')}
                  onClick={() => setSelIdx(i)}
                >
                  <span className="xvv-no">{pad2(i + 1)}</span>
                  <span className="xvv-rt">
                    <span className="xvv-rm" title={r.vulnerability_id}>Line {r.file_line} · {r.vulnerability_id}</span>
                    <span className="xvv-rn">{r.vulnerability_type}</span>
                    <span className={'xvv-pill ' + s.cls}>{s.label}</span>
                  </span>
                </button>
              );
            })}
          </div>
          {current && (
            <Detail
              result={current}
              index={Math.max(visibleResults.indexOf(current), 0)}
              onProceedToPatch={(res) => {
                if (!onProceedToPatch) return alert('Patch Generation is not available yet.');
                const vulnIndex = sel?.vulnerabilities?.findIndex((v) => v.line === res.file_line);
                onProceedToPatch({ ...res, scan_id: sel?.scan_id, vulnerability_index: vulnIndex >= 0 ? vulnIndex : null });
              }}
            />
          )}
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvv { font-family: var(--sans); color: #fff; }
.xvv p, .xvv h1, .xvv ol { margin: 0; }
.xvv button { font-family: inherit; color: inherit; }
.xvv button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvv-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvv-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvv-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvv-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvv-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; }
.xvv-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvv-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }

.xvv-tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 20px; }
.xvv-tab { font-family: var(--mono) !important; font-size: 11.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute) !important; padding: 10px 16px; border: 1px solid transparent; background: transparent; display: flex; gap: 10px; align-items: center; cursor: pointer; }
.xvv-tab i { font-style: normal; color: #3d5246; }
.xvv-tab:hover { color: #fff !important; }
.xvv-tab.on { color: var(--g) !important; background: #06281A; border-color: var(--g); box-shadow: 0 0 0 2px rgba(43,227,124,.18); }
.xvv-tab.on i { color: var(--g); }
.xvv-tab.c.on { color: #FF5A6A !important; background: #2a0d12; border-color: #FF5A6A; box-shadow: 0 0 0 2px rgba(255,90,106,.18); }
.xvv-tab.c.on i { color: #FF5A6A; }
.xvv-tab.p.on { color: #FFD166 !important; background: #2a220b; border-color: #FFD166; box-shadow: 0 0 0 2px rgba(255,209,102,.18); }
.xvv-tab.p.on i { color: #FFD166; }

.xvv-chips { display: flex; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
.xvv-chip { font-family: var(--mono) !important; font-size: 11.5px; color: var(--mute) !important; border: 1px solid var(--g-dim); padding: 8px 12px; background: #030705; cursor: pointer; transition: border-color .15s, background .15s; }
.xvv-chip b { margin-left: 8px; }
.xvv-chip:hover { border-color: rgba(43,227,124,.5); }
.xvv-chip.on { border-color: var(--g); color: var(--g) !important; background: #06281A; }

.xvv-strip { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; font-size: 13px; color: var(--mute); margin-top: 16px; }
.xvv-sid { color: var(--g); font-family: var(--mono); word-break: break-all; }
.xvv-dot { color: #3d5246; }
.xvv-mode { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; color: var(--g); border: 1px solid rgba(43,227,124,.45); padding: 3px 8px; }
.xvv-auto { display: inline-flex; align-items: center; gap: 6px; color: var(--g); }
.xvv-btn { margin-left: auto; display: inline-flex; align-items: center; gap: 10px; background: #04150C; color: var(--g) !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 12px; letter-spacing: .14em; text-transform: uppercase; padding: 11px 18px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.xvv-btn:hover:not(:disabled) { background: #072A1A; box-shadow: 0 0 18px rgba(43,227,124,.28); }
.xvv-btn:disabled { opacity: .5; cursor: not-allowed; }

.xvv-loading { margin-top: 16px; border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); background: var(--panel); padding: 18px 22px; }
.xvv-lt { display: flex; align-items: center; gap: 10px; color: var(--g); font-weight: 700; font-size: 14px; }
.xvv-loading p { color: var(--mute); font-size: 12.5px; margin-top: 8px !important; }
.xvv-prog { height: 3px; background: #0b1a12; margin-top: 14px; overflow: hidden; }
.xvv-prog i { display: block; width: 35%; height: 100%; background: var(--g); animation: xvvslide 1.4s ease-in-out infinite; }
@keyframes xvvslide { 0% { margin-left: -35%; } 100% { margin-left: 100%; } }
.xvv-err { margin-top: 14px; border: 1px solid rgba(255,90,106,.45); background: rgba(255,90,106,.07); color: #FF8A94; padding: 11px 14px; font-size: 13.5px; display: flex; align-items: center; gap: 10px; }
.xvv-empty { margin-top: 18px; border: 1px dashed var(--g-dim); color: var(--mute); font-size: 13px; text-align: center; padding: 40px 20px; }

.xvv-panel { display: grid; grid-template-columns: minmax(240px, 300px) minmax(0, 1fr); margin-top: 16px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
@media (max-width: 900px) { .xvv-panel { grid-template-columns: 1fr; } .xvv-list { border-right: none !important; border-bottom: 1px solid var(--g-dim); } }
.xvv-list { border-right: 1px solid var(--g-dim); }
.xvv-ptop { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); padding: 14px 16px 12px; }
.xvv-ptop b { color: var(--g); }
.xvv-row { display: grid; grid-template-columns: 30px 1fr; gap: 10px; align-items: center; width: 100%; text-align: left; padding: 15px 14px; background: transparent; border: none; border-top: 1px solid #0b1a12; cursor: pointer; transition: background .15s; }
.xvv-row:hover { background: rgba(43,227,124,.05); }
.xvv-row.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvv-no { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvv-rt { display: flex; flex-direction: column; align-items: flex-start; gap: 4px; min-width: 0; }
.xvv-rt .xvv-pill { margin-top: 4px; }
.xvv-rm { max-width: 100%; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-family: var(--mono); font-size: 10.5px; color: var(--mute); letter-spacing: .06em; text-transform: uppercase; }
.xvv-rn { font-size: 15px; font-weight: 700; color: #B8C7BF; }
.xvv-row.on .xvv-rn { color: #fff; }

.xvv-pill { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; border: 1px solid; padding: 3px 8px; display: inline-block; white-space: nowrap; }
.xvv-pill.c { color: #FF5A6A; border-color: rgba(255,90,106,.5); background: rgba(255,90,106,.08); }
.xvv-pill.p { color: #FFD166; border-color: rgba(255,209,102,.5); background: rgba(255,209,102,.07); }
.xvv-pill.n { color: #2BE37C; border-color: rgba(43,227,124,.5); background: rgba(43,227,124,.07); }

.xvv-detail { min-width: 0; display: flex; flex-direction: column; }
.xvv-dtop { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; padding: 16px 18px 14px; }
.xvv-dl { display: flex; flex-direction: column; gap: 5px; min-width: 0; }
.xvv-did { font-family: var(--mono); font-size: 10.5px; letter-spacing: .08em; text-transform: uppercase; color: var(--g); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.xvv-dname { font-size: 20px; font-weight: 700; color: #fff; }
.xvv-sects { display: flex; flex-wrap: nowrap; overflow-x: auto; border-top: 1px solid var(--g-dim); border-bottom: 1px solid var(--g-dim); }
.xvv-sects button { flex: 1 1 0; justify-content: center; font-family: var(--mono) !important; font-size: 11px; letter-spacing: .1em; text-transform: uppercase; color: var(--mute) !important; padding: 13px 8px; background: transparent; border: none; cursor: pointer; display: flex; white-space: nowrap; transition: background .15s, color .15s; }
.xvv-sects button:hover { color: #fff !important; }
.xvv-sects button.on { color: var(--g) !important; background: #06281A; box-shadow: inset 0 -2px 0 var(--g); }
.xvv-body { position: relative; overflow: hidden; flex: 1; min-height: 260px; }
.xvv-wm { position: absolute; right: 18px; bottom: -34px; font-size: 140px; font-weight: 700; color: transparent; -webkit-text-stroke: 1px rgba(43,227,124,.12); line-height: 1; letter-spacing: -.04em; pointer-events: none; }
.xvv-bodyin { position: relative; padding: 20px 22px; }
.xvv-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); font-weight: 700; margin-bottom: 10px; line-height: 1.5; }
.xvv-lbl span { color: #5d7266; font-weight: 400; }
.xvv-mt6 { margin-top: 8px; }
.xvv-pre { margin: 0; background: #030705; border: 1px solid var(--g-dim); padding: 10px 12px; font-family: var(--mono); font-size: 12px; color: #FFD166; white-space: pre-wrap; word-break: break-all; overflow-x: auto; }
.xvv-ol { padding-left: 20px; font-size: 13px; color: #D0DFD6; }
.xvv-ol li { margin: 6px 0; }
.xvv-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.xvv-table th { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); text-align: left; padding: 7px 8px; }
.xvv-table td { padding: 8px; border-top: 1px solid #0b1a12; color: var(--mute); }
.xvv-table td.w { color: #D0DFD6; }
.xvv-path { border-left: 2px solid var(--g-dim); padding-left: 12px; font-family: var(--mono); font-size: 12px; color: var(--mute); }
.xvv-path div { margin: 5px 0; }
.xvv-path .v { color: #FF5A6A; font-weight: 700; }
.xvv-replay { padding: 10px 12px; font-size: 12.5px; border: 1px solid; }
.xvv-replay.crash { color: #FF8A94; border-color: rgba(255,90,106,.45); background: rgba(255,90,106,.07); }
.xvv-replay.nocrash { color: #FFD166; border-color: rgba(255,209,102,.4); background: rgba(255,209,102,.06); }
.xvv-notes { font-size: 12px; color: var(--mute); font-style: italic; margin-top: 10px; }
.xvv-none { color: var(--mute); font-size: 13px; padding: 14px 0; }
.xvv-foot { border-top: 1px solid var(--g-dim); padding: 16px 22px 18px; display: flex; flex-direction: column; gap: 12px; align-items: flex-start; }
.xvv-warn { display: flex; align-items: center; gap: 10px; width: 100%; border: 1px solid rgba(255,209,102,.4); background: rgba(255,209,102,.06); color: #FFD166; padding: 10px 12px; font-size: 12.5px; }
.xvv-go { display: inline-flex; align-items: center; gap: 10px; background: var(--g); color: #04140B !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 11.5px; letter-spacing: .12em; text-transform: uppercase; padding: 11px 16px; cursor: pointer; transition: box-shadow .15s; }
.xvv-go:hover { box-shadow: 0 0 18px rgba(43,227,124,.45); }
`;