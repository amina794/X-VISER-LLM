import ScanSelect from './ScanSelect';
import { useState, useEffect, useCallback } from 'react';
import api from '../services/api';

const G = '#2BE37C';
const Y = '#FFD166';
const R = '#FF5A6A';
const NA = '#6f8478';

const DIM_ORDER = ['syntax', 'semantic', 'dependency', 'symbolic', 'fuzz'];
const DIM_META = {
  syntax: { short: 'Syntax', hint: 'Code compiles correctly', icon: 'M16 18l6-6-6-6M8 6l-6 6 6 6' },
  semantic: { short: 'Semantics', hint: 'Vulnerability pattern actually gone', icon: 'M18 8a3 3 0 100-6 3 3 0 000 6zM6 15a3 3 0 100-6 3 3 0 000 6zM18 22a3 3 0 100-6 3 3 0 000 6zM8.59 13.51l6.83 3.98M15.41 6.51L8.59 10.49' },
  dependency: { short: 'Dependencies', hint: 'Callers and signature unaffected', icon: 'M10 13a5 5 0 007.07 0l1.93-1.93a5 5 0 00-7.07-7.07L10.5 5.5M14 11a5 5 0 00-7.07 0l-1.93 1.93a5 5 0 007.07 7.07L13.5 18.5' },
  symbolic: { short: 'Symbolic', hint: 'KLEE exploit re-check', icon: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10zM9 12l2 2 4-4' },
  fuzz: { short: 'Dynamic', hint: 'Randomized runtime stability', icon: 'M22 12h-4l-3 9L9 3l-3 9H2' },
};

const VERDICT_META = {
  Trustworthy: { color: G, subtitle: 'High trustworthiness: this patch looks safe to deploy' },
  'Needs Review': { color: Y, subtitle: 'Some checks need a closer look before deploying' },
  Reject: { color: R, subtitle: 'Not recommended for deployment as-is' },
};

function dimState(dim) {
  if (!dim || !dim.available) return 'na';
  if (dim.score >= 0.7) return 'pass';
  if (dim.score >= 0.4) return 'warn';
  return 'fail';
}
const stateColor = (s) => (s === 'pass' ? G : s === 'warn' ? Y : s === 'fail' ? R : NA);
const stateText = (s) => (s === 'pass' ? 'PASS' : s === 'warn' ? 'REVIEW' : s === 'fail' ? 'FAIL' : 'N/A');
// Display only: splits the long backend feedback into short lines and hides temp folder paths.
// The original text (result.refinement_feedback) is still what gets sent to the LLM.
function formatFeedback(text) {
  let t = String(text || '').replace(/^\s*FFIPN validation flagged issues\s*[-:]\s*/i, '');
  t = t.replace(/[A-Za-z]:\\(?:[^\\\s]+\\)*([^\\\s]+)/g, '$1');
  return t.split(/\s*\|\s*/).map((x) => x.trim()).filter(Boolean).map((item) => {
    const i = item.indexOf(': ');
    return i > 0 && i < 60 ? { label: item.slice(0, i), body: item.slice(i + 2) } : { label: '', body: item };
  });
}
function shortPaths(t) {
  return String(t || '').replace(/[A-Za-z]:\\(?:[^\\\s]+\\)*([^\\\s]+)/g, '$1');
}
// Display only: tidy raw compiler / harness output into readable lines.
function cleanLines(t) {
  return shortPaths(t)
    .replace(/\s+(?=[\w.-]+\.(?:c|h|cpp):\d+:\d+:)/g, '\n')
    .split(/\r?\n/)
    .map((x) => x.trim())
    .filter((x) => x && !/^[|\d\s]+$/.test(x));
}
const confColor = (n) => (n >= 85 ? G : n >= 60 ? Y : R);

function Ring({ value, size = 64, stroke = 6, color, children }) {
  const r = (size - stroke) / 2;
  const c = 2 * Math.PI * r;
  const v = Math.max(0, Math.min(1, value));
  return (
    <div className="xvm-ring" style={{ width: size, height: size }}>
      <svg width={size} height={size}>
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#0b1a12" strokeWidth={stroke} fill="none" />
        <circle
          cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth={stroke} fill="none"
          strokeDasharray={c} strokeDashoffset={c * (1 - v)} strokeLinecap="butt"
          style={{ transition: 'stroke-dashoffset .6s ease' }}
        />
      </svg>
      <div className="xvm-ringin" style={{ color }}>{children}</div>
    </div>
  );
}

function Ico({ d, size = 15 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <path d={d} />
    </svg>
  );
}

function Check({ text, ok }) {
  return (
    <div className={'xvm-chk' + (ok ? ' ok' : '')}>
      <span>{ok ? '✓' : '•'}</span><span>{text}</span>
    </div>
  );
}

function DimDetail({ dimKey, dim }) {
  const state = dimState(dim);
  const meta = DIM_META[dimKey];
  const color = stateColor(state);
  const pct = dim?.available ? Math.round(dim.score * 100) : null;
  const lines = (dim?.details || []).flatMap((d) => cleanLines(d));
  return (
    <div className="xvm-dd">
      <div className="xvm-ddh">
        <div>
          <div className="xvm-ddn"><Ico d={meta.icon} size={17} />{dim?.name || meta.short}</div>
          <div className="xvm-ddhint">{meta.hint}</div>
        </div>
        <div className="xvm-ddbig" style={{ WebkitTextStrokeColor: color }}>{pct !== null ? pct : '–'}</div>
      </div>
      <div className="xvm-ddrow">
        <span className="xvm-st" style={{ color, borderColor: color }}>{stateText(state)}</span>
        <span className="xvm-ddstat">{shortPaths(dim?.status || (state === 'na' ? 'Not available for this patch' : meta.hint))}</span>
      </div>

      {dimKey === 'semantic' && dim?.available && (
        <div className="xvm-mini">
          {[0.5, 0.65, 0.8, 0.9, 1, 1].map((f, i) => (
            <i key={i} style={{ height: `${Math.max(0.15, dim.score * f) * 100}%`, background: i < 3 ? '#3d5246' : color }} />
          ))}
        </div>
      )}
      {dimKey === 'semantic' && dim?.available && <p className="xvm-dcnote">Semantic preservation indicator</p>}

      {dimKey === 'fuzz' && (
        <div className="xvm-tbl">
          <div className="xvm-tr h"><span>Check</span><span>Result</span></div>
          <div className="xvm-tr"><span>Randomized calls</span><b style={{ color }}>{state === 'pass' ? 'PASS' : state === 'na' ? 'N/A' : 'FAIL'}</b></div>
        </div>
      )}

      {lines.length > 0 && (
        dimKey === 'symbolic' ? (
          <div className="xvm-box">
            {lines.map((d, i) => <Check key={i} text={d} ok={state === 'pass'} />)}
          </div>
        ) : (
          <div className="xvm-log">
            <div className="xvm-logh">Details</div>
            <div className="xvm-logb">
              {lines.map((d, i) => <div key={i}>{d}</div>)}
            </div>
          </div>
        )
      )}
    </div>
  );
}

function DimList({ result }) {
  const first = DIM_ORDER.find((k) => ['fail', 'warn'].includes(dimState(result.dimensions[k]))) || DIM_ORDER[0];
  const [sel, setSel] = useState(first);
  return (
    <div className="xvm-dos">
      <div className="xvm-dl">
        {DIM_ORDER.map((key, i) => {
          const dim = result.dimensions[key];
          const st = dimState(dim);
          const col = stateColor(st);
          return (
            <button type="button" key={key} className={'xvm-dr' + (sel === key ? ' on' : '')} onClick={() => setSel(key)}>
              <span className="xvm-n">{String(i + 1).padStart(2, '0')}</span>
              <span className="xvm-drt"><b>{DIM_META[key].short}</b><em>{DIM_META[key].hint}</em></span>
              <span className="xvm-drs" style={{ color: col }}>{dim?.available ? Math.round(dim.score * 100) : '–'}</span>
              <span className="xvm-rs" style={{ color: col, borderColor: col }}>{stateText(st)}</span>
            </button>
          );
        })}
      </div>
      <DimDetail dimKey={sel} dim={result.dimensions[sel]} />
    </div>
  );
}

function LabelWidget({ scanId, vulnerabilityIndex, patchId }) {
  const [status, setStatus] = useState('idle'); // idle | saving | good | bad | error
  const [errorMsg, setErrorMsg] = useState('');

  const submit = async (label) => {
    setStatus('saving');
    setErrorMsg('');
    try {
      await api.labelPatch(scanId, vulnerabilityIndex, patchId, label);
      setStatus(label === 1 ? 'good' : 'bad');
    } catch (e) {
      setStatus('error');
      setErrorMsg(e.message || 'Could not save label');
    }
  };

  if (status === 'good' || status === 'bad') {
    const good = status === 'good';
    return (
      <div className="xvm-lab done" style={{ borderColor: good ? 'rgba(43,227,124,.45)' : 'rgba(255,90,106,.45)', color: good ? '#7fd99b' : '#ff8a94' }}>
        <span>{good ? 'Labeled as a good patch' : 'Labeled as not a good patch'}. Saved for FFIPN retraining.</span>
        <button type="button" className="xvm-link" onClick={() => setStatus('idle')}>change</button>
      </div>
    );
  }
  return (
    <div className="xvm-lab">
      <span>Was this actually a good, safe patch? (helps FFIPN learn from real cases)</span>
      <div className="xvm-labbtns">
        <button type="button" className="xvm-b2 g" disabled={status === 'saving'} onClick={() => submit(1)}>Good patch</button>
        <button type="button" className="xvm-b2 r" disabled={status === 'saving'} onClick={() => submit(0)}>Not good</button>
      </div>
      {status === 'saving' && <span className="xvm-labmsg">Saving…</span>}
      {status === 'error' && <span className="xvm-labmsg" style={{ color: R }}>{errorMsg}</span>}
    </div>
  );
}

// One accepted patch: collapsible row + its FFIPN panel. Holds its own result so the
// header can show the verdict even while collapsed.
function PatchRow({ index, patch, vuln, fileName, scanId, vulnerabilityIndex, open, onToggle, view, onSendForRefinement }) {
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(true);
  const [error, setError] = useState(null);
  const [runFuzz, setRunFuzz] = useState(true);
  const [refineLoading, setRefineLoading] = useState(false);
  const [refineError, setRefineError] = useState(null);

  useEffect(() => {
    let cancelled = false;
    setChecking(true);
    setResult(null);
    api.getFFIPNResult(scanId, vulnerabilityIndex, patch.patch_id)
      .then((res) => { if (!cancelled) setResult(res); })
      .catch(() => { /* no earlier result: show the Run button */ })
      .finally(() => { if (!cancelled) setChecking(false); });
    return () => { cancelled = true; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId, vulnerabilityIndex, patch.patch_id]);

  const handleValidate = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.validatePatchFFIPN(scanId, vulnerabilityIndex, patch.patch_id, runFuzz);
      setResult(res);
    } catch (e) {
      setError(e.message || 'FFIPN validation failed');
    } finally {
      setLoading(false);
    }
  };

  const handleRefine = async () => {
    if (!result?.refinement_feedback || result?.refinement_exhausted) return;
    setRefineLoading(true);
    setRefineError(null);
    try {
      await api.regeneratePatches(scanId, vulnerabilityIndex, result.refinement_feedback, true);
      onSendForRefinement?.(scanId, vulnerabilityIndex);
    } catch (e) {
      setRefineError(e.message || 'Could not regenerate a new patch');
      setRefineLoading(false);
    }
  };

  const vm = result ? (VERDICT_META[result.verdict] || { color: NA, subtitle: '' }) : null;
  const pillText = checking ? 'CHECKING' : result ? `${String(result.verdict).toUpperCase()} · ${Math.round(result.trust_score)}` : 'NOT VALIDATED';
  const pillColor = vm ? vm.color : '#B8C7BF';
  const cColor = confColor(patch.confidence);

  return (
    <div className={'xvm-row' + (open ? ' open' : '')}>
      <button type="button" className="xvm-rh" onClick={onToggle} aria-expanded={open}>
        <span className="xvm-n">{String(index + 1).padStart(2, '0')}</span>
        <span className="xvm-rt">
          <b>{vuln ? vuln.vulnerability_type : `Vulnerability #${vulnerabilityIndex}`}</b>
          {vuln && <em>Line {vuln.line}</em>}
          <span className="xvm-tag">{patch.strategy_label}</span>
        </span>
        <span className="xvm-conf" style={{ color: cColor }}>{patch.confidence}% LLM conf.</span>
        <span className="xvm-pill" style={{ color: pillColor, borderColor: pillColor }}>{pillText}</span>
        <svg className="xvm-car" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6" /></svg>
      </button>

      {open && (
        <div className="xvm-body">
          <p className="xvm-meta">
            {fileName ? `${fileName} · ` : ''}vulnerability #{vulnerabilityIndex} · patch <code>{patch.patch_id}</code>
          </p>
          <p className="xvm-desc">{patch.description}</p>

          {checking && <p className="xvm-dim">Checking for a previous result…</p>}

          {!checking && !result && (
            <div className="xvm-run">
              <label className="xvm-fz">
                <input type="checkbox" checked={runFuzz} onChange={(e) => setRunFuzz(e.target.checked)} />
                <span>Include fuzz testing (slower, ~5-10s)</span>
              </label>
              <button type="button" className="xvm-btn" onClick={handleValidate} disabled={loading}>
                {loading ? 'Running 5-dimension validation…' : 'Run FFIPN Validation'}
              </button>
              {error && <p className="xvm-err">{error}</p>}
            </div>
          )}

          {!checking && result && (
            <>
              <div className="xvm-over">
                <Ring value={result.trust_score / 100} size={92} stroke={8} color={vm.color}>
                  <span className="xvm-ov"><b>{Math.round(result.trust_score)}</b><small>/100</small></span>
                </Ring>
                <div>
                  <div className="xvm-ovt">Overall Trust Score</div>
                  <div className="xvm-ovs" style={{ color: vm.color }}>{vm.subtitle}</div>
                  {result.new_vulnerability_introduced && (
                    <div className="xvm-newv">This patch appears to introduce a NEW vulnerability type. Forced to Reject.</div>
                  )}
                </div>
              </div>

              {view === 'rings' ? (
                <div className="xvm-rings">
                  {DIM_ORDER.map((key) => {
                    const dim = result.dimensions[key];
                    const st = dimState(dim);
                    const col = stateColor(st);
                    return (
                      <div className="xvm-rc" key={key}>
                        <Ring value={dim?.available ? dim.score : 0} size={64} stroke={6} color={col}>
                          <span className="xvm-rv">{dim?.available ? Math.round(dim.score * 100) : '–'}</span>
                        </Ring>
                        <b>{DIM_META[key].short}</b>
                        <span className="xvm-rs" style={{ color: col, borderColor: col }}>{stateText(st)}</span>
                        <span className="xvm-rh2">{DIM_META[key].hint}</span>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <DimList result={result} />
              )}

              {result.refinement_feedback && (
                <div className="xvm-ref">
                  <ul className="xvm-fbl">
                    {formatFeedback(result.refinement_feedback).map((it, i) => (
                      <li key={i}>{it.label && <b>{it.label}</b>}<span>{it.body}</span></li>
                    ))}
                  </ul>
                  <p className="xvm-refn">
                    Score is below the trustworthy threshold. This can send the issues above back to the LLM as
                    feedback so it drafts a better patch. This is the iterative feedback loop from the FFIPN design.
                  </p>
                  <div className="xvm-refb">
                    {typeof result.refinement_attempts_remaining === 'number' ? (
                      <span className="xvm-refc">
                        REFINEMENT ATTEMPTS {result.refinement_attempts_used} / {result.refinement_attempts_used + result.refinement_attempts_remaining}
                      </span>
                    ) : <span />}
                    <button
                      type="button" className="xvm-refbtn"
                      onClick={handleRefine}
                      disabled={refineLoading || result.refinement_exhausted}
                    >
                      {result.refinement_exhausted
                        ? 'Max refinement attempts reached'
                        : refineLoading ? 'Regenerating with feedback…' : 'Send back for refinement'}
                    </button>
                  </div>
                </div>
              )}

              <LabelWidget scanId={scanId} vulnerabilityIndex={vulnerabilityIndex} patchId={patch.patch_id} />

              <div className="xvm-foot">
                <button type="button" className="xvm-b2 g" onClick={handleValidate} disabled={loading}>
                  {loading ? 'Re-running…' : '↻ Re-run validation'}
                </button>
                <label className="xvm-fz">
                  <input type="checkbox" checked={runFuzz} onChange={(e) => setRunFuzz(e.target.checked)} />
                  <span>Include fuzz testing on next run (slower, ~5-10s)</span>
                </label>
              </div>
              {error && <p className="xvm-err">{error}</p>}
              {refineError && <p className="xvm-err">{refineError}</p>}
            </>
          )}
        </div>
      )}
    </div>
  );
}

export default function PatchValidationPage({ scans, focusPatch, onFocusConsumed, onSendForRefinement }) {
  const [selectedScanId, setSelectedScanId] = useState(focusPatch?.scan_id || '');
  const [allPatches, setAllPatches] = useState({});
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [openId, setOpenId] = useState(null);
  const [view, setView] = useState('rings');

  const sel = scans?.find((s) => s.scan_id === selectedScanId);
  const vulns = sel?.vulnerabilities || [];
  const fileName = sel?.file_name || sel?.fileName;

  const loadPatches = useCallback(async (scanId) => {
    if (!scanId) { setAllPatches({}); return; }
    setLoading(true);
    setError(null);
    try {
      const data = await api.listPatches(scanId);
      setAllPatches(data.patches || {});
    } catch (e) {
      setAllPatches({});
      setError(e.message || 'Could not load patches for this scan.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => { loadPatches(selectedScanId); }, [selectedScanId, loadPatches]);

  useEffect(() => {
    if (focusPatch?.scan_id) {
      setSelectedScanId(focusPatch.scan_id);
      onFocusConsumed?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusPatch]);

  const acceptedEntries = Object.entries(allPatches)
    .map(([vulnIndex, candidates]) => {
      const accepted = (candidates || []).find((c) => c.status === 'accepted');
      return accepted ? { vulnIndex: Number(vulnIndex), patch: accepted } : null;
    })
    .filter(Boolean)
    .sort((a, b) => a.vulnIndex - b.vulnIndex);

  const firstId = acceptedEntries[0]?.patch.patch_id;
  const hasOpen = acceptedEntries.some((e) => e.patch.patch_id === openId);
  useEffect(() => {
    if (acceptedEntries.length > 0 && !hasOpen) setOpenId(firstId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [firstId, hasOpen, acceptedEntries.length]);

  const n = acceptedEntries.length;

  return (
    <div className="xvm">
      <style>{CSS}</style>

      <div className="xvm-head">
        <div>
          <div className="xvm-eyebrow">Verification</div>
          <h1 className="xvm-title">Patch <span>Validation</span></h1>
          <div className="xvm-rule" />
          <p className="xvm-sub">
            FFIPN scores every accepted patch across 5 dimensions: syntax and AST, graph-based semantic re-detection,
            dependency and context impact, symbolic execution (KLEE), and dynamic fuzz testing.
          </p>
        </div>
        <div className="xvm-cnt">{String(n).padStart(2, '0')} ACCEPTED</div>
      </div>

      <div style={{ marginTop: 18 }}>
        <ScanSelect
          items={[...(scans || [])].reverse().slice(0, 20).map((s) => ({
            id: s.scan_id,
            label: (s.scan_id || '').replace('SCAN-', ''),
            count: s.total_vulnerabilities || 0,
          }))}
          value={selectedScanId}
          onChange={(id) => { setSelectedScanId(id); setOpenId(null); }}
        />
      </div>

      {loading && <div className="xvm-loading">Loading patches for this scan…</div>}
      {error && <div className="xvm-errbox">{error}</div>}

      {!loading && n > 0 && sel && (
        <p className="xvm-src">
          SOURCE FILE <b>{fileName || 'unknown'}</b> · SCAN <b>{sel.scan_id}</b> · {n} ACCEPTED PATCH{n !== 1 ? 'ES' : ''}
        </p>
      )}

      {!loading && selectedScanId && n === 0 && !error && (
        <div className="xvm-empty">
          No accepted patches yet for this scan.<br />
          Go to <strong>Patch Generation</strong>, generate candidates, and Accept one first.
        </div>
      )}

      {!selectedScanId && (
        <div className="xvm-empty">Select a scan above to see its accepted patches.</div>
      )}

      {!loading && n > 0 && (
        <div className="xvm-panel">
          <div className="xvm-ptop">
            <span><b>01</b>&nbsp;&nbsp; Accepted patches</span>
            <div className="xvm-vt" role="tablist">
              <button type="button" className={view === 'rings' ? 'on' : ''} onClick={() => setView('rings')}>Rings</button>
              <button type="button" className={view === 'detail' ? 'on' : ''} onClick={() => setView('detail')}>Detailed</button>
            </div>
          </div>
          {acceptedEntries.map(({ vulnIndex, patch }, i) => (
            <PatchRow
              key={patch.patch_id}
              index={i}
              patch={patch}
              vuln={vulns[vulnIndex]}
              fileName={fileName}
              scanId={selectedScanId}
              vulnerabilityIndex={vulnIndex}
              open={openId === patch.patch_id}
              onToggle={() => setOpenId(openId === patch.patch_id ? null : patch.patch_id)}
              view={view}
              onSendForRefinement={onSendForRefinement}
            />
          ))}
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvm { font-family: var(--sans); color: #fff; }
.xvm p, .xvm h1 { margin: 0; }
.xvm button { font-family: inherit; color: inherit; }
.xvm button:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvm-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvm-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvm-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvm-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvm-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; max-width: 780px; line-height: 1.55; }
.xvm-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvm-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }
.xvm-src { font-family: var(--mono); font-size: 11px; color: var(--mute); margin-top: 12px !important; letter-spacing: .04em; }
.xvm-src b { color: var(--g); font-weight: 400; }
.xvm-loading { color: var(--g); font-size: 13px; padding: 22px 0; text-align: center; }
.xvm-errbox { margin-top: 14px; padding: 12px 14px; border: 1px solid rgba(255,90,106,.5); background: rgba(255,90,106,.07); color: #FF8A94; font-size: 13px; }
.xvm-empty { color: var(--mute); font-size: 13.5px; text-align: center; padding: 48px 20px; line-height: 1.7; }
.xvm-empty strong { color: var(--g); font-weight: 600; }

.xvm-panel { margin-top: 14px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
.xvm-ptop { display: flex; justify-content: space-between; align-items: center; gap: 12px; padding: 12px 16px; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); }
.xvm-ptop b { color: var(--g); }
.xvm-vt { display: flex; border: 1px solid var(--g-dim); background: #030705; }
.xvm-vt button { background: none; border: 0; border-right: 1px solid var(--g-dim); height: 36px; min-width: 96px; padding: 0 16px; font-family: var(--mono); font-size: 11px; letter-spacing: .12em; text-transform: uppercase; color: var(--mute); cursor: pointer; }
.xvm-vt button:last-child { border-right: 0; }
.xvm-vt button.on { color: var(--g); background: #06281A; box-shadow: inset 0 -2px 0 var(--g); }

.xvm-row { border-top: 1px solid #0b1a12; }
.xvm-row.open { background: #040C08; border-bottom: 1px solid var(--g-dim); }
.xvm-rh { width: 100%; display: grid; grid-template-columns: 34px minmax(0,1fr) auto auto 18px; gap: 14px; align-items: center; padding: 15px 18px; background: none; border: 0; text-align: left; cursor: pointer; }
.xvm-rh:hover, .xvm-row.open .xvm-rh { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvm-n { font-family: var(--mono); font-size: 11px; color: #3d5246; }
.xvm-row.open .xvm-n { color: var(--g); }
.xvm-rt { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; min-width: 0; }
.xvm-rt b { font-size: 14.5px; font-weight: 600; }
.xvm-rt em { font-style: normal; font-size: 12px; color: #6f8478; }
.xvm-tag { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; color: var(--g); border: 1px solid rgba(43,227,124,.45); display: inline-flex; align-items: center; height: 24px; padding: 0 9px; box-sizing: border-box; }
.xvm-conf { font-family: var(--mono); font-size: 11.5px; white-space: nowrap; width: 112px; text-align: right; }
.xvm-pill { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; border: 1px solid; display: inline-flex; align-items: center; justify-content: center; height: 26px; width: 156px; box-sizing: border-box; white-space: nowrap; }
.xvm-car { color: #3d5246; transition: transform .15s; }
.xvm-row.open .xvm-car { transform: rotate(180deg); color: var(--g); }

.xvm-body { padding: 6px 20px 20px 66px; }
.xvm-meta { font-family: var(--mono); font-size: 11px; color: #6f8478; word-break: break-all; }
.xvm-meta code { color: var(--g); }
.xvm-desc { font-size: 13px; color: #C8D6CE; line-height: 1.6; margin-top: 8px !important; }
.xvm-dim { color: var(--mute); font-size: 12.5px; margin-top: 14px !important; }
.xvm-run { margin-top: 14px; display: flex; flex-direction: column; gap: 12px; align-items: flex-start; }
.xvm-fz { display: flex; align-items: center; gap: 8px; color: var(--mute); font-size: 12.5px; cursor: pointer; }
.xvm-fz input { accent-color: #2BE37C; }
.xvm-btn { display: inline-flex; background: #04150C; color: var(--g); border: 1px solid var(--g); font-family: var(--mono); font-weight: 700; font-size: 11.5px; letter-spacing: .14em; text-transform: uppercase; align-items: center; justify-content: center; height: 40px; min-width: 250px; padding: 0 18px; box-sizing: border-box; cursor: pointer; }
.xvm-btn:disabled { opacity: .55; cursor: default; }
.xvm-err { color: var(--c, #FF5A6A); font-size: 12px; margin-top: 10px !important; color: #FF5A6A; }

.xvm-over { margin-top: 16px; display: flex; align-items: center; gap: 22px; flex-wrap: wrap; border: 1px solid var(--g-dim); background: #030705; padding: 18px 22px; }
.xvm-ring { position: relative; flex-shrink: 0; }
.xvm-ring svg { transform: rotate(-90deg); display: block; }
.xvm-ringin { position: absolute; inset: 0; display: flex; align-items: center; justify-content: center; font-family: var(--mono); font-weight: 700; }
.xvm-ov { text-align: center; line-height: 1; }
.xvm-ov b { display: block; font-size: 26px; }
.xvm-ov small { display: block; font-size: 9px; color: #6f8478; margin-top: 3px; font-weight: 400; }
.xvm-ovt { font-size: 16px; font-weight: 700; }
.xvm-ovs { font-size: 12.5px; margin-top: 4px; }
.xvm-newv { color: #FF5A6A; font-size: 12px; font-weight: 600; margin-top: 8px; }

.xvm-rings { margin-top: 12px; display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); border: 1px solid var(--g-dim); background: #030705; }
.xvm-rc { padding: 14px 8px; text-align: center; border-right: 1px solid var(--g-dim); display: flex; flex-direction: column; align-items: center; gap: 6px; }
.xvm-rc:last-child { border-right: 0; }
.xvm-rc b { font-size: 12.5px; }
.xvm-rv { font-size: 15px; }
.xvm-rs { font-family: var(--mono); font-size: 9.5px; font-weight: 700; letter-spacing: .1em; border: 1px solid; display: inline-flex; align-items: center; justify-content: center; height: 20px; width: 64px; box-sizing: border-box; }
.xvm-rh2 { font-size: 10.5px; color: #6f8478; line-height: 1.35; }

.xvm-dos { margin-top: 12px; display: grid; grid-template-columns: 320px minmax(0,1fr); border: 1px solid var(--g-dim); background: #030705; }
.xvm-dl { border-right: 1px solid var(--g-dim); }
.xvm-dr { width: 100%; display: grid; grid-template-columns: 26px minmax(0,1fr) 34px 64px; gap: 10px; align-items: center; padding: 13px 14px; background: none; border: 0; border-top: 1px solid #0b1a12; text-align: left; cursor: pointer; }
.xvm-dr:first-child { border-top: 0; }
.xvm-dr:hover, .xvm-dr.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvm-dr.on .xvm-n { color: var(--g); }
.xvm-drt { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.xvm-drt b { font-size: 13px; font-weight: 600; }
.xvm-drt em { font-style: normal; font-size: 10.5px; color: #6f8478; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.xvm-drs { font-family: var(--mono); font-size: 13px; font-weight: 700; text-align: right; }
.xvm-dd { padding: 18px 22px; display: flex; flex-direction: column; gap: 12px; min-width: 0; }
.xvm-ddh { display: flex; justify-content: space-between; align-items: flex-start; gap: 14px; }
.xvm-ddn { display: flex; align-items: center; gap: 9px; font-size: 17px; font-weight: 700; color: var(--g); }
.xvm-ddhint { font-size: 12px; color: #6f8478; margin-top: 4px; }
.xvm-ddbig { font-size: 52px; font-weight: 700; line-height: 1; color: transparent; -webkit-text-stroke: 1.4px var(--g); font-family: var(--sans); }
.xvm-ddrow { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.xvm-ddstat { font-size: 13px; color: #C8D6CE; line-height: 1.5; min-width: 0; word-break: break-word; }
.xvm-log { border: 1px solid #0b1a12; background: #020403; }
.xvm-logh { font-family: var(--mono); font-size: 10px; letter-spacing: .16em; text-transform: uppercase; color: #6f8478; padding: 8px 12px; border-bottom: 1px solid #0b1a12; }
.xvm-logb { max-height: 200px; overflow: auto; padding: 10px 12px; display: flex; flex-direction: column; gap: 6px; }
.xvm-st { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .08em; border: 1px solid; display: inline-flex; align-items: center; justify-content: center; height: 24px; min-width: 84px; padding: 0 10px; box-sizing: border-box; white-space: nowrap; }
.xvm-dcnote { font-size: 11.5px; color: #6f8478; line-height: 1.6; }
.xvm-logb div { font-family: var(--mono); font-size: 11.5px; line-height: 1.55; color: var(--mute); padding-left: 10px; border-left: 2px solid var(--g-dim); white-space: pre-wrap; word-break: break-word; }
.xvm-box { background: #020403; border: 1px solid #0b1a12; padding: 10px; display: flex; flex-direction: column; gap: 4px; }
.xvm-chk { display: flex; gap: 6px; font-size: 11.5px; color: #8a97a8; }
.xvm-chk.ok { color: #7fd99b; }
.xvm-mini { display: flex; align-items: flex-end; gap: 5px; height: 38px; }
.xvm-mini i { flex: 1; display: block; }
.xvm-tbl { background: #020403; border: 1px solid #0b1a12; font-size: 12px; }
.xvm-tr { display: flex; justify-content: space-between; padding: 7px 10px; color: #C8D6CE; }
.xvm-tr.h { color: #6f8478; font-size: 10px; text-transform: uppercase; border-bottom: 1px solid #0b1a12; }
.xvm-trn { padding: 0 10px 8px; color: #6f8478; font-size: 11px; line-height: 1.5; }

.xvm-ref { margin-top: 14px; border: 1px solid rgba(255,209,102,.4); background: rgba(255,209,102,.05); padding: 14px 16px; }
.xvm-reft { color: #FFD166; font-size: 12.5px; line-height: 1.6; }
.xvm-fbl { margin: 0; padding: 0; list-style: none; display: flex; flex-direction: column; gap: 8px; }
.xvm-fbl li { font-size: 12.5px; line-height: 1.55; color: #C8D6CE; padding-left: 12px; border-left: 2px solid rgba(255,209,102,.55); }
.xvm-fbl b { display: block; color: #FFD166; font-weight: 600; margin-bottom: 1px; }
.xvm-fbl span { font-family: var(--mono); font-size: 11.5px; color: var(--mute); word-break: break-word; }
.xvm-refn { color: var(--mute); font-size: 11.5px; line-height: 1.55; margin-top: 8px !important; }
.xvm-refb { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 12px; }
.xvm-refc { font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: .06em; }
.xvm-refbtn { background: #1a1405; color: #FFD166; border: 1px solid rgba(255,209,102,.55); font-family: var(--mono); font-weight: 700; font-size: 11px; letter-spacing: .12em; text-transform: uppercase; display: inline-flex; align-items: center; justify-content: center; height: 38px; min-width: 250px; padding: 0 14px; box-sizing: border-box; cursor: pointer; }
.xvm-refbtn:disabled { color: #6f8478; border-color: #1c2a22; background: #030705; cursor: default; }

.xvm-lab { margin-top: 14px; display: flex; align-items: center; gap: 12px; flex-wrap: wrap; border: 1px solid var(--g-dim); background: #030705; padding: 12px 14px; font-size: 12.5px; color: var(--mute); }
.xvm-lab > span:first-child { flex: 1 1 280px; min-width: 0; }
.xvm-lab.done { justify-content: space-between; }
.xvm-labbtns { display: flex; gap: 8px; margin-left: auto; }
.xvm-labmsg { width: 100%; font-size: 11.5px; color: #6f8478; }
.xvm-b2 { background: none; font-family: var(--mono); font-size: 11px; letter-spacing: .12em; text-transform: uppercase; border: 1px solid var(--g-dim); display: inline-flex; align-items: center; justify-content: center; height: 38px; min-width: 172px; padding: 0 14px; box-sizing: border-box; color: #B8C7BF; cursor: pointer; white-space: nowrap; }
.xvm-b2.g { color: var(--g); border-color: rgba(43,227,124,.5); }
.xvm-b2.r { color: #FF5A6A; border-color: rgba(255,90,106,.45); }
.xvm-b2:disabled { opacity: .55; cursor: default; }
.xvm-link { background: none; border: 0; color: #6f8478; font-size: 11.5px; text-decoration: underline; cursor: pointer; }
.xvm-foot { margin-top: 12px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }

@media (max-width: 900px) {
  .xvm-dos { grid-template-columns: 1fr; }
  .xvm-dl { border-right: 0; border-bottom: 1px solid var(--g-dim); }
  .xvm-rh { grid-template-columns: 30px minmax(0,1fr) auto 16px; }
  .xvm-conf { display: none; }
  .xvm-body { padding-left: 20px; }
}
`;
