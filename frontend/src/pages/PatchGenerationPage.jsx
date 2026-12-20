import { useState, useEffect, useCallback, useRef } from 'react';
import api from '../services/api';

const ICONS = {
  copy: <path d="M9 9h10v10H9zM5 15V5h10" />,
  x: <path d="M18 6L6 18M6 6l12 12" />,
  check: <path d="M5 12l5 5 9-10" />,
  warn: <><path d="M12 3l10 18H2z" /><path d="M12 10v5M12 18v.01" /></>,
  chevron: <path d="M9 18l6-6-6-6" />,
};

function Ico({ name, size = 14 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {ICONS[name]}
    </svg>
  );
}

const pad2 = (n) => String(n).padStart(2, '0');

function confColor(score) {
  if (score >= 85) return '#2BE37C';
  if (score >= 60) return '#FFD166';
  return '#FF5A6A';
}

function DiffPane({ title, changes, side }) {
  const rows = changes.filter((c) => (side === 'left' ? c.type !== 'added' : c.type !== 'removed'));
  return (
    <div className="xvp-dpane">
      <div className="xvp-lbl">{title}</div>
      <div className="xvp-code">
        {rows.map((c, i) => {
          const prefix = c.type === 'removed' ? '-' : c.type === 'added' ? '+' : ' ';
          return (
            <div key={i} className={'xvp-dl ' + (c.type === 'removed' ? 'rm' : c.type === 'added' ? 'ad' : '')}>
              <span className="xvp-pfx">{prefix}</span>{c.content}
            </div>
          );
        })}
      </div>
    </div>
  );
}

function PatchDetail({ patch, scanId, vulnerabilityIndex, onStatusChange, onProceedToValidation }) {
  const [showWhy, setShowWhy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [copied, setCopied] = useState(false);

  const doAction = async (action) => {
    setBusy(true);
    setErr(null);
    try {
      if (action === 'accept') await api.acceptPatch(scanId, vulnerabilityIndex, patch.patch_id);
      else await api.rejectPatch(scanId, vulnerabilityIndex, patch.patch_id);
      await onStatusChange();
    } catch (e) {
      setErr(e.message || String(e));
    } finally {
      setBusy(false);
    }
  };

  const copyPatch = async () => {
    try {
      await navigator.clipboard.writeText(patch.patched_code || '');
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch (e) {
      setErr('Clipboard blocked by browser — select and copy the PATCHED text manually.');
    }
  };

  const statusLine =
    patch.status === 'accepted' ? { text: '✓ Accepted', cls: 'ok' } :
    patch.status === 'rejected' ? { text: '✗ Rejected', cls: 'no' } :
    { text: 'Not yet reviewed', cls: '' };

  return (
    <div className="xvp-detail">
      <div className="xvp-dhead">
        <span className="xvp-tag">{patch.strategy_label}</span>
        {patch.template_used && (
          <span className="xvp-tpl">· follows known-safe pattern for {patch.template_used}()</span>
        )}
      </div>

      <p className="xvp-desc">{patch.description}</p>

      {patch.confidence_signals?.length > 0 && (
        <div className="xvp-whywrap">
          <button type="button" className={'xvp-why' + (showWhy ? ' open' : '')} aria-expanded={showWhy} onClick={() => setShowWhy(!showWhy)}>
            <Ico name="chevron" size={12} /> why this score?
          </button>
          {showWhy && (
            <ul className="xvp-signals">
              {patch.confidence_signals.map((s, i) => <li key={i}>{s}</li>)}
            </ul>
          )}
        </div>
      )}

      <div className="xvp-diff">
        <DiffPane title="Original (vulnerable)" changes={patch.diff?.changes || []} side="left" />
        <DiffPane title="Patched" changes={patch.diff?.changes || []} side="right" />
      </div>

      {err && (
        <div className="xvp-err" role="alert"><Ico name="warn" size={15} /><span>{err}</span></div>
      )}

      <div className="xvp-act">
        <span className={'xvp-status ' + statusLine.cls}>{statusLine.text}</span>
        <div className="xvp-btns">
          <button type="button" className="xvp-b2" onClick={copyPatch}>
            <Ico name="copy" size={13} /> {copied ? 'Copied!' : 'Copy Patch'}
          </button>
          <button type="button" className="xvp-b2 r" onClick={() => doAction('reject')} disabled={busy}>
            <Ico name="x" size={13} /> Reject
          </button>
          <button type="button" className="xvp-go" onClick={() => doAction('accept')} disabled={busy}>
            <Ico name="check" size={13} /> Accept
          </button>
        </div>
      </div>

      {patch.status === 'accepted' && (
        <div className="xvp-valbox">
          <span>Run this patch through the 5-dimension FFIPN scoring.</span>
          <button type="button" className="xvp-btn sm" onClick={() => onProceedToValidation?.(scanId, vulnerabilityIndex)}>
            Validate this patch <span aria-hidden="true">→</span>
          </button>
        </div>
      )}
    </div>
  );
}

export default function PatchGenerationPage({ scans, pendingFinding, onFindingConsumed, onProceedToValidation }) {
  const [selectedScanId, setSelectedScanId] = useState(pendingFinding?.scan_id || '');
  const [selectedVulnIndex, setSelectedVulnIndex] = useState(
    pendingFinding?.vulnerability_index ?? null
  );
  const [deepVerification, setDeepVerification] = useState(false);
  const [candidates, setCandidates] = useState(null);
  const [candidatesContext, setCandidatesContext] = useState(null); // {scanId, vulnIndex} the CURRENT candidates actually belong to
  const [, setMeta] = useState(null);
  const [allPatches, setAllPatches] = useState({}); // { vulnerability_index: [candidates] } — "recent patches"
  const [patchesLoaded, setPatchesLoaded] = useState(false); // has the initial listPatches() call for this scan resolved yet
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [candIdx, setCandIdx] = useState(0);
  const autoConsumedRef = useRef(false); // guards the pendingFinding auto-action to run only once per mount

  const sel = scans?.find((s) => s.scan_id === selectedScanId);
  const vulns = sel?.vulnerabilities || [];

  // Pull any already-generated patches for this scan (the "recent patches" list)
  const loadExisting = useCallback(async (scanId) => {
    if (!scanId) { setPatchesLoaded(true); return; }
    setPatchesLoaded(false);
    try {
      const data = await api.listPatches(scanId);
      setAllPatches(data.patches || {});
    } catch {
      setAllPatches({});
    } finally {
      setPatchesLoaded(true);
    }
  }, []);

  useEffect(() => {
    if (pendingFinding?.scan_id) {
      setSelectedScanId(pendingFinding.scan_id);
      setSelectedVulnIndex(pendingFinding.vulnerability_index ?? null);
    }
  }, [pendingFinding]);

  useEffect(() => { loadExisting(selectedScanId); }, [selectedScanId, loadExisting]);

  // If this vulnerability already has patches (from a previous generate call), show them right away
  useEffect(() => {
    if (selectedVulnIndex !== null && allPatches[selectedVulnIndex]) {
      setCandidates(allPatches[selectedVulnIndex]);
      setCandidatesContext({ scanId: selectedScanId, vulnIndex: selectedVulnIndex });
    } else if (selectedVulnIndex !== null) {
      setCandidates(null); // not generated yet for this vuln — show the Generate button
      setCandidatesContext(null);
    }
  }, [selectedVulnIndex, allPatches, selectedScanId]);

  // New vulnerability or new scan -> look at the first candidate again
  useEffect(() => { setCandIdx(0); }, [selectedScanId, selectedVulnIndex]);

  const generate = async () => {
    if (!selectedScanId || selectedVulnIndex === null) return;
    setLoading(true);
    setError(null);
    try {
      const data = await api.generatePatches(selectedScanId, selectedVulnIndex, deepVerification);
      setMeta(data);
      setCandidates(data.candidates || []);
      setCandidatesContext({ scanId: selectedScanId, vulnIndex: selectedVulnIndex });
      setCandIdx(0);
      await loadExisting(selectedScanId);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  // Arrived here from Validation's "Proceed to Patch Generation": wait
  // until we know whether this vulnerability ALREADY has patches
  // (patchesLoaded) before deciding anything — otherwise this would
  // fire before allPatches has loaded and generate a brand-new set
  // even when candidates already exist. Runs at most once per mount
  // (autoConsumedRef), and always tells the parent to clear
  // pendingFinding afterward — otherwise switching away and back to
  // this tab would silently re-trigger a fresh LLM generation every
  // time, since the parent (Dashboard) never unmounts and keeps
  // pendingFinding set.
  useEffect(() => {
    if (!pendingFinding?.scan_id || pendingFinding?.vulnerability_index === null || pendingFinding?.vulnerability_index === undefined) return;
    if (autoConsumedRef.current) return;
    if (!patchesLoaded) return;

    autoConsumedRef.current = true;
    const alreadyHasPatches = !!allPatches[pendingFinding.vulnerability_index];
    if (!alreadyHasPatches) {
      generate();
    }
    onFindingConsumed?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingFinding, patchesLoaded, allPatches]);

  const regenerate = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.regeneratePatches(selectedScanId, selectedVulnIndex, null, deepVerification);
      setCandidates(data.candidates || []);
      setCandidatesContext({ scanId: selectedScanId, vulnIndex: selectedVulnIndex });
      setCandIdx(0);
      await loadExisting(selectedScanId);
    } catch (e) {
      setError(e.message);
    } finally {
      setLoading(false);
    }
  };

  const refreshAfterAction = async () => {
    await loadExisting(selectedScanId);
    try {
      const data = await api.listPatches(selectedScanId);
      if (selectedVulnIndex !== null && data.patches?.[selectedVulnIndex]) {
        setCandidates(data.patches[selectedVulnIndex]);
      }
    } catch { /* ignore */ }
  };

  const showCandidates = !loading && candidates && candidatesContext
    && candidatesContext.scanId === selectedScanId && candidatesContext.vulnIndex === selectedVulnIndex;
  const curPatch = showCandidates ? (candidates[candIdx] || candidates[0]) : null;
  const curVuln = selectedVulnIndex !== null ? vulns[selectedVulnIndex] : null;

  return (
    <div className="xvp">
      <style>{CSS}</style>

      <div className="xvp-head">
        <div>
          <div className="xvp-eyebrow">Remediation</div>
          <h1 className="xvp-title">Patch <span>Generation</span></h1>
          <div className="xvp-rule" />
          <p className="xvp-sub">A local LLM proposes 2–3 candidate fixes per vulnerability, guided by known secure patterns</p>
        </div>
        <div className="xvp-cnt">{pad2(scans?.length || 0)} {(scans?.length || 0) === 1 ? 'Scan' : 'Scans'}</div>
      </div>

      {/* 01 Scan + 02 Vulnerability — two panels */}
      <div className="xvp-pick">
        <div className="xvp-pcol">
          <div className="xvp-ph"><span><b>01</b>&nbsp;&nbsp; Scan</span><span>{(scans || []).length}</span></div>
          <div className="xvp-plist">
            {[...(scans || [])].reverse().slice(0, 20).map((s, i) => {
              const isSelected = s.scan_id === selectedScanId;
              const n = s.total_vulnerabilities || 0;
              return (
                <button
                  type="button" key={s.scan_id}
                  className={'xvp-prow' + (isSelected ? ' on' : '')}
                  onClick={() => { setSelectedScanId(s.scan_id); setSelectedVulnIndex(null); setCandidates(null); setCandidatesContext(null); setError(null); }}
                >
                  <span className="xvp-pno">{pad2(i + 1)}</span>
                  <span className="xvp-ptxt">
                    <span className="xvp-pn1">{(s.scan_id || '').replace('SCAN-', '')}</span>
                    <span className="xvp-pn2">{s.file_name || s.fileName || ''}</span>
                  </span>
                  <b className={n > 0 ? 'r' : 'g'}>{n}</b>
                </button>
              );
            })}
          </div>
        </div>
        <div className="xvp-pcol">
          <div className="xvp-ph"><span><b>02</b>&nbsp;&nbsp; Vulnerability to patch</span><span>{sel ? vulns.length + ' found' : ''}</span></div>
          <div className="xvp-plist">
            {!sel && <p className="xvp-pnone">Pick a scan on the left.</p>}
            {sel && vulns.length === 0 && <p className="xvp-pnone">No vulnerabilities in this scan.</p>}
            {sel && vulns.map((v, i) => {
              const isSelected = i === selectedVulnIndex;
              const hasPatches = !!allPatches[i];
              return (
                <button
                  type="button" key={i}
                  className={'xvp-prow' + (isSelected ? ' on' : '')}
                  onClick={() => { setSelectedVulnIndex(i); setError(null); }}
                >
                  <span className="xvp-pno">{pad2(i + 1)}</span>
                  <span className="xvp-ptxt">
                    <span className="xvp-pn1">{v.vulnerability_type}</span>
                    <span className="xvp-pn2">LINE {v.line}</span>
                  </span>
                  {hasPatches ? <span className="xvp-dot" title="Patches generated">●</span> : <span />}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Selected vuln info + generate controls */}
      {curVuln && (
        <div className="xvp-ctrl">
          <div className="xvp-cinfo">
            <div className="xvp-ctitle">{curVuln.vulnerability_type} · Line {curVuln.line}</div>
            <div className="xvp-ccode">{curVuln.code}</div>
          </div>
          <div className="xvp-cright">
            <label className="xvp-chk">
              <input type="checkbox" checked={deepVerification} onChange={(e) => setDeepVerification(e.target.checked)} />
              <span className="xvp-box" aria-hidden="true">{deepVerification && <Ico name="check" size={11} />}</span>
              Deep verification (re-runs KLEE per patch, slower)
            </label>
            <button type="button" className="xvp-btn" onClick={candidates ? regenerate : generate} disabled={loading}>
              {loading ? 'Generating…' : candidates ? <>↻ Regenerate</> : <>Generate Patches <span aria-hidden="true">↗</span></>}
            </button>
          </div>
        </div>
      )}

      {loading && (
        <div className="xvp-loading" role="status">
          <p>Running the local LLM (Ollama) to draft candidate patches — this can take a few minutes on CPU, please wait…</p>
          <div className="xvp-prog"><i /></div>
        </div>
      )}

      {error && (
        <div className="xvp-errbox" role="alert">
          <div className="xvp-errrow"><Ico name="warn" size={15} /><span>{error}</span></div>
          {error.toLowerCase().includes('ollama') && (
            <div className="xvp-hint">
              Make sure Ollama is running and the model is pulled: <code>ollama pull qwen2.5-coder:7b</code>
            </div>
          )}
        </div>
      )}

      {/* 03 Candidate compare */}
      {showCandidates && candidates.length > 0 && (
        <>
          <div className="xvp-sec"><span><b>03</b>&nbsp;&nbsp; Candidate patches</span><span>{candidates.length} {candidates.length === 1 ? 'candidate' : 'candidates'}</span></div>
          <div className="xvp-cmp" style={{ gridTemplateColumns: `repeat(${Math.min(candidates.length, 3)}, minmax(0, 1fr))` }}>
            {candidates.map((c, i) => {
              const color = confColor(c.confidence);
              const on = curPatch === c;
              return (
                <button type="button" key={c.patch_id} className={'xvp-cc' + (on ? ' on' : '')} aria-pressed={on} onClick={() => setCandIdx(i)}>
                  <span className="xvp-ccl">{pad2(i + 1)} {c.strategy_label}</span>
                  <span className="xvp-big" style={{ WebkitTextStroke: `1.4px ${color}` }}>{c.confidence}%</span>
                  <span className="xvp-bar"><i style={{ width: `${c.confidence}%`, background: color }} /></span>
                  <span className={'xvp-cst ' + (c.status || '')}>
                    {c.status === 'accepted' ? '✓ Accepted' : c.status === 'rejected' ? '✗ Rejected' : 'Not yet reviewed'}
                  </span>
                </button>
              );
            })}
          </div>
          {curPatch && (
            <div className="xvp-panel">
              <PatchDetail
                key={curPatch.patch_id}
                patch={curPatch}
                scanId={candidatesContext.scanId}
                vulnerabilityIndex={candidatesContext.vulnIndex}
                onStatusChange={refreshAfterAction}
                onProceedToValidation={onProceedToValidation}
              />
            </div>
          )}
        </>
      )}

      {showCandidates && candidates.length === 0 && (
        <div className="xvp-empty">No candidate patches were returned for this vulnerability.</div>
      )}

      {sel && selectedVulnIndex === null && !loading && (
        <div className="xvp-empty">Pick a vulnerability from the list to see or generate its patches.</div>
      )}

      {!selectedScanId && (
        <div className="xvp-empty">Select a scan, then a vulnerability, to generate patches.</div>
      )}
    </div>
  );
}

const CSS = `
.xvp { font-family: var(--sans); color: #fff; }
.xvp p, .xvp h1, .xvp ul { margin: 0; }
.xvp button { font-family: inherit; color: inherit; }
.xvp button:focus-visible, .xvp input:focus-visible + .xvp-box { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvp-eyebrow { font-family: var(--mono); font-size: 11px; letter-spacing: .22em; text-transform: uppercase; color: var(--g); }
.xvp-title { font-size: 30px; font-weight: 700; letter-spacing: -.01em; margin-top: 8px !important; }
.xvp-title span { color: transparent; -webkit-text-stroke: 1.3px var(--g); }
.xvp-rule { width: 120px; height: 2px; background: var(--g); margin-top: 14px; }
.xvp-sub { color: var(--mute); font-size: 13.5px; margin-top: 12px !important; }
.xvp-head { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; flex-wrap: wrap; }
.xvp-cnt { font-family: var(--mono); font-size: 11px; letter-spacing: .2em; color: var(--mute); text-transform: uppercase; }
.xvp-sec { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); padding: 10px 0 8px; margin-top: 18px; }
.xvp-sec b { color: var(--g); }

.xvp-pick { display: grid; grid-template-columns: 1fr 1fr; margin-top: 18px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); }
@media (max-width: 900px) { .xvp-pick { grid-template-columns: 1fr; } .xvp-pcol:first-child { border-right: none !important; border-bottom: 1px solid var(--g-dim); } }
.xvp-pcol:first-child { border-right: 1px solid var(--g-dim); }
.xvp-ph { display: flex; justify-content: space-between; font-family: var(--mono); font-size: 11px; letter-spacing: .2em; text-transform: uppercase; color: var(--mute); padding: 13px 16px 11px; }
.xvp-ph b { color: var(--g); }
.xvp-plist { max-height: 300px; overflow-y: auto; }
.xvp-prow { display: grid; grid-template-columns: 30px 1fr auto; gap: 10px; align-items: center; width: 100%; text-align: left; padding: 12px 16px; background: transparent; border: none; border-top: 1px solid #0b1a12; cursor: pointer; transition: background .15s; }
.xvp-prow:hover { background: rgba(43,227,124,.05); }
.xvp-prow.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvp-pno { font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvp-ptxt { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.xvp-pn1 { font-size: 14px; font-weight: 600; color: #B8C7BF; word-break: break-all; }
.xvp-prow.on .xvp-pn1 { color: #fff; }
.xvp-pn2 { font-family: var(--mono); font-size: 10.5px; color: var(--mute); letter-spacing: .06em; }
.xvp-prow b { font-family: var(--mono); font-size: 12.5px; }
.xvp-prow b.r { color: #FF5A6A; }
.xvp-prow b.g { color: #2BE37C; }
.xvp-pnone { color: var(--mute); font-size: 13px; padding: 18px 16px; }
.xvp-chips { display: flex; gap: 8px; flex-wrap: wrap; }
.xvp-chip { font-family: var(--mono) !important; font-size: 11.5px; color: var(--mute) !important; border: 1px solid var(--g-dim); padding: 8px 12px; background: #030705; cursor: pointer; transition: border-color .15s, background .15s; }
.xvp-chip b { margin-left: 8px; }
.xvp-chip:hover { border-color: rgba(43,227,124,.5); }
.xvp-chip.on { border-color: var(--g); color: var(--g) !important; background: #06281A; }
.xvp-vchip { font-size: 12.5px; color: var(--mute) !important; border: 1px solid var(--g-dim); padding: 9px 14px; background: #030705; cursor: pointer; transition: border-color .15s, background .15s; }
.xvp-vchip:hover { border-color: rgba(43,227,124,.5); color: #fff !important; }
.xvp-vchip.on { border-color: var(--g); color: var(--g) !important; background: #06281A; }
.xvp-dot { color: var(--g); margin-left: 8px; font-size: 10px; }

.xvp-ctrl { display: flex; justify-content: space-between; align-items: center; gap: 14px; flex-wrap: wrap; margin-top: 16px; padding: 14px 18px; background: var(--panel); border: 1px solid var(--g-dim); }
.xvp-ctitle { font-weight: 700; font-size: 15px; }
.xvp-ccode { font-family: var(--mono); font-size: 12px; color: var(--mute); margin-top: 4px; word-break: break-all; }
.xvp-cright { display: flex; align-items: center; gap: 16px; flex-wrap: wrap; }
.xvp-chk { display: flex; align-items: center; gap: 9px; font-size: 12.5px; color: var(--mute); cursor: pointer; }
.xvp-chk input { position: absolute; opacity: 0; width: 0; height: 0; }
.xvp-box { width: 15px; height: 15px; border: 1px solid #3d5246; display: inline-flex; align-items: center; justify-content: center; color: var(--g); background: #030705; }
.xvp-chk input:checked + .xvp-box { border-color: var(--g); background: #06281A; }
.xvp-btn { display: inline-flex; align-items: center; gap: 10px; background: #04150C; color: var(--g) !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 12px; letter-spacing: .14em; text-transform: uppercase; padding: 11px 18px; cursor: pointer; transition: background .15s, box-shadow .15s; }
.xvp-btn.sm { font-size: 11px; padding: 9px 14px; letter-spacing: .1em; }
.xvp-btn:hover:not(:disabled) { background: #072A1A; box-shadow: 0 0 18px rgba(43,227,124,.28); }
.xvp-btn:disabled { opacity: .5; cursor: not-allowed; }

.xvp-loading { margin-top: 14px; border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); background: var(--panel); padding: 16px 20px; }
.xvp-loading p { color: var(--g); font-size: 13px; }
.xvp-prog { height: 3px; background: #0b1a12; margin-top: 12px; overflow: hidden; }
.xvp-prog i { display: block; width: 35%; height: 100%; background: var(--g); animation: xvpslide 1.4s ease-in-out infinite; }
@keyframes xvpslide { 0% { margin-left: -35%; } 100% { margin-left: 100%; } }
.xvp-errbox { margin-top: 14px; border: 1px solid rgba(255,90,106,.45); background: rgba(255,90,106,.07); color: #FF8A94; padding: 11px 14px; font-size: 13.5px; }
.xvp-errrow { display: flex; align-items: center; gap: 10px; }
.xvp-hint { margin-top: 8px; color: #FFD166; font-size: 12.5px; }
.xvp-hint code { font-family: var(--mono); background: #030705; border: 1px solid var(--g-dim); padding: 2px 6px; }
.xvp-empty { margin-top: 18px; border: 1px dashed var(--g-dim); color: var(--mute); font-size: 13px; text-align: center; padding: 40px 20px; }

.xvp-cmp { display: grid; gap: 0; border: 1px solid var(--g-dim); background: var(--panel); }
.xvp-cc { display: flex; flex-direction: column; align-items: flex-start; gap: 8px; text-align: left; padding: 16px 18px; background: transparent; border: none; border-right: 1px solid var(--g-dim); cursor: pointer; transition: background .15s; min-width: 0; }
.xvp-cc:last-child { border-right: none; }
.xvp-cc:hover { background: rgba(43,227,124,.05); }
.xvp-cc.on { background: #0A2A1A; box-shadow: inset 0 3px 0 var(--g); }
.xvp-ccl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .12em; text-transform: uppercase; color: var(--mute); font-weight: 700; line-height: 1.5; }
.xvp-cc.on .xvp-ccl { color: #fff; }
.xvp-big { font-size: 46px; font-weight: 700; color: transparent; line-height: 1; letter-spacing: -.02em; }
.xvp-bar { display: block; width: 100%; height: 5px; background: #0b1a12; }
.xvp-bar i { display: block; height: 100%; }
.xvp-cst { font-family: var(--mono); font-size: 10.5px; letter-spacing: .08em; text-transform: uppercase; color: #5d7266; }
.xvp-cst.accepted { color: var(--g); }
.xvp-cst.rejected { color: #FF5A6A; }

.xvp-panel { margin-top: 14px; background: var(--panel); border: 1px solid var(--g-dim); border-bottom: 2px solid var(--g); padding: 20px 22px; }
.xvp-dhead { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.xvp-tag { font-family: var(--mono); font-size: 10.5px; font-weight: 700; letter-spacing: .1em; text-transform: uppercase; color: var(--g); border: 1px solid rgba(43,227,124,.45); padding: 3px 8px; }
.xvp-tpl { font-size: 12px; color: #6f8478; }
.xvp-desc { font-size: 14px; color: #C8D6CE; line-height: 1.6; margin-top: 12px !important; }
.xvp-whywrap { margin-top: 10px; }
.xvp-why { display: inline-flex; align-items: center; gap: 6px; background: none; border: none; padding: 0; cursor: pointer; font-family: var(--mono) !important; font-size: 11px; letter-spacing: .08em; color: var(--g) !important; }
.xvp-why svg { transition: transform .15s; }
.xvp-why.open svg { transform: rotate(90deg); }
.xvp-signals { padding-left: 18px; margin-top: 8px !important; font-size: 12.5px; color: var(--mute); }
.xvp-signals li { margin: 4px 0; }
.xvp-diff { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-top: 16px; }
@media (max-width: 900px) { .xvp-diff { grid-template-columns: 1fr; } }
.xvp-dpane { min-width: 0; }
.xvp-lbl { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); font-weight: 700; margin-bottom: 8px; }
.xvp-code { background: #030705; border: 1px solid var(--g-dim); padding: 8px 0; font-family: var(--mono); font-size: 12px; line-height: 1.7; overflow: auto; max-height: 320px; }
.xvp-dl { padding: 0 12px; white-space: pre; color: #B8C7BF; }
.xvp-dl.rm { background: rgba(255,90,106,.14); color: #FF9AA2; }
.xvp-dl.ad { background: rgba(43,227,124,.12); color: #8EF0AE; }
.xvp-pfx { opacity: .5; margin-right: 8px; }
.xvp-err { display: flex; align-items: center; gap: 10px; margin-top: 14px; border: 1px solid rgba(255,90,106,.45); background: rgba(255,90,106,.07); color: #FF8A94; padding: 9px 12px; font-size: 12.5px; }
.xvp-act { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; margin-top: 18px; }
.xvp-status { font-size: 12.5px; color: var(--mute); font-weight: 600; }
.xvp-status.ok { color: var(--g); }
.xvp-status.no { color: #FF5A6A; }
.xvp-btns { display: flex; gap: 8px; flex-wrap: wrap; }
.xvp-b2 { display: inline-flex; align-items: center; gap: 8px; font-family: var(--mono) !important; font-size: 11px; letter-spacing: .12em; text-transform: uppercase; border: 1px solid var(--g-dim); background: transparent; color: #B8C7BF !important; padding: 10px 14px; cursor: pointer; transition: border-color .15s, background .15s; }
.xvp-b2:hover:not(:disabled) { border-color: rgba(43,227,124,.5); background: rgba(43,227,124,.05); }
.xvp-b2.r { color: #FF5A6A !important; border-color: rgba(255,90,106,.45); }
.xvp-b2.r:hover:not(:disabled) { background: rgba(255,90,106,.08); border-color: #FF5A6A; }
.xvp-go { display: inline-flex; align-items: center; gap: 8px; background: var(--g); color: #04140B !important; border: 1px solid var(--g); font-family: var(--mono) !important; font-weight: 700; font-size: 11px; letter-spacing: .12em; text-transform: uppercase; padding: 10px 16px; cursor: pointer; transition: box-shadow .15s; }
.xvp-go:hover:not(:disabled) { box-shadow: 0 0 18px rgba(43,227,124,.45); }
.xvp button:disabled { opacity: .5; cursor: not-allowed; }
.xvp-valbox { margin-top: 16px; border: 1px solid var(--g-dim); background: #030705; padding: 12px 14px; display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; font-size: 12.5px; color: var(--mute); }
`;