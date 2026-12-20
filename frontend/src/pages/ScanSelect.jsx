import { useEffect, useRef, useState } from 'react';

const pad2 = (n) => String(n).padStart(2, '0');

/**
 * ScanSelect — styled dropdown that replaces the row of scan "chips".
 * items: [{ id, label, count, badge? }]   value: selected id   onChange(id)
 */
export default function ScanSelect({ items, value, onChange, title = 'Scan', placeholder = 'Select a scan' }) {
  const [open, setOpen] = useState(false);
  const ref = useRef(null);
  const cur = items.find((it) => it.id === value);

  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => { if (ref.current && !ref.current.contains(e.target)) setOpen(false); };
    const onKey = (e) => { if (e.key === 'Escape') setOpen(false); };
    document.addEventListener('mousedown', onDown);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDown);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);

  return (
    <div className="xvq" ref={ref}>
      <style>{CSS}</style>
      <button
        type="button"
        className={'xvq-btn' + (open ? ' open' : '')}
        aria-haspopup="listbox"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        <span className="xvq-btxt">
          <span className="xvq-k">{title}</span>
          <span className="xvq-v">
            {cur ? (
              <>
                {cur.badge && <em className="xvq-badge">{cur.badge}</em>}
                {cur.label}
                <b className={cur.count > 0 ? 'r' : 'g'}>{cur.count}</b>
              </>
            ) : <span className="xvq-ph">{placeholder}</span>}
          </span>
        </span>
        <svg className="xvq-car" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6" /></svg>
      </button>

      {open && (
        <div className="xvq-menu" role="listbox">
          {items.length === 0 && <div className="xvq-none">No scans yet.</div>}
          {items.map((it, i) => (
            <button
              type="button" role="option" key={it.id || i}
              aria-selected={it.id === value}
              className={'xvq-item' + (it.id === value ? ' on' : '')}
              onClick={() => { onChange(it.id); setOpen(false); }}
            >
              <i>{pad2(i + 1)}</i>
              <span className="xvq-lbl">{it.badge && <em className="xvq-badge">{it.badge}</em>}{it.label}</span>
              <b className={it.count > 0 ? 'r' : 'g'}>{it.count}</b>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

const CSS = `
.xvq { position: relative; max-width: 520px; font-family: var(--sans); }
.xvq button { font-family: inherit; color: inherit; }
.xvq-btn { width: 100%; display: flex; justify-content: space-between; align-items: center; gap: 12px; text-align: left; background: #030705; border: 1px solid var(--g-dim); padding: 10px 14px; cursor: pointer; transition: border-color .15s, background .15s; }
.xvq-btn:hover { border-color: rgba(43,227,124,.5); }
.xvq-btn.open { border-color: var(--g); background: #06150D; }
.xvq-btn:focus-visible { outline: 2px solid rgba(43,227,124,.7); outline-offset: 2px; }
.xvq-btxt { display: flex; flex-direction: column; gap: 3px; min-width: 0; }
.xvq-k { font-family: var(--mono); font-size: 10.5px; letter-spacing: .14em; text-transform: uppercase; color: var(--mute); }
.xvq-v { font-size: 14px; font-weight: 600; color: #fff; display: flex; align-items: center; gap: 8px; min-width: 0; word-break: break-all; }
.xvq-ph { color: var(--mute); font-weight: 400; }
.xvq-v b, .xvq-item b { font-family: var(--mono); font-size: 12px; }
.xvq b.r { color: #FF5A6A; }
.xvq b.g { color: #2BE37C; }
.xvq-car { color: var(--g); flex: none; transition: transform .15s; }
.xvq-btn.open .xvq-car { transform: rotate(180deg); }
.xvq-badge { font-style: normal; font-family: var(--mono); font-size: 9.5px; font-weight: 700; letter-spacing: .1em; color: #04140B; background: var(--g); padding: 2px 5px; flex: none; }
.xvq-menu { position: absolute; z-index: 30; left: 0; right: 0; top: 100%; margin-top: -1px; background: #050A07; border: 1px solid var(--g); box-shadow: 0 14px 34px rgba(0,0,0,.65); max-height: 320px; overflow-y: auto; }
.xvq-item { width: 100%; display: grid; grid-template-columns: 30px 1fr auto; gap: 10px; align-items: center; text-align: left; padding: 11px 14px; background: transparent; border: none; border-top: 1px solid #0b1a12; cursor: pointer; font-size: 13.5px; transition: background .15s; }
.xvq-item:first-child { border-top: none; }
.xvq-item:hover { background: rgba(43,227,124,.07); }
.xvq-item.on { background: #0A2A1A; box-shadow: inset 3px 0 0 var(--g); }
.xvq-item i { font-style: normal; font-family: var(--mono); font-size: 11px; color: var(--g); }
.xvq-lbl { display: flex; align-items: center; gap: 8px; min-width: 0; word-break: break-all; }
.xvq-none { padding: 14px; color: var(--mute); font-size: 13px; }
`;